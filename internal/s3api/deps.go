/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package s3api

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"sync"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/config/compress"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/logger"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/rest"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/env"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/handlers"
	"github.com/openstor/openstor/pkg/kms"
	"github.com/openstor/openstor/pkg/pubsub"
)

// Capabilities is derived directly from the backend topology at construction.
// It preserves the exact FS / single-pool standalone / single-pool distributed
// / multi-pool capability matrix without inspecting engine types in handlers.
type Capabilities struct {
	IsFS          bool
	IsErasure     bool
	IsDistErasure bool
	MultiPool     bool
}

func (c Capabilities) ConditionalWrites() bool {
	return c.IsFS || (c.IsErasure && !c.IsDistErasure && !c.MultiPool)
}

func (c Capabilities) ConditionalMatchWrites() bool {
	return !c.IsDistErasure && c.ConditionalWrites()
}

func (c Capabilities) ConditionalCopyWrites() bool {
	return !c.IsDistErasure && c.ConditionalWrites()
}

func (c Capabilities) ConditionalDelete() bool {
	return !c.IsDistErasure && c.ConditionalWrites()
}

func (c Capabilities) LifecycleTransition() bool {
	return c.IsErasure && !c.IsDistErasure && !c.MultiPool
}

func (c Capabilities) BucketMetadataTransaction() bool {
	return c.IsFS || c.IsErasure
}

func (c Capabilities) BucketMetadataErasureBackend() bool {
	return c.IsErasure
}

func (c Capabilities) BucketConfigSupported(file string) bool {
	if c.IsFS {
		return file == bucketPolicyConfig || file == bucketLifecycleConfig
	}
	if c.IsErasure && !c.IsDistErasure && !c.MultiPool {
		return file == bucketPolicyConfig || file == bucketLifecycleConfig || file == bucketVersioningConfig
	}
	return false
}

func (c Capabilities) ConsoleVersionAuthorization() bool {
	return c.IsFS || c.IsErasure
}

// RESTConfig carries the inter-node REST wire identity owned by the storage
// engine. The runtime supplies values from internal/storage/xl so protocol
// adapters never import the engine package.
type RESTConfig struct {
	PeerPrefix          string
	PeerVersion         string
	StoragePrefix       string
	StorageVersion      string
	LockPrefix          string
	LockVersion         string
	ListenBucketKey     string
	ListenPrefixKey     string
	ListenSuffixKey     string
	ListenEventsKey     string
	IsInternalRESTPath  func(path string) bool
	SubscribePeerListen func(values url.Values, ch chan interface{}, done <-chan struct{})
}

// Config contains immutable runtime configuration observed by protocol
// handlers. It is populated once by the runtime owner.
type Config struct {
	ServerRegion        string
	DefaultRegion       string
	DefaultOwnerID      string
	DefaultStorageClass string
	DeploymentID        string
	LocalNodeName       string
	DomainNames         []string
	IsTLS               bool
	Endpoints           types.EndpointServerPools
	ProxyEndpoints      []types.ProxyEndpoint
	OperationTimeout    *storagelock.DynamicTimeout
	ServerPort          string
	Version             string
	ReleaseTag          string
	CommitID            string
	ConsoleOrigin       string
	REST                RESTConfig
}

// CryptoConfig exposes local encryption/KMS collaborators.
type CryptoConfig struct {
	KMS     kms.KMS
	KMSFunc func() kms.KMS
}

func (s3 *Handler) kms() kms.KMS {
	if s3.Crypto.KMSFunc != nil {
		return s3.Crypto.KMSFunc()
	}
	return s3.Crypto.KMS
}

// CompressState owns the mutable compression configuration lock and value.
type CompressState struct {
	Mu         sync.Mutex
	Config     compress.Config
	ConfigFunc func() compress.Config
}

// ClusterBucketStats mirrors the replication statistics returned by peers.
type ClusterBucketStats struct {
	ReplicationStats BucketReplicationStats
}

// BucketReplicationStats is the wire-compatible bucket replication summary.
func (b *BucketReplicationStats) HasReplicationUsage() bool {
	return b.PendingSize > 0 || b.FailedSize > 0 || b.ReplicatedSize > 0 || b.ReplicaSize > 0 || b.PendingCount > 0 || b.FailedCount > 0
}

type BucketReplicationStats struct {
	PendingSize    uint64 `json:"pendingReplicationSize"`
	ReplicatedSize uint64 `json:"completedReplicationSize"`
	ReplicaSize    uint64 `json:"replicaSize"`
	FailedSize     uint64 `json:"failedReplicationSize"`
	PendingCount   uint64 `json:"pendingReplicationCount"`
	FailedCount    uint64 `json:"failedReplicationCount"`
}

// Notifier is the narrow notification/peer surface used by S3 handlers.
type Notifier interface {
	TargetList() *event.TargetList
	AddRulesMap(bucket string, rules event.RulesMap)
	SendEvent(args notifypkg.EventArgs)
	LoadBucketMetadata(ctx context.Context, bucket string)
	DeleteBucketMetadata(ctx context.Context, bucket string)
	GetClusterBucketStats(ctx context.Context, bucket string) []ClusterBucketStats
	LoadUser(accessKey string, temp bool) []error
}

// Deps is the explicit dependency set for the S3/STS/listen protocol handler.
type Deps struct {
	ObjectLayer             types.ObjectLayer
	ObjectLayerFunc         func() types.ObjectLayer
	Logger                  *logger.Runtime
	IAM                     *iam.Sys
	Bucket                  *bucket.Sys
	Notify                  Notifier
	Crypto                  CryptoConfig
	Capabilities            Capabilities
	Config                  Config
	ActiveCred              auth.Credentials
	APIConfig               *APIConfig
	RESTMetrics             *rest.Metrics
	HTTPStats               *HTTPStats
	ConnStats               *ConnStats
	TraceBus                *pubsub.PubSub
	HTTPListen              *pubsub.PubSub
	Forwarder               *handlers.Forwarder
	DNS                     *xhttp.DNSCache
	RootCAs                 *x509.CertPool
	OpenIDConfig            openid.Config
	OpenIDValidators        *openid.Validators
	Compress                *CompressState
	Profiler                map[string]OpenStorProfiler
	ProfilerMu              *sync.Mutex
	Context                 context.Context
	EvalActionFromLifecycle func(ctx context.Context, lc lifecycle.Lifecycle, obj types.ObjectInfo, debug bool) lifecycle.Action
}

// Handler serves the S3, STS and listen-notification protocol surfaces.
type Handler struct {
	Deps
	ObjectAPI func() types.ObjectLayer

	queryRegexMu    sync.RWMutex
	queryRegexCache map[string]*regexp.Regexp
}

// NewHandler constructs an S3 protocol handler from explicit dependencies.
func NewHandler(deps Deps) *Handler {
	if deps.Context == nil {
		deps.Context = context.Background()
	}
	if deps.RESTMetrics == nil {
		deps.RESTMetrics = rest.NewMetrics()
	}
	if deps.HTTPStats == nil {
		deps.HTTPStats = &HTTPStats{}
	}
	if deps.ConnStats == nil {
		deps.ConnStats = &ConnStats{}
	}
	if deps.Profiler == nil {
		deps.Profiler = make(map[string]OpenStorProfiler)
	}
	if deps.ProfilerMu == nil {
		deps.ProfilerMu = &sync.Mutex{}
	}
	if deps.APIConfig == nil {
		deps.APIConfig = &APIConfig{}
	}
	if deps.Compress == nil {
		deps.Compress = &CompressState{}
	}
	h := &Handler{Deps: deps}
	switch {
	case deps.ObjectLayerFunc != nil:
		h.ObjectAPI = deps.ObjectLayerFunc
	case deps.ObjectLayer != nil:
		h.ObjectAPI = func() types.ObjectLayer { return deps.ObjectLayer }
	}
	return h
}

func (s3 *Handler) errorCodes() errorCodeMap { return packageErrorCodes }

func (s3 *Handler) newObjectLayerFn() types.ObjectLayer {
	if s3.ObjectAPI != nil {
		return s3.ObjectAPI()
	}
	return s3.Deps.ObjectLayer
}

// Constants shared with the server runtime assembly and protocol error text.
const (
	globalOpenStorDefaultRegion       = ""
	globalOpenStorDefaultOwnerID      = "02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4"
	globalOpenStorDefaultStorageClass = "STANDARD"
	globalWindowsOSName               = "windows"
	globalMacOSName                   = "darwin"
	globalOpenStorModeFS              = "mode-server-fs"
	globalOpenStorModeErasure         = "mode-server-xl"
	globalOpenStorModeDistErasure     = "mode-server-distributed-xl"
	globalMaxSkewTime                 = 15 * time.Minute
	maxEConfigJSONSize                = 262272
	MaxEConfigJSONSize                = maxEConfigJSONSize
	OpenStorReservedBucketPath        = "/" + types.OpenStorReservedBucket
)

const (
	healthCheckPath            = "/health"
	healthCheckLivenessPath    = "/live"
	healthCheckReadinessPath   = "/ready"
	healthCheckClusterPath     = "/cluster"
	healthCheckClusterReadPath = "/cluster/read"
	healthCheckPathPrefix      = openstorReservedBucketPath + healthCheckPath
)

const (
	adminPathPrefix       = openstorReservedBucketPath + "/admin"
	adminAPIVersion       = admin.AdminAPIVersion
	adminAPIVersionPrefix = types.SlashSeparator + adminAPIVersion
)

const (
	prometheusMetricsV2ClusterPath = "/v2/metrics/cluster"
	prometheusMetricsV2NodePath    = "/v2/metrics/node"
)

const (
	bootstrapRESTPrefix          = openstorReservedBucketPath + "/bootstrap"
	bootstrapRESTVersionPrefix   = types.SlashSeparator + "v1"
	bootstrapRESTPath            = bootstrapRESTPrefix + bootstrapRESTVersionPrefix
	iamServiceCreationCapability = "X-OpenStor-IAM-Service-Creation"
)

// OpenStor protocol constants used by response marshaling and validation.
const (
	globalConditionalWritesHeader      = "X-OpenStor-Conditional-Writes"
	globalConditionalMatchWritesHeader = "X-OpenStor-Conditional-Match"
	globalConditionalCopyWritesHeader  = "X-OpenStor-Conditional-Copy"
	globalConditionalDeleteHeader      = "X-OpenStor-Conditional-Delete"
)

func standardExcludeCompressExtensions() []string {
	return []string{".gz", ".bz2", ".rar", ".zip", ".7z", ".xz", ".mp4", ".mkv", ".mov", ".jpg", ".png", ".gif"}
}

func standardExcludeCompressContentTypes() []string {
	return []string{"video/*", "audio/*", "application/zip", "application/x-gzip", "application/x-zip-compressed", " application/x-compress", "application/x-spoon"}
}

func (s3 *Handler) httpDo(clnt *http.Client, req *http.Request, f func(*http.Response, error) error) error {
	ctx, cancel := context.WithTimeout(s3.Context, 200*time.Millisecond)
	defer cancel()
	c := make(chan error, 1)
	req = req.WithContext(ctx)
	go func() { c <- f(clnt.Do(req)) }()
	select {
	case <-ctx.Done():
		<-c
		return ctx.Err()
	case err := <-c:
		return err
	}
}

func (s3 *Handler) getOnlineProxyEndpointIdx() int {
	type reqIndex struct {
		Request *http.Request
		Idx     int
	}
	proxyRequests := make(map[*http.Client]reqIndex, len(s3.Config.ProxyEndpoints))
	for i, proxyEp := range s3.Config.ProxyEndpoints {
		proxyEp := proxyEp
		serverURL := &url.URL{
			Scheme: proxyEp.Scheme,
			Host:   proxyEp.Host,
			Path:   types.PathJoin(healthCheckPathPrefix, healthCheckLivenessPath),
		}
		req, err := http.NewRequest(http.MethodGet, serverURL.String(), nil)
		if err != nil {
			continue
		}
		proxyRequests[&http.Client{Transport: proxyEp.Transport}] = reqIndex{Request: req, Idx: i}
	}
	for c, r := range proxyRequests {
		if err := s3.httpDo(c, r.Request, func(resp *http.Response, err error) error {
			if err != nil {
				return err
			}
			xhttp.DrainBody(resp.Body)
			if resp.StatusCode != http.StatusOK {
				return errors.New(resp.Status)
			}
			if v := resp.Header.Get(xhttp.OpenStorServerStatus); v == unavailable {
				return errors.New(v)
			}
			return nil
		}); err != nil {
			continue
		}
		return r.Idx
	}
	return -1
}

func (s3 *Handler) setEventStreamHeaders(w http.ResponseWriter) {
	xhttp.SetEventStreamHeaders(w)
}

// ServerConnStats holds transferred bytes from/to the server.
type ServerConnStats struct {
	TotalInputBytes  uint64 `json:"transferred"`
	TotalOutputBytes uint64 `json:"received"`
	Throughput       uint64 `json:"throughput,omitempty"`
	S3InputBytes     uint64 `json:"transferredS3"`
	S3OutputBytes    uint64 `json:"receivedS3"`
}

// ServerHTTPAPIStats holds total number of HTTP operations from/to the server.
type ServerHTTPAPIStats struct {
	APIStats map[string]int `json:"apiStats"`
}

// ServerHTTPStats holds all HTTP operations performed to/from the server.
type ServerHTTPStats struct {
	S3RequestsInQueue      int32              `json:"s3RequestsInQueue"`
	CurrentS3Requests      ServerHTTPAPIStats `json:"currentS3Requests"`
	TotalS3Requests        ServerHTTPAPIStats `json:"totalS3Requests"`
	TotalS3Errors          ServerHTTPAPIStats `json:"totalS3Errors"`
	TotalS3Canceled        ServerHTTPAPIStats `json:"totalS3Canceled"`
	TotalS3RejectedAuth    uint64             `json:"totalS3RejectedAuth"`
	TotalS3RejectedTime    uint64             `json:"totalS3RejectedTime"`
	TotalS3RejectedHeader  uint64             `json:"totalS3RejectedHeader"`
	TotalS3RejectedInvalid uint64             `json:"totalS3RejectedInvalid"`
}

const (
	maxLocationConstraintSize = 3 << 20
	maxBucketSSEConfigSize    = int64(1 << 20)
	maxFormMemory             = int64(5 << 20)
	maxFormFieldSize          = int64(1 << 20)
	unavailable               = "offline"
)

type testContentLengthKey struct{}

func (s3 *Handler) isKubernetes() bool {
	if env.Get("OPENSTOR_CI_CD", "") == "" {
		return env.Get("KUBERNETES_SERVICE_HOST", "") != ""
	}
	return false
}

var errSelfTestFailure = errors.New("self test failed. unsafe to start server")

// NoError is the zero APIError sentinel.
var NoError = APIError{}
