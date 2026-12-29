package adminapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	health "github.com/openstor/openstor-sdk/v8/pkg/admin/health"
	"github.com/openstor/openstor/internal/crypto"
	"io"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"errors"
	"github.com/gofiber/fiber/v3"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/config/api"
	"github.com/openstor/openstor/internal/config/compress"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/metacache"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/rest"
	"github.com/openstor/openstor/internal/s3api"
	"github.com/openstor/openstor/internal/storage/fs"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	bucketBandwidth "github.com/openstor/openstor/pkg/bucket/bandwidth"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/dsync"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/kms"
	"github.com/openstor/openstor/pkg/madmin"
	"github.com/openstor/openstor/pkg/pubsub"
	"github.com/openstor/openstor/pkg/s3/checksum"
	"github.com/openstor/openstor/pkg/sys"
	"github.com/valyala/fasthttp"
	"log"
	"net"
	"net/url"
)

const (
	GlobalOpenStorDefaultPort         = "9000"
	globalOpenStorDefaultRegion       = ""
	globalOpenStorDefaultStorageClass = "STANDARD"
	globalOpenStorDefaultOwnerID      = "02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4"
	globalWindowsOSName               = "windows"
	globalOpenStorModeFS              = "mode-server-fs"
	globalOpenStorModeErasure         = "mode-server-xl"
	globalOpenStorModeDistErasure     = "mode-server-distributed-xl"
	globalMaxSkewTime                 = 15 * time.Minute
	GlobalStaleUploadsExpiry          = time.Hour * 24
	GlobalStaleUploadsCleanupInterval = time.Hour * 12
	maxBucketPolicySize               = s3api.MaxBucketPolicySize
	emptyETag                         = "d41d8cd98f00b204e9800998ecf8427e"
	maxBucketVersioningConfigSize     = 1 << 20
)

const bootstrapRESTPrefix = "/openstor/bootstrap"

type ConfigDir struct{ path string }

func (d *ConfigDir) Get() string { return d.path }

type testRuntimeState struct {
	iam             *iam.Sys
	bucket          *bucketpkg.Sys
	notify          *NotificationSys
	activeCred      auth.Credentials
	configEncrypted bool
}

var (
	GlobalContext             context.Context
	cancelGlobalContext       context.CancelFunc
	serverState               = testRuntimeState{}
	globalLogger              = logger.NewRuntime()
	globalRESTMetrics         = rest.NewMetrics()
	globalHTTPListen          = pubsub.New()
	globalServerRegion        = globalOpenStorDefaultRegion
	globalIsDistErasure       bool
	globalIsErasure           bool
	globalOpenStorPort        = "9000"
	globalOpenStorHost        string
	globalOpenStorAddr        string
	globalOpenStorEndpoint    string
	globalOpenStorAdminAddr   string
	globalCLIContext          = struct{ StrictS3Compat bool }{StrictS3Compat: true}
	globalConfigDir           = &ConfigDir{}
	globalIsTLS               bool
	globalDeploymentID        string
	globalDomainNames         []string
	globalDomainIPs           = set.NewStringSet()
	globalEndpoints           types.EndpointServerPools
	globalObjLayerMutex       sync.RWMutex
	globalObjectAPI           types.ObjectLayer
	globalBucketMetadataSys   *bucketpkg.BucketMetadataSys
	globalBucketMonitor       *bucketBandwidth.Monitor
	globalPolicySys           *bucketpkg.PolicySys
	globalLifecycleSys        *bucketpkg.LifecycleSys
	globalBucketSSEConfigSys  *bucketpkg.BucketSSEConfigSys
	globalBucketTargetSys     *bucketpkg.BucketTargetSys
	globalBucketObjectLockSys *bucketpkg.BucketObjectLockSys
	globalBucketQuotaSys      *bucketpkg.BucketQuotaSys
	globalBucketVersioningSys *bucketpkg.BucketVersioningSys
	globalReplicationPool     *bucketpkg.ReplicationPool
	globalReplicationStats    *bucketpkg.ReplicationStats
	globalExpiryState         *bucketpkg.ExpiryState
	globalTransitionState     *bucketpkg.TransitionState
	globalConfigTargetList    *event.TargetList
	globalEnvTargetList       *event.TargetList
	globalCompressConfigMu    sync.Mutex
	globalCompressConfig      compress.Config
	globalServerConfigMu      sync.RWMutex
	globalServerConfig        config.Config
	globalAPIConfig           = &s3api.APIConfig{}
	globalOperationTimeout    = storagelock.NewDynamicTimeout(10*time.Minute, 5*time.Minute)
	globalDNSCache            *xhttp.DNSCache
	globalInternodeTransport  http.RoundTripper
	globalAllHealState        *xl.AllHealState
	globalBackgroundHealState *xl.AllHealState
	globalStorageClass        storageclass.Store
	globalOpenIDConfig        openid.Config
	GlobalKMS                 kms.KMS
	globalConsoleSys          *testConsoleLogger
	localMetacacheMgr         *testMetacacheManager
	globalBootTime            = types.UTCNow()
	globalServiceSignalCh     chan serviceSignal
)

type testConsoleLogger struct{}

func (t *testConsoleLogger) Validate() error                        { return nil }
func (t *testConsoleLogger) Endpoint() string                       { return "" }
func (t *testConsoleLogger) String() string                         { return "console" }
func (t *testConsoleLogger) Send(entry interface{}, _ string) error { return nil }

type testMetacacheManager struct{}

func (m *testMetacacheManager) DeleteAll()               {}
func (m *testMetacacheManager) DeleteBucketCache(string) {}

func init() {
	if GlobalContext == nil {
		GlobalContext, cancelGlobalContext = context.WithCancel(context.Background())
	}
	globalServiceSignalCh = make(chan serviceSignal, 1)
	globalAPIConfig = &s3api.APIConfig{}
	serverState.activeCred = auth.Credentials{AccessKey: auth.DefaultAccessKey, SecretKey: auth.DefaultSecretKey}
	apiCfg, _ := api.LookupConfig(api.DefaultKVS)
	globalAPIConfig.Init(apiCfg, []int{1})
}

func NewConsoleLogger(_ context.Context) *testConsoleLogger { return &testConsoleLogger{} }

func setMaxResources() error {
	sysMaxThreads, mErr := sys.GetMaxThreads()
	if mErr == nil {
		openstorMaxThreads := (sysMaxThreads * 90) / 100
		if openstorMaxThreads > 10000 {
			debug.SetMaxThreads(openstorMaxThreads)
		}
	}
	var maxLimit uint64
	var err error
	if _, maxLimit, err = sys.GetMaxOpenFileLimit(); err != nil {
		return err
	}
	if err = sys.SetMaxOpenFileLimit(maxLimit, maxLimit); err != nil {
		return err
	}
	if _, maxLimit, err = sys.GetMaxMemoryLimit(); err != nil {
		return err
	}
	return sys.SetMaxMemoryLimit(maxLimit, maxLimit)
}

func initHelp() {
	config.RegisterDefaultKVS(map[string]config.KVS{})
}

func newObjectLayerFn() types.ObjectLayer {
	globalObjLayerMutex.RLock()
	defer globalObjLayerMutex.RUnlock()
	return globalObjectAPI
}
func setObjectLayer(o types.ObjectLayer) {
	globalObjLayerMutex.Lock()
	globalObjectAPI = o
	globalObjLayerMutex.Unlock()
}
func newObjectLayer(ctx context.Context, pools types.EndpointServerPools) (types.ObjectLayer, error) {
	if pools.NEndpoints() == 1 {
		return newTestFSObjLayer(ctx, pools[0].Endpoints[0].Path)
	}
	return xl.NewServerPools(ctx, pools, cmdXLConfig(), cmdXLDeps())
}

func newFSConfig() fs.Config {
	return fs.Config{
		Logger: globalLogger, OperationTimeout: globalOperationTimeout,
		DefaultStorageClass:         globalOpenStorDefaultStorageClass,
		LookupTimeout:               30 * time.Minute,
		StaleUploadsCleanupInterval: GlobalStaleUploadsCleanupInterval,
		StaleUploadsExpiry:          GlobalStaleUploadsExpiry,
		BucketMetadata:              testFSBucketMetadataHooks{},
		Runtime:                     testFSRuntimeHooks{},
	}
}
func newTestFSObjLayer(ctx context.Context, disk string) (types.ObjectLayer, error) {
	return fs.New(ctx, disk, newFSConfig())
}

type testFSBucketMetadataHooks struct{}

func (testFSBucketMetadataHooks) CreateBucket(ctx context.Context, api types.ObjectLayer, bucket string) error {
	meta := bucketpkg.NewBucketMetadata(bucket)
	if err := meta.Save(ctx, api); err != nil {
		return err
	}
	if globalBucketMetadataSys != nil {
		globalBucketMetadataSys.Set(bucket, meta)
	}
	return nil
}
func (testFSBucketMetadataHooks) DeleteBucket(ctx context.Context, api types.ObjectLayer, bucket string) error {
	if serverState.bucket != nil {
		return serverState.bucket.DeleteBucketMetadata(ctx, api, bucket)
	}
	return nil
}
func (testFSBucketMetadataHooks) CreatedTime(bucket string) (time.Time, bool) {
	if globalBucketMetadataSys != nil {
		if meta, err := globalBucketMetadataSys.Get(bucket); err == nil {
			return meta.Created, true
		}
	}
	return time.Time{}, false
}
func (testFSBucketMetadataHooks) TransactionKey(bucket string) string {
	return bucketpkg.MetadataTransactionKey(bucket)
}

type testFSRuntimeHooks struct{}

func (testFSRuntimeHooks) ScanBucket(ctx context.Context, api types.ObjectLayer, fsPath, bucket string, cache types.DataUsageCache) (types.DataUsageCache, error) {
	return cache, nil
}
func (testFSRuntimeHooks) EnforceFIFOQuota(ctx context.Context, api types.ObjectLayer, bucket string, usage madmin.BucketUsageInfo) {
	if serverState.bucket != nil {
		serverState.bucket.EnforceFIFOQuotaBucket(ctx, api, bucket, usage)
	}
}
func (testFSRuntimeHooks) ObjectPathUpdated(string)                       {}
func (testFSRuntimeHooks) StartDataUpdateTracker(context.Context, string) {}
func (testFSRuntimeHooks) SetDeploymentID(id string)                      { globalDeploymentID = id }
func (testFSRuntimeHooks) Healthy() bool                                  { return newObjectLayerFn() != nil }
func (testFSRuntimeHooks) CheckWritePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	return testS3Handler().CheckObjectWritePreconditions(ctx, bucket, object, opts, get)
}
func (testFSRuntimeHooks) CheckDeletePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	return testS3Handler().CheckObjectDeletePreconditions(ctx, bucket, object, opts, get)
}
func (testFSRuntimeHooks) ValidatePartReadEncryption(metadata map[string]string, identity checksum.UploadIdentity, bucket, object string) error {
	return crypto.ValidateReadEncryption(metadata, identity, bucket, object)
}
func (testFSRuntimeHooks) LogicalPartGeometry(base types.ObjectInfo, item checksum.PartChecksum, etag string) types.ObjectPartInfo {
	return crypto.LogicalPartGeometry(base, item, etag)
}
func (testFSRuntimeHooks) PartObjectInfoForRead(base types.ObjectInfo, identity checksum.UploadIdentity, part types.ObjectPartInfo, modTime time.Time) types.ObjectInfo {
	return crypto.PartObjectInfoForRead(base, identity, part, modTime)
}
func (testFSRuntimeHooks) NewGetObjectReader(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
	return testS3Handler().NewGetObjectReader(rs, oi, opts, cleanUpFns...)
}
func (testFSRuntimeHooks) NewGetObjectReaderFromReader(r io.Reader, oi types.ObjectInfo, opts types.ObjectOptions, cleanupFns ...func()) (*types.GetObjectReader, error) {
	return testS3Handler().NewGetObjectReaderFromReader(r, oi, opts, cleanupFns...)
}

type NotificationSys struct {
	*notifypkg.Sys
	peerClients    []*xl.PeerRESTClient
	allPeerClients []*xl.PeerRESTClient
}

func (sys *NotificationSys) Shutdown(ctx context.Context) {
	if sys != nil && sys.Sys != nil {
		sys.Sys.Shutdown(ctx)
	}
}
func (sys *NotificationSys) AddRulesMap(bucket string, rules event.RulesMap) {
	if sys != nil && sys.Sys != nil {
		sys.Sys.AddRulesMap(bucket, rules)
	}
}
func (sys *NotificationSys) TargetList() *event.TargetList {
	if sys == nil || sys.Sys == nil {
		return nil
	}
	return sys.Sys.TargetList()
}
func (sys *NotificationSys) SendEvent(args notifypkg.EventArgs) {
	if sys != nil && sys.Sys != nil {
		sys.Sys.SendEvent(args)
	}
}
func (sys *NotificationSys) LoadBucketMetadata(context.Context, string)   {}
func (sys *NotificationSys) DeleteBucketMetadata(context.Context, string) {}
func (sys *NotificationSys) GetClusterBucketStats(context.Context, string) []s3api.ClusterBucketStats {
	return nil
}
func (sys *NotificationSys) LoadUser(string, bool) []error { return nil }

func newNotificationSysTest() (*NotificationSys, error) {
	sys, err := notifypkg.NewSys(GlobalContext, notifypkg.Deps{
		Context: GlobalContext, Logger: globalLogger, ServerRegion: globalServerRegion,
		OriginEndpoint: func() string { return globalOpenStorEndpoint },
		DeploymentID:   func() string { return globalDeploymentID },
		LoadBucketNotificationConfig: func(ctx context.Context, bucketName string) (*event.Config, error) {
			if globalBucketMetadataSys == nil {
				return nil, nil
			}
			return globalBucketMetadataSys.GetNotificationConfig(bucketName)
		},
		PublishHTTPListen: func(ev event.Event) {
			if globalHTTPListen.NumSubscribers() > 0 {
				globalHTTPListen.Publish(ev)
			}
		},
	})
	if err != nil {
		return nil, err
	}
	return &NotificationSys{Sys: sys}, nil
}

func newBucketSys() (*bucketpkg.Sys, error) {
	return bucketpkg.NewSys(GlobalContext, bucketpkg.Deps{
		ObjectLayerFunc: newObjectLayerFn, Context: GlobalContext, Logger: globalLogger,
		KMS: GlobalKMS, IsErasure: globalIsErasure, IsDistErasure: globalIsDistErasure,
		DefaultStorageClass: globalOpenStorDefaultStorageClass, ServerRegion: globalServerRegion,
		LocalPort: globalOpenStorPort, ReplicationWorkers: globalAPIConfig.GetReplicationWorkers(),
		BandwidthMonitor: globalBucketMonitor, OperationTimeout: globalOperationTimeout,
		NotifyLoadBucketMetadata: func(ctx context.Context, b string) {
			if serverState.notify != nil {
				serverState.notify.LoadBucketMetadata(ctx, b)
			}
		},
		SendEvent: func(ctx context.Context, eventName event.Name, b string, obj types.ObjectInfo, host string) {
			if serverState.notify != nil {
				serverState.notify.SendEvent(notifypkg.EventArgs{EventName: eventName, BucketName: b, Object: obj, Host: host})
			}
		},
		EmitRestoreEvent: func(ctx context.Context, b string, obj types.ObjectInfo) {},
		ApplyExpiry: func(ctx context.Context, objLayer types.ObjectLayer, obj types.ObjectInfo, restoredObject, applyOnVersion bool) bool {
			return false
		},
		ExecuteExpiry: func(ctx context.Context, objLayer types.ObjectLayer, queued types.ObjectInfo, restoredObject, applyOnVersion bool, expected *types.ObjectInfo) (bool, error) {
			return false, nil
		},
		NewGetObjectReader: func(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
			return testS3Handler().NewGetObjectReader(rs, oi, opts, cleanUpFns...)
		},
		LifecycleTransitionSupported: func(object types.ObjectLayer) bool {
			backend, ok := object.(*xl.ErasureServerPools)
			return ok && backend.SinglePool() && !globalIsDistErasure
		},
		UpdateReplicationMetadata: func(ctx context.Context, api types.ObjectLayer, b, object string, objInfo types.ObjectInfo, isObjectReplication bool) error {
			return nil
		},
		LoadDataUsage: func(ctx context.Context, api types.ObjectLayer) (madmin.DataUsageInfo, error) {
			return cmdXLRuntime().LoadDataUsageFromBackend(ctx, api)
		},
		NewRemoteTargetHTTPTransport: func() http.RoundTripper { return xhttp.NewRemoteTargetHTTPTransport(nil) },
		IsLocalHost:                  func(host, port, localPort string) (bool, error) { return false, nil },
		TotalNodes: func() int {
			peers, _ := endpointServerPoolsPeers(globalEndpoints)
			if len(peers) == 0 {
				return 1
			}
			return len(peers)
		},
		BucketConfigSupported:              func(file string) bool { return file == "policy.json" || file == "lifecycle.xml" },
		BucketMetadataTransactionSupported: func(types.ObjectLayer) bool { return true },
		BucketMetadataErasureBackend:       func(o types.ObjectLayer) bool { _, ok := o.(*xl.ErasureServerPools); return ok },
	})
}

func newAllSubsystems() error {
	if globalIsErasure {
		globalAllHealState = xl.NewHealState(GlobalContext, true, cmdXLRuntime())
		globalBackgroundHealState = xl.NewHealState(GlobalContext, false, cmdXLRuntime())
	}
	if serverState.notify != nil {
		serverState.notify.Shutdown(GlobalContext)
	}
	notifySys, err := newNotificationSysTest()
	if err != nil {
		return err
	}
	serverState.notify = notifySys
	if globalBucketMonitor != nil {
		globalBucketMonitor.Stop()
	}
	globalBucketMonitor = bucketBandwidth.NewMonitor(GlobalContext, GlobalContext.Done())
	bucketSys, err := newBucketSys()
	if err != nil {
		return err
	}
	serverState.bucket = bucketSys
	globalBucketMetadataSys = bucketSys.Metadata
	globalPolicySys = bucketSys.Policy
	globalLifecycleSys = bucketSys.Lifecycle
	globalBucketSSEConfigSys = bucketSys.SSEConfig
	globalBucketObjectLockSys = bucketSys.ObjectLock
	globalBucketQuotaSys = bucketSys.Quota
	globalBucketVersioningSys = bucketSys.Versioning
	globalBucketTargetSys = bucketSys.Targets
	globalReplicationPool = bucketSys.Replication
	globalReplicationStats = bucketSys.ReplicationStats
	globalExpiryState = bucketSys.Expiry
	globalTransitionState = bucketSys.Transition
	serverState.iam = newTestIAMSystem()
	return nil
}

func initAllSubsystems(ctx context.Context, newObject types.ObjectLayer) error {
	buckets, err := newObject.ListBuckets(ctx)
	if err != nil {
		return err
	}
	if cfg, cerr := readServerConfig(ctx, newObject); cerr == nil {
		lookupConfigs(cfg, newObject.SetDriveCounts())
		globalServerConfigMu.Lock()
		globalServerConfig = cfg
		globalServerConfigMu.Unlock()
	}
	if serverState.iam != nil {
		serverState.iam.InitStore(newObject)
	}
	if globalBucketMetadataSys != nil {
		globalBucketMetadataSys.Init(ctx, buckets, newObject)
	}
	if serverState.notify != nil {
		serverState.notify.Init(ctx, buckets, newObject)
	}
	if globalBucketTargetSys != nil {
		globalBucketTargetSys.Init(ctx, buckets, newObject)
	}
	return nil
}

func newServerConfig() config.Config { return config.New() }
func newSrvConfig(obj types.ObjectLayer) error {
	cfg := newServerConfig()
	globalServerConfigMu.Lock()
	globalServerConfig = cfg
	globalServerConfigMu.Unlock()
	return saveServerConfig(GlobalContext, obj, globalServerConfig)
}
func saveServerConfig(ctx context.Context, obj types.ObjectLayer, cfg interface{}) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if serverState.configEncrypted {
		data, err = madmin.EncryptData(serverState.activeCred.String(), data)
		if err != nil {
			return err
		}
	}
	return types.SaveConfig(ctx, obj, "config/config.json", data)
}
func readServerConfig(ctx context.Context, obj types.ObjectLayer) (config.Config, error) {
	data, err := types.ReadConfig(ctx, obj, "config/config.json")
	if err != nil {
		if err == types.ErrConfigNotFound {
			return newServerConfig(), nil
		}
		return nil, err
	}
	if serverState.configEncrypted {
		data, err = madmin.DecryptData(serverState.activeCred.String(), bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
	}
	var srvCfg = config.New()
	if err = json.Unmarshal(data, &srvCfg); err != nil {
		return nil, err
	}
	return srvCfg.Merge()
}
func loadConfig(obj types.ObjectLayer) error {
	cfg, err := readServerConfig(GlobalContext, obj)
	if err != nil {
		return err
	}
	lookupConfigs(cfg, obj.SetDriveCounts())
	globalServerConfigMu.Lock()
	globalServerConfig = cfg
	globalServerConfigMu.Unlock()
	return nil
}
func lookupConfigs(s config.Config, setDriveCounts []int) {
	if !serverState.activeCred.IsValid() {
		if cred, err := config.LookupCreds(s[config.CredentialsSubSys][config.Default]); err == nil {
			serverState.activeCred = cred
		}
	}
	if region, err := config.LookupRegion(s[config.RegionSubSys][config.Default]); err == nil {
		globalServerRegion = region
	}
	if apiCfg, err := apiLookup(s); err == nil {
		globalAPIConfig.Init(apiCfg, setDriveCounts)
	}
}
func applyDynamicConfig(ctx context.Context, objAPI types.ObjectLayer, s config.Config) error {
	return nil
}
func apiLookup(s config.Config) (api.Config, error) {
	return api.LookupConfig(s[config.APISubSys][config.Default])
}

var (
	testHTTPStats = &s3api.HTTPStats{}
	testConnStats = &s3api.ConnStats{}
)

func testS3Handler() *s3api.Handler {
	h := s3api.NewHandler(s3api.Deps{
		ObjectLayer: newObjectLayerFn(), ObjectLayerFunc: newObjectLayerFn,
		Logger: globalLogger, IAM: serverState.iam, Bucket: serverState.bucket, Notify: serverState.notify,
		Crypto:       s3api.CryptoConfig{KMS: GlobalKMS},
		Capabilities: testCaps(),
		Config: s3api.Config{ServerRegion: globalServerRegion, DefaultRegion: globalOpenStorDefaultRegion,
			DefaultOwnerID: globalOpenStorDefaultOwnerID, DefaultStorageClass: globalOpenStorDefaultStorageClass,
			DeploymentID: globalDeploymentID, LocalNodeName: globalOpenStorHost, DomainNames: globalDomainNames,
			IsTLS: globalIsTLS, Endpoints: globalEndpoints, OperationTimeout: globalOperationTimeout,
			ServerPort: globalOpenStorPort, REST: s3api.RESTConfig{
				PeerPrefix: xl.PeerRESTPrefix, PeerVersion: xl.PeerRESTVersionPrefix,
				StoragePrefix: xl.StorageRESTPrefix, StorageVersion: xl.StorageRESTVersionPrefix,
				LockPrefix: xl.LockRESTPrefix, LockVersion: xl.LockRESTVersionPrefix,
				ListenBucketKey: xl.PeerRESTListenBucket, ListenPrefixKey: xl.PeerRESTListenPrefix,
				ListenSuffixKey: xl.PeerRESTListenSuffix, ListenEventsKey: xl.PeerRESTListenEvents,
				IsInternalRESTPath: func(path string) bool {
					for _, prefix := range []string{xl.StorageRESTPrefix, xl.PeerRESTPrefix, xl.LockRESTPrefix, bootstrapRESTPrefix} {
						if strings.HasPrefix(path, prefix) {
							return true
						}
					}
					return false
				},
			}},
		ActiveCred: serverState.activeCred, APIConfig: globalAPIConfig,
		RESTMetrics: globalRESTMetrics, HTTPStats: testHTTPStats, ConnStats: testConnStats,
		HTTPListen: globalHTTPListen, TraceBus: pubsub.New(), Context: GlobalContext, RootCAs: nil,
		OpenIDConfig: globalOpenIDConfig, Compress: &s3api.CompressState{ConfigFunc: func() compress.Config {
			globalCompressConfigMu.Lock()
			defer globalCompressConfigMu.Unlock()
			return globalCompressConfig
		}},
		Profiler: map[string]s3api.OpenStorProfiler{},
	})
	return h
}

func cmdXLConfig() xl.Config {
	return xl.Config{
		Logger: globalLogger, OperationTimeout: globalOperationTimeout,
		DeleteOperationTimeout: storagelock.NewDynamicTimeout(5*time.Minute, 1*time.Minute),
		StorageClass:           &globalStorageClass, ContextFunc: func() context.Context { return GlobalContext },
		LocalNodeName: func() string { return globalOpenStorHost },
		IsTLS:         func() bool { return globalIsTLS }, RootCAs: func() *x509.CertPool { return nil },
		DeploymentID: func() string { return globalDeploymentID }, SetDeploymentID: func(id string) { globalDeploymentID = id },
		IsErasure: func() bool { return globalIsErasure }, IsDistErasure: func() bool { return globalIsDistErasure },
		ObjectLayer: newObjectLayerFn,
		ListingRPC:  func(string) metacache.ListingRPC { return nil },
		NewContext: func(r *http.Request, w http.ResponseWriter, apiName string) context.Context {
			return testS3Handler().NewContext(r, w, apiName)
		},
		ActiveCredentials:  func() auth.Credentials { return serverState.activeCred },
		NewAuthToken:       func(audience string) string { return testS3Handler().NewAuthToken(audience) },
		ValidateRequest:    func(r *http.Request) error { return nil },
		InternodeTransport: func() http.RoundTripper { return globalInternodeTransport }(),
		RESTMetrics:        globalRESTMetrics, LocalPort: func() string { return globalOpenStorPort },
		LocalProxyIndex: func() int { return 0 },
		BucketVersioned: func(bucket string) bool {
			return globalBucketVersioningSys != nil && globalBucketVersioningSys.Enabled(bucket)
		},
		BucketVersionSuspended: func(bucket string) bool {
			return globalBucketVersioningSys != nil && globalBucketVersioningSys.Suspended(bucket)
		},
		DefaultStorageClass: globalOpenStorDefaultStorageClass,
		ListQuorum:          func() int { return globalAPIConfig.GetListQuorum() },
		DataUpdateTracker:   testDataUpdateTracker,
	}
}
func cmdXLRuntime() *xl.Runtime { return xl.NewRuntime(cmdXLConfig(), cmdXLDeps()) }
func cmdXLDeps() xl.Deps {
	return xl.Deps{
		NewStorageAPI: func(ep types.Endpoint, healthcheck bool) (types.StorageAPI, error) {
			storage, err := xl.NewXLStorage(ep, cmdXLRuntime())
			if err != nil {
				return nil, err
			}
			return xl.NewXLStorageDiskIDCheck(storage, cmdXLRuntime()), nil
		},
		NewLockAPI:      func(ep types.Endpoint) dsync.NetLocker { return xl.NewLockAPI(cmdXLRuntime(), ep) },
		LocalLockServer: storagelock.NewLocalLocker(globalEndpoints.Localhost()),
		LifecycleGet: func(bucket string) (*lifecycle.Lifecycle, error) {
			if globalLifecycleSys == nil {
				return nil, nil
			}
			return globalLifecycleSys.Get(bucket)
		},
		BucketObjectLockEnabled: func(bucket string) bool {
			if globalBucketObjectLockSys == nil {
				return false
			}
			rcfg, _ := globalBucketObjectLockSys.Get(bucket)
			return rcfg.LockEnabled
		},
		EnforceRetentionForDeletion: func(ctx context.Context, oi types.ObjectInfo) bool {
			if serverState.bucket == nil {
				return false
			}
			return serverState.bucket.EnforceRetentionForDeletion(ctx, oi)
		},
		TransitionDeletionPending: bucketpkg.TransitionDeletionPending,
		ApplyActions: func(ctx context.Context, objLayer types.ObjectLayer, item *xl.ScannerItem, oi types.ObjectInfo, bitRotScan bool) int64 {
			return -1
		},
		HealReplication: func(context.Context, types.ObjectLayer, *xl.ScannerItem, types.ObjectInfo, *types.SizeSummary) {},
		ApplyTransition: func(ctx context.Context, objLayer types.ObjectLayer, obj types.ObjectInfo) bool { return false },
		ExecuteExpiry: func(ctx context.Context, objLayer types.ObjectLayer, queued types.ObjectInfo, restored, applyOnVersion bool, expected *types.ObjectInfo) (bool, error) {
			return false, nil
		},
		QueueExpiryTask: func(obj types.ObjectInfo, rmVersion bool) {
			if globalExpiryState != nil {
				globalExpiryState.QueueExpiryTask(obj, rmVersion)
			}
		},
		QueueTransitionTask: func(obj types.ObjectInfo) {
			if globalTransitionState != nil {
				globalTransitionState.QueueTransitionTask(obj)
			}
		},
		QueueReplicaTask:       func(context.Context, types.ReplicateObjectInfo) {},
		QueueReplicaDeleteTask: func(context.Context, types.DeletedObjectVersionInfo) {},
		NewGetObjectReader: func(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
			return testS3Handler().NewGetObjectReader(rs, oi, opts, cleanUpFns...)
		},
		NewGetObjectReaderFromReader: func(r io.Reader, oi types.ObjectInfo, opts types.ObjectOptions, cleanupFns ...func()) (*types.GetObjectReader, error) {
			return testS3Handler().NewGetObjectReaderFromReader(r, oi, opts, cleanupFns...)
		},
		CleanupTransitionBeforeDelete: func(ctx context.Context, oi types.ObjectInfo, opts types.ObjectOptions) error {
			if serverState.bucket == nil {
				return nil
			}
			return serverState.bucket.CleanupTransitionBeforeDelete(ctx, oi, opts)
		},
		CheckDeletePreconditions: func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			return testS3Handler().CheckObjectDeletePreconditions(ctx, bucket, object, opts, get)
		},
		CheckWritePreconditions: func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			return testS3Handler().CheckObjectWritePreconditions(ctx, bucket, object, opts, get)
		},
		DeleteBucketMetadata: func(ctx context.Context, obj xl.ObjectDeleter, bucket string) error {
			if serverState.bucket == nil {
				return nil
			}
			return serverState.bucket.DeleteBucketMetadata(ctx, obj, bucket)
		},
		SendObjectEvent: func(eventName event.Name, bucket string, obj types.ObjectInfo, host string) {},
		SaveBucketMetadata: func(ctx context.Context, objLayer types.ObjectLayer, bucket string, opts types.BucketOptions) error {
			return nil
		},
		BucketCreatedTime: func(bucket string) (time.Time, bool) { return time.Time{}, false },
		EnforceFIFOQuota: func(ctx context.Context, api types.ObjectLayer, bucket string, bui madmin.BucketUsageInfo) {
			if serverState.bucket != nil {
				serverState.bucket.EnforceFIFOQuotaBucket(ctx, api, bucket, bui)
			}
		},
		BucketMetadataTransactionKey: func(bucket string) string { return bucketpkg.MetadataTransactionKey(bucket) },
		UpdateHealingTracker:         func(*types.HealingTracker) {},
		LookupDiskLoc:                func(string) (int, int, int) { return -1, -1, -1 },
		GetLocalDiskIDs:              func(context.Context) [][]string { return nil },
		GetHealSequence:              func(string) (xl.HealSequenceHooks, bool) { return nil, false },
		QueueHealTask:                func(xl.HealTask) {},

		PrintEndpointError: func(ep types.Endpoint, err error, once bool) {
			if err != nil {
				globalLogger.LogIf(GlobalContext, err)
			}
		},
		UpdateBloomFilter:            func(context.Context, uint64) (*types.BloomFilter, error) { return nil, nil },
		FindEarliestCleanBloomFilter: func(context.Context, string) uint64 { return testDataUpdateTracker.CurrentIndex() },
		ObjectPathUpdated:            func(string) {},
		TransitionedObjectReader: func(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, oi types.ObjectInfo, opts types.ObjectOptions) (*types.GetObjectReader, error) {
			if serverState.bucket == nil {
				return nil, nil
			}
			return serverState.bucket.GetTransitionedObjectReader(ctx, bucket, object, rs, h, oi, opts)
		},
		TransitionStorageClass: func(ctx context.Context, bucket string) string {
			if serverState.bucket == nil {
				return ""
			}
			return serverState.bucket.TransitionSC(ctx, bucket)
		},
		RequireNewObject: func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			return testS3Handler().CheckObjectWritePreconditions(ctx, bucket, object, opts, get)
		},
		QueueObjectHeal: func(string, string, string, madmin.HealScanMode) {},
		CheckListMultipartArgs: func(ctx context.Context, bucket, prefix, keyMarker, uploadIDMarker, delimiter string, obj types.ObjectLayer) error {
			return testS3Handler().CheckListMultipartArgs(ctx, bucket, prefix, keyMarker, uploadIDMarker, delimiter, obj)
		},
		CheckNewMultipartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return testS3Handler().CheckNewMultipartArgs(ctx, bucket, object, obj)
		},
		CheckPutObjectPartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return testS3Handler().CheckPutObjectPartArgs(ctx, bucket, object, obj)
		},
		CheckListPartsArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return testS3Handler().CheckListPartsArgs(ctx, bucket, object, obj)
		},
		CheckAbortMultipartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return testS3Handler().CheckAbortMultipartArgs(ctx, bucket, object, obj)
		},
		CheckCompleteMultipartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return testS3Handler().CheckCompleteMultipartArgs(ctx, bucket, object, obj)
		},
		GetAggregatedHealState: func(context.Context, types.ObjectLayer) (madmin.BgHealState, error) { return madmin.BgHealState{}, nil },
		PushHealLocalDisks:     func(...types.Endpoint) {},
		GetLocalHealingDisks:   func() map[string]madmin.HealingDisk { return nil },
		GetLocalDisksToHeal:    func() types.Endpoints { return nil },
		CheckListArgs: func(ctx context.Context, bucket, prefix, marker string, obj interface {
			GetBucketInfo(context.Context, string) (types.BucketInfo, error)
		}) error {
			return testS3Handler().CheckListObjsArgs(ctx, bucket, prefix, marker, obj)
		},
		CheckGetObjArgs: func(ctx context.Context, bucket, object string) error {
			return testS3Handler().CheckGetObjArgs(ctx, bucket, object)
		},
		CheckDelObjArgs: func(ctx context.Context, bucket, object string) error {
			return testS3Handler().CheckDelObjArgs(ctx, bucket, object)
		},
		CheckPutObjectArgs: func(ctx context.Context, bucket, object string, obj interface {
			GetBucketInfo(context.Context, string) (types.BucketInfo, error)
		}) error {
			return testS3Handler().CheckPutObjectArgs(ctx, bucket, object, obj)
		},
		CheckConditionalCopyOptions: func(opts types.ObjectOptions) error { return testS3Handler().CheckConditionalCopyOptions(opts) },
		HealErrorDetail:             func(ctx context.Context, err error) string { return err.Error() },
	}
}

func endpointServerPoolsPeers(l types.EndpointServerPools) (peers []string, local string) {
	for _, z := range l {
		for _, ep := range z.Endpoints {
			if ep.IsLocal {
				local = ep.Host
			} else {
				peers = append(peers, ep.Host)
			}
		}
	}
	return peers, local
}

func testAdminHandler() *Handler {
	protoDeps := s3api.Deps{
		ObjectLayer: newObjectLayerFn(), ObjectLayerFunc: newObjectLayerFn,
		Logger: globalLogger, IAM: serverState.iam, Bucket: serverState.bucket, Notify: serverState.notify,
		Crypto:       s3api.CryptoConfig{KMS: GlobalKMS},
		Capabilities: testCaps(),
		Config: s3api.Config{ServerRegion: globalServerRegion, DefaultRegion: globalOpenStorDefaultRegion,
			DefaultOwnerID: globalOpenStorDefaultOwnerID, DefaultStorageClass: globalOpenStorDefaultStorageClass,
			DeploymentID: globalDeploymentID, LocalNodeName: globalOpenStorHost, DomainNames: globalDomainNames,
			IsTLS: globalIsTLS, Endpoints: globalEndpoints, OperationTimeout: globalOperationTimeout,
			ServerPort: globalOpenStorPort, REST: s3api.RESTConfig{
				PeerPrefix: xl.PeerRESTPrefix, PeerVersion: xl.PeerRESTVersionPrefix,
				StoragePrefix: xl.StorageRESTPrefix, StorageVersion: xl.StorageRESTVersionPrefix,
				LockPrefix: xl.LockRESTPrefix, LockVersion: xl.LockRESTVersionPrefix,
				ListenBucketKey: xl.PeerRESTListenBucket, ListenPrefixKey: xl.PeerRESTListenPrefix,
				ListenSuffixKey: xl.PeerRESTListenSuffix, ListenEventsKey: xl.PeerRESTListenEvents,
				IsInternalRESTPath: func(path string) bool {
					for _, prefix := range []string{xl.StorageRESTPrefix, xl.PeerRESTPrefix, xl.LockRESTPrefix, bootstrapRESTPrefix} {
						if strings.HasPrefix(path, prefix) {
							return true
						}
					}
					return false
				},
			}},
		ActiveCred: serverState.activeCred, APIConfig: globalAPIConfig,
		RESTMetrics: globalRESTMetrics, HTTPStats: testHTTPStats, ConnStats: testConnStats,
		HTTPListen: globalHTTPListen, TraceBus: pubsub.New(), Context: GlobalContext,
		OpenIDConfig: globalOpenIDConfig,
		Compress: &s3api.CompressState{ConfigFunc: func() compress.Config {
			globalCompressConfigMu.Lock()
			defer globalCompressConfigMu.Unlock()
			return globalCompressConfig
		}},
		Profiler: map[string]s3api.OpenStorProfiler{},
	}
	return NewHandler(Deps{
		Protocol:         protoDeps,
		Peer:             adminPeerStub{},
		ConfigBackend:    configBackendStub{},
		Heal:             healStub{},
		XLBridge:         xlBridgeStub{},
		ConsoleSys:       consoleStub{},
		ConfigTargetList: globalConfigTargetList,
		EnvTargetList:    globalEnvTargetList,
		BootTime:         globalBootTime,
		SendServiceSignal: func(sig ServiceSignal) {
			select {
			case globalServiceSignalCh <- serviceSignal(sig):
			default:
			}
		},
	})
}

type adminPeerStub struct{}

func (adminPeerStub) SignalService(ServiceSignal) []NotificationPeerErr { return nil }
func (adminPeerStub) LoadUser(string, bool) []NotificationPeerErr       { return nil }
func (adminPeerStub) LoadUserWithContext(context.Context, string, bool) []NotificationPeerErr {
	return nil
}
func (adminPeerStub) LoadServiceAccount(string) []NotificationPeerErr       { return nil }
func (adminPeerStub) LoadGroup(string) []NotificationPeerErr                { return nil }
func (adminPeerStub) DeleteUser(string) []NotificationPeerErr               { return nil }
func (adminPeerStub) DeleteServiceAccount(string) []NotificationPeerErr     { return nil }
func (adminPeerStub) DeletePolicy(string) []NotificationPeerErr             { return nil }
func (adminPeerStub) LoadPolicy(string) []NotificationPeerErr               { return nil }
func (adminPeerStub) LoadPolicyMapping(string, bool) []NotificationPeerErr  { return nil }
func (adminPeerStub) StartProfiling(string) []NotificationPeerErr           { return nil }
func (adminPeerStub) DownloadProfilingData(context.Context, io.Writer) bool { return false }
func (adminPeerStub) GetLocks(context.Context, *http.Request) []*PeerLocks  { return nil }
func (adminPeerStub) BackgroundHealStatus() ([]madmin.BgHealState, []NotificationPeerErr) {
	return nil, nil
}
func (adminPeerStub) ServerInfo() []madmin.ServerProperties { return nil }
func (adminPeerStub) NetInfo(context.Context) health.ServerNetHealthInfo {
	return health.ServerNetHealthInfo{}
}
func (adminPeerStub) DispatchNetPerfChan(context.Context) chan health.ServerNetHealthInfo {
	ch := make(chan health.ServerNetHealthInfo)
	close(ch)
	return ch
}
func (adminPeerStub) NetPerfParallelInfo(context.Context) health.ServerNetHealthInfo {
	return health.ServerNetHealthInfo{}
}
func (adminPeerStub) DrivePerfInfoChan(context.Context) chan health.ServerDrivesInfo {
	ch := make(chan health.ServerDrivesInfo)
	close(ch)
	return ch
}
func (adminPeerStub) CPUInfo(context.Context) []health.ServerCPUInfo       { return nil }
func (adminPeerStub) DiskHwInfo(context.Context) []health.ServerDiskHwInfo { return nil }
func (adminPeerStub) OsInfo(context.Context) []health.ServerOsInfo         { return nil }
func (adminPeerStub) MemInfo(context.Context) []health.ServerMemInfo       { return nil }
func (adminPeerStub) ProcInfo(context.Context) []health.ServerProcInfo     { return nil }
func (adminPeerStub) GetBandwidthReports(context.Context, ...string) admin.BandwidthReport {
	return admin.BandwidthReport{}
}
func (adminPeerStub) GetARNList(bool) []string { return nil }
func (adminPeerStub) GetClusterBucketStats(context.Context, string) []s3api.ClusterBucketStats {
	return nil
}
func (adminPeerStub) GetClusterMetrics(context.Context) chan types.Metric {
	ch := make(chan types.Metric)
	close(ch)
	return ch
}
func (adminPeerStub) GetLocalDiskIDs(context.Context) [][]string { return nil }
func (adminPeerStub) PeerOnlineCount() (int, int)                { return 1, 0 }
func (adminPeerStub) SubscribePeerTrace(context.Context, chan interface{}, <-chan struct{}, madmin.ServiceTraceOpts) {
}
func (adminPeerStub) SubscribePeerConsoleLog(context.Context, chan interface{}, <-chan struct{}, string) {
}

type configBackendStub struct{}

func (configBackendStub) Read(ctx context.Context, objAPI types.ObjectLayer) (config.Config, error) {
	return readServerConfig(ctx, objAPI)
}
func (configBackendStub) Save(ctx context.Context, objAPI types.ObjectLayer, cfg config.Config) error {
	return saveServerConfig(ctx, objAPI, cfg)
}
func (configBackendStub) Validate(cfg config.Config, setDriveCounts []int) error { return nil }
func (configBackendStub) Default() config.Config                                 { return newServerConfig() }
func (configBackendStub) ApplyDynamic(context.Context, types.ObjectLayer, config.Config) error {
	return nil
}
func (configBackendStub) Help(subSys, key string, envOnly bool) (Help, error) { return Help{}, nil }
func (configBackendStub) Valid(objAPI types.ObjectLayer) (config.Config, error) {
	return readServerConfig(GlobalContext, objAPI)
}
func (configBackendStub) Current() config.Config {
	globalServerConfigMu.RLock()
	defer globalServerConfigMu.RUnlock()
	return globalServerConfig
}
func (configBackendStub) ListHistory(context.Context, types.ObjectLayer, bool, int) ([]madmin.ConfigHistoryEntry, error) {
	return nil, nil
}
func (configBackendStub) DeleteHistory(context.Context, types.ObjectLayer, string) error { return nil }
func (configBackendStub) ReadHistory(context.Context, types.ObjectLayer, string) ([]byte, error) {
	return nil, nil
}
func (configBackendStub) SaveHistory(context.Context, types.ObjectLayer, []byte) error { return nil }
func (configBackendStub) Encrypted() bool                                              { return serverState.configEncrypted }
func (configBackendStub) MarkEncrypted(context.Context, types.ObjectLayer)             {}

type healStub struct{}

func (healStub) GetSequence(string) (HealSequenceInfo, bool)           { return HealSequenceInfo{}, false }
func (healStub) PopStatus(string, string) ([]byte, s3api.APIErrorCode) { return nil, s3api.ErrNone }
func (healStub) Stop(string) ([]byte, s3api.APIErrorCode)              { return nil, s3api.ErrNone }
func (healStub) Launch(context.Context, HealRequest, types.ObjectLayer) ([]byte, s3api.APIErrorCode, string) {
	return nil, s3api.ErrNone, ""
}
func (healStub) BackgroundStatus(context.Context, types.ObjectLayer) (madmin.BgHealState, bool) {
	return madmin.BgHealState{}, false
}
func (healStub) BackgroundSequence(string) (HealSequenceMetrics, bool) { return nil, false }

type xlBridgeStub struct{}

func (xlBridgeStub) LoadDataUsage(ctx context.Context, objAPI types.ObjectLayer) (madmin.DataUsageInfo, error) {
	return cmdXLRuntime().LoadDataUsageFromBackend(ctx, objAPI)
}
func (xlBridgeStub) IsServerResolvable(types.Endpoint, time.Duration) error { return nil }
func (xlBridgeStub) ForceUnlock(context.Context, types.ObjectLayer, []string) (bool, error) {
	return false, nil
}
func (xlBridgeStub) IsLocalHost(string, string, string) (bool, error) { return false, nil }

type consoleStub struct{}

func (consoleStub) Subscribe(chan interface{}, <-chan struct{}, string, int, string, func(interface{}) bool) {
}

func newFiberApp() *fiber.App { return testS3Handler().NewFiberApp() }
func registerAdminRouterFiber(app *fiber.App, enableConfigOps, enableIAMOps bool) {
	testAdminHandler().RegisterAdminRouterFiber(app, enableConfigOps, enableIAMOps)
}
func registerAPIRouterFiber(app *fiber.App) { testS3Handler().RegisterRoutes(app) }

func adminRule(method string, h func(http.ResponseWriter, *http.Request), traceHdrs bool, queries map[string]string) s3api.RouteRule {
	return testAdminHandler().adminRule(method, h, traceHdrs, queries)
}
func adminStreamRule(method string, h func(http.ResponseWriter, *http.Request), queries map[string]string) s3api.RouteRule {
	return testAdminHandler().adminStreamRule(method, h, queries)
}
func registerAdminRoute(app *fiber.App, routePath string, rules []s3api.RouteRule) {
	testAdminHandler().registerAdminRoute(app, routePath, rules)
}
func registerAdminHealRoutes(app *fiber.App, verPrefix string, adminAPI *Handler) {
	if adminAPI == nil {
		adminAPI = testAdminHandler()
	}
	adminAPI.registerAdminHealRoutes(app, verPrefix, adminAPI)
}
func urlVar(r *http.Request, key string) string   { return testS3Handler().URLVar(r, key) }
func allPathParams(c fiber.Ctx) map[string]string { return testS3Handler().AllPathParams(c) }
func configurationRequestConfig(h *fasthttp.RequestHeader) fasthttp.RequestConfig {
	return testS3Handler().ConfigurationRequestConfig(h)
}
func configurationRequestLimit(h *fasthttp.RequestHeader) int {
	return testS3Handler().ConfigurationRequestLimit(h)
}

type serviceSignal int

const (
	serviceRestart serviceSignal = iota
	serviceStop
	serviceReloadDynamic
)

type adminAPIHandlers struct{}

func (adminAPIHandlers) AccountInfoHandler(w http.ResponseWriter, r *http.Request) {
	testAdminHandler().AccountInfoHandler(w, r)
}
func (adminAPIHandlers) IAMRelationshipGroups(w http.ResponseWriter, r *http.Request) {
	testAdminHandler().IAMRelationshipGroups(w, r)
}
func (adminAPIHandlers) IAMRelationshipBindings(w http.ResponseWriter, r *http.Request) {
	testAdminHandler().IAMRelationshipBindings(w, r)
}
func (adminAPIHandlers) IAMRelationshipServiceAccounts(w http.ResponseWriter, r *http.Request) {
	testAdminHandler().IAMRelationshipServiceAccounts(w, r)
}
func (adminAPIHandlers) IAMRelationshipUserSecret(w http.ResponseWriter, r *http.Request) {
	testAdminHandler().IAMRelationshipUserSecret(w, r)
}
func (adminAPIHandlers) IAMRelationshipUsers(w http.ResponseWriter, r *http.Request) {
	testAdminHandler().IAMRelationshipUsers(w, r)
}
func (adminAPIHandlers) AddServiceAccount(w http.ResponseWriter, r *http.Request) {
	testAdminHandler().AddServiceAccount(w, r)
}
func (adminAPIHandlers) SelfCredentials(w http.ResponseWriter, r *http.Request) {
	testAdminHandler().SelfCredentials(w, r)
}
func (adminAPIHandlers) ListRemoteTargetsHandler(w http.ResponseWriter, r *http.Request) {
	testAdminHandler().ListRemoteTargetsHandler(w, r)
}

func signedRelationshipCondition(r *http.Request) (string, string, time.Time, error) {
	return testAdminHandler().signedRelationshipCondition(r)
}
func signedNativeServiceCreation(r *http.Request) error {
	return testAdminHandler().signedNativeServiceCreation(r)
}
func readProtectedServiceCreation(ctx context.Context, r *http.Request, secret string) ([]byte, error) {
	return testAdminHandler().readProtectedServiceCreation(ctx, r, secret)
}

func configureServerHandler(endpointServerPools types.EndpointServerPools) (*fiber.App, error) {
	h := testS3Handler()
	app := h.NewFiberApp()
	h.InstallMiddleware(app)
	h.RegisterRoutes(app)
	testAdminHandler().RegisterAdminRouterFiber(app, true, true)
	return app, nil
}

func initTestAPIEndPoints(objLayer types.ObjectLayer, apiFunctions []string) http.Handler {
	globalObjLayerMutex.Lock()
	globalObjectAPI = objLayer
	globalObjLayerMutex.Unlock()
	app, _ := configureServerHandler(nil)
	return fiberHTTPTestHandler(app)
}

func execExtended(t *testing.T, fn func(t *testing.T)) { fn(t) }

func mustSplitHostPort(hostPort string) (host, port string) {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		globalLogger.FatalIf(err, "Unable to split host port %s", hostPort)
	}
	return host, port
}

func NewEndpoints(args ...string) (endpoints types.Endpoints, err error) {
	for _, arg := range args {
		u, perr := url.Parse(arg)
		if perr == nil && u.Host != "" {
			endpoints = append(endpoints, types.Endpoint{URL: u, IsLocal: false})
			continue
		}
		u2 := &url.URL{Path: arg}
		endpoints = append(endpoints, types.Endpoint{URL: u2, IsLocal: true})
	}
	return endpoints, nil
}

func newInternodeHTTPTransport(tlsConfig *tls.Config, dialTimeout time.Duration) func() http.RoundTripper {
	return xhttp.NewInternodeHTTPTransport(globalDNSCache, tlsConfig, dialTimeout)
}

func configRetriableErrors(err error) bool { return false }

var alphabets = []byte("abcdefghijklmnopqrstuvwxyz0123456789")

type DummyDataGen struct {
	b           []byte
	idx, length int64
}

func NewDummyDataGen(totalLength, skipOffset int64) io.ReadSeeker {
	if totalLength < 0 {
		panic("Negative length passed to DummyDataGen!")
	}
	if skipOffset < 0 {
		panic("Negative rotations are not allowed")
	}
	skipOffset = skipOffset % int64(len(alphabets))
	as := make([]byte, 2*len(alphabets))
	copy(as, alphabets)
	copy(as[len(alphabets):], alphabets)
	b := as[skipOffset : skipOffset+int64(len(alphabets))]
	return &DummyDataGen{length: totalLength, b: b}
}
func (d *DummyDataGen) Read(b []byte) (n int, err error) {
	k := len(b)
	numLetters := int64(len(d.b))
	for k > 0 && d.idx < d.length {
		w := copy(b[len(b)-k:], d.b[d.idx%numLetters:])
		k -= w
		d.idx += int64(w)
		n += w
	}
	if d.idx >= d.length {
		extraBytes := d.idx - d.length
		n -= int(extraBytes)
		if n < 0 {
			n = 0
		}
		err = io.EOF
	}
	return
}
func (d *DummyDataGen) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
		if offset < 0 {
			return 0, errors.New("Invalid offset")
		}
		d.idx = offset
	case io.SeekCurrent:
		if d.idx+offset < 0 {
			return 0, errors.New("Invalid offset")
		}
		d.idx += offset
	case io.SeekEnd:
		if d.length+offset < 0 {
			return 0, errors.New("Invalid offset")
		}
		d.idx = d.length + offset
	}
	return d.idx, nil
}

type routeRule = s3api.RouteRule

func extractHealInitParams(vars map[string]string, qParams url.Values, r io.Reader) (healInitParams, s3api.APIErrorCode) {
	return testAdminHandler().extractHealInitParams(vars, qParams, r)
}
func toAdminAPIErrCode(ctx context.Context, err error) s3api.APIErrorCode {
	return testAdminHandler().ToAdminAPIErrCode(ctx, err)
}

type fiberTestConnection struct {
	net.Conn
	address net.Addr
}

func (c *fiberTestConnection) LocalAddr() net.Addr  { return c.address }
func (c *fiberTestConnection) RemoteAddr() net.Addr { return c.address }

func fiberHTTPTestHandler(app *fiber.App) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "" {
			r.RequestURI = r.URL.RequestURI()
		}
		fctx := new(fasthttp.RequestCtx)
		fasthttpReq, err := fiberTestFasthttpRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		remoteAddr, _ := net.ResolveTCPAddr("tcp", "127.0.0.1:0")
		serverConn, peerConn := net.Pipe()
		defer serverConn.Close()
		defer peerConn.Close()
		fctx.Init2(&fiberTestConnection{Conn: serverConn, address: remoteAddr}, log.Default(), true)
		fasthttpReq.CopyTo(&fctx.Request)
		if r.ContentLength < 0 {
			fctx.SetUserValue(testContentLengthKey{}, int64(-1))
		} else {
			fctx.SetUserValue(testContentLengthKey{}, r.ContentLength)
		}
		app.Handler()(fctx)
		resp := &fctx.Response
		resp.Header.DisableNormalizing()
		resp.Header.VisitAll(func(key, value []byte) { w.Header()[string(key)] = append(w.Header()[string(key)], string(value)) })
		w.WriteHeader(resp.StatusCode())
		_, _ = w.Write(resp.Body())
	})
}

type testContentLengthKey struct{}

func fiberTestFasthttpRequest(r *http.Request) (*fasthttp.Request, error) {
	req := new(fasthttp.Request)
	req.Header.SetMethod(r.Method)
	req.SetRequestURI(r.RequestURI)
	req.Header.SetHost(r.Host)
	req.SetHost(r.Host)
	clientContentLength, clientContentLengthSet := r.Header["Content-Length"]
	for k, vv := range r.Header {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}
	if r.Body != nil {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		req.SetBody(body)
		if !clientContentLengthSet && r.ContentLength >= 0 {
			req.Header.SetContentLength(len(body))
		}
	}
	if clientContentLengthSet && len(clientContentLength) > 0 {
		req.Header.Set("Content-Length", clientContentLength[0])
	}
	return req, nil
}

func testCaps() s3api.Capabilities {
	var caps s3api.Capabilities
	if obj := newObjectLayerFn(); obj != nil {
		switch typed := obj.(type) {
		case *xl.ErasureServerPools:
			caps.IsErasure = true
			caps.IsDistErasure = globalIsDistErasure
			caps.MultiPool = !typed.SinglePool()
		case *fs.FSObjects:
			caps.IsFS = true
			caps.IsDistErasure = globalIsDistErasure
		}
	}
	return caps
}

var testDataUpdateTracker = xl.NewDataUpdateTracker(xl.NewRuntime(xl.Config{
	Logger:      globalLogger,
	ContextFunc: func() context.Context { return GlobalContext },
}, xl.Deps{}), false)
