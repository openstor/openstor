package s3api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"github.com/openstor/openstor/internal/crypto"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/config/api"
	"github.com/openstor/openstor/internal/config/compress"
	"github.com/openstor/openstor/internal/config/heal"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/metacache"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/rest"
	"github.com/openstor/openstor/internal/storage/fs"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	bucketBandwidth "github.com/openstor/openstor/pkg/bucket/bandwidth"
	bucketsse "github.com/openstor/openstor/pkg/bucket/encryption"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/dsync"
	"github.com/openstor/openstor/pkg/env"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/kms"
	"github.com/openstor/openstor/pkg/madmin"
	"github.com/openstor/openstor/pkg/pubsub"
	"github.com/openstor/openstor/pkg/s3/checksum"
	"github.com/openstor/openstor/pkg/sys"
)

type ConfigDir struct{ path string }

func (d *ConfigDir) Get() string { return d.path }

type testRuntimeState struct {
	iam             *iam.Sys
	bucket          *bucketpkg.Sys
	notify          *NotificationSys
	config          *runtimeConfigController
	activeCred      auth.Credentials
	configEncrypted bool
}

var (
	GlobalContext                     context.Context
	cancelGlobalContext               context.CancelFunc
	serverState                       = testRuntimeState{}
	globalLogger                      = logger.NewRuntime()
	globalRESTMetrics                 = rest.NewMetrics()
	globalTrace                       *pubsub.PubSub
	globalHTTPListen                  = pubsub.New()
	globalServerRegion                = globalOpenStorDefaultRegion
	globalIsDistErasure               bool
	globalIsErasure                   bool
	globalOpenStorPort                = "9000"
	globalOpenStorHost                string
	globalOpenStorAddr                string
	globalOpenStorEndpoint            string
	globalOpenStorAdminAddr           string
	globalCLIContext                  = struct{ StrictS3Compat bool }{StrictS3Compat: true}
	globalConfigDir                   = &ConfigDir{}
	globalIsTLS                       bool
	globalDeploymentID                string
	globalDomainNames                 []string
	globalDomainIPs                   = set.NewStringSet()
	globalEndpoints                   types.EndpointServerPools
	globalObjLayerMutex               sync.RWMutex
	globalObjectAPI                   types.ObjectLayer
	globalBucketMetadataSys           *bucketpkg.BucketMetadataSys
	globalBucketMonitor               *bucketBandwidth.Monitor
	globalPolicySys                   *bucketpkg.PolicySys
	globalLifecycleSys                *bucketpkg.LifecycleSys
	globalBucketSSEConfigSys          *bucketpkg.BucketSSEConfigSys
	globalBucketTargetSys             *bucketpkg.BucketTargetSys
	globalBucketObjectLockSys         *bucketpkg.BucketObjectLockSys
	globalBucketQuotaSys              *bucketpkg.BucketQuotaSys
	globalBucketVersioningSys         *bucketpkg.BucketVersioningSys
	globalReplicationPool             *bucketpkg.ReplicationPool
	globalReplicationStats            *bucketpkg.ReplicationStats
	globalExpiryState                 *bucketpkg.ExpiryState
	globalTransitionState             *bucketpkg.TransitionState
	globalConfigTargetList            *event.TargetList
	globalEnvTargetList               *event.TargetList
	globalCompressConfigMu            sync.Mutex
	globalCompressConfig              compress.Config
	globalServerConfigMu              sync.RWMutex
	globalServerConfig                config.Config
	globalAPIConfig                   = &APIConfig{}
	globalOperationTimeout            = storagelock.NewDynamicTimeout(10*time.Minute, 5*time.Minute)
	globalDNSCache                    *xhttp.DNSCache
	globalInternodeTransport          http.RoundTripper
	globalAllHealState                *xl.AllHealState
	globalBackgroundHealState         *xl.AllHealState
	globalStorageClass                storageclass.Store
	globalOpenIDConfig                openid.Config
	GlobalKMS                         kms.KMS
	globalConsoleSys                  *testConsoleLogger
	globalConsoleLogger               *testConsoleLogger
	localMetacacheMgr                 *testMetacacheManager
	globalBootTime                    = types.UTCNow()
	GlobalStaleUploadsExpiry          = time.Hour * 24
	GlobalStaleUploadsCleanupInterval = time.Hour * 12
)

type testConsoleLogger struct{}

func (t *testConsoleLogger) Validate() error                        { return nil }
func (t *testConsoleLogger) Endpoint() string                       { return "" }
func (t *testConsoleLogger) String() string                         { return "console" }
func (t *testConsoleLogger) Send(entry interface{}, _ string) error { return nil }

type testMetacacheManager struct{}

func (m *testMetacacheManager) DeleteAll()               {}
func (m *testMetacacheManager) DeleteBucketCache(string) {}

type runtimeConfigController struct {
	mu       sync.RWMutex
	snapshot runtimeSnapshot
}
type runtimeSnapshot struct {
	StorageClass storageclass.Config
}

func init() {
	ensureTestGlobals()
	apiCfg, _ := api.LookupConfig(api.DefaultKVS)
	globalAPIConfig.Init(apiCfg, []int{1})
}

func ensureTestGlobals() {
	if GlobalContext == nil {
		GlobalContext, cancelGlobalContext = context.WithCancel(context.Background())
	}
	if globalLogger == nil {
		globalLogger = logger.NewRuntime()
	}
	if globalRESTMetrics == nil {
		globalRESTMetrics = rest.NewMetrics()
	}
	if globalAPIConfig == nil {
		globalAPIConfig = &APIConfig{}
	}
	if localMetacacheMgr == nil {
		localMetacacheMgr = &testMetacacheManager{}
	}
	if serverState.activeCred.AccessKey == "" {
		serverState.activeCred = auth.Credentials{AccessKey: auth.DefaultAccessKey, SecretKey: auth.DefaultSecretKey}
	}
}

func NewConsoleLogger(_ context.Context) *testConsoleLogger {
	return &testConsoleLogger{}
}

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
	// config help is registered lazily by server configuration tests.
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

func newObjectLayer(ctx context.Context, endpointServerPools types.EndpointServerPools) (types.ObjectLayer, error) {
	if endpointServerPools.NEndpoints() == 1 {
		return newTestFSObjLayer(ctx, endpointServerPools[0].Endpoints[0].Path)
	}
	return xl.NewServerPools(ctx, endpointServerPools, cmdXLConfig(), cmdXLDeps())
}

func newBucketSys() (*bucketpkg.Sys, error) {
	return bucketpkg.NewSys(GlobalContext, bucketpkg.Deps{
		ObjectLayerFunc:     newObjectLayerFn,
		Context:             GlobalContext,
		Logger:              globalLogger,
		KMS:                 GlobalKMS,
		IsErasure:           globalIsErasure,
		IsDistErasure:       globalIsDistErasure,
		DefaultStorageClass: globalOpenStorDefaultStorageClass,
		ServerRegion:        globalServerRegion,
		LocalPort:           globalOpenStorPort,
		ReplicationWorkers:  globalAPIConfig.GetReplicationWorkers(),
		BandwidthMonitor:    globalBucketMonitor,
		OperationTimeout:    globalOperationTimeout,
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
			return applyExpiryRule(ctx, objLayer, obj, restoredObject, applyOnVersion)
		},
		ExecuteExpiry: func(ctx context.Context, objLayer types.ObjectLayer, queued types.ObjectInfo, restoredObject, applyOnVersion bool, expected *types.ObjectInfo) (bool, error) {
			return executeExpiry(ctx, objLayer, queued, restoredObject, applyOnVersion, expected)
		},
		NewGetObjectReader: func(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
			return currentHandler().NewGetObjectReader(rs, oi, opts, cleanUpFns...)
		},
		LifecycleTransitionSupported: func(object types.ObjectLayer) bool {
			backend, ok := object.(*xl.ErasureServerPools)
			return ok && backend.SinglePool() && !globalIsDistErasure
		},
		UpdateReplicationMetadata: func(ctx context.Context, api types.ObjectLayer, b, object string, objInfo types.ObjectInfo, isObjectReplication bool) error {
			z, ok := api.(*xl.ErasureServerPools)
			if !ok {
				return nil
			}
			return z.UpdateObjectReplicationMetadata(ctx, b, object, objInfo)
		},
		LoadDataUsage: func(ctx context.Context, api types.ObjectLayer) (madmin.DataUsageInfo, error) {
			return cmdXLRuntime().LoadDataUsageFromBackend(ctx, api)
		},
		NewRemoteTargetHTTPTransport: func() http.RoundTripper {
			return xhttp.NewRemoteTargetHTTPTransport(nil)
		},
		IsLocalHost: func(host, port, localPort string) (bool, error) { return false, nil },
		TotalNodes: func() int {
			peers, _ := endpointServerPoolsPeers(globalEndpoints)
			if len(peers) == 0 {
				return 1
			}
			return len(peers)
		},
		BucketConfigSupported: func(file string) bool {
			switch obj := newObjectLayerFn().(type) {
			case *xl.ErasureServerPools:
				return obj.SinglePool() && (file == bucketPolicyConfig || file == bucketLifecycleConfig || file == bucketVersioningConfig)
			default:
				return file == bucketPolicyConfig || file == bucketLifecycleConfig
			}
		},
		BucketMetadataTransactionSupported: func(types.ObjectLayer) bool { return true },
		BucketMetadataErasureBackend: func(o types.ObjectLayer) bool {
			_, ok := o.(*xl.ErasureServerPools)
			return ok
		},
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
	iamSys, err := newTestIAMSystem(), error(nil)
	if err != nil {
		return err
	}
	serverState.iam = iamSys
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
	serverState.iam.InitStore(newObject)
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

func newSrvConfig(obj types.ObjectLayer) error {
	cfg := newServerConfig()
	globalServerConfigMu.Lock()
	globalServerConfig = cfg
	globalServerConfigMu.Unlock()
	return saveServerConfig(GlobalContext, obj, globalServerConfig)
}

func newServerConfig() config.Config { return config.New() }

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
	srvCfg, err := readServerConfig(GlobalContext, obj)
	if err != nil {
		return err
	}
	lookupConfigs(srvCfg, obj.SetDriveCounts())
	globalServerConfigMu.Lock()
	globalServerConfig = srvCfg
	globalServerConfigMu.Unlock()
	return nil
}

func lookupConfigs(s config.Config, setDriveCounts []int) {
	if !serverState.activeCred.IsValid() {
		cred, err := config.LookupCreds(s[config.CredentialsSubSys][config.Default])
		if err == nil {
			serverState.activeCred = cred
		}
	}
	region, err := config.LookupRegion(s[config.RegionSubSys][config.Default])
	if err == nil {
		globalServerRegion = region
	}
	if apiCfg, err := apiLookup(s); err == nil {
		globalAPIConfig.Init(apiCfg, setDriveCounts)
	}
}

func applyDynamicConfig(ctx context.Context, objAPI types.ObjectLayer, s config.Config) error {
	return nil
}

func currentRuntimeConfig() *runtimeConfigController {
	if serverState.config == nil {
		serverState.config = &runtimeConfigController{}
	}
	return serverState.config
}

func testSetStorageClass(cfg storageclass.Config) {
	globalStorageClass.Update(cfg)
	ctrl := currentRuntimeConfig()
	ctrl.mu.Lock()
	ctrl.snapshot.StorageClass = cfg
	ctrl.mu.Unlock()
}

func testStorageClassSnapshot() storageclass.Config {
	return globalStorageClass.Snapshot()
}

func fileInfoToObjectInfo(fi types.FileInfo, bucket, object string) types.ObjectInfo {
	versioned, suspended := false, false
	if globalBucketVersioningSys != nil {
		versioned = globalBucketVersioningSys.Enabled(bucket)
		suspended = globalBucketVersioningSys.Suspended(bucket)
	}
	return xlmeta.ToObjectInfo(fi, bucket, object, xlmeta.ToObjectInfoOptions{
		Versioned: versioned, VersionSuspended: suspended,
		DefaultStorageClass: globalOpenStorDefaultStorageClass,
	})
}

func newFSConfig() fs.Config {
	return fs.Config{
		Logger:                      globalLogger,
		OperationTimeout:            globalOperationTimeout,
		OSync:                       false,
		DefaultStorageClass:         globalOpenStorDefaultStorageClass,
		LookupTimeout:               30 * time.Minute,
		StaleUploadsCleanupInterval: GlobalStaleUploadsCleanupInterval,
		StaleUploadsExpiry:          GlobalStaleUploadsExpiry,
		Debug:                       false,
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
	return currentHandler().checkObjectWritePreconditions(ctx, bucket, object, opts, get)
}
func (testFSRuntimeHooks) CheckDeletePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	return currentHandler().checkObjectDeletePreconditions(ctx, bucket, object, opts, get)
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
	return currentHandler().NewGetObjectReader(rs, oi, opts, cleanUpFns...)
}
func (testFSRuntimeHooks) NewGetObjectReaderFromReader(r io.Reader, oi types.ObjectInfo, opts types.ObjectOptions, cleanupFns ...func()) (*types.GetObjectReader, error) {
	return currentHandler().NewGetObjectReaderFromReader(r, oi, opts, cleanupFns...)
}

func apiLookup(s config.Config) (api.Config, error) {
	return api.LookupConfig(s[config.APISubSys][config.Default])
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
func (sys *NotificationSys) LoadBucketMetadata(ctx context.Context, bucket string) {
	var wg sync.WaitGroup
	for _, client := range sys.peerClients {
		if client == nil {
			continue
		}
		client := client
		wg.Add(1)
		go func() { defer wg.Done(); _ = client.LoadBucketMetadataWithContext(ctx, bucket) }()
	}
	wg.Wait()
}
func (sys *NotificationSys) DeleteBucketMetadata(ctx context.Context, bucket string) {
	var wg sync.WaitGroup
	for _, client := range sys.peerClients {
		if client == nil {
			continue
		}
		client := client
		wg.Add(1)
		go func() { defer wg.Done(); _ = client.DeleteBucketMetadata(bucket) }()
	}
	wg.Wait()
}
func (sys *NotificationSys) GetClusterBucketStats(ctx context.Context, bucket string) []ClusterBucketStats {
	return nil
}
func (sys *NotificationSys) LoadUser(accessKey string, temp bool) []error { return nil }

func newNotificationSysTest() (*NotificationSys, error) {
	ensureTestGlobals()
	sys, err := notifypkg.NewSys(GlobalContext, notifypkg.Deps{
		Context:        GlobalContext,
		Logger:         globalLogger,
		ServerRegion:   globalServerRegion,
		OriginEndpoint: func() string { return globalOpenStorEndpoint },
		DeploymentID:   func() string { return globalDeploymentID },
		WebhookConfig:  func() []event.Target { return nil },
		EnvTargetList:  func() *event.TargetList { return globalEnvTargetList },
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

func currentHandler() *Handler {
	return rebuildTestHandler()
}

func rebuildTestHandler() *Handler {
	ensureTestGlobals()
	var caps Capabilities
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
	deps := Deps{
		ObjectLayer:     newObjectLayerFn(),
		ObjectLayerFunc: newObjectLayerFn,
		Logger:          globalLogger,
		IAM:             serverState.iam,
		Bucket:          serverState.bucket,
		Notify:          serverState.notify,
		Crypto:          CryptoConfig{KMS: GlobalKMS, KMSFunc: func() kms.KMS { return GlobalKMS }},
		Capabilities:    caps,
		Config: Config{
			ServerRegion:        globalServerRegion,
			DefaultRegion:       globalOpenStorDefaultRegion,
			DefaultOwnerID:      globalOpenStorDefaultOwnerID,
			DefaultStorageClass: globalOpenStorDefaultStorageClass,
			DeploymentID:        globalDeploymentID,
			LocalNodeName:       globalOpenStorHost,
			DomainNames:         globalDomainNames,
			IsTLS:               globalIsTLS,
			Endpoints:           globalEndpoints,
			OperationTimeout:    globalOperationTimeout,
			ServerPort:          globalOpenStorPort,
			REST: RESTConfig{
				PeerPrefix:      xl.PeerRESTPrefix,
				PeerVersion:     xl.PeerRESTVersionPrefix,
				StoragePrefix:   xl.StorageRESTPrefix,
				StorageVersion:  xl.StorageRESTVersionPrefix,
				LockPrefix:      xl.LockRESTPrefix,
				LockVersion:     xl.LockRESTVersionPrefix,
				ListenBucketKey: xl.PeerRESTListenBucket,
				ListenPrefixKey: xl.PeerRESTListenPrefix,
				ListenSuffixKey: xl.PeerRESTListenSuffix,
				ListenEventsKey: xl.PeerRESTListenEvents,
				IsInternalRESTPath: func(path string) bool {
					for _, prefix := range []string{xl.StorageRESTPrefix, xl.PeerRESTPrefix, xl.LockRESTPrefix, bootstrapRESTPrefix} {
						if strings.HasPrefix(path, prefix) {
							return true
						}
					}
					return false
				},
			},
		},
		ActiveCred:   serverState.activeCred,
		APIConfig:    globalAPIConfig,
		RESTMetrics:  globalRESTMetrics,
		HTTPStats:    testHTTPStats,
		ConnStats:    testConnStats,
		TraceBus:     pubsub.New(),
		HTTPListen:   globalHTTPListen,
		Context:      GlobalContext,
		RootCAs:      nil,
		OpenIDConfig: globalOpenIDConfig,
		Compress: &CompressState{ConfigFunc: func() compress.Config {
			globalCompressConfigMu.Lock()
			defer globalCompressConfigMu.Unlock()
			return globalCompressConfig
		}},
		Profiler: map[string]OpenStorProfiler{},
	}
	if deps.Notify == nil {
		if ns, err := newNotificationSysTest(); err == nil {
			deps.Notify = ns
		}
	}
	h := NewHandler(deps)
	return h
}

var (
	testHTTPStats = &HTTPStats{}
	testConnStats = &ConnStats{}
)

func newCmdXLRuntime() *xl.Runtime {
	return xl.NewRuntime(cmdXLConfig(), cmdXLDeps())
}

func cmdXLRuntime() *xl.Runtime { return newCmdXLRuntime() }

func cmdXLConfig() xl.Config {
	rc := currentRuntimeConfig()
	isErasure := globalIsErasure
	isDistErasure := globalIsDistErasure
	return xl.Config{
		Logger:                 globalLogger,
		OperationTimeout:       globalOperationTimeout,
		DeleteOperationTimeout: storagelock.NewDynamicTimeout(5*time.Minute, 1*time.Minute),
		StorageClass:           &globalStorageClass,
		ContextFunc:            func() context.Context { return GlobalContext },
		LocalNodeName:          func() string { return globalOpenStorHost },
		TraceEnabled:           func() bool { return false },
		PublishTrace:           func(interface{}) {},
		HTTPListenSubscribers:  func() int { return int(globalHTTPListen.NumSubscribers()) },
		TraceSubscribers:       func() int { return 0 },
		IsTLS:                  func() bool { return globalIsTLS },
		RootCAs:                func() *x509.CertPool { return nil },
		DeploymentID:           func() string { return globalDeploymentID },
		SetDeploymentID:        func(id string) { globalDeploymentID = id },
		OSStopCh:               nil,
		IsErasure:              func() bool { return isErasure },
		IsDistErasure:          func() bool { return isDistErasure },
		HealConfig:             func() heal.Config { return heal.Config{} },
		ObjectLayer:            newObjectLayerFn,
		Metacache:              mkManager(rc),
		ListingRPC:             func(string) metacache.ListingRPC { return nil },
		NewContext: func(r *http.Request, w http.ResponseWriter, api string) context.Context {
			return currentHandler().NewContext(r, w, api)
		},
		ActiveCredentials:  func() auth.Credentials { return serverState.activeCred },
		NewAuthToken:       func(audience string) string { return currentHandler().NewAuthToken(audience) },
		ValidateRequest:    func(r *http.Request) error { return nil },
		InternodeTransport: func() http.RoundTripper { return globalInternodeTransport }(),
		RESTMetrics:        globalRESTMetrics,
		LocalPort:          func() string { return globalOpenStorPort },
		LocalProxyIndex:    func() int { return 0 },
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

func mkManager(rc *runtimeConfigController) *metacache.Manager {
	isErasure := globalIsErasure
	return xl.NewLocalMetacacheManager(metacache.Config{
		Logger:                    globalLogger,
		DebugEnabled:              func() bool { return false },
		ExtendListLife:            func() time.Duration { return globalAPIConfig.GetExtendListLife() },
		CurrentCycle:              func() uint64 { return testDataUpdateTracker.CurrentIndex() },
		IsReservedOrInvalidBucket: types.IsReservedOrInvalidBucket,
		IsErasure:                 func() bool { return isErasure },
		ContextFunc:               func() context.Context { return GlobalContext },
	}, xl.NewRuntime(xl.Config{
		Logger:      globalLogger,
		ObjectLayer: newObjectLayerFn,
		ContextFunc: func() context.Context { return GlobalContext },
		IsErasure:   func() bool { return isErasure },
	}, xl.Deps{}))
}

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
		HealReplication: func(ctx context.Context, objLayer types.ObjectLayer, item *xl.ScannerItem, oi types.ObjectInfo, sizeS *types.SizeSummary) {
		},
		ApplyTransition: func(ctx context.Context, objLayer types.ObjectLayer, obj types.ObjectInfo) bool {
			if serverState.bucket == nil {
				return false
			}
			queued, err := serverState.bucket.PrepareTransition(ctx, objLayer, obj)
			if err != nil {
				return false
			}
			globalTransitionState.QueueTransitionTask(queued)
			return true
		},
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
		QueueReplicaTask:       func(ctx context.Context, ri types.ReplicateObjectInfo) {},
		QueueReplicaDeleteTask: func(ctx context.Context, doi types.DeletedObjectVersionInfo) {},
		NewGetObjectReader: func(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
			return currentHandler().NewGetObjectReader(rs, oi, opts, cleanUpFns...)
		},
		NewGetObjectReaderFromReader: func(r io.Reader, oi types.ObjectInfo, opts types.ObjectOptions, cleanupFns ...func()) (*types.GetObjectReader, error) {
			return currentHandler().NewGetObjectReaderFromReader(r, oi, opts, cleanupFns...)
		},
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
			return currentHandler().checkObjectWritePreconditions(ctx, bucket, object, opts, get)
		},
		CleanupTransitionBeforeDelete: func(ctx context.Context, oi types.ObjectInfo, opts types.ObjectOptions) error {
			if serverState.bucket == nil {
				return nil
			}
			return serverState.bucket.CleanupTransitionBeforeDelete(ctx, oi, opts)
		},
		CheckDeletePreconditions: func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			return currentHandler().checkObjectDeletePreconditions(ctx, bucket, object, opts, get)
		},
		CheckListMultipartArgs: func(ctx context.Context, bucket, prefix, keyMarker, uploadIDMarker, delimiter string, obj types.ObjectLayer) error {
			return currentHandler().checkListMultipartArgs(ctx, bucket, prefix, keyMarker, uploadIDMarker, delimiter, obj)
		},
		CheckNewMultipartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return currentHandler().checkNewMultipartArgs(ctx, bucket, object, obj)
		},
		CheckPutObjectPartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return currentHandler().checkPutObjectPartArgs(ctx, bucket, object, obj)
		},
		CheckListPartsArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return currentHandler().checkListPartsArgs(ctx, bucket, object, obj)
		},
		CheckAbortMultipartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return currentHandler().checkAbortMultipartArgs(ctx, bucket, object, obj)
		},
		CheckCompleteMultipartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return currentHandler().checkCompleteMultipartArgs(ctx, bucket, object, obj)
		},
		DeleteBucketMetadata: func(ctx context.Context, obj xl.ObjectDeleter, bucket string) error {
			if serverState.bucket == nil {
				return nil
			}
			return serverState.bucket.DeleteBucketMetadata(ctx, obj, bucket)
		},
		SendObjectEvent: func(eventName event.Name, bucket string, obj types.ObjectInfo, host string) {
			if serverState.notify != nil {
				serverState.notify.SendEvent(notifypkg.EventArgs{EventName: eventName, BucketName: bucket, Object: obj, Host: host})
			}
		},
		CheckListArgs: func(ctx context.Context, bucket, prefix, marker string, obj interface {
			GetBucketInfo(context.Context, string) (types.BucketInfo, error)
		}) error {
			return currentHandler().checkListObjsArgs(ctx, bucket, prefix, marker, obj)
		},
		CheckGetObjArgs: func(ctx context.Context, bucket, object string) error {
			return currentHandler().checkGetObjArgs(ctx, bucket, object)
		},
		CheckDelObjArgs: func(ctx context.Context, bucket, object string) error {
			return currentHandler().checkDelObjArgs(ctx, bucket, object)
		},
		CheckPutObjectArgs: func(ctx context.Context, bucket, object string, obj interface {
			GetBucketInfo(context.Context, string) (types.BucketInfo, error)
		}) error {
			return currentHandler().checkPutObjectArgs(ctx, bucket, object, obj)
		},
		CheckConditionalCopyOptions: func(opts types.ObjectOptions) error {
			return currentHandler().checkConditionalCopyOptions(opts)
		},
		CheckWritePreconditions: func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			return currentHandler().checkObjectWritePreconditions(ctx, bucket, object, opts, get)
		},
		SaveBucketMetadata: func(ctx context.Context, objLayer types.ObjectLayer, bucket string, opts types.BucketOptions) error {
			meta := bucketpkg.NewBucketMetadata(bucket)
			if opts.LockEnabled {
				meta.VersioningConfigXML = bucketpkg.EnabledBucketVersioningConfig()
				meta.ObjectLockConfigXML = bucketpkg.EnabledBucketObjectLockConfig()
			}
			if err := meta.Save(ctx, objLayer); err != nil {
				return err
			}
			if globalBucketMetadataSys != nil {
				globalBucketMetadataSys.Set(bucket, meta)
			}
			return nil
		},
		BucketCreatedTime: func(bucket string) (time.Time, bool) {
			if globalBucketMetadataSys != nil {
				if meta, err := globalBucketMetadataSys.Get(bucket); err == nil {
					return meta.Created, true
				}
			}
			return time.Time{}, false
		},
		EnforceFIFOQuota: func(ctx context.Context, api types.ObjectLayer, bucket string, bui madmin.BucketUsageInfo) {
			if serverState.bucket != nil {
				serverState.bucket.EnforceFIFOQuotaBucket(ctx, api, bucket, bui)
			}
		},
		BucketMetadataTransactionKey: func(bucket string) string { return bucketpkg.MetadataTransactionKey(bucket) },
		UpdateHealingTracker:         func(h *types.HealingTracker) {},
		LookupDiskLoc:                func(diskID string) (int, int, int) { return -1, -1, -1 },
		GetLocalDiskIDs:              func(ctx context.Context) [][]string { return nil },
		GetHealSequence:              func(token string) (xl.HealSequenceHooks, bool) { return nil, false },
		QueueHealTask:                func(task xl.HealTask) {},
		PrintEndpointError: func(ep types.Endpoint, err error, once bool) {
			if err != nil {
				globalLogger.LogIf(GlobalContext, err)
			}
		},
		UpdateBloomFilter:            func(context.Context, uint64) (*types.BloomFilter, error) { return nil, nil },
		FindEarliestCleanBloomFilter: func(context.Context, string) uint64 { return testDataUpdateTracker.CurrentIndex() },
		ObjectPathUpdated:            func(string) {},
		QueueObjectHeal:              func(string, string, string, madmin.HealScanMode) {},
		GetAggregatedHealState:       func(context.Context, types.ObjectLayer) (madmin.BgHealState, error) { return madmin.BgHealState{}, nil },
		PushHealLocalDisks:           func(...types.Endpoint) {},
		GetLocalHealingDisks:         func() map[string]madmin.HealingDisk { return nil },
		GetLocalDisksToHeal:          func() types.Endpoints { return nil },
		HealErrorDetail:              func(ctx context.Context, err error) string { return err.Error() },
	}
}

func applyExpiryRule(ctx context.Context, objLayer types.ObjectLayer, obj types.ObjectInfo, restoredObject, applyOnVersion bool) bool {
	return false
}
func executeExpiry(ctx context.Context, objLayer types.ObjectLayer, queued types.ObjectInfo, restoredObject, applyOnVersion bool, expected *types.ObjectInfo) (bool, error) {
	return false, nil
}
func evalActionFromLifecycle(ctx context.Context, lc lifecycle.Lifecycle, obj types.ObjectInfo, debug bool) lifecycle.Action {
	return lifecycle.NoneAction
}
func prepareTransition(ctx context.Context, api types.ObjectLayer, queued types.ObjectInfo) (types.ObjectInfo, error) {
	return currentHandler().prepareTransition(ctx, api, queued)
}
func transitionObject(ctx context.Context, api types.ObjectLayer, queued types.ObjectInfo) error {
	return currentHandler().transitionObject(ctx, api, queued)
}
func restoreTransitionedObject(ctx context.Context, bucket, object string, api types.ObjectLayer, oi types.ObjectInfo, rreq *bucketpkg.RestoreObjectRequest, expiry time.Time) error {
	return currentHandler().restoreTransitionedObject(ctx, bucket, object, api, oi, rreq, expiry)
}
func beginTransitionRestore(ctx context.Context, api types.ObjectLayer, bucket, object string, expected types.ObjectInfo, days int) (types.ObjectInfo, bool, error) {
	return currentHandler().beginTransitionRestore(ctx, api, bucket, object, expected, days)
}
func transitionDeletionPending(oi types.ObjectInfo) (bool, error) {
	return bucketpkg.TransitionDeletionPending(oi)
}
func newBucketMetadata(name string) bucketpkg.BucketMetadata {
	return bucketpkg.NewBucketMetadata(name)
}
func deleteBucketMetadata(ctx context.Context, obj types.ObjectDeleter, bucket string) error {
	if serverState.bucket == nil {
		return nil
	}
	return serverState.bucket.DeleteBucketMetadata(ctx, obj, bucket)
}
func loadBucketMetadata(ctx context.Context, obj types.ObjectLayer, bucket string) (bucketpkg.BucketMetadata, error) {
	if serverState.bucket == nil {
		return bucketpkg.BucketMetadata{}, nil
	}
	return serverState.bucket.LoadBucketMetadata(ctx, obj, bucket)
}
func enforceRetentionForDeletion(ctx context.Context, oi types.ObjectInfo) bool {
	if serverState.bucket == nil {
		return false
	}
	return serverState.bucket.EnforceRetentionForDeletion(ctx, oi)
}
func saveLifecycleTargetRegistry(ctx context.Context, obj types.ObjectLayer, bucketName string, registry bucketpkg.LifecycleTargetRegistry) error {
	return bucketpkg.SaveLifecycleTargetRegistry(ctx, obj, bucketName, registry)
}
func freshBucketTargets(ctx context.Context, obj types.ObjectLayer, bucketName string) (bucketpkg.BucketMetadata, *madmin.BucketTargets, error) {
	if serverState.bucket == nil {
		return bucketpkg.BucketMetadata{}, nil, nil
	}
	return serverState.bucket.FreshBucketTargets(ctx, obj, bucketName)
}
func cloneBucketTarget(t madmin.BucketTarget) madmin.BucketTarget {
	return bucketpkg.CloneBucketTarget(t)
}
func generateARN(t *madmin.BucketTarget) string { return bucketpkg.GenerateARN(t) }
func lifecycleRegistryKey(bucket string) string { return bucketpkg.LifecycleRegistryKey(bucket) }
func readConfigurationBody(ctx context.Context, r *http.Request, limit int64) ([]byte, error) {
	return currentHandler().ReadConfigurationBody(ctx, r, limit)
}
func parseRestoreRequest(r io.Reader) (*bucketpkg.RestoreObjectRequest, error) {
	return bucketpkg.ParseRestoreRequest(r)
}
func parseBucketSSEConfigGate(data []byte) (*bucketsse.BucketSSEConfig, APIErrorCode) {
	return currentHandler().parseBucketSSEConfigGate(data)
}
func checkObjectWritePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	return currentHandler().checkObjectWritePreconditions(ctx, bucket, object, opts, get)
}
func checkObjectDeletePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	return currentHandler().checkObjectDeletePreconditions(ctx, bucket, object, opts, get)
}
func checkConditionalCopyOptions(opts types.ObjectOptions) error {
	return currentHandler().checkConditionalCopyOptions(opts)
}

func newInternodeHTTPTransport(tlsConfig *tls.Config, dialTimeout time.Duration) func() http.RoundTripper {
	return xhttp.NewInternodeHTTPTransport(globalDNSCache, tlsConfig, dialTimeout)
}

var errorCodes = packageErrorCodes

const maxBucketPolicySize = MaxBucketPolicySize
const bucketTargetsFile = "bucket-targets.json"
const emptyETag = "d41d8cd98f00b204e9800998ecf8427e"

func IsDocker() bool {
	if env.Get("OPENSTOR_CI_CD", "") == "" {
		_, err := os.Stat("/.dockerenv")
		if types.IsNotExist(err) {
			return false
		}
		globalLogger.LogIf(GlobalContext, err)
		return err == nil
	}
	return false
}

func IsKubernetes() bool {
	if env.Get("OPENSTOR_CI_CD", "") == "" {
		return env.Get("KUBERNETES_SERVICE_HOST", "") != ""
	}
	return false
}

func configRetriableErrors(err error) bool {
	return false
}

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
			ep := types.Endpoint{URL: u, IsLocal: false}
			endpoints = append(endpoints, ep)
			continue
		}
		abs := arg
		if !strings.HasPrefix(arg, "/") && !strings.Contains(arg, ":") {
			abs, _ = filepath.Abs(arg)
		}
		u2 := &url.URL{Path: arg}
		endpoints = append(endpoints, types.Endpoint{URL: u2, IsLocal: true})
		_ = abs
	}
	return endpoints, nil
}

func lifecycleActionForObject(lc lifecycle.Lifecycle, obj types.ObjectInfo) lifecycle.Action {
	lcOpts := lifecycle.ObjectOpts{
		Name: obj.Name, UserTags: obj.UserTags, ModTime: obj.ModTime, VersionID: obj.VersionID,
		DeleteMarker: obj.DeleteMarker, IsLatest: obj.IsLatest, NumVersions: obj.NumVersions,
		SuccessorModTime: obj.SuccessorModTime, RestoreOngoing: obj.RestoreOngoing,
		RestoreExpires: obj.RestoreExpires, TransitionStatus: obj.TransitionStatus,
	}
	action := lc.ComputeAction(lcOpts)
	if action == lifecycle.NoneAction && !obj.DeleteMarker &&
		(obj.TransitionStatus == lifecycle.TransitionPending || obj.TransitionStatus == lifecycle.TransitionComplete && obj.RestoreOngoing) {
		if obj.VersionID != "" && !obj.IsLatest {
			return lifecycle.TransitionVersionAction
		}
		return lifecycle.TransitionAction
	}
	return action
}

func selfCredentialsFixture(t *testing.T) auth.Credentials {
	t.Helper()
	obj, root, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	savedObj, savedIAM, savedNotify, savedCred := newObjectLayerFn(), serverState.iam, serverState.notify, serverState.activeCred
	t.Cleanup(func() {
		_ = obj.Shutdown(context.Background())
		setObjectLayer(savedObj)
		serverState.iam, serverState.notify, serverState.activeCred = savedIAM, savedNotify, savedCred
		removeRoots([]string{root})
	})
	setObjectLayer(obj)
	serverState.notify = newTestNotifySys()
	serverState.activeCred = auth.Credentials{AccessKey: "self-root", SecretKey: "self-root-secret"}
	serverState.iam = newTestIAMSystem()
	serverState.iam.InitStore(obj)
	testIAMEnsureLoaded(serverState.iam)
	user := auth.Credentials{AccessKey: "self-user", SecretKey: "self-original-secret", Status: auth.AccountOn, Groups: []string{"retained-group"}}
	testIAMUsers(serverState.iam)[user.AccessKey] = user
	testIAMGroups(serverState.iam)["retained-group"] = iam.GroupInfo{Status: iam.StatusEnabled}
	testIAMPolicyDocs(serverState.iam)["self-readonly"] = iampolicy.ReadOnly
	testIAMUserPolicy(serverState.iam)[user.AccessKey] = iam.NewMappedPolicy("self-readonly")
	return user
}

var testDataUpdateTracker = xl.NewDataUpdateTracker(xl.NewRuntime(xl.Config{
	Logger:      globalLogger,
	ContextFunc: func() context.Context { return GlobalContext },
}, xl.Deps{}), false)
