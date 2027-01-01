package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/adminapi"
	"github.com/openstor/openstor/pkg/ellipses"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"
	openstorgo "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/s3utils"
	"github.com/openstor/openstor/internal/storage/fs"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/valyala/fasthttp"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/config/api"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/metacache"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/rest"
	"github.com/openstor/openstor/internal/s3api"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/env"
	"github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/pubsub"
)

const (
	FSTestStr              = "FS"
	ErasureTestStr         = "Erasure"
	ErasureSetsTestStr     = "ErasureSet"
	bucketPolicyConfig     = "policy.json"
	bucketLifecycleConfig  = "lifecycle.xml"
	bucketVersioningConfig = "versioning.xml"
	bucketTargetsFile      = "bucket-targets.json"
	bucketMetadataFile     = ".metadata.bin"
	bucketMetadataFormat   = 1
	bucketMetadataVersion  = 1
	bucketConfigPrefix     = "buckets"
)

var testApp = newTestAppFixture()

func newTestAppFixture() *App {
	ctx, cancel := context.WithCancel(context.Background())
	app := &App{
		ctx: ctx, cancel: cancel,
		cfg:                    Config{Version: "DEVELOPMENT.GOGET", ReleaseTag: "DEVELOPMENT.GOGET", CommitID: "DEVELOPMENT.GOGET"},
		logger:                 logger.NewRuntime(),
		restMetrics:            rest.NewMetrics(),
		bootTime:               types.UTCNow(),
		trace:                  pubsub.New(),
		httpListen:             pubsub.New(),
		connStats:              &s3api.ConnStats{},
		httpStats:              &s3api.HTTPStats{},
		domainIPs:              set.NewStringSet(),
		operationTimeout:       storagelock.NewDynamicTimeout(10*time.Minute, 5*time.Minute),
		deleteOperationTimeout: storagelock.NewDynamicTimeout(5*time.Minute, 1*time.Minute),
		apiConfig:              &s3api.APIConfig{},
		compressState:          &s3api.CompressState{},
		profiler:               map[string]s3api.OpenStorProfiler{},
		activeCred:             auth.Credentials{AccessKey: auth.DefaultAccessKey, SecretKey: auth.DefaultSecretKey},
		openStorPort:           "9000",
		serviceDoneCh:          ctx.Done(),
	}
	app.serviceSignalCh = make(chan serviceSignal, 1)
	app.osSignalCh = make(chan os.Signal, 1)
	app.httpServerErrorCh = make(chan error, 1)
	app.config = mustNewRuntimeConfigController(defaultRuntimeSnapshot())
	app.logger.Init(app.cfg.GOPATH, app.cfg.GOROOT)
	app.logger.SetDisabled(true)
	app.configDir = DefaultConfigDir()
	app.certsDir = DefaultCertsDir()
	app.certsCADir = NewConfigDir(filepath.Join(app.certsDir.Get(), certsCADir))
	app.localIP4 = app.mustGetLocalIP4()
	app.consoleSys = app.NewConsoleLogger(ctx)
	app.dnsCache = xhttp.NewDNSCache(3*time.Second, 10*time.Second, app.logger.LogOnceIf)
	app.internodeTransport = xhttp.NewInternodeHTTPTransport(app.dnsCache, nil, rest.DefaultTimeout)()
	app.initHelp()
	apiCfg, _ := api.LookupConfig(api.DefaultKVS)
	app.apiConfig.Init(apiCfg, []int{1})
	app.metacacheMgr = xl.NewLocalMetacacheManager(metacache.Config{
		Logger: app.logger, DebugEnabled: func() bool { return false },
		ExtendListLife: func() time.Duration { return app.apiConfig.GetExtendListLife() },
		CurrentCycle: func() uint64 {
			if app.dataUpdateTracker == nil {
				return 0
			}
			return app.dataUpdateTracker.CurrentIndex()
		},
		IsReservedOrInvalidBucket: types.IsReservedOrInvalidBucket,
		IsErasure:                 func() bool { return app.isErasure },
		ContextFunc:               func() context.Context { return app.ctx },
	}, xl.NewRuntime(xl.Config{
		Logger: app.logger, ObjectLayer: app.newObjectLayerFn,
		ContextFunc: func() context.Context { return app.ctx },
		IsErasure:   func() bool { return app.isErasure },
	}, xl.Deps{}))
	app.dataUpdateTracker = xl.NewDataUpdateTracker(xl.NewRuntime(xl.Config{
		Logger: app.logger, ContextFunc: func() context.Context { return app.ctx },
	}, xl.Deps{}), false)
	return app
}

type TestErrHandler interface {
	Error(args ...interface{})
	Errorf(format string, args ...interface{})
	Fail()
	FailNow()
	Failed() bool
	Fatal(args ...interface{})
	Fatalf(format string, args ...interface{})
	Log(args ...interface{})
	Logf(format string, args ...interface{})
	Name() string
	Skip(args ...interface{})
	SkipNow()
	Skipf(format string, args ...interface{})
	Skipped() bool
}

func newObjectLayerFn() types.ObjectLayer {
	testApp.objectLayerMu.RLock()
	defer testApp.objectLayerMu.RUnlock()
	return testApp.objectLayer
}
func setObjectLayer(o types.ObjectLayer) {
	testApp.objectLayerMu.Lock()
	testApp.objectLayer = o
	testApp.objectLayerMu.Unlock()
}
func newObjectLayer(ctx context.Context, endpointServerPools types.EndpointServerPools) (types.ObjectLayer, error) {
	return testApp.newObjectLayer(ctx, endpointServerPools)
}
func newAllSubsystems() error { return testApp.newAllSubsystems() }
func initAllSubsystems(ctx context.Context, obj types.ObjectLayer) error {
	return testApp.initAllSubsystems(ctx, obj)
}
func syncTestCaps() {
	var caps s3api.Capabilities
	if obj := newObjectLayerFn(); obj != nil {
		switch typed := obj.(type) {
		case *xl.ErasureServerPools:
			caps.IsErasure = true
			caps.IsDistErasure = testApp.isDistErasure
			caps.MultiPool = !typed.SinglePool()
		case *fs.FSObjects:
			caps.IsFS = true
		}
	}
	testApp.caps = caps
}
func newBucketSys() (*bucketpkg.Sys, error)          { syncTestCaps(); return testApp.newBucketSys() }
func newFSConfig() fs.Config                         { return testApp.newFSConfig() }
func cmdXLConfig() xl.Config                         { return testApp.cmdXLConfig() }
func cmdXLDeps() xl.Deps                             { return testApp.cmdXLDeps() }
func cmdXLRuntime() *xl.Runtime                      { return testApp.cmdXLRuntime() }
func currentRuntimeConfig() *runtimeConfigController { return testApp.currentRuntimeConfig() }
func applyExpiryRule(ctx context.Context, objLayer types.ObjectLayer, obj types.ObjectInfo, restoredObject, applyOnVersion bool) bool {
	return testApp.applyExpiryRule(ctx, objLayer, obj, restoredObject, applyOnVersion)
}
func executeExpiry(ctx context.Context, objLayer types.ObjectLayer, queued types.ObjectInfo, restoredObject, applyOnVersion bool, expected *types.ObjectInfo) (bool, error) {
	return testApp.executeExpiry(ctx, objLayer, queued, restoredObject, applyOnVersion, expected)
}
func evalActionFromLifecycle(ctx context.Context, lc lifecycle.Lifecycle, obj types.ObjectInfo, debug bool) lifecycle.Action {
	return testApp.evalActionFromLifecycle(ctx, lc, obj, debug)
}

func transitionDeletionPending(oi types.ObjectInfo) (bool, error) {
	return bucketpkg.TransitionDeletionPending(oi)
}
func enforceRetentionForDeletion(ctx context.Context, oi types.ObjectInfo) bool {
	if testApp.bucket == nil {
		return false
	}
	return testApp.bucket.EnforceRetentionForDeletion(ctx, oi)
}
func deleteTransitionedObject(ctx context.Context, api types.ObjectLayer, bucketName, object string, lcOpts lifecycle.ObjectOpts, restoredObject, isDeleteTierOnly bool, expected ...types.ObjectInfo) error {
	return testApp.bucket.DeleteTransitionedObject(ctx, api, bucketName, object, lcOpts, restoredObject, isDeleteTierOnly, expected...)
}
func putTransitionOpts(oi types.ObjectInfo) (openstorgo.PutObjectOptions, error) {
	return bucketpkg.PutTransitionOpts(oi)
}
func newBucketMetadata(name string) bucketpkg.BucketMetadata {
	return bucketpkg.NewBucketMetadata(name)
}
func deleteBucketMetadata(ctx context.Context, obj types.ObjectDeleter, bucket string) error {
	if testApp.bucket == nil {
		return nil
	}
	return testApp.bucket.DeleteBucketMetadata(ctx, obj, bucket)
}
func fileInfoToObjectInfo(fi types.FileInfo, bucket, object string) types.ObjectInfo {
	return testApp.fileInfoToObjectInfo(fi, bucket, object)
}
func parseRestoreRequest(r io.Reader) (*bucketpkg.RestoreObjectRequest, error) {
	return bucketpkg.ParseRestoreRequest(r)
}

func setTestConfigRegion(c config.Config, name string) {
	if c[config.RegionSubSys] == nil {
		c[config.RegionSubSys] = map[string]config.KVS{}
	}
	c[config.RegionSubSys][config.Default] = config.KVS{{Key: config.RegionName, Value: name}}
}
func saveServerConfig(ctx context.Context, obj types.ObjectLayer, cfg interface{}) error {
	return testApp.saveServerConfig(ctx, obj, cfg)
}
func loadConfig(obj types.ObjectLayer) error   { return testApp.loadConfig(obj) }
func newSrvConfig(obj types.ObjectLayer) error { return testApp.newSrvConfig(obj) }
func readServerConfig(ctx context.Context, obj types.ObjectLayer) (config.Config, error) {
	return testApp.readServerConfig(ctx, obj)
}
func lookupConfigs(s config.Config, setDriveCounts []int) { testApp.lookupConfigs(s, setDriveCounts) }

func mustGetPutObjReader(t TestErrHandler, data io.Reader, size int64, md5hex, sha256hex string) *types.PutObjReader {
	hr, err := hash.NewReader(data, size, md5hex, sha256hex, size)
	if err != nil {
		t.Fatal(err)
	}
	return types.NewPutObjReader(hr)
}
func getTestRoot() (string, error) { return os.MkdirTemp(os.TempDir(), "api-") }
func getRandomDisks(N int) ([]string, error) {
	var disks []string
	for i := 0; i < N; i++ {
		path, err := os.MkdirTemp(os.TempDir(), "openstor-")
		if err != nil {
			removeRoots(disks)
			return nil, err
		}
		disks = append(disks, path)
	}
	return disks, nil
}
func removeRoots(roots []string) {
	for _, root := range roots {
		os.RemoveAll(root)
	}
}
func getEndpointsLocalAddr(pools types.EndpointServerPools) string {
	for _, z := range pools {
		for _, ep := range z.Endpoints {
			if ep.IsLocal && ep.Type() == types.URLEndpointType {
				return ep.Host
			}
		}
	}
	return net.JoinHostPort(testApp.openStorHost, testApp.openStorPort)
}
func mustGetPoolEndpoints(args ...string) types.EndpointServerPools {
	endpoints := mustGetNewEndpoints(args...)
	drivesPerSet := len(args)
	setCount := 1
	if len(args) >= 16 {
		drivesPerSet = 16
		setCount = len(args) / 16
	}
	return []types.PoolEndpoints{{SetCount: setCount, DrivesPerSet: drivesPerSet, Endpoints: endpoints}}
}
func mustGetNewEndpoints(args ...string) (endpoints types.Endpoints) {
	endpoints, err := NewEndpoints(args...)
	testApp.logger.FatalIf(err, "unable to create new endpoint list")
	return endpoints
}
func skipIfWindowsErasureExec(t TestErrHandler) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping on windows")
	}
}
func prepareFS(tb TestErrHandler) (types.ObjectLayer, string, error) {
	dirs, err := getRandomDisks(1)
	if err != nil {
		return nil, "", err
	}
	obj, err := newObjectLayer(context.Background(), mustGetPoolEndpoints(dirs[0]))
	if err != nil {
		return nil, "", err
	}
	if cb, ok := tb.(interface{ Cleanup(func()) }); ok {
		cb.Cleanup(func() { _ = obj.Shutdown(context.Background()); removeRoots(dirs) })
	}
	return obj, dirs[0], nil
}
func prepareErasure(ctx context.Context, nDisks int) (types.ObjectLayer, []string, error) {
	dirs, err := getRandomDisks(nDisks)
	if err != nil {
		return nil, nil, err
	}
	obj, err := newObjectLayer(ctx, mustGetPoolEndpoints(dirs...))
	if err != nil {
		return nil, nil, err
	}
	return obj, dirs, nil
}
func prepareErasure16(ctx context.Context) (types.ObjectLayer, []string, error) {
	return prepareErasure(ctx, 16)
}
func prepareErasureSets32(ctx context.Context) (types.ObjectLayer, []string, error) {
	return prepareErasure(ctx, 32)
}
func initFSObjects(disk string, t *testing.T) (obj types.ObjectLayer) {
	o, err := newObjectLayer(context.Background(), mustGetPoolEndpoints(disk))
	if err != nil {
		t.Fatal(err)
	}
	return o
}
func ExecObjectLayerTest(t TestErrHandler, objTest func(obj types.ObjectLayer, instanceType string, t TestErrHandler)) {
	skipIfWindowsErasureExec(t)
	ctx, cancel := context.WithCancel(testApp.ctx)
	defer cancel()
	obj, dir, err := prepareFS(t)
	if err != nil {
		t.Fatalf("fs init: %s", err)
	}
	defer removeRoots([]string{dir})
	defer setObjectLayer(newObjectLayerFn())
	setObjectLayer(obj)
	if err := newAllSubsystems(); err != nil {
		t.Fatal(err)
	}
	if err := newTestConfig(globalOpenStorDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}
	if err := initAllSubsystems(ctx, obj); err != nil {
		t.Fatal(err)
	}
	objTest(obj, FSTestStr, t)
	_ = obj.Shutdown(ctx)
}
func newXLStorageTestSetup() (*xl.XLStorageDiskIDCheck, string, error) {
	dirs, err := getRandomDisks(1)
	if err != nil {
		return nil, "", err
	}
	ep := mustGetNewEndpoints(dirs...)[0]
	storage, err := xl.NewXLStorage(ep, cmdXLRuntime())
	if err != nil {
		return nil, "", err
	}
	return xl.NewXLStorageDiskIDCheck(storage, cmdXLRuntime()), dirs[0], nil
}
func guessIsRPCReq(req *http.Request) bool {
	if req == nil || req.Method != http.MethodPost {
		return false
	}
	for _, prefix := range []string{xl.StorageRESTPrefix, xl.PeerRESTPrefix, xl.LockRESTPrefix, bootstrapRESTPrefix} {
		if strings.HasPrefix(req.URL.Path, prefix+"/") {
			return true
		}
	}
	return false
}
func mustSplitHostPort(hostPort string) (host, port string) {
	return testApp.mustSplitHostPort(hostPort)
}
func IsDocker() bool {
	if env.Get("OPENSTOR_CI_CD", "") == "" {
		_, err := os.Stat("/.dockerenv")
		if types.IsNotExist(err) {
			return false
		}
		return err == nil
	}
	return false
}
func registerStorageRESTHandlersFiber(app *fiber.App, pools types.EndpointServerPools) {
	testApp.registerStorageRESTHandlersFiber(app, pools)
}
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
type fiberTestConnection struct {
	net.Conn
	address net.Addr
}

func (c *fiberTestConnection) LocalAddr() net.Addr  { return c.address }
func (c *fiberTestConnection) RemoteAddr() net.Addr { return c.address }
func fiberTestFasthttpRequest(r *http.Request) (*fasthttp.Request, error) {
	req := new(fasthttp.Request)
	req.Header.SetMethod(r.Method)
	req.SetRequestURI(r.RequestURI)
	req.Header.SetHost(r.Host)
	req.SetHost(r.Host)
	clientContentLength, set := r.Header["Content-Length"]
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
		if !set && r.ContentLength >= 0 {
			req.Header.SetContentLength(len(body))
		}
	}
	if set && len(clientContentLength) > 0 {
		req.Header.Set("Content-Length", clientContentLength[0])
	}
	return req, nil
}
func getAPIEndpoints() []string                         { return testApp.getAPIEndpoints() }
func printServerCommonMsg(endpoints []string)           { testApp.printServerCommonMsg(endpoints) }
func printCLIAccessMsg(endpoint, alias string)          { testApp.printCLIAccessMsg(endpoint, alias) }
func printStartupMessage(endpoints []string, err error) { testApp.printStartupMessage(endpoints, err) }
func getUserAgent(mode string) string                   { return testApp.getUserAgent(mode) }
func getHelmVersion(path string) string                 { return testApp.getHelmVersion(path) }

func getSetIndexes(args []string, totalSizes []uint64, customSetDriveCount uint64, argPatterns []ellipses.ArgPattern) (setIndexes [][]uint64, err error) {
	return testApp.getSetIndexes(args, totalSizes, customSetDriveCount, argPatterns)
}
func updateEndpointIsLocal(endpoint *types.Endpoint) error {
	return testApp.updateEndpointIsLocal(endpoint)
}
func updateEndpointsIsLocal(endpoints types.Endpoints, foundPrevLocal bool) error {
	return testApp.updateEndpointsIsLocal(endpoints, foundPrevLocal)
}

func GetLocalPeer(pools types.EndpointServerPools, host, port string) string {
	return testApp.GetLocalPeer(pools, host, port)
}
func endpointServerPoolsPeers(l types.EndpointServerPools) ([]string, string) {
	return testApp.endpointServerPoolsPeers(l)
}
func updateDomainIPs(ipList set.StringSet)         { testApp.updateDomainIPs(ipList) }
func mustGetLocalIP4() set.StringSet               { return testApp.mustGetLocalIP4() }
func CheckLocalServerAddr(serverAddr string) error { return testApp.CheckLocalServerAddr(serverAddr) }

func sendEvent(args notifypkg.EventArgs) { testApp.sendEvent(args) }

func transitionStorageReference() *types.TransitionedObject {
	return &types.TransitionedObject{ARN: "arn:openstor:ilm::storage-test:archive", Key: "unique/object", VersionID: "remote-version", StorageClass: "ARCHIVE"}
}

const (
	EnvPrometheusAuthType          = adminapi.EnvPrometheusAuthType
	prometheusMetricsV2ClusterPath = "/v2/metrics/cluster"
	prometheusMetricsV2NodePath    = "/v2/metrics/node"
	openstorReservedBucketPath     = s3api.OpenStorReservedBucketPath
	emptySHA256                    = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

var (
	errNoAuthToken    = xl.ErrNoAuthToken
	errAuthentication = xl.ErrAuthentication
)

var testProtocolMu sync.Mutex

func ensureTestProtocolHandlersLocked() error {
	syncTestCaps()
	return testApp.initProtocolHandlers()
}
func ensureTestProtocolHandlers() error {
	testProtocolMu.Lock()
	defer testProtocolMu.Unlock()
	return ensureTestProtocolHandlersLocked()
}
func AuthMiddleware(h http.Handler) http.Handler {
	testProtocolMu.Lock()
	if err := ensureTestProtocolHandlersLocked(); err != nil {
		testProtocolMu.Unlock()
		panic(err)
	}
	admin := testApp.admin
	testProtocolMu.Unlock()
	return admin.AuthMiddleware(h)
}
func newAuthToken(audience string) string {
	testProtocolMu.Lock()
	defer testProtocolMu.Unlock()
	if err := ensureTestProtocolHandlersLocked(); err != nil {
		return ""
	}
	return testApp.s3.NewAuthToken(audience)
}
func authenticateNode(accessKey, secretKey, audience string) (string, error) {
	testProtocolMu.Lock()
	defer testProtocolMu.Unlock()
	if err := ensureTestProtocolHandlersLocked(); err != nil {
		return "", err
	}
	return testApp.s3.AuthenticateNode(accessKey, secretKey, audience)
}
func parseEndpointSet(customSetDriveCount uint64, args ...string) (endpointSet, error) {
	return testApp.parseEndpointSet(customSetDriveCount, args...)
}
func sameLocalAddrs(addr1, addr2 string) (bool, error) { return testApp.sameLocalAddrs(addr1, addr2) }
func CreateEndpoints(serverAddr string, foundLocal bool, args ...[]string) (types.Endpoints, SetupType, error) {
	return testApp.CreateEndpoints(serverAddr, foundLocal, args...)
}
func NewGetObjectReaderFromReader(r io.Reader, oi types.ObjectInfo, opts types.ObjectOptions, cleanupFns ...func()) (*types.GetObjectReader, error) {
	h := testApp.s3
	if h == nil {
		h = s3api.NewHandler(s3api.Deps{Logger: testApp.logger, Context: testApp.ctx})
	}
	return h.NewGetObjectReaderFromReader(r, oi, opts, cleanupFns...)
}
func configureServerHandlers(pools types.EndpointServerPools) (s3App, adminApp *fiber.App, err error) {
	testProtocolMu.Lock()
	defer testProtocolMu.Unlock()
	if err := ensureTestProtocolHandlersLocked(); err != nil {
		return nil, nil, err
	}
	s3App, err = testApp.configureS3ServerHandler(pools)
	if err != nil {
		return nil, nil, err
	}
	if testApp.consoleAddr != "" {
		adminApp = fiber.New()
		adminApp.All("/", adaptor.HTTPHandler(testApp.serveManagement()))
	}
	return s3App, adminApp, nil
}
func newFiberApp() *fiber.App {
	testProtocolMu.Lock()
	defer testProtocolMu.Unlock()
	if err := ensureTestProtocolHandlersLocked(); err != nil {
		return fiber.New()
	}
	return testApp.s3.NewFiberApp()
}
func signRequestV4(req *http.Request, accessKey, secretKey string) error {
	hashedPayload := req.Header.Get("x-amz-content-sha256")
	if hashedPayload == "" {
		return errors.New("Invalid hashed payload")
	}
	currTime := types.UTCNow()
	req.Header.Set("x-amz-date", currTime.Format("20060102T150405Z"))
	headerMap := make(map[string][]string)
	for k, vv := range req.Header {
		if k == "Authorization" || k == "User-Agent" {
			continue
		}
		headerMap[strings.ToLower(k)] = vv
	}
	headers := []string{"host"}
	for k := range headerMap {
		headers = append(headers, k)
	}
	sort.Strings(headers)
	region := testApp.serverRegion
	var buf bytes.Buffer
	for _, k := range headers {
		buf.WriteString(k)
		buf.WriteByte(':')
		if k == "host" {
			buf.WriteString(req.URL.Host)
		} else {
			for idx, v := range headerMap[k] {
				if idx > 0 {
					buf.WriteByte(',')
				}
				buf.WriteString(v)
			}
		}
		buf.WriteByte('\n')
	}
	signedHeaders := strings.Join(headers, ";")
	req.URL.RawQuery = strings.Replace(req.URL.Query().Encode(), "+", "%20", -1)
	canonicalRequest := strings.Join([]string{req.Method, s3EncodePath(req.URL.Path), req.URL.RawQuery, buf.String(), signedHeaders, hashedPayload}, "\n")
	scope := currTime.Format("20060102") + "/" + region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + currTime.Format("20060102T150405Z") + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	hm := func(key, data []byte) []byte { h := hmac.New(sha256.New, key); h.Write(data); return h.Sum(nil) }
	date := hm([]byte("AWS4"+secretKey), []byte(currTime.Format("20060102")))
	regionHMAC := hm(date, []byte(region))
	service := hm(regionHMAC, []byte("s3"))
	signingKey := hm(service, []byte("aws4_request"))
	signature := hex.EncodeToString(hm(signingKey, []byte(stringToSign)))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+", SignedHeaders="+signedHeaders+", Signature="+signature)
	return nil
}
func s3EncodePath(p string) string { return s3utils.EncodePath(p) }

func newTestConfig(bucketLocation string, obj types.ObjectLayer) error {
	if err := testApp.newSrvConfig(obj); err != nil {
		return err
	}
	testApp.serverConfigMu.Lock()
	cfg := testApp.serverConfig
	if cfg[config.RegionSubSys] == nil {
		cfg[config.RegionSubSys] = map[string]config.KVS{}
	}
	cfg[config.RegionSubSys][config.Default] = config.KVS{{Key: config.RegionName, Value: bucketLocation}}
	testApp.serverConfigMu.Unlock()
	return testApp.saveServerConfig(context.Background(), obj, testApp.serverConfig)
}
func stripStandardPorts(apiEndpoints []string) []string {
	return testApp.stripStandardPorts(apiEndpoints)
}
func createServerEndpoints(serverAddr string, args ...string) (types.EndpointServerPools, SetupType, error) {
	return testApp.createServerEndpoints(serverAddr, args...)
}
func prepareTransition(ctx context.Context, api types.ObjectLayer, queued types.ObjectInfo) (types.ObjectInfo, error) {
	if testApp.bucket == nil {
		newTestBucketSys()
	}
	return testApp.bucket.PrepareTransition(ctx, api, queued)
}
func beginTransitionRestore(ctx context.Context, api types.ObjectLayer, bucket, object string, expected types.ObjectInfo, days int) (types.ObjectInfo, bool, error) {
	if testApp.bucket == nil {
		newTestBucketSys()
	}
	return testApp.bucket.BeginTransitionRestore(ctx, api, bucket, object, expected, days)
}

func ensureS3Handler() *s3api.Handler {
	testProtocolMu.Lock()
	defer testProtocolMu.Unlock()
	if err := ensureTestProtocolHandlersLocked(); err != nil {
		return s3api.NewHandler(s3api.Deps{Logger: testApp.logger, Context: testApp.ctx})
	}
	return testApp.s3
}
func transitionObject(ctx context.Context, api types.ObjectLayer, queued types.ObjectInfo) error {
	return ensureS3Handler().TransitionObject(ctx, api, queued)
}
func restoreTransitionedObject(ctx context.Context, bucket, object string, api types.ObjectLayer, oi types.ObjectInfo, rreq *bucketpkg.RestoreObjectRequest, expiry time.Time) error {
	return ensureS3Handler().RestoreTransitionedObject(ctx, bucket, object, api, oi, rreq, expiry)
}
func withTransitionRestoreEvent(ctx context.Context, args notifypkg.EventArgs) context.Context {
	return ensureS3Handler().WithTransitionRestoreEvent(ctx, args)
}

func targetTestSetup(t *testing.T) (types.ObjectLayer, *bucketpkg.BucketTargetSys, string) {
	t.Helper()
	savedObj, savedMeta, savedNotify, savedTargets := newObjectLayerFn(), testApp.bucketMetadataSys, testApp.notify, testApp.bucketTargetSys
	savedVersioning := testApp.bucketVersioningSys
	ctx, cancel := context.WithCancel(context.Background())
	disks, err := getRandomDisks(4)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	obj, err := xl.NewServerPools(ctx, mustGetPoolEndpoints(disks...), cmdXLConfig(), cmdXLDeps())
	if err != nil {
		cancel()
		removeRoots(disks)
		t.Fatal(err)
	}
	bucketSys := newTestBucketSys()
	sys := bucketSys.Targets
	t.Cleanup(func() {
		sys.StopHealthChecks()
		obj.Shutdown(context.Background())
		cancel()
		removeRoots(disks)
		setObjectLayer(savedObj)
		testApp.bucketMetadataSys, testApp.notify, testApp.bucketTargetSys = savedMeta, savedNotify, savedTargets
		testApp.bucketVersioningSys = savedVersioning
	})
	setObjectLayer(obj)
	bucketSys = newTestBucketSys()
	sys = bucketSys.Targets
	testApp.bucketMetadataSys, testApp.notify, testApp.bucketTargetSys = bucketSys.Metadata, nil, sys
	testApp.bucketVersioningSys = bucketSys.Versioning
	const bucket = "target-safety"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	return obj, sys, bucket
}

const (
	ErrNone           = s3api.ErrNone
	ErrInternalError  = s3api.ErrInternalError
	ErrNotImplemented = s3api.ErrNotImplemented
	ErrAccessDenied   = s3api.ErrAccessDenied
)

type errorCodeProxy struct{}

func (errorCodeProxy) ToAPIErr(code s3api.APIErrorCode) s3api.APIError {
	return ensureS3Handler().APIErrorFor(code)
}
func (errorCodeProxy) ToAPIErrWithErr(code s3api.APIErrorCode, err error) s3api.APIError {
	return ensureS3Handler().APIErrorWithErr(code, err)
}

var errorCodes = errorCodeProxy{}

func testHandlerWithObjectAPI(fn func() types.ObjectLayer) *s3api.Handler {
	h := ensureS3Handler()
	h.ObjectAPI = fn
	h.Deps.ObjectLayer = nil
	h.Deps.ObjectLayerFunc = fn
	return h
}
func setURLVarsOnRequest(r *http.Request, vars map[string]string) *http.Request {
	return ensureS3Handler().SetURLVarsOnRequest(r, vars)
}
func checkRequestAuthType(ctx context.Context, r *http.Request, action policy.Action, bucketName, objectName string) s3api.APIErrorCode {
	return ensureS3Handler().CheckRequestAuthType(ctx, r, action, bucketName, objectName)
}
func writeErrorResponse(ctx context.Context, w http.ResponseWriter, err s3api.APIError, reqURL *url.URL) {
	ensureS3Handler().WriteErrorResponse(ctx, w, err, reqURL)
}
func writeSuccessResponseXML(w http.ResponseWriter, response []byte) {
	ensureS3Handler().WriteSuccessResponseXML(w, response)
}
func toAPIError(ctx context.Context, err error) s3api.APIError {
	return ensureS3Handler().ToAPIError(ctx, err)
}
func loadBucketMetadata(ctx context.Context, obj types.ObjectLayer, bucket string) (bucketpkg.BucketMetadata, error) {
	return testApp.bucket.LoadBucketMetadata(ctx, obj, bucket)
}
func cloneBucketTarget(t admin.BucketTarget) admin.BucketTarget {
	return bucketpkg.CloneBucketTarget(t)
}

func newTestRequest(method, urlStr string, contentLength int64, body io.ReadSeeker) (*http.Request, error) {
	if method == "" {
		method = http.MethodPost
	}
	var hashedPayload, md5Base64 string
	switch {
	case body == nil:
		hashedPayload = types.SHA256Hex([]byte{})
	default:
		payloadBytes, err := io.ReadAll(body)
		if err != nil {
			return nil, err
		}
		hashedPayload = types.SHA256Hex(payloadBytes)
		md5Base64 = getMD5HashBase64(payloadBytes)
	}
	if body != nil {
		body.Seek(0, 0)
	} else {
		body = bytes.NewReader([]byte(""))
	}
	req, err := http.NewRequest(method, urlStr, body)
	if err != nil {
		return nil, err
	}
	if md5Base64 != "" {
		req.Header.Set("Content-Md5", md5Base64)
	}
	req.Header.Set("x-amz-content-sha256", hashedPayload)
	req.ContentLength = contentLength
	return req, nil
}
func getMD5HashBase64(data []byte) string {
	sum := md5.Sum(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}
func newTestSignedRequestV4(method, urlStr string, contentLength int64, body io.ReadSeeker, accessKey, secretKey string, headers map[string]string) (*http.Request, error) {
	req, err := newTestRequest(method, urlStr, contentLength, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Amz-Content-Sha256", req.Header.Get("x-amz-content-sha256"))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if err = signRequestV4(req, accessKey, secretKey); err != nil {
		return nil, err
	}
	return req, nil
}
