/*
 * MinIO Cloud Storage, (C) 2015-2019 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor/internal/adminapi"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/rest"
	"github.com/openstor/openstor/internal/s3api"
	"github.com/openstor/openstor/internal/storage/fs"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/bandwidth"
	"github.com/openstor/openstor/pkg/certs"
	"github.com/openstor/openstor/pkg/color"
	"github.com/openstor/openstor/pkg/env"
	"github.com/openstor/openstor/pkg/fips"
	"github.com/openstor/openstor/pkg/pubsub"
	"github.com/openstor/openstor/pkg/sync/errgroup"
)

// New assembles and starts a server runtime. On partial failure every
// constructed resource is released in reverse order.
func New(ctx context.Context, cfg Config) (*App, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Version == "" {
		cfg.Version = "DEVELOPMENT.GOGET"
	}
	if cfg.ReleaseTag == "" {
		cfg.ReleaseTag = cfg.Version
	}
	if cfg.CommitID == "" {
		cfg.CommitID = cfg.Version
	}
	if cfg.ShortCommitID == "" {
		cfg.ShortCommitID = cfg.CommitID
	}
	if cfg.Addr == "" {
		cfg.Addr = ":" + GlobalOpenStorDefaultPort
	}
	rt := &App{cfg: cfg}
	rt.ctx, rt.cancel = context.WithCancel(ctx)
	rt.bootTime = types.UTCNow()
	rt.serviceDoneCh = rt.ctx.Done()
	rt.serviceSignalCh = make(chan serviceSignal)
	rt.osSignalCh = make(chan os.Signal, 1)
	rt.httpServerErrorCh = make(chan error)
	rt.logger = logger.NewRuntime()
	rt.restMetrics = rest.NewMetrics()
	rt.trace = pubsub.New()
	rt.httpListen = pubsub.New()
	rt.connStats = &s3api.ConnStats{}
	rt.httpStats = &s3api.HTTPStats{}
	rt.domainIPs = set.NewStringSet()
	rt.operationTimeout = storagelock.NewDynamicTimeout(10*time.Minute, 5*time.Minute)
	rt.deleteOperationTimeout = storagelock.NewDynamicTimeout(5*time.Minute, 1*time.Minute)
	rt.apiConfig = &s3api.APIConfig{}
	rt.compressState = &s3api.CompressState{}
	rt.profiler = make(map[string]s3api.OpenStorProfiler)
	rt.debugLog = env.Get("_OPENSTOR_SERVER_DEBUG", config.EnableOff) == config.EnableOn
	rt.cli = cliContext{
		JSON:            cfg.JSON,
		Quiet:           cfg.Quiet,
		Anonymous:       cfg.Anonymous,
		Addr:            cfg.Addr,
		ConsoleAddr:     cfg.ConsoleAddr,
		ConsoleCertsDir: cfg.ConsoleCertsDir,
		StrictS3Compat:  cfg.StrictS3Compat,
	}
	if rt.cli.StrictS3Compat == false {
		rt.cli.StrictS3Compat = true
	}

	rt.initRuntime()
	if cfg.JSON {
		rt.logger.EnableJSON()
	}
	if cfg.Quiet {
		rt.logger.EnableQuiet()
	}
	if cfg.Anonymous {
		rt.logger.EnableAnonymous()
	}

	if err := rt.prepareRuntime(); err != nil {
		rt.cancel()
		return nil, err
	}

	rt.consoleSys = rt.NewConsoleLogger(rt.ctx)
	rt.logger.AddTarget(rt.consoleSys)

	if err := rt.handleCommonEnvVars(); err != nil {
		rt.cancel()
		return nil, err
	}

	rt.consoleSys.SetNodeName(rt.localNodeName)
	rt.initHelp()

	rt.config = mustNewRuntimeConfigController(defaultRuntimeSnapshot())
	rt.lockServer = storagelock.NewLocalLocker(rt.endpoints.Localhost())
	rt.initLocalCaches()
	preStartREST, err := rt.startPreStartREST()
	if err != nil {
		rt.cancel()
		return nil, err
	}
	defer func() {
		if preStartREST != nil {
			_ = preStartREST.Close()
		}
	}()

	host := rt.openStorHost
	if host == "" {
		ips := sortIPs(rt.localIP4.ToSlice())
		if len(ips) > 0 {
			host = ips[0]
		}
	}
	rt.openStorEndpoint = fmt.Sprintf("%s://%s", rt.getURLScheme(rt.isTLS), net.JoinHostPort(host, rt.openStorPort))

	if rt.isDistErasure {
		if rt.endpoints.HTTPS() && !rt.isTLS {
			rt.cancel()
			return nil, config.ErrNoCertsAndHTTPSEndpoints(nil)
		}
		if !rt.endpoints.HTTPS() && rt.isTLS {
			rt.cancel()
			return nil, config.ErrCertsAndHTTPEndpoints(nil)
		}
	}
	if !rt.activeCred.IsValid() && rt.isDistErasure {
		rt.cancel()
		return nil, config.ErrEnvCredentialsMissingDistributed(nil)
	}

	if err := setMaxResources(); err != nil {
		rt.cancel()
		return nil, err
	}

	if rt.isDistErasure && rt.endpoints.FirstLocal() {
		for {
			err := rt.verifyServerSystemConfig(rt.ctx, rt.endpoints)
			if err == nil || errors.Is(err, context.Canceled) {
				break
			}
			rt.logger.LogIf(rt.ctx, err, "Unable to initialize distributed setup, retrying.. after 5 seconds")
			select {
			case <-rt.ctx.Done():
				rt.cancel()
				return nil, rt.ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}
	}

	// Phase 1: immutable configuration snapshots and support/storage objects.
	boot := &runtimeBootstrap{}
	rt.boot = boot
	newObject, err := rt.newObjectLayer(rt.ctx, rt.endpoints)
	if err != nil {
		xl.LogFatalErrs(rt.cmdXLRuntime(), err, types.Endpoint{}, false)
		rt.cancel()
		return nil, err
	}
	boot.Add("object-layer", func(ctx context.Context) error {
		if newObject != nil {
			return newObject.Shutdown(ctx)
		}
		return nil
	})
	rt.setObjectLayer(newObject)
	rt.logger.SetDeploymentID(rt.deploymentID)

	// Phase 2: construct the control-plane graph against the resulting storage.
	if err = rt.newAllSubsystems(); err != nil {
		_ = boot.Rollback(context.Background())
		rt.cancel()
		return nil, err
	}
	boot.Add("notification", func(ctx context.Context) error {
		if rt.notify != nil {
			rt.notify.Shutdown(ctx)
		}
		return nil
	})
	boot.Add("bucket-monitor", func(ctx context.Context) error {
		if rt.bucketMonitor != nil {
			rt.bucketMonitor.Stop()
		}
		return nil
	})
	if err = boot.BindHooks(func() error { return rt.bindRuntimeHooks(newObject) }); err != nil {
		_ = boot.Rollback(context.Background())
		rt.cancel()
		return nil, err
	}
	if err = rt.initServer(rt.ctx, newObject); err != nil {
		_ = boot.Rollback(context.Background())
		rt.cancel()
		return nil, err
	}

	if err = rt.initProtocolHandlers(); err != nil {
		_ = boot.Rollback(context.Background())
		rt.cancel()
		return nil, err
	}
	rt.s3.SetDefaultProfilerRates()
	xl.BitrotSelfTest(rt.logger)
	xl.ErasureSelfTest()
	rt.s3.CompressSelfTest()

	// Start background workers only after the complete graph is initialized.
	if rt.isErasure {
		rt.initAutoHeal(rt.ctx, newObject)
		rt.bucket.InitBackgroundTransition(rt.ctx, newObject)
	}
	rt.bucket.InitBackgroundExpiry(rt.ctx, newObject)
	rt.cmdXLRuntime().InitDataScanner(rt.ctx, newObject)
	if rt.isErasure {
		rt.bucket.InitBackgroundReplication(rt.ctx, newObject)
	}

	go rt.iam.Init(rt.ctx, newObject)

	if err := rt.validateDefaultCredentialBindings(); err != nil {
		_ = boot.Rollback(context.Background())
		rt.cancel()
		return nil, err
	}

	// Configure and start listeners after all services and workers are ready.
	s3App, err := rt.configureS3ServerHandler(rt.endpoints)
	if err != nil {
		_ = boot.Rollback(context.Background())
		rt.cancel()
		return nil, config.ErrUnexpectedError(err)
	}

	var getCert certs.GetCertificateFunc
	if rt.tlsCerts != nil {
		getCert = rt.tlsCerts.GetCertificate
	}
	if preStartREST != nil {
		if err := preStartREST.Close(); err != nil {
			_ = boot.Rollback(context.Background())
			rt.cancel()
			return nil, err
		}
		preStartREST = nil
	}
	httpServer := xhttp.NewServer([]string{rt.openStorAddr}, s3App, getCert)
	httpServer.BaseContext = func(_ net.Listener) context.Context { return rt.ctx }
	go func() {
		rt.httpServerErrorCh <- httpServer.Start()
	}()
	rt.setHTTPServer(httpServer)

	if rt.consoleAddr != "" {
		managementGetCert := getCert
		if rt.consoleTLSCerts != nil {
			managementGetCert = rt.consoleTLSCerts.GetCertificate
		}
		rt.consoleEndpoint = rt.management.adminOrigin
		managementServer, err := newManagementHTTPServer([]string{rt.consoleAddr}, rt.serveManagement(), managementGetCert, func(_ net.Listener) context.Context { return rt.ctx })
		if err != nil {
			_ = boot.Rollback(context.Background())
			rt.cancel()
			return nil, err
		}
		rt.setManagementHTTPServer(managementServer)
		go func() {
			rt.httpServerErrorCh <- managementServer.Start()
		}()
	}

	rt.printStartupMessage(rt.getAPIEndpoints(), nil)
	if rt.activeCred.Equal(auth.DefaultCredentials) {
		msg := "Detected default credentials, please change the credentials immediately using 'OPENSTOR_ROOT_USER' and 'OPENSTOR_ROOT_PASSWORD'"
		rt.logger.StartupMessage(color.RedBold(msg))
	}
	return rt, nil
}

func (rt *App) validateDefaultCredentialBindings() error {
	if !rt.activeCred.Equal(auth.DefaultCredentials) {
		return nil
	}
	if !isLiteralLoopbackHost(hostFromAddr(rt.openStorAddr)) {
		return errors.New("default root credentials require --address to bind a literal loopback IP")
	}
	if rt.consoleAddr != "" && !isLiteralLoopbackHost(hostFromAddr(rt.consoleAddr)) {
		return errors.New("default root credentials require --console-address to bind a literal loopback IP")
	}
	return nil
}

func (rt *App) prepareRuntime() error {
	rt.configDir = NewConfigDir(rt.cfg.ConfigDir)
	if rt.cfg.ConfigDir == "" {
		rt.configDir = DefaultConfigDir()
	} else {
		abs, err := filepath.Abs(rt.cfg.ConfigDir)
		if err != nil {
			return err
		}
		if err := mkdirAllIgnorePerm(abs); err != nil {
			return err
		}
		rt.configDir = NewConfigDir(abs)
	}
	rt.certsDir = NewConfigDir(rt.cfg.CertsDir)
	if rt.cfg.CertsDir == "" {
		if rt.cfg.ConfigDir != "" {
			rt.certsDir = NewConfigDir(filepath.Join(rt.configDir.Get(), certsDir))
		} else {
			rt.certsDir = DefaultCertsDir()
		}
	} else {
		abs, err := filepath.Abs(rt.cfg.CertsDir)
		if err != nil {
			return err
		}
		if err := mkdirAllIgnorePerm(abs); err != nil {
			return err
		}
		rt.certsDir = NewConfigDir(abs)
	}
	rt.certsCADir = NewConfigDir(filepath.Join(rt.certsDir.Get(), certsCADir))
	if err := mkdirAllIgnorePerm(rt.certsCADir.Get()); err != nil {
		return err
	}
	if dir := strings.TrimSpace(rt.cfg.ConsoleCertsDir); dir != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return err
		}
		rt.consoleCertsDir = NewConfigDir(abs)
	}

	if err := rt.CheckLocalServerAddr(rt.cli.Addr); err != nil {
		return err
	}
	var err error
	rt.publicCerts, rt.tlsCerts, rt.isTLS, err = rt.getTLSConfig()
	if err != nil {
		return err
	}
	if err := rt.loadConsoleTLSConfig(); err != nil {
		return err
	}
	rt.rootCAs, err = certs.GetRootCAs(rt.certsCADir.Get())
	if err != nil {
		return err
	}
	for _, publicCrt := range rt.publicCerts {
		rt.rootCAs.AddCert(publicCrt)
	}
	env.RegisterGlobalCAs(rt.rootCAs)
	rt.openStorAddr = rt.cli.Addr
	rt.openStorHost, rt.openStorPort = rt.mustSplitHostPort(rt.openStorAddr)
	args := rt.cfg.Args
	if v := env.Get(config.EnvArgs, ""); v != "" {
		args = strings.Fields(v)
	}
	var setupType SetupType
	rt.endpoints, setupType, err = rt.createServerEndpoints(rt.cli.Addr, args...)
	if err != nil {
		return err
	}
	rt.localNodeName = rt.GetLocalPeer(rt.endpoints, rt.openStorHost, rt.openStorPort)
	rt.remoteEndpoints = make(map[string]types.Endpoint)
	for _, z := range rt.endpoints {
		for _, ep := range z.Endpoints {
			if ep.IsLocal {
				rt.remoteEndpoints[rt.localNodeName] = ep
			} else {
				rt.remoteEndpoints[ep.Host] = ep
			}
		}
	}
	rt.proxyTransport = rt.newCustomHTTPProxyTransport(&tls.Config{
		RootCAs:          rt.rootCAs,
		CipherSuites:     fips.CipherSuitesTLS(),
		CurvePreferences: fips.EllipticCurvesTLS(),
	}, rest.DefaultTimeout)()
	rt.proxyEndpoints = rt.GetProxyEndpoints(rt.endpoints)
	rt.internodeTransport = rt.newInternodeHTTPTransport(&tls.Config{
		RootCAs:          rt.rootCAs,
		CipherSuites:     fips.CipherSuitesTLS(),
		CurvePreferences: fips.EllipticCurvesTLS(),
	}, rest.DefaultTimeout)()
	if err := checkPortAvailability(rt.openStorHost, rt.openStorPort); err != nil {
		return err
	}
	if consoleAddr := strings.TrimSpace(rt.cli.ConsoleAddr); consoleAddr != "" {
		if err := rt.CheckLocalServerAddr(consoleAddr); err != nil {
			return err
		}
		rt.consoleAddr = consoleAddr
		rt.consoleHost, rt.consolePort = rt.mustSplitHostPort(consoleAddr)
		if rt.consolePort == rt.openStorPort {
			return errors.New("--console-address must use a port different from --address")
		}
		if err := checkPortAvailability(rt.consoleHost, rt.consolePort); err != nil {
			return err
		}
	}
	rt.isErasure = setupType == ErasureSetupType || setupType == DistErasureSetupType
	rt.isDistErasure = setupType == DistErasureSetupType
	rt.caps = s3api.Capabilities{IsFS: setupType == FSSetupType, IsErasure: rt.isErasure, IsDistErasure: rt.isDistErasure, MultiPool: len(rt.endpoints) > 1}
	rt.localIP4 = rt.mustGetLocalIP4()
	if err := rt.loadManagementSettings(); err != nil {
		return err
	}
	return nil
}

func (rt *App) newAllSubsystems() error {
	if rt.config == nil {
		rt.config = mustNewRuntimeConfigController(defaultRuntimeSnapshot())
	}
	if rt.isErasure {
		rt.healStateMu.Lock()
		rt.allHealState = xl.NewHealState(rt.ctx, true, rt.cmdXLRuntime())
		rt.backgroundHealState = xl.NewHealState(rt.ctx, false, rt.cmdXLRuntime())
		rt.healStateMu.Unlock()
	}
	if rt.notify != nil {
		rt.notify.Shutdown(rt.ctx)
	}
	notifySys, notifyErr := rt.NewNotificationSys(rt.endpoints)
	if notifyErr != nil {
		return notifyErr
	}
	rt.notify = notifySys
	if rt.bucketMonitor != nil {
		rt.bucketMonitor.Stop()
	}
	rt.bucketMonitor = bandwidth.NewMonitor(rt.ctx, rt.serviceDoneCh)
	bucketSys, bucketErr := rt.newBucketSys()
	if bucketErr != nil {
		return bucketErr
	}
	rt.bucket = bucketSys
	rt.bucketMetadataSys = bucketSys.Metadata
	rt.policySys = bucketSys.Policy
	rt.lifecycleSys = bucketSys.Lifecycle
	rt.bucketSSEConfigSys = bucketSys.SSEConfig
	rt.bucketObjectLockSys = bucketSys.ObjectLock
	rt.bucketQuotaSys = bucketSys.Quota
	rt.bucketVersioningSys = bucketSys.Versioning
	rt.bucketTargetSys = bucketSys.Targets
	rt.replicationPool = bucketSys.Replication
	rt.replicationStats = bucketSys.ReplicationStats
	rt.expiryState = bucketSys.Expiry
	rt.transitionState = bucketSys.Transition
	rt.configSys = rt.newConfigSys()
	sys, err := iam.NewSys(rt.ctx, iam.Deps{
		RootCreds:       rt.activeCred,
		OIDCConfig:      rt.openIDConfig,
		EncryptConfig:   rt.configEncrypted,
		Logger:          rt.logger,
		Context:         rt.ctx,
		IsDistErasure:   rt.isDistErasure,
		OIDCTransport:   rt.NewHTTPTransport(),
		RetriableError:  configRetriableErrors,
		AcquireInitLock: rt.acquireIAMInitLock,
	})
	if err != nil {
		return err
	}
	rt.iam = sys
	return nil
}

func configRetriableErrors(err error) bool {
	rquorum := types.InsufficientReadQuorum{}
	wquorum := types.InsufficientWriteQuorum{}
	opTimeout := storagelock.OperationTimedOut{}
	return errors.Is(err, types.ErrDiskNotFound) ||
		errors.As(err, &opTimeout) ||
		errors.Is(err, types.ErrConfigNotFound) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, types.ErrErasureWriteQuorum) ||
		errors.Is(err, types.ErrErasureReadQuorum) ||
		errors.As(err, &rquorum) ||
		errors.As(err, &wquorum) || types.IsErrBucketNotFound(err) ||
		errors.Is(err, os.ErrDeadlineExceeded)
}

func (rt *App) initServer(ctx context.Context, newObject types.ObjectLayer) error {
	rt.setObjectLayer(newObject)
	txnLk := newObject.NewNSLock(types.OpenStorMetaBucket, openstorConfigPrefix+"/transaction.lock")
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	lockTimeout := storagelock.NewDynamicTimeout(5*time.Second, 3*time.Second)
	var err error
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("Initializing sub-systems stopped gracefully %w", ctx.Err())
		default:
		}
		if _, err = txnLk.GetLock(ctx, lockTimeout); err != nil {
			rt.logger.Info("Waiting for all OpenStor sub-systems to be initialized.. trying to acquire lock")
			time.Sleep(time.Duration(r.Float64() * float64(5*time.Second)))
			continue
		}
		if rt.isDistErasure {
			rt.logger.Info("Waiting for all OpenStor sub-systems to be initialized.. lock acquired")
		}
		if err = rt.handleEncryptedConfigBackend(newObject); err == nil {
			if err = rt.initAllSubsystems(ctx, newObject); err == nil {
				txnLk.Unlock()
				if rt.isDistErasure {
					rt.logger.Info("All OpenStor sub-systems initialized successfully")
				}
				return nil
			}
		}
		txnLk.Unlock()
		if configRetriableErrors(err) {
			rt.logger.Info("Waiting for all OpenStor sub-systems to be initialized.. possible cause (%v)", err)
			time.Sleep(time.Duration(r.Float64() * float64(5*time.Second)))
			continue
		}
		return fmt.Errorf("Unable to initialize sub-systems: %w", err)
	}
}

func (rt *App) initAllSubsystems(ctx context.Context, newObject types.ObjectLayer) (err error) {
	buckets, err := newObject.ListBuckets(ctx)
	if err != nil {
		return fmt.Errorf("Unable to list buckets to heal: %w", err)
	}
	if rt.isErasure {
		if len(buckets) > 0 {
			if len(buckets) == 1 {
				rt.logger.Info(fmt.Sprintf("Verifying if %d bucket is consistent across drives...", len(buckets)))
			} else {
				rt.logger.Info(fmt.Sprintf("Verifying if %d buckets are consistent across drives...", len(buckets)))
			}
		}
		g := errgroup.WithNErrs(len(buckets)).WithConcurrency(50)
		hctx, cancel := g.WithCancelOnError(ctx)
		defer cancel()
		for index := range buckets {
			index := index
			g.Go(func() error {
				_, berr := newObject.HealBucket(hctx, buckets[index].Name, admin.HealOpts{Recreate: true})
				return berr
			}, index)
		}
		if err := g.WaitErr(); err != nil {
			return fmt.Errorf("Unable to list buckets to heal: %w", err)
		}
	}
	if err = rt.configSys.Init(newObject); err != nil {
		if configRetriableErrors(err) {
			return fmt.Errorf("Unable to initialize config system: %w", err)
		}
		rt.logger.LogIf(ctx, fmt.Errorf("Unable to initialize config, some features may be missing %w", err))
	}
	rt.bucketMetadataSys.Init(ctx, buckets, newObject)
	rt.notify.Init(ctx, buckets, newObject)
	rt.bucketTargetSys.Init(ctx, buckets, newObject)
	return nil
}

func (rt *App) initProtocolHandlers() error {
	rt.protocolMu.Lock()
	defer rt.protocolMu.Unlock()
	restCfg := s3api.RESTConfig{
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
		SubscribePeerListen: func(values url.Values, ch chan interface{}, done <-chan struct{}) {
			peers, _ := xl.NewPeerRestClients(rt.cmdXLRuntime(), rt.endpoints)
			for _, peer := range peers {
				if peer != nil {
					peer.Listen(ch, done, values)
				}
			}
		},
	}
	s3Deps := s3api.Deps{
		ObjectLayer:     rt.newObjectLayerFn(),
		ObjectLayerFunc: rt.newObjectLayerFn,
		Logger:          rt.logger,
		IAM:             rt.iam,
		Bucket:          rt.bucket,
		Notify:          rt,
		Crypto:          s3api.CryptoConfig{KMS: rt.kms},
		Capabilities:    rt.caps,
		Config: s3api.Config{
			ServerRegion:        rt.serverRegion,
			DefaultRegion:       globalOpenStorDefaultRegion,
			DefaultOwnerID:      globalOpenStorDefaultOwnerID,
			DefaultStorageClass: globalOpenStorDefaultStorageClass,
			DeploymentID:        rt.deploymentID,
			LocalNodeName:       rt.localNodeName,
			DomainNames:         rt.domainNames,
			IsTLS:               rt.isTLS,
			Endpoints:           rt.endpoints,
			ProxyEndpoints:      rt.proxyEndpoints,
			OperationTimeout:    rt.operationTimeout,
			ServerPort:          rt.openStorPort,
			Version:             rt.cfg.Version,
			ReleaseTag:          rt.cfg.ReleaseTag,
			CommitID:            rt.cfg.CommitID,
			ConsoleOrigin:       rt.management.corsOrigin,
			REST:                restCfg,
		},
		ActiveCred:              rt.activeCred,
		APIConfig:               rt.apiConfig,
		RESTMetrics:             rt.restMetrics,
		HTTPStats:               rt.httpStats,
		ConnStats:               rt.connStats,
		TraceBus:                rt.trace,
		HTTPListen:              rt.httpListen,
		Forwarder:               rt.forwarder,
		DNS:                     rt.dnsCache,
		RootCAs:                 rt.rootCAs,
		OpenIDConfig:            rt.openIDConfig,
		OpenIDValidators:        rt.openIDValidators,
		Compress:                rt.compressState,
		Profiler:                rt.profiler,
		ProfilerMu:              &rt.profilerMu,
		Context:                 rt.ctx,
		EvalActionFromLifecycle: rt.evalActionFromLifecycle,
	}
	rt.s3 = s3api.NewHandler(s3Deps)
	rt.admin = adminapi.NewHandler(adminapi.Deps{
		Protocol:          s3Deps,
		Peer:              adminPeerAdapter{app: rt},
		ConfigBackend:     rt,
		Heal:              rt,
		XLBridge:          rt,
		ConsoleSys:        rt,
		ConfigTargetList:  rt.configTargetList,
		EnvTargetList:     rt.envTargetList,
		BootTime:          rt.bootTime,
		SendServiceSignal: rt.sendServiceSignal,
	})
	return nil
}

func (rt *App) newObjectLayer(ctx context.Context, endpointServerPools types.EndpointServerPools) (newObject types.ObjectLayer, err error) {
	if endpointServerPools.NEndpoints() == 1 {
		return fs.New(ctx, endpointServerPools[0].Endpoints[0].Path, rt.newFSConfig())
	}
	return xl.NewServerPools(ctx, endpointServerPools, rt.cmdXLConfig(), rt.cmdXLDeps())
}

// Run installs process signal handling and blocks until shutdown.
func (rt *App) Run(ctx context.Context) error {
	return rt.serve(ctx)
}

// Shutdown releases the runtime resources in reverse startup order.
func (rt *App) Shutdown(ctx context.Context) error {
	rt.shutdownOnce.Do(func() {
		rt.cancel()
		if rt.notify != nil {
			rt.notify.RemoveAllRemoteTargets()
		}
		var errs []error
		if err := rt.shutdownAllHTTPServers(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, err)
		}
		rt.profilerMu.Lock()
		for _, p := range rt.profiler {
			p.Stop()
		}
		rt.profiler = map[string]s3api.OpenStorProfiler{}
		rt.profilerMu.Unlock()
		if rt.boot != nil {
			if err := rt.boot.Rollback(ctx); err != nil {
				errs = append(errs, err)
			}
		}
		if rt.dnsCache != nil {
			rt.dnsCache.Stop()
		}
		rt.logger.StopLogOnce()
		rt.shutdownErr = errors.Join(errs...)
	})
	return rt.shutdownErr
}

// Reload re-reads the persisted server configuration and applies dynamic values.
func (rt *App) Reload(ctx context.Context) error {
	objAPI := rt.newObjectLayerFn()
	if objAPI == nil {
		return types.ErrServerNotInitialized
	}
	cfg, err := rt.getValidConfig(objAPI)
	if err != nil {
		return err
	}
	return rt.applyDynamicConfig(ctx, objAPI, cfg)
}

// ResolveServerArgs applies OPENSTOR_ARGS precedence over command-line args.
func ResolveServerArgs(args []string) []string {
	if v := env.Get(config.EnvArgs, ""); v != "" {
		return strings.Fields(v)
	}
	return args
}

// ServerArgsFromEnv reports whether OPENSTOR_ARGS is non-empty.
func ServerArgsFromEnv() bool { return env.Get(config.EnvArgs, "") != "" }
