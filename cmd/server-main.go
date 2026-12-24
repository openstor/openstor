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

package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"

	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/rest"
	"github.com/openstor/openstor/internal/storage/fs"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	"github.com/openstor/openstor/pkg/bucket/bandwidth"
	"github.com/openstor/openstor/pkg/certs"
	"github.com/openstor/openstor/pkg/color"
	"github.com/openstor/openstor/pkg/env"
	"github.com/openstor/openstor/pkg/fips"
	"github.com/openstor/openstor/pkg/madmin"
	"github.com/openstor/openstor/pkg/sync/errgroup"
	"github.com/urfave/cli/v3"
)

// ServerFlags returns fresh server-specific flag definitions.
func ServerFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{
			Local: true,
			Name:  "address",
			Value: ":" + GlobalOpenStorDefaultPort,
			Usage: "bind to a specific ADDRESS:PORT, ADDRESS can be an IP or hostname",
		},
		&cli.StringFlag{
			Local: true,
			Name:  "console-address",
			Value: "",
			Usage: "bind the admin API to a separate ADDRESS:PORT (default: same as --address)",
		},
		&cli.StringFlag{
			Local: true,
			Name:  "console-certs-dir",
			Value: "",
			Usage: "path to a separate certs directory for the management listener (requires --console-address)",
		},
	}
}

func newServerCommand() *cli.Command {
	return &cli.Command{
		Name:   "server",
		Usage:  "start object storage server",
		Flags:  append(ServerFlags(), GlobalFlags()...),
		Action: serverMain,
		CustomHelpTemplate: `NAME:
  {{.HelpName}} - {{.Usage}}

USAGE:
  {{.HelpName}} {{if .VisibleFlags}}[FLAGS] {{end}}DIR1 [DIR2..]
  {{.HelpName}} {{if .VisibleFlags}}[FLAGS] {{end}}DIR{1...64}
  {{.HelpName}} {{if .VisibleFlags}}[FLAGS] {{end}}DIR{1...64} DIR{65...128}

DIR:
  DIR points to a directory on a filesystem. When you want to combine
  multiple drives into a single large system, pass one directory per
  filesystem separated by space. You may also use a '...' convention
  to abbreviate the directory arguments. Remote directories in a
  distributed setup are encoded as HTTP(s) URIs.
{{if .VisibleFlags}}
FLAGS:
  {{range .VisibleFlags}}{{.}}
  {{end}}{{end}}
EXAMPLES:
  1. Start openstor server on "/home/shared" directory.
     {{.Prompt}} {{.HelpName}} /home/shared

  2. Start single node server with 64 local drives "/mnt/data1" to "/mnt/data64".
     {{.Prompt}} {{.HelpName}} /mnt/data{1...64}

  3. Start distributed openstor server on an 32 node setup with 32 drives each, run following command on all the nodes
     {{.Prompt}} {{.EnvVarSetCommand}} OPENSTOR_ROOT_USER{{.AssignmentOperator}}openstor
     {{.Prompt}} {{.EnvVarSetCommand}} OPENSTOR_ROOT_PASSWORD{{.AssignmentOperator}}openstorstorage
     {{.Prompt}} {{.HelpName}} http://node{1...32}.example.com/mnt/export{1...32}

  4. Start distributed openstor server in an expanded setup, run the following command on all the nodes
     {{.Prompt}} {{.EnvVarSetCommand}} OPENSTOR_ROOT_USER{{.AssignmentOperator}}openstor
     {{.Prompt}} {{.EnvVarSetCommand}} OPENSTOR_ROOT_PASSWORD{{.AssignmentOperator}}openstorstorage
     {{.Prompt}} {{.HelpName}} http://node{1...16}.example.com/mnt/export{1...32} \
            http://node{17...64}.example.com/mnt/export{1...64}

  5. Start openstor server with the admin API listening on a separate port.
     {{.Prompt}} {{.HelpName}} --address ":9000" --console-address ":9001" /home/shared

  6. Same as above, with a dedicated TLS keypair for the management listener.
     {{.Prompt}} {{.HelpName}} --address ":9000" --console-address ":9001" \
            --certs-dir /etc/openstor/certs/s3 \
            --console-certs-dir /etc/openstor/certs/console /home/shared
`,
	}
}

func serverCmdArgs(ctx *cli.Command) []string {
	v := env.Get(config.EnvArgs, "")
	if v == "" {
		if ctx.Args().Len() == 0 || ctx.Args().First() == "help" {
			cli.ShowCommandHelpAndExit(context.Background(), ctx.Root(), ctx.Name, 1)
		}
		return ctx.Args().Slice()
	}
	return strings.Fields(v)
}

func serverHandleCmdArgs(ctx *cli.Command) {
	// Handle common command args.
	handleCommonCmdArgs(ctx)

	globalLogger.FatalIf(CheckLocalServerAddr(globalCLIContext.Addr), "Unable to validate passed arguments")

	var err error
	var setupType SetupType

	// Check and load TLS certificates.
	globalPublicCerts, globalTLSCerts, globalIsTLS, err = getTLSConfig()
	globalLogger.FatalIf(err, "Unable to load the TLS configuration")

	// Optionally load a dedicated TLS keypair for the management listener.
	globalLogger.FatalIf(loadConsoleTLSConfig(), "Unable to load the console TLS configuration")

	// Check and load Root CAs.
	globalRootCAs, err = certs.GetRootCAs(globalCertsCADir.Get())
	globalLogger.FatalIf(err, "Failed to read root CAs (%v)", err)

	// Add the global public crts as part of global root CAs
	for _, publicCrt := range globalPublicCerts {
		globalRootCAs.AddCert(publicCrt)
	}

	// Register root CAs for remote ENVs
	env.RegisterGlobalCAs(globalRootCAs)

	globalOpenStorAddr = globalCLIContext.Addr

	globalOpenStorHost, globalOpenStorPort = mustSplitHostPort(globalOpenStorAddr)
	globalEndpoints, setupType, err = createServerEndpoints(globalCLIContext.Addr, serverCmdArgs(ctx)...)
	globalLogger.FatalIf(err, "Invalid command line arguments")

	globalLocalNodeName = GetLocalPeer(globalEndpoints, globalOpenStorHost, globalOpenStorPort)

	globalRemoteEndpoints = make(map[string]types.Endpoint)
	for _, z := range globalEndpoints {
		for _, ep := range z.Endpoints {
			if ep.IsLocal {
				globalRemoteEndpoints[globalLocalNodeName] = ep
			} else {
				globalRemoteEndpoints[ep.Host] = ep
			}
		}
	}

	// allow transport to be HTTP/1.1 for proxying.
	globalProxyTransport = newCustomHTTPProxyTransport(&tls.Config{
		RootCAs:          globalRootCAs,
		CipherSuites:     fips.CipherSuitesTLS(),
		CurvePreferences: fips.EllipticCurvesTLS(),
	}, rest.DefaultTimeout)()
	globalProxyEndpoints = GetProxyEndpoints(globalEndpoints)
	globalInternodeTransport = newInternodeHTTPTransport(&tls.Config{
		RootCAs:          globalRootCAs,
		CipherSuites:     fips.CipherSuitesTLS(),
		CurvePreferences: fips.EllipticCurvesTLS(),
	}, rest.DefaultTimeout)()

	// On macOS, if a process already listens on LOCALIPADDR:PORT, net.Listen() falls back
	// to IPv6 address ie openstor will start listening on IPv6 address whereas another
	// (non-)openstor process is listening on IPv4 of given port.
	// To avoid this error situation we check for port availability.
	globalLogger.FatalIf(checkPortAvailability(globalOpenStorHost, globalOpenStorPort), "Unable to start the server")

	if consoleAddr := strings.TrimSpace(globalCLIContext.ConsoleAddr); consoleAddr != "" {
		globalLogger.FatalIf(CheckLocalServerAddr(consoleAddr), "Unable to validate --console-address")

		globalOpenStorConsoleAddr = consoleAddr
		globalOpenStorConsoleHost, globalOpenStorConsolePort = mustSplitHostPort(globalOpenStorConsoleAddr)

		if globalOpenStorConsolePort == globalOpenStorPort {
			globalLogger.Fatal(errors.New("--console-address must use a port different from --address"),
				"Unable to start the server with the same port for S3 and console")
		}

		globalLogger.FatalIf(checkPortAvailability(globalOpenStorConsoleHost, globalOpenStorConsolePort),
			"Unable to start the console listener")
	}

	globalIsErasure = (setupType == ErasureSetupType)
	globalIsDistErasure = (setupType == DistErasureSetupType)
	if globalIsDistErasure {
		globalIsErasure = true
	}
}

func serverHandleEnvVars() {
	// Handle common environment variables.
	handleCommonEnvVars()
}

var globalHealStateLK sync.RWMutex

func newAllSubsystems() error {
	if serverState.config == nil {
		serverState.config = mustNewRuntimeConfigController(defaultRuntimeSnapshot())
	}
	if globalIsErasure {
		globalHealStateLK.Lock()
		// New global heal state
		globalAllHealState = xl.NewHealState(GlobalContext, true, cmdXLRuntime())
		globalBackgroundHealState = xl.NewHealState(GlobalContext, false, cmdXLRuntime())
		globalHealStateLK.Unlock()
	}

	// Tear down the previous notification system (if any) before replacing it,
	// otherwise the targetResCh consumer goroutine would leak across test runs.
	if serverState.notify != nil {
		serverState.notify.Shutdown(GlobalContext)
	}

	// Create new notification system and initialize notification targets
	notifySys, notifyErr := NewNotificationSys(globalEndpoints)
	if notifyErr != nil {
		return notifyErr
	}
	serverState.notify = notifySys

	// Stop the previous bucket bandwidth monitor (if any) before replacing it,
	// to avoid leaking trackEWMA goroutines across repeated test setups.
	if globalBucketMonitor != nil {
		globalBucketMonitor.Stop()
	}

	// Create the bucket bandwidth monitor
	globalBucketMonitor = bandwidth.NewMonitor(GlobalContext, GlobalServiceDoneCh)

	// Create the bucket control-plane system.
	bucketSys, bucketErr := newBucketSys()
	if bucketErr != nil {
		return bucketErr
	}
	serverState.bucket = bucketSys
	globalBucketMetadataSys = serverState.bucket.Metadata
	globalPolicySys = serverState.bucket.Policy
	globalLifecycleSys = serverState.bucket.Lifecycle
	globalBucketSSEConfigSys = serverState.bucket.SSEConfig
	globalBucketObjectLockSys = serverState.bucket.ObjectLock
	globalBucketQuotaSys = serverState.bucket.Quota
	globalBucketVersioningSys = serverState.bucket.Versioning
	globalBucketTargetSys = serverState.bucket.Targets
	globalReplicationPool = serverState.bucket.Replication
	globalReplicationStats = serverState.bucket.ReplicationStats
	globalExpiryState = serverState.bucket.Expiry
	globalTransitionState = serverState.bucket.Transition

	// Create a new config system.
	globalConfigSys = NewConfigSys()

	// Create new IAM system.
	sys, err := iam.NewSys(GlobalContext, iam.Deps{RootCreds: serverState.activeCred, OIDCConfig: globalOpenIDConfig, EncryptConfig: serverState.configEncrypted, Logger: globalLogger, Context: GlobalContext, IsDistErasure: globalIsDistErasure, RetriableError: configRetriableErrors, AcquireInitLock: acquireIAMInitLock})
	if err != nil {
		return err
	}
	serverState.iam = sys
	return nil
}

func configRetriableErrors(err error) bool {
	// Initializing sub-systems needs a retry mechanism for
	// the following reasons:
	//  - Read quorum is lost just after the initialization
	//    of the object layer.
	//  - Write quorum not met when upgrading configuration
	//    version is needed, migration is needed etc.
	rquorum := types.InsufficientReadQuorum{}
	wquorum := types.InsufficientWriteQuorum{}

	// One of these retriable errors shall be retried.
	return errors.Is(err, types.ErrDiskNotFound) ||
		errors.Is(err, types.ErrConfigNotFound) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, types.ErrErasureWriteQuorum) ||
		errors.Is(err, types.ErrErasureReadQuorum) ||
		errors.As(err, &rquorum) ||
		errors.As(err, &wquorum) || types.IsErrBucketNotFound(err) ||
		errors.Is(err, os.ErrDeadlineExceeded)
}

func initServer(ctx context.Context, newObject types.ObjectLayer) error {
	// Once the config is fully loaded, initialize the new object layer.
	setObjectLayer(newObject)

	// Make sure to hold lock for entire migration to avoid
	// such that only one server should migrate the entire config
	// at a given time, this big transaction lock ensures this
	// appropriately. This is also true for rotation of encrypted
	// content.
	txnLk := newObject.NewNSLock(types.OpenStorMetaBucket, openstorConfigPrefix+"/transaction.lock")

	// ****  WARNING ****
	// Migrating to encrypted backend should happen before initialization of any
	// sub-systems, make sure that we do not move the above codeblock elsewhere.

	r := rand.New(rand.NewSource(time.Now().UnixNano()))

	lockTimeout := storagelock.NewDynamicTimeout(5*time.Second, 3*time.Second)

	var err error
	for {
		select {
		case <-ctx.Done():
			// Retry was canceled successfully.
			return fmt.Errorf("Initializing sub-systems stopped gracefully %w", ctx.Err())
		default:
		}

		// let one of the server acquire the lock, if not let them timeout.
		// which shall be retried again by this loop.
		if _, err = txnLk.GetLock(ctx, lockTimeout); err != nil {
			globalLogger.Info("Waiting for all OpenStor sub-systems to be initialized.. trying to acquire lock")

			time.Sleep(time.Duration(r.Float64() * float64(5*time.Second)))
			continue
		}

		// These messages only meant primarily for distributed setup, so only log during distributed setup.
		if globalIsDistErasure {
			globalLogger.Info("Waiting for all OpenStor sub-systems to be initialized.. lock acquired")
		}

		// Migrate all backend configs to encrypted backend configs, optionally
		// handles rotating keys for encryption, if there is any retriable failure
		// that shall be retried if there is an error.
		if err = handleEncryptedConfigBackend(newObject); err == nil {
			// Upon success migrating the config, initialize all sub-systems
			// if all sub-systems initialized successfully return right away
			if err = initAllSubsystems(ctx, newObject); err == nil {
				txnLk.Unlock()
				// All successful return.
				if globalIsDistErasure {
					// These messages only meant primarily for distributed setup, so only log during distributed setup.
					globalLogger.Info("All OpenStor sub-systems initialized successfully")
				}
				return nil
			}
		}

		txnLk.Unlock() // Unlock the transaction lock and allow other nodes to acquire the lock if possible.

		if configRetriableErrors(err) {
			globalLogger.Info("Waiting for all OpenStor sub-systems to be initialized.. possible cause (%v)", err)
			time.Sleep(time.Duration(r.Float64() * float64(5*time.Second)))
			continue
		}

		// Any other unhandled return right here.
		return fmt.Errorf("Unable to initialize sub-systems: %w", err)
	}
}

func initAllSubsystems(ctx context.Context, newObject types.ObjectLayer) (err error) {
	// %w is used by all error returns here to make sure
	// we wrap the underlying error, make sure when you
	// are modifying this code that you do so, if and when
	// you want to add extra context to your error. This
	// ensures top level retry works accordingly.
	// List buckets to heal, and be re-used for loading configs.

	buckets, err := newObject.ListBuckets(ctx)
	if err != nil {
		return fmt.Errorf("Unable to list buckets to heal: %w", err)
	}

	if globalIsErasure {
		if len(buckets) > 0 {
			if len(buckets) == 1 {
				globalLogger.Info(fmt.Sprintf("Verifying if %d bucket is consistent across drives...", len(buckets)))
			} else {
				globalLogger.Info(fmt.Sprintf("Verifying if %d buckets are consistent across drives...", len(buckets)))
			}
		}

		// Limit to no more than 50 concurrent buckets.
		g := errgroup.WithNErrs(len(buckets)).WithConcurrency(50)
		ctx, cancel := g.WithCancelOnError(ctx)
		defer cancel()
		for index := range buckets {
			index := index
			g.Go(func() error {
				_, berr := newObject.HealBucket(ctx, buckets[index].Name, madmin.HealOpts{Recreate: true})
				return berr
			}, index)
		}
		if err := g.WaitErr(); err != nil {
			return fmt.Errorf("Unable to list buckets to heal: %w", err)
		}
	}

	// Initialize config system.
	if err = globalConfigSys.Init(newObject); err != nil {
		if configRetriableErrors(err) {
			return fmt.Errorf("Unable to initialize config system: %w", err)
		}
		// Any other config errors we simply print a message and proceed forward.
		globalLogger.LogIf(ctx, fmt.Errorf("Unable to initialize config, some features may be missing %w", err))
	}

	// Initialize bucket metadata sub-system.
	globalBucketMetadataSys.Init(ctx, buckets, newObject)

	// Initialize notification system.
	serverState.notify.Init(ctx, buckets, newObject)

	// Initialize bucket targets sub-system.
	globalBucketTargetSys.Init(ctx, buckets, newObject)

	return nil
}

// serverMain handler called for 'openstor server' command.
func serverMain(_ context.Context, ctx *cli.Command) error {
	runServerSupervisor()
	defer globalDNSCache.Stop()

	signal.Notify(globalOSSignalCh, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)

	go handleSignals()

	setDefaultProfilerRates()

	// Initialize globalConsoleSys system
	globalConsoleSys = NewConsoleLogger(GlobalContext)
	globalLogger.AddTarget(globalConsoleSys)

	// Perform any self-tests
	xl.BitrotSelfTest(globalLogger)
	xl.ErasureSelfTest()
	compressSelfTest()

	// Handle all server command args.
	serverHandleCmdArgs(ctx)

	// Handle all server environment vars.
	serverHandleEnvVars()

	// Set node name, only set for distributed setup.
	globalConsoleSys.SetNodeName(globalLocalNodeName)

	// Initialize all help
	initHelp()

	// Phase 1: immutable configuration snapshots and support/storage objects.
	serverState.config = mustNewRuntimeConfigController(defaultRuntimeSnapshot())
	globalLockServer = storagelock.NewLocalLocker(globalEndpoints.Localhost())

	globalOpenStorEndpoint = func() string {
		host := globalOpenStorHost
		if host == "" {
			host = sortIPs(localIP4.ToSlice())[0]
		}
		return fmt.Sprintf("%s://%s", getURLScheme(globalIsTLS), net.JoinHostPort(host, globalOpenStorPort))
	}()

	// Is distributed setup, error out if no certificates are found for HTTPS endpoints.
	if globalIsDistErasure {
		if globalEndpoints.HTTPS() && !globalIsTLS {
			globalLogger.Fatal(config.ErrNoCertsAndHTTPSEndpoints(nil), "Unable to start the server")
		}
		if !globalEndpoints.HTTPS() && globalIsTLS {
			globalLogger.Fatal(config.ErrCertsAndHTTPEndpoints(nil), "Unable to start the server")
		}
	}

	if !serverState.activeCred.IsValid() && globalIsDistErasure {
		globalLogger.Fatal(config.ErrEnvCredentialsMissingDistributed(nil),
			"Unable to initialize the server in distributed mode")
	}

	// Set system resources to maximum.
	setMaxResources()

	if globalIsDistErasure && globalEndpoints.FirstLocal() {
		for {
			// Additionally in distributed setup, validate the setup and configuration.
			err := verifyServerSystemConfig(GlobalContext, globalEndpoints)
			if err == nil || errors.Is(err, context.Canceled) {
				break
			}
			globalLogger.LogIf(GlobalContext, err, "Unable to initialize distributed setup, retrying.. after 5 seconds")
			select {
			case <-GlobalContext.Done():
				return nil
			case <-time.After(500 * time.Millisecond):
			}
		}
	}

	newObject, err := newObjectLayer(GlobalContext, globalEndpoints)
	if err != nil {
		xl.LogFatalErrs(cmdXLRuntime(), err, types.Endpoint{}, true)
	}
	boot := &runtimeBootstrap{}
	boot.Add("object-layer", func(ctx context.Context) error {
		if newObject != nil {
			return newObject.Shutdown(ctx)
		}
		return nil
	})
	setObjectLayer(newObject)

	globalLogger.SetDeploymentID(globalDeploymentID)

	// Phase 2: construct the control-plane graph against the resulting storage.
	if err = newAllSubsystems(); err != nil {
		_ = boot.Rollback(context.Background())
		globalLogger.FatalIf(err, "Unable to initialize server subsystems")
	}
	boot.Add("notification", func(ctx context.Context) error {
		if serverState.notify != nil {
			serverState.notify.Shutdown(ctx)
		}
		return nil
	})
	boot.Add("bucket-monitor", func(ctx context.Context) error {
		if globalBucketMonitor != nil {
			globalBucketMonitor.Stop()
		}
		return nil
	})
	if err = boot.BindHooks(func() error { return bindRuntimeHooks(newObject) }); err != nil {
		_ = boot.Rollback(context.Background())
		globalLogger.FatalIf(err, "Unable to bind runtime hooks")
	}

	if err = initServer(GlobalContext, newObject); err != nil {
		_ = boot.Rollback(context.Background())
		var cerr config.Err
		// For any config error, we don't need to drop into safe-mode
		// instead its a user error and should be fixed by user.
		if errors.As(err, &cerr) {
			globalLogger.FatalIf(err, "Unable to initialize the server")
		}

		// If context was canceled
		if errors.Is(err, context.Canceled) {
			globalLogger.FatalIf(err, "Server startup canceled upon user request")
		}
	}

	// Start background workers only after the complete graph is initialized.
	if globalIsErasure {
		initAutoHeal(GlobalContext, newObject)
		initBackgroundTransition(GlobalContext, newObject)
	}
	initBackgroundExpiry(GlobalContext, newObject)
	cmdXLRuntime().InitDataScanner(GlobalContext, newObject)
	if globalIsErasure {
		initBackgroundReplication(GlobalContext, newObject)
	}

	// Initialize users credentials and policies in background right after config has initialized.
	go serverState.iam.Init(GlobalContext, newObject)

	// Configure and start listeners after all services and workers are ready.
	s3App, consoleApp, err := configureServerHandlers(globalEndpoints)
	if err != nil {
		_ = boot.Rollback(context.Background())
		globalLogger.Fatal(config.ErrUnexpectedError(err), "Unable to configure one of server's RPC services")
	}

	var getCert certs.GetCertificateFunc
	if globalTLSCerts != nil {
		getCert = globalTLSCerts.GetCertificate
	}

	httpServer := xhttp.NewServer([]string{globalOpenStorAddr}, s3App, getCert)
	httpServer.BaseContext = func(_ net.Listener) context.Context {
		return GlobalContext
	}
	go func() {
		globalHTTPServerErrorCh <- httpServer.Start()
	}()
	setHTTPServer(httpServer)

	if consoleApp != nil {
		consoleScheme := getURLScheme(globalIsTLS)
		consoleGetCert := getCert
		if globalConsoleTLSCerts != nil {
			consoleGetCert = globalConsoleTLSCerts.GetCertificate
			consoleScheme = getURLScheme(true)
		}
		globalOpenStorConsoleEndpoint = fmt.Sprintf("%s://%s",
			consoleScheme,
			net.JoinHostPort(func() string {
				if globalOpenStorConsoleHost == "" {
					return sortIPs(localIP4.ToSlice())[0]
				}
				return globalOpenStorConsoleHost
			}(), globalOpenStorConsolePort),
		)

		consoleServer := xhttp.NewServer([]string{globalOpenStorConsoleAddr}, consoleApp, consoleGetCert)
		consoleServer.BaseContext = func(_ net.Listener) context.Context {
			return GlobalContext
		}
		go func() {
			globalHTTPServerErrorCh <- consoleServer.Start()
		}()
		setConsoleHTTPServer(consoleServer)
	}

	// Prints the formatted startup message.
	printStartupMessage(getAPIEndpoints(), err)

	if serverState.activeCred.Equal(auth.DefaultCredentials) {
		msg := fmt.Sprintf("Detected default credentials '%s', please change the credentials immediately using 'OPENSTOR_ROOT_USER' and 'OPENSTOR_ROOT_PASSWORD'", serverState.activeCred)
		globalLogger.StartupMessage(color.RedBold(msg))
	}

	<-globalOSSignalCh
	_ = boot.Rollback(context.Background())
	return nil
}

// Initialize object layer with the supplied disks, objectLayer is nil upon any error.
func newObjectLayer(ctx context.Context, endpointServerPools types.EndpointServerPools) (newObject types.ObjectLayer, err error) {
	// For FS only, directly use the disk.
	if endpointServerPools.NEndpoints() == 1 {
		// Initialize new FS object layer.
		return fs.New(ctx, endpointServerPools[0].Endpoints[0].Path, newFSConfig())
	}

	return xl.NewServerPools(ctx, endpointServerPools, cmdXLConfig(), cmdXLDeps())
}
