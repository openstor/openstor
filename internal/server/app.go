/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"crypto/x509"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor/internal/adminapi"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/rest"
	"github.com/openstor/openstor/internal/s3api"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	bucketBandwidth "github.com/openstor/openstor/pkg/bucket/bandwidth"
	"github.com/openstor/openstor/pkg/certs"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/handlers"
	"github.com/openstor/openstor/pkg/kms"
	"github.com/openstor/openstor/pkg/pubsub"
)

// Configuration constants shared with the CLI entrypoint.
const (
	GlobalOpenStorDefaultPort         = "9000"
	globalOpenStorDefaultRegion       = ""
	globalOpenStorDefaultOwnerID      = "02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4"
	globalOpenStorDefaultStorageClass = "STANDARD"
	globalWindowsOSName               = "windows"
	globalMacOSName                   = "darwin"
	globalOpenStorModeFS              = "mode-server-fs"
	globalOpenStorModeErasure         = "mode-server-xl"
	globalOpenStorModeDistErasure     = "mode-server-distributed-xl"
	GlobalStaleUploadsExpiry          = time.Hour * 24
	GlobalStaleUploadsCleanupInterval = time.Hour * 12
	GlobalServiceExecutionInterval    = time.Hour * 24
)

const (
	maxFormFieldSize          = int64(1 << 20)
	maxFormMemory             = int64(5 << 20)
	globalMaxSkewTime         = 15 * time.Minute
	maxLocationConstraintSize = int64(3 << 20)
	maxBucketSSEConfigSize    = int64(1 << 20)
	diskFillFraction          = 0.95
)

// Config carries the immutable process options supplied by the CLI.
type Config struct {
	Addr            string
	ConsoleAddr     string
	ConfigDir       string
	CertsDir        string
	ConsoleCertsDir string
	JSON            bool
	Quiet           bool
	Anonymous       bool
	StrictS3Compat  bool
	Args            []string
	GOPATH          string
	GOROOT          string
	Version         string
	ReleaseTag      string
	CommitID        string
	ShortCommitID   string
}

type cliContext struct {
	JSON            bool
	Quiet           bool
	Anonymous       bool
	Addr            string
	ConsoleAddr     string
	ConsoleCertsDir string
	StrictS3Compat  bool
}

// App owns the assembled server runtime: immutable configuration snapshots,
// storage, control-plane services, hook bindings, workers, routers, listeners
// and graceful shutdown state.
type App struct {
	ctx    context.Context
	cancel context.CancelFunc

	protocolMu sync.Mutex

	cfg Config
	cli cliContext

	logger      *logger.Runtime
	restMetrics *rest.Metrics

	debugLog bool
	bootTime time.Time

	isErasure     bool
	isDistErasure bool
	caps          s3api.Capabilities

	serverRegion     string
	openStorAddr     string
	openStorPort     string
	openStorHost     string
	openStorEndpoint string

	consoleAddr     string
	consoleHost     string
	consolePort     string
	consoleEndpoint string

	configSys        *ConfigSys
	configTargetList *event.TargetList
	envTargetList    *event.TargetList

	bucketMetadataSys   *bucketpkg.BucketMetadataSys
	bucketMonitor       *bucketBandwidth.Monitor
	policySys           *bucketpkg.PolicySys
	lifecycleSys        *bucketpkg.LifecycleSys
	bucketSSEConfigSys  *bucketpkg.BucketSSEConfigSys
	bucketTargetSys     *bucketpkg.BucketTargetSys
	bucketObjectLockSys *bucketpkg.BucketObjectLockSys
	bucketQuotaSys      *bucketpkg.BucketQuotaSys
	bucketVersioningSys *bucketpkg.BucketVersioningSys
	replicationPool     *bucketpkg.ReplicationPool
	replicationStats    *bucketpkg.ReplicationStats
	expiryState         *bucketpkg.ExpiryState
	transitionState     *bucketpkg.TransitionState

	apiConfig *s3api.APIConfig

	openIDConfig     openid.Config
	openIDValidators *openid.Validators

	rootCAs *x509.CertPool
	isTLS   bool

	tlsCerts           *certs.Manager
	consoleTLSCerts    *certs.Manager
	consolePublicCerts []*x509.Certificate
	consoleIsTLS       bool

	httpServer        *xhttp.Server
	managementServer  *managementHTTPServer
	httpServerErrorCh chan error
	osSignalCh        chan os.Signal
	serviceSignalCh   chan serviceSignal

	trace      *pubsub.PubSub
	httpListen *pubsub.PubSub
	consoleSys *HTTPConsoleLoggerSys

	endpoints       types.EndpointServerPools
	localNodeName   string
	remoteEndpoints map[string]types.Endpoint

	connStats *s3api.ConnStats
	httpStats *s3api.HTTPStats

	publicCerts []*x509.Certificate
	domainNames []string
	domainIPs   set.StringSet

	operationTimeout       *storagelock.DynamicTimeout
	deleteOperationTimeout *storagelock.DynamicTimeout

	compressState *s3api.CompressState

	deploymentID string

	allHealState          *xl.AllHealState
	backgroundHealRoutine *xl.HealRoutine
	backgroundHealState   *xl.AllHealState
	healStateMu           sync.RWMutex

	fsOSync            bool
	localIP4           set.StringSet
	proxyEndpoints     []types.ProxyEndpoint
	lockServer         *storagelock.LocalLocker
	internodeTransport http.RoundTripper
	proxyTransport     http.RoundTripper
	dnsCache           *xhttp.DNSCache
	forwarder          *handlers.Forwarder

	kms kms.KMS

	profilerMu sync.Mutex
	profiler   map[string]s3api.OpenStorProfiler

	customErasureDriveCount bool

	// server configuration snapshot
	serverConfigMu sync.RWMutex
	serverConfig   config.Config

	// directories
	configDir        *ConfigDir
	certsDir         *ConfigDir
	certsCADir       *ConfigDir
	consoleCertsDir  *ConfigDir
	management       managementSettings
	oidcTxMu         sync.Mutex
	oidcTransactions map[string]*oidcTransaction
	oidcRateMu       sync.Mutex
	oidcRate         map[string]oidcRateWindow
	oidcValidatorsMu sync.Mutex
	oidcValidators   map[string]*openid.JWT

	// control-plane services
	iam             *iam.Sys
	bucket          *bucketpkg.Sys
	notify          *NotificationSys
	config          *runtimeConfigController
	hooks           runtimeHookShell
	activeCred      auth.Credentials
	configEncrypted bool

	// object layer
	objectLayerMu sync.RWMutex
	objectLayer   types.ObjectLayer

	// protocol handlers
	s3    *s3api.Handler
	admin *adminapi.Handler

	// background state
	dataUpdateTracker     *xl.DataUpdateTracker
	dataUpdateTrackerOnce sync.Once
	metacacheMgr          *metacache.Manager

	// lifecycle
	serviceDoneCh <-chan struct{}
	logPrefix     string

	boot         *runtimeBootstrap
	shutdownOnce sync.Once
	shutdownErr  error
}
