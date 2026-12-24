/*
 * MinIO Cloud Storage, (C) 2015, 2016, 2017, 2018 MinIO, Inc.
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
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"sync"
	"time"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"

	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor/pkg/bucket/bandwidth"
	"github.com/openstor/openstor/pkg/handlers"

	"github.com/dustin/go-humanize"
	"github.com/openstor/openstor/internal/config/compress"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/config/storageclass"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/kms"

	"github.com/openstor/openstor/pkg/certs"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/pubsub"
)

// openstor configuration related constants.
const (
	GlobalOpenStorDefaultPort = "9000"

	globalOpenStorDefaultRegion = ""
	// This is a sha256 output of ``arn:aws:iam::openstor:user/admin``,
	// this is kept in present form to be compatible with S3 owner ID
	// requirements -
	//
	// ```
	//    The canonical user ID is the Amazon S3–only concept.
	//    It is 64-character obfuscated version of the account ID.
	// ```
	// http://docs.aws.amazon.com/AmazonS3/latest/dev/example-walkthroughs-managing-access-example4.html
	globalOpenStorDefaultOwnerID      = "02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4"
	globalOpenStorDefaultStorageClass = "STANDARD"
	globalWindowsOSName               = "windows"
	globalMacOSName                   = "darwin"
	globalOpenStorModeFS              = "mode-server-fs"
	globalOpenStorModeErasure         = "mode-server-xl"
	globalOpenStorModeDistErasure     = "mode-server-distributed-xl"

	// Add new global values here.
)

const (
	// Limit fields size (except file) to 1Mib since Policy document
	// can reach that size according to https://aws.amazon.com/articles/1434
	maxFormFieldSize = int64(1 * humanize.MiByte)

	// Limit memory allocation to store multipart data
	maxFormMemory = int64(5 * humanize.MiByte)

	// The maximum allowed time difference between the incoming request
	// date and server date during signature verification.
	globalMaxSkewTime = 15 * time.Minute // 15 minutes skew allowed.

	// GlobalStaleUploadsExpiry - Expiry duration after which the uploads in multipart, tmp directory are deemed stale.
	GlobalStaleUploadsExpiry = time.Hour * 24 // 24 hrs.

	// GlobalStaleUploadsCleanupInterval - Cleanup interval when the stale uploads cleanup is initiated.
	GlobalStaleUploadsCleanupInterval = time.Hour * 12 // 12 hrs.

	// GlobalServiceExecutionInterval - Executes the Lifecycle events.
	GlobalServiceExecutionInterval = time.Hour * 24 // 24 hrs.

	// Refresh interval to update in-memory iam config cache.

	// Limit of location constraint XML for unauthenticated PUT bucket operations.
	maxLocationConstraintSize = 3 * humanize.MiByte

	// Maximum size of default bucket encryption configuration allowed
	maxBucketSSEConfigSize = 1 * humanize.MiByte

	// diskFillFraction is the fraction of a disk we allow to be filled.
	diskFillFraction = 0.95
)

var globalCLIContext = struct {
	JSON, Quiet     bool
	Anonymous       bool
	Addr            string
	ConsoleAddr     string
	ConsoleCertsDir string
	StrictS3Compat  bool
}{}

var (
	// Indicates if the running openstor server is distributed setup.
	globalIsDistErasure = false

	// Indicates if the running openstor server is an erasure-code backend.
	globalIsErasure = false

	// This flag is set to 'us-east-1' by default
	globalServerRegion = globalOpenStorDefaultRegion

	// OpenStor local server address (in `host:port` format)
	globalOpenStorAddr = ""
	// OpenStor default port, can be changed through command line.
	globalOpenStorPort = GlobalOpenStorDefaultPort
	// Holds the host that was passed using --address
	globalOpenStorHost = ""
	// Holds the possible host endpoint.
	globalOpenStorEndpoint = ""

	// Optional dedicated management listener address (in `host:port` format).
	// Empty means the Admin API is served on the same listener as S3.
	globalOpenStorConsoleAddr = ""
	// Holds the host part of --console-address (when set).
	globalOpenStorConsoleHost = ""
	// Holds the port part of --console-address (when set).
	globalOpenStorConsolePort = ""
	// Pre-rendered endpoint for the console listener (when split).
	globalOpenStorConsoleEndpoint = ""

	// globalConfigSys server config system.
	globalConfigSys *ConfigSys

	globalNotificationSys  *NotificationSys
	globalConfigTargetList *event.TargetList
	// globalEnvTargetList has list of targets configured via env.
	globalEnvTargetList *event.TargetList

	globalBucketMetadataSys *bucketpkg.BucketMetadataSys
	globalBucketMonitor     *bandwidth.Monitor
	globalPolicySys         *bucketpkg.PolicySys

	globalLifecycleSys       *bucketpkg.LifecycleSys
	globalBucketSSEConfigSys *bucketpkg.BucketSSEConfigSys
	globalBucketTargetSys    *bucketpkg.BucketTargetSys
	// globalAPIConfig controls S3 API requests throttling,
	// healthcheck readiness deadlines and cors settings.
	globalAPIConfig = apiConfig{listQuorum: 3}

	globalStorageClass storageclass.Store
	globalOpenIDConfig openid.Config

	// CA root certificates, a nil value means system certs pool will be used
	globalRootCAs *x509.CertPool

	// IsSSL indicates if the server is configured with SSL.
	globalIsTLS bool

	globalTLSCerts *certs.Manager

	// Optional dedicated TLS material for the console listener.
	// When nil, the console listener falls back to globalTLSCerts (shared with S3).
	globalConsoleTLSCerts    *certs.Manager
	globalConsolePublicCerts []*x509.Certificate
	// Indicates whether the dedicated console listener has its own TLS keypair.
	globalConsoleIsTLS bool

	globalHTTPServer        *xhttp.Server
	globalConsoleHTTPServer *xhttp.Server
	globalHTTPServerErrorCh = make(chan error)
	globalOSSignalCh        = make(chan os.Signal, 1)

	// global Trace system to send HTTP request/response
	// and Storage/OS calls info to registered listeners.
	globalTrace = pubsub.New()

	// global Listen system to send S3 API events to registered listeners
	globalHTTPListen = pubsub.New()

	// global console system to send console logs to
	// registered listeners
	globalConsoleSys *HTTPConsoleLoggerSys

	globalEndpoints types.EndpointServerPools

	// The name of this local node, fetched from arguments
	globalLocalNodeName string

	globalRemoteEndpoints map[string]types.Endpoint

	// Global server's network statistics
	globalConnStats = newConnStats()

	// Global HTTP request statistics
	globalHTTPStats = newHTTPStats()

	// Time when the server is started
	globalBootTime = types.UTCNow()

	globalPublicCerts []*x509.Certificate

	globalDomainNames []string      // Root domains for virtual host style requests
	globalDomainIPs   set.StringSet // Root domain IP address(s) for a distributed OpenStor deployment

	globalOperationTimeout       = storagelock.NewDynamicTimeout(10*time.Minute, 5*time.Minute) // default timeout for general ops
	globalDeleteOperationTimeout = storagelock.NewDynamicTimeout(5*time.Minute, 1*time.Minute)  // default time for delete ops

	globalBucketObjectLockSys *bucketpkg.BucketObjectLockSys
	globalBucketQuotaSys      *bucketpkg.BucketQuotaSys
	globalBucketVersioningSys *bucketpkg.BucketVersioningSys
	globalReplicationPool     *bucketpkg.ReplicationPool
	globalReplicationStats    *bucketpkg.ReplicationStats
	globalExpiryState         *bucketpkg.ExpiryState
	globalTransitionState     *bucketpkg.TransitionState

	// Disk cache drives
	// GlobalKMS initialized KMS configuration
	GlobalKMS kms.KMS

	// Is compression enabled?
	globalCompressConfigMu sync.Mutex
	globalCompressConfig   compress.Config

	// Some standard object extensions which we strictly dis-allow for compression.
	standardExcludeCompressExtensions = []string{".gz", ".bz2", ".rar", ".zip", ".7z", ".xz", ".mp4", ".mkv", ".mov", ".jpg", ".png", ".gif"}

	// Some standard content-types which we strictly dis-allow for compression.
	standardExcludeCompressContentTypes = []string{"video/*", "audio/*", "application/zip", "application/x-gzip", "application/x-zip-compressed", " application/x-compress", "application/x-spoon"}

	// Authorization validators list.
	globalOpenIDValidators *openid.Validators

	// Deployment ID - unique per deployment
	globalDeploymentID string

	globalAllHealState *xl.AllHealState

	// The always present healing routine ready to heal objects
	globalBackgroundHealRoutine *xl.HealRoutine
	globalBackgroundHealState   *xl.AllHealState

	// If writes to FS backend should be O_SYNC.
	globalFSOSync bool

	globalProxyEndpoints []types.ProxyEndpoint

	globalLockServer *storagelock.LocalLocker

	globalInternodeTransport http.RoundTripper

	globalProxyTransport http.RoundTripper

	globalDNSCache *xhttp.DNSCache

	globalForwarder *handlers.Forwarder
	// Add new variable global values here.
)

var errSelfTestFailure = errors.New("self test failed. unsafe to start server")
