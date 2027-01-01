/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package adminapi

import (
	"context"
	"io"
	"net/http"
	"sync"
	"time"

	health "github.com/openstor/openstor-sdk/v8/pkg/admin/health"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/s3api"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/event"
	xnet "github.com/openstor/openstor/pkg/net"
)

// ServiceSignal is the control-plane service signal emitted by the admin API.
type ServiceSignal int

const (
	ServiceRestart ServiceSignal = iota
	ServiceStop
	ServiceReloadDynamic
)

// NotificationPeerErr returns the error associated with a remote peer RPC.
type NotificationPeerErr struct {
	Host xnet.Host
	Err  error
}

// Help describes a configuration subsystem for the admin help API.
type Help struct {
	SubSys          string         `json:"subSys"`
	Description     string         `json:"description"`
	MultipleTargets bool           `json:"multipleTargets"`
	KeysHelp        config.HelpKVS `json:"keysHelp"`
}

// ConfigBackend exposes configuration persistence and live apply operations.
type ConfigBackend interface {
	Read(ctx context.Context, objAPI types.ObjectLayer) (config.Config, error)
	Save(ctx context.Context, objAPI types.ObjectLayer, cfg config.Config) error
	Validate(cfg config.Config, setDriveCounts []int) error
	Default() config.Config
	ApplyDynamic(ctx context.Context, objAPI types.ObjectLayer, cfg config.Config) error
	Help(subSys, key string, envOnly bool) (Help, error)
	Valid(objAPI types.ObjectLayer) (config.Config, error)
	Current() config.Config
	ListHistory(ctx context.Context, objAPI types.ObjectLayer, withData bool, count int) ([]admin.ConfigHistoryEntry, error)
	DeleteHistory(ctx context.Context, objAPI types.ObjectLayer, id string) error
	ReadHistory(ctx context.Context, objAPI types.ObjectLayer, id string) ([]byte, error)
	SaveHistory(ctx context.Context, objAPI types.ObjectLayer, kv []byte) error
	Encrypted() bool
	MarkEncrypted(ctx context.Context, objAPI types.ObjectLayer)
}

// HealSequenceInfo describes a running heal sequence.
type HealSequenceInfo struct {
	ClientToken     string
	ClientAddress   string
	StartTime       time.Time
	HasEnded        bool
	HasPendingItems bool
}

// HealRequest carries a heal start request to the storage engine.
type HealRequest struct {
	Bucket      string
	Prefix      string
	Opts        admin.HealOpts
	ForceStart  bool
	ForceStop   bool
	ClientToken string
	ClientAddr  string
}

// HealSequenceMetrics exposes live heal counters for metrics.
type HealSequenceMetrics interface {
	LastHealActivity() time.Time
	HealedItemsMap() map[admin.HealItemType]int64
	ScannedItemsMap() map[admin.HealItemType]int64
	HealFailedItemsMap() map[string]int64
}

// HealAdmin exposes storage-engine heal operations to the admin API.
type HealAdmin interface {
	GetSequence(path string) (HealSequenceInfo, bool)
	PopStatus(path, token string) ([]byte, s3api.APIErrorCode)
	Stop(path string) ([]byte, s3api.APIErrorCode)
	Launch(ctx context.Context, req HealRequest, objAPI types.ObjectLayer) ([]byte, s3api.APIErrorCode, string)
	BackgroundStatus(ctx context.Context, objAPI types.ObjectLayer) (admin.BgHealState, bool)
	BackgroundSequence(token string) (HealSequenceMetrics, bool)
}

// XLBridge exposes narrow storage runtime operations needed by admin handlers.
type XLBridge interface {
	LoadDataUsage(ctx context.Context, objAPI types.ObjectLayer) (admin.DataUsageInfo, error)
	IsServerResolvable(endpoint types.Endpoint, timeout time.Duration) error
	ForceUnlock(ctx context.Context, objAPI types.ObjectLayer, paths []string) (bool, error)
	IsLocalHost(host, port, localPort string) (bool, error)
}

// ConsoleLogSubscriber is the console log subscription surface.
type ConsoleLogSubscriber interface {
	Subscribe(subCh chan interface{}, doneCh <-chan struct{}, node string, last int, logKind string, filter func(entry interface{}) bool)
}

// AdminPeer exposes cluster peer operations used by admin handlers.
type AdminPeer interface {
	SignalService(sig ServiceSignal) []NotificationPeerErr
	LoadUser(accessKey string, temp bool) []NotificationPeerErr
	LoadUserWithContext(ctx context.Context, accessKey string, temp bool) []NotificationPeerErr
	LoadServiceAccount(accessKey string) []NotificationPeerErr
	LoadGroup(group string) []NotificationPeerErr
	DeleteUser(accessKey string) []NotificationPeerErr
	DeleteServiceAccount(accessKey string) []NotificationPeerErr
	InvalidateTempWithContext(ctx context.Context, accessKey, generation string, revision uint64) []NotificationPeerErr
	InvalidateParentWithContext(ctx context.Context, parentKind, parentUser, providerID, parentEpoch string, revision uint64) []NotificationPeerErr
	DeletePolicy(policyName string) []NotificationPeerErr
	LoadPolicy(policyName string) []NotificationPeerErr
	LoadPolicyMapping(userOrGroup string, isGroup bool) []NotificationPeerErr
	StartProfiling(profiler string) []NotificationPeerErr
	DownloadProfilingData(ctx context.Context, writer io.Writer) bool
	GetLocks(ctx context.Context, r *http.Request) []*PeerLocks
	BackgroundHealStatus() ([]admin.BgHealState, []NotificationPeerErr)
	ServerInfo() []admin.ServerProperties
	NetInfo(ctx context.Context) health.ServerNetHealthInfo
	DispatchNetPerfChan(ctx context.Context) chan health.ServerNetHealthInfo
	NetPerfParallelInfo(ctx context.Context) health.ServerNetHealthInfo
	DrivePerfInfoChan(ctx context.Context) chan health.ServerDrivesInfo
	CPUInfo(ctx context.Context) []health.ServerCPUInfo
	DiskHwInfo(ctx context.Context) []health.ServerDiskHwInfo
	OsInfo(ctx context.Context) []health.ServerOsInfo
	MemInfo(ctx context.Context) []health.ServerMemInfo
	ProcInfo(ctx context.Context) []health.ServerProcInfo
	GetBandwidthReports(ctx context.Context, buckets ...string) admin.BandwidthReport
	GetARNList(onlyActive bool) []string
	GetClusterBucketStats(ctx context.Context, bucket string) []s3api.ClusterBucketStats
	GetClusterMetrics(ctx context.Context) chan types.Metric
	GetLocalDiskIDs(ctx context.Context) [][]string
	PeerOnlineCount() (int, int)
	SubscribePeerTrace(ctx context.Context, ch chan interface{}, done <-chan struct{}, opts admin.ServiceTraceOpts)
	SubscribePeerConsoleLog(ctx context.Context, ch chan interface{}, done <-chan struct{}, node string)
}

// Deps is the explicit dependency set for Admin v3 protocol handlers.
type Deps struct {
	Protocol          s3api.Deps
	Peer              AdminPeer
	ConfigBackend     ConfigBackend
	Heal              HealAdmin
	XLBridge          XLBridge
	ConsoleSys        ConsoleLogSubscriber
	ConfigTargetList  *event.TargetList
	EnvTargetList     *event.TargetList
	BootTime          time.Time
	SendServiceSignal func(ServiceSignal)
}

// Handler serves the OpenStor Admin v3, health and metrics protocol surfaces.
type Handler struct {
	Deps
	proto *s3api.Handler

	metricsGroupCache map[string]*types.TimedValue
	cacheLock         sync.Mutex
}

// NewHandler constructs an Admin protocol handler from explicit dependencies.
func NewHandler(deps Deps) *Handler {
	proto := s3api.NewHandler(deps.Protocol)
	return &Handler{Deps: deps, proto: proto}
}

// Protocol returns the shared protocol handler used by admin routes.
func (a *Handler) Protocol() *s3api.Handler { return a.proto }

func GetProxyEndpointLocalIndex(proxyEps []types.ProxyEndpoint) int {
	for i, pep := range proxyEps {
		if pep.IsLocal {
			return i
		}
	}
	return -1
}
