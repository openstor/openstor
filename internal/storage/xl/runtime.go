/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/openstor/openstor/internal/config/heal"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/rest"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/dsync"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/madmin"
	"github.com/tinylib/msgp/msgp"
)

// StorageClassAccessor provides dynamic storage-class configuration.
type StorageClassAccessor interface {
	GetDMA() string
	GetParityForSC(sc string) int
}

// Config carries explicit configuration and runtime accessors for the XL engine.
type HealSequenceHooks interface {
	QueueHealTask(bucket, object, versionID string, opts *madmin.HealOpts, itemType madmin.HealItemType) error
	LogHeal(itemType madmin.HealItemType)
	ScannedItemsCount() int64
	EnqueueSource(bucket, object, versionID string, opts madmin.HealOpts)
}

// Config carries explicit configuration and runtime accessors for the XL engine.
type Config struct {
	Logger                  *logger.Runtime
	OperationTimeout        *storagelock.DynamicTimeout
	DeleteOperationTimeout  *storagelock.DynamicTimeout
	StorageClass            StorageClassAccessor
	Context                 context.Context
	ContextFunc             func() context.Context
	Debug                   bool
	DebugFunc               func() bool
	LocalNodeName           func() string
	TraceEnabled            func() bool
	PublishTrace            func(interface{})
	HTTPListenSubscribers   func() int
	TraceSubscribers        func() int
	HTTPRequestCount        func() (int, bool)
	CustomErasureDriveCount bool
	IsTLS                   func() bool
	RootCAs                 func() *x509.CertPool
	DeploymentID            func() string
	SetDeploymentID         func(string)
	OSStopCh                <-chan os.Signal
	IsErasure               func() bool
	IsDistErasure           func() bool
	HealConfig              func() heal.Config
	ObjectLayer             func() types.ObjectLayer
	Metacache               *metacache.Manager
	ListingRPC              func(string) metacache.ListingRPC
	NewContext              func(*http.Request, http.ResponseWriter, string) context.Context
	ActiveCredentials       func() auth.Credentials
	NewAuthToken            func(string) string
	ValidateRequest         func(*http.Request) error
	InternodeTransport      http.RoundTripper
	RESTMetrics             *rest.Metrics
	LocalPort               func() string
	LocalProxyIndex         func() int
	BucketVersioned         func(string) bool
	BucketVersionSuspended  func(string) bool
	DefaultStorageClass     string
	ListQuorum              func() int
	DataUpdateTracker       *DataUpdateTracker
	ScannerSleeper          *DynamicSleeper
	ScannerCycle            *SafeDuration
}

// Deps carries explicit control-plane hooks and storage collaborators.
type ObjectDeleter interface {
	DeleteObject(context.Context, string, string, types.ObjectOptions) (types.ObjectInfo, error)
}

type Deps struct {
	NewStorageAPI                 func(types.Endpoint, bool) (types.StorageAPI, error)
	NewLockAPI                    func(types.Endpoint) dsync.NetLocker
	LocalLockServer               *storagelock.LocalLocker
	PrintEndpointError            func(types.Endpoint, error, bool)
	LifecycleGet                  func(string) (*lifecycle.Lifecycle, error)
	BucketObjectLockEnabled       func(string) bool
	EnforceRetentionForDeletion   func(context.Context, types.ObjectInfo) bool
	TransitionDeletionPending     func(types.ObjectInfo) (bool, error)
	ApplyTransition               func(context.Context, types.ObjectLayer, types.ObjectInfo) bool
	ExecuteExpiry                 func(context.Context, types.ObjectLayer, types.ObjectInfo, bool, bool, *types.ObjectInfo) (bool, error)
	QueueExpiryTask               func(types.ObjectInfo, bool)
	QueueTransitionTask           func(types.ObjectInfo)
	QueueReplicaTask              func(context.Context, types.ReplicateObjectInfo)
	QueueReplicaDeleteTask        func(context.Context, types.DeletedObjectVersionInfo)
	UpdateBloomFilter             func(context.Context, uint64) (*types.BloomFilter, error)
	FindEarliestCleanBloomFilter  func(context.Context, string) uint64
	SendObjectEvent               func(event.Name, string, types.ObjectInfo, string)
	ObjectPathUpdated             func(string)
	NewGetObjectReader            func(*types.HTTPRangeSpec, types.ObjectInfo, types.ObjectOptions, ...func()) (types.ObjReaderFn, int64, int64, error)
	NewGetObjectReaderFromReader  func(io.Reader, types.ObjectInfo, types.ObjectOptions, ...func()) (*types.GetObjectReader, error)
	TransitionedObjectReader      func(context.Context, string, string, *types.HTTPRangeSpec, http.Header, types.ObjectInfo, types.ObjectOptions) (*types.GetObjectReader, error)
	TransitionStorageClass        func(context.Context, string) string
	RequireNewObject              func(context.Context, string, string, types.ObjectOptions, types.GetObjectInfoFn) error
	QueueObjectHeal               func(string, string, string, madmin.HealScanMode)
	CleanupTransitionBeforeDelete func(context.Context, types.ObjectInfo, types.ObjectOptions) error
	CheckDeletePreconditions      func(context.Context, string, string, types.ObjectOptions, types.GetObjectInfoFn) error
	CheckListMultipartArgs        func(context.Context, string, string, string, string, string, types.ObjectLayer) error
	CheckNewMultipartArgs         func(context.Context, string, string, types.ObjectLayer) error
	CheckPutObjectPartArgs        func(context.Context, string, string, types.ObjectLayer) error
	CheckListPartsArgs            func(context.Context, string, string, types.ObjectLayer) error
	CheckAbortMultipartArgs       func(context.Context, string, string, types.ObjectLayer) error
	CheckCompleteMultipartArgs    func(context.Context, string, string, types.ObjectLayer) error
	GetAggregatedHealState        func(context.Context, types.ObjectLayer) (madmin.BgHealState, error)
	DeleteBucketMetadata          func(context.Context, ObjectDeleter, string) error
	ApplyActions                  func(context.Context, types.ObjectLayer, *ScannerItem, types.ObjectInfo, bool) int64
	HealReplication               func(context.Context, types.ObjectLayer, *ScannerItem, types.ObjectInfo, *types.SizeSummary)
	GetHealSequence               func(string) (HealSequenceHooks, bool)
	PushHealLocalDisks            func(...types.Endpoint)
	GetLocalHealingDisks          func() map[string]madmin.HealingDisk
	GetLocalDisksToHeal           func() types.Endpoints
	UpdateHealingTracker          func(*types.HealingTracker)
	LookupDiskLoc                 func(string) (int, int, int)
	CheckListArgs                 func(context.Context, string, string, string, interface {
		GetBucketInfo(context.Context, string) (types.BucketInfo, error)
	}) error
	CheckGetObjArgs    func(context.Context, string, string) error
	CheckDelObjArgs    func(context.Context, string, string) error
	CheckPutObjectArgs func(context.Context, string, string, interface {
		GetBucketInfo(context.Context, string) (types.BucketInfo, error)
	}) error
	CheckConditionalCopyOptions  func(types.ObjectOptions) error
	CheckWritePreconditions      func(context.Context, string, string, types.ObjectOptions, types.GetObjectInfoFn) error
	SaveBucketMetadata           func(context.Context, types.ObjectLayer, string, types.BucketOptions) error
	BucketCreatedTime            func(string) (time.Time, bool)
	EnforceFIFOQuota             func(context.Context, types.ObjectLayer, string, madmin.BucketUsageInfo)
	BucketMetadataTransactionKey func(string) string
	GetLocalDiskIDs              func(context.Context) [][]string
	Peer                         PeerHooks
	QueueHealTask                func(HealTask)
	HealErrorDetail              func(context.Context, error) string
}

// Runtime combines configuration and explicit collaborators for XL instances.
type Runtime struct {
	Config
	Deps

	printMu             sync.Mutex
	metacacheBufferPool sync.Pool
	msgpReaderPool      sync.Pool
	trackerOnce         sync.Once
	printOnce           map[types.Endpoint]map[string]int
}

func (rt *Runtime) rootCAs() *x509.CertPool {
	if rt != nil && rt.RootCAs != nil {
		return rt.RootCAs()
	}
	return nil
}

func (rt *Runtime) PrintEndpointError(endpoint types.Endpoint, err error, once bool) {
	if err == nil {
		return
	}
	reqInfo := (&logger.ReqInfo{}).AppendTags("endpoint", endpoint.String())
	ctx := logger.SetReqInfo(rt.context(), reqInfo)
	var mutex *sync.Mutex
	var printOnce map[types.Endpoint]map[string]int
	if rt == nil {
		mutex = &sync.Mutex{}
		printOnce = make(map[types.Endpoint]map[string]int)
	} else {
		mutex = &rt.printMu
		if rt.printOnce == nil {
			rt.printOnce = make(map[types.Endpoint]map[string]int)
		}
		printOnce = rt.printOnce
	}
	mutex.Lock()
	defer mutex.Unlock()
	m, ok := printOnce[endpoint]
	if !ok {
		m = make(map[string]int)
		m[err.Error()]++
		printOnce[endpoint] = m
		if once {
			rt.logAlwaysIf(ctx, err)
			return
		}
	}
	if once {
		return
	}
	if m[err.Error()] > 2 {
		rt.logAlwaysIf(ctx, fmt.Errorf("Following error has been printed %d times.. %w", m[err.Error()], err))
		m[err.Error()]--
		m[err.Error()]--
	}
	m[err.Error()]++
}

// NewRuntime creates a runtime from explicit configuration and dependencies.
func NewRuntime(cfg Config, deps Deps) *Runtime {
	rt := &Runtime{Config: cfg, Deps: deps}
	rt.metacacheBufferPool.New = func() interface{} { return new(bytes.Buffer) }
	rt.msgpReaderPool.New = func() interface{} { return new(msgp.Reader) }
	return rt
}

func (rt *Runtime) ValidateInternalRequest(r *http.Request) error {
	if rt != nil && rt.ValidateRequest != nil {
		return rt.ValidateRequest(r)
	}
	return ErrAuthentication
}

func (rt *Runtime) logger() *logger.Runtime {
	if rt == nil {
		return nil
	}
	return rt.Logger
}

func (rt *Runtime) context() context.Context {
	if rt == nil {
		return context.Background()
	}
	if rt.ContextFunc != nil {
		if ctx := rt.ContextFunc(); ctx != nil {
			return ctx
		}
	}
	if rt.Context != nil {
		return rt.Context
	}
	return context.Background()
}

func (rt *Runtime) debug() bool {
	if rt == nil {
		return false
	}
	if rt.DebugFunc != nil {
		return rt.DebugFunc()
	}
	return rt.Debug
}

func (rt *Runtime) logIf(ctx context.Context, err error, kinds ...interface{}) {
	if l := rt.logger(); l != nil && err != nil {
		l.LogIf(ctx, err, kinds...)
	}
}

func (rt *Runtime) logAlwaysIf(ctx context.Context, err error) {
	if l := rt.logger(); l != nil && err != nil {
		l.LogAlwaysIf(ctx, err)
	}
}

func (rt *Runtime) logOnceIf(ctx context.Context, err error, id string, kinds ...interface{}) {
	if l := rt.logger(); l != nil && err != nil {
		l.LogOnceIf(ctx, err, id, kinds...)
	}
}

func (rt *Runtime) info(format string, data ...interface{}) {
	if l := rt.logger(); l != nil {
		l.Info(format, data...)
	}
}

func (rt *Runtime) fatal(err error, msg string, data ...interface{}) {
	if l := rt.logger(); l != nil {
		l.Fatal(err, msg, data...)
	}
}

func (rt *Runtime) storageClass() StorageClassAccessor {
	if rt == nil {
		return defaultStorageClass{}
	}
	return rt.StorageClass
}

type defaultStorageClass struct{}

func (defaultStorageClass) GetDMA() string            { return "" }
func (defaultStorageClass) GetParityForSC(string) int { return 0 }

func (rt *Runtime) operationTimeout() *storagelock.DynamicTimeout {
	if rt == nil {
		return nil
	}
	return rt.OperationTimeout
}

func (rt *Runtime) deleteOperationTimeout() *storagelock.DynamicTimeout {
	if rt == nil {
		return nil
	}
	return rt.DeleteOperationTimeout
}

func (rt *Runtime) healConfig() heal.Config {
	if rt == nil || rt.HealConfig == nil {
		return heal.Config{}
	}
	return rt.HealConfig()
}

func (rt *Runtime) objectLayer() types.ObjectLayer {
	if rt == nil || rt.ObjectLayer == nil {
		return nil
	}
	return rt.ObjectLayer()
}

func (rt *Runtime) localNodeName() string {
	if rt == nil || rt.LocalNodeName == nil {
		return ""
	}
	return rt.LocalNodeName()
}

func (rt *Runtime) deploymentID() string {
	if rt == nil || rt.DeploymentID == nil {
		return ""
	}
	return rt.DeploymentID()
}

func (rt *Runtime) setDeploymentID(id string) {
	if rt != nil && rt.SetDeploymentID != nil {
		rt.SetDeploymentID(id)
	}
}

func (rt *Runtime) isErasure() bool {
	if rt == nil || rt.IsErasure == nil {
		return false
	}
	return rt.IsErasure()
}

func (rt *Runtime) localProxyIndex() int {
	if rt == nil || rt.LocalProxyIndex == nil {
		return -1
	}
	return rt.LocalProxyIndex()
}

func (rt *Runtime) isDistErasure() bool {
	if rt == nil || rt.IsDistErasure == nil {
		return false
	}
	return rt.IsDistErasure()
}

func (rt *Runtime) debugEnabled() bool { return rt.debug() }

func (rt *Runtime) traceEnabled() bool {
	return rt != nil && rt.TraceEnabled != nil && rt.TraceEnabled()
}

func (rt *Runtime) publishTrace(entry interface{}) {
	if rt != nil && rt.PublishTrace != nil {
		rt.PublishTrace(entry)
	}
}

func (rt *Runtime) newContext(r *http.Request, w http.ResponseWriter, api string) context.Context {
	if rt != nil && rt.NewContext != nil {
		return rt.NewContext(r, w, api)
	}
	return logger.SetReqInfo(r.Context(), &logger.ReqInfo{API: api})
}

func (rt *Runtime) dataUpdateTracker() *DataUpdateTracker {
	if rt == nil {
		return nil
	}
	return rt.DataUpdateTracker
}

func (rt *Runtime) scannerSleeper() *DynamicSleeper {
	if rt == nil || rt.ScannerSleeper == nil {
		return NewDynamicSleeper(10, 10e9)
	}
	return rt.ScannerSleeper
}

func (rt *Runtime) scannerCycle() *SafeDuration {
	if rt == nil || rt.ScannerCycle == nil {
		return &SafeDuration{}
	}
	return rt.ScannerCycle
}

func (rt *Runtime) queueHealTask(task HealTask) {
	if rt != nil && rt.QueueHealTask != nil {
		rt.QueueHealTask(task)
	}
}

func (rt *Runtime) healErrorDetail(ctx context.Context, err error) string {
	if rt != nil && rt.HealErrorDetail != nil {
		return rt.HealErrorDetail(ctx, err)
	}
	return err.Error()
}

func (rt *Runtime) getHealSequence(token string) (HealSequenceHooks, bool) {
	if rt == nil || rt.GetHealSequence == nil {
		return nil, false
	}
	return rt.GetHealSequence(token)
}

func (rt *Runtime) applyActions(ctx context.Context, objLayer types.ObjectLayer, item *ScannerItem, oi types.ObjectInfo, bitRotScan bool) int64 {
	if rt == nil || rt.ApplyActions == nil {
		return oi.Size
	}
	return rt.ApplyActions(ctx, objLayer, item, oi, bitRotScan)
}

func (rt *Runtime) healReplication(ctx context.Context, objLayer types.ObjectLayer, item *ScannerItem, oi types.ObjectInfo, sizeS *types.SizeSummary) {
	if rt != nil && rt.HealReplication != nil {
		rt.HealReplication(ctx, objLayer, item, oi, sizeS)
	}
}

func (rt *Runtime) startDataUpdateTracker(ctx context.Context, drives ...string) {
	if rt == nil || rt.DataUpdateTracker == nil {
		return
	}
	rt.trackerOnce.Do(func() {
		go rt.DataUpdateTracker.Start(ctx, drives...)
	})
}

func (rt *Runtime) bucketCreatedTime(bucket string) (time.Time, bool) {
	if rt == nil || rt.BucketCreatedTime == nil {
		return time.Time{}, false
	}
	return rt.BucketCreatedTime(bucket)
}

func (rt *Runtime) objectQuorumFromMeta(ctx context.Context, partsMetaData []types.FileInfo, errs []error, defaultParityCount int) (int, int, error) {
	latestFileInfo, err := GetLatestFileInfo(ctx, partsMetaData, errs)
	if err != nil {
		return 0, 0, err
	}
	dataBlocks := latestFileInfo.Erasure.DataBlocks
	parityBlocks := rt.storageClass().GetParityForSC(latestFileInfo.Metadata[xhttp.AmzStorageClass])
	if parityBlocks <= 0 {
		parityBlocks = defaultParityCount
	}
	writeQuorum := dataBlocks
	if dataBlocks == parityBlocks {
		writeQuorum++
	}
	return dataBlocks, writeQuorum, nil
}

func (rt *Runtime) depsObjectPathUpdated(path string) {
	if rt != nil && rt.ObjectPathUpdated != nil {
		rt.ObjectPathUpdated(path)
	}
}

func (rt *Runtime) findEarliestCleanBloomFilter(ctx context.Context, dir string) uint64 {
	if rt == nil || rt.FindEarliestCleanBloomFilter == nil {
		return 0
	}
	return rt.FindEarliestCleanBloomFilter(ctx, dir)
}

func (rt *Runtime) listingRPC(bucket string) metacache.ListingRPC {
	if rt == nil || rt.ListingRPC == nil {
		return nil
	}
	return rt.ListingRPC(bucket)
}

func (rt *Runtime) listQuorum() int {
	if rt == nil || rt.ListQuorum == nil {
		return 3
	}
	return rt.ListQuorum()
}

func (rt *Runtime) UpdateHealingTrackerFn(ctx context.Context, h *types.HealingTracker) error {
	if rt != nil && rt.UpdateHealingTracker != nil {
		rt.UpdateHealingTracker(h)
	}
	return nil
}

func (rt *Runtime) newHealingTracker(disk types.StorageAPI) *types.HealingTracker {
	diskID, _ := disk.GetDiskID()
	h := types.HealingTracker{
		Disk: disk, ID: diskID, Path: disk.String(), Endpoint: disk.Endpoint().String(), Started: types.UTCNow(),
	}
	h.PoolIndex, h.SetIndex, h.DiskIndex = disk.GetDiskLoc()
	return &h
}

func (rt *Runtime) lifecycleGet(bucket string) (*lifecycle.Lifecycle, error) {
	if rt == nil || rt.Deps.LifecycleGet == nil {
		return nil, nil
	}
	return rt.Deps.LifecycleGet(bucket)
}

func (rt *Runtime) objectInfo(fi types.FileInfo, bucket, object string) types.ObjectInfo {
	versioned, suspended, defaultStorageClass := false, false, ""
	if rt != nil {
		if rt.BucketVersioned != nil {
			versioned = rt.BucketVersioned(bucket)
		}
		if rt.BucketVersionSuspended != nil {
			suspended = rt.BucketVersionSuspended(bucket)
		}
		defaultStorageClass = rt.DefaultStorageClass
	}
	return xlmeta.ToObjectInfo(fi, bucket, object, xlmeta.ToObjectInfoOptions{
		Versioned:           versioned,
		VersionSuspended:    suspended,
		DefaultStorageClass: defaultStorageClass,
	})
}

// WaitForLowHTTPReq waits until active requests fall below the configured limit.
func (rt *Runtime) WaitForLowHTTPReq(maxIO int, maxWait time.Duration) {
	if maxIO <= 0 {
		return
	}
	waitTick := 100 * time.Millisecond
	maxIOFn := func() int {
		sub := 0
		if rt != nil && rt.HTTPListenSubscribers != nil {
			sub += rt.HTTPListenSubscribers()
		}
		if rt != nil && rt.TraceSubscribers != nil {
			sub += rt.TraceSubscribers()
		}
		return maxIO + sub
	}
	tmpMaxWait := maxWait
	if rt != nil && rt.HTTPRequestCount != nil {
		for {
			count, ok := rt.HTTPRequestCount()
			if !ok || count < maxIOFn() {
				break
			}
			if tmpMaxWait > 0 {
				if tmpMaxWait < waitTick {
					time.Sleep(tmpMaxWait)
				} else {
					time.Sleep(waitTick)
				}
				tmpMaxWait -= waitTick
			}
			if tmpMaxWait <= 0 {
				if rt.debug() {
					rt.info("waitForLowHTTPReq: waited max %s, resuming", maxWait)
				}
				break
			}
		}
	}
}

// ConnectEndpoint connects a storage endpoint and loads its erasure format.
func (rt *Runtime) ConnectEndpoint(endpoint types.Endpoint) (types.StorageAPI, *FormatErasureV3, error) {
	disk, err := rt.Deps.NewStorageAPI(endpoint, false)
	if err != nil {
		return nil, nil, err
	}
	format, err := LoadFormatErasure(disk)
	if err != nil {
		if errors.Is(err, types.ErrUnformattedDisk) {
			info, derr := disk.DiskInfo(context.TODO())
			if derr != nil && info.RootDisk {
				return nil, nil, fmt.Errorf("Disk: %s returned %w", disk, derr)
			}
		}
		return nil, nil, fmt.Errorf("Disk: %s returned %w", disk, err)
	}
	return disk, format, nil
}
