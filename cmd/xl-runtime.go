/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package cmd

import (
	"context"
	"crypto/x509"
	"fmt"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/openstor/openstor/internal/config/heal"
	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/auth"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/dsync"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/madmin"
)

var (
	globalHealConfig   heal.Config
	globalHealConfigMu sync.Mutex

	scannerSleeper = xl.NewDynamicSleeper(10, 10*time.Second)
	scannerCycle   = &xl.SafeDuration{}

	intDataUpdateTracker *xl.DataUpdateTracker

	dataUpdateTrackerStartOnce sync.Once
)

func init() {
	intDataUpdateTracker = xl.NewDataUpdateTracker(cmdXLRuntime(), serverDebugLog)
}

// localMetacacheMgr is the local manager for this peer. Buckets are
// distributed deterministically, so no cluster locks are required.
var localMetacacheMgr = xl.NewLocalMetacacheManager(metacache.Config{
	Logger:                    globalLogger,
	DebugEnabled:              func() bool { return serverDebugLog },
	ExtendListLife:            func() time.Duration { return globalAPIConfig.getExtendListLife() },
	CurrentCycle:              func() uint64 { return intDataUpdateTracker.CurrentIndex() },
	IsReservedOrInvalidBucket: types.IsReservedOrInvalidBucket,
	IsErasure:                 func() bool { return globalIsErasure },
	ContextFunc:               func() context.Context { return GlobalContext },
}, xl.NewRuntime(xl.Config{
	Logger:      globalLogger,
	ObjectLayer: newObjectLayerFn,
	ContextFunc: func() context.Context { return GlobalContext },
	IsErasure:   func() bool { return globalIsErasure },
}, xl.Deps{}))

// startSharedDataUpdateTracker starts the shared, package-level data update
// tracker exactly once for the lifetime of the process.
func startSharedDataUpdateTracker(ctx context.Context, drives ...string) {
	dataUpdateTrackerStartOnce.Do(func() {
		go intDataUpdateTracker.Start(ctx, drives...)
	})
}

// ObjectPathUpdated marks a path as updated in the shared tracker.
func ObjectPathUpdated(s string) {
	if intDataUpdateTracker != nil {
		intDataUpdateTracker.MarkDirty(s)
	}
}

func cmdHealConfig() heal.Config {
	globalHealConfigMu.Lock()
	defer globalHealConfigMu.Unlock()
	return globalHealConfig
}

func cmdXLRuntime() *xl.Runtime {
	return xl.NewRuntime(cmdXLConfig(), cmdXLDeps())
}

func cmdXLConfig() xl.Config {
	return xl.Config{
		Logger:                 globalLogger,
		OperationTimeout:       globalOperationTimeout,
		DeleteOperationTimeout: globalDeleteOperationTimeout,
		StorageClass:           &globalStorageClass,
		ContextFunc:            func() context.Context { return GlobalContext },
		DebugFunc:              func() bool { return serverDebugLog },
		LocalNodeName:          func() string { return globalLocalNodeName },
		TraceEnabled:           func() bool { return globalTrace.NumSubscribers() > 0 },
		PublishTrace:           func(v interface{}) { globalTrace.Publish(v) },
		HTTPListenSubscribers:  func() int { return int(globalHTTPListen.NumSubscribers()) },
		TraceSubscribers:       func() int { return int(globalTrace.NumSubscribers()) },
		HTTPRequestCount: func() (int, bool) {
			if srv := newHTTPServerFn(); srv != nil {
				return srv.GetRequestCount(), true
			}
			return 0, false
		},
		CustomErasureDriveCount: globalCustomErasureDriveCount,
		IsTLS:                   func() bool { return globalIsTLS },
		RootCAs:                 func() *x509.CertPool { return globalRootCAs },
		DeploymentID:            func() string { return globalDeploymentID },
		SetDeploymentID:         func(id string) { globalDeploymentID = id },
		OSStopCh:                globalOSSignalCh,
		IsErasure:               func() bool { return globalIsErasure },
		IsDistErasure:           func() bool { return globalIsDistErasure },
		HealConfig:              cmdHealConfig,
		ObjectLayer:             newObjectLayerFn,
		Metacache:               localMetacacheMgr,
		ListingRPC: func(s string) metacache.ListingRPC {
			if client := serverState.notify.restClientFromHash(s); client != nil {
				return client
			}
			return nil
		},
		NewContext:             newContext,
		ActiveCredentials:      func() auth.Credentials { return serverState.activeCred },
		NewAuthToken:           newAuthToken,
		ValidateRequest:        storageServerRequestValidate,
		InternodeTransport:     func() http.RoundTripper { return globalInternodeTransport }(),
		RESTMetrics:            globalRESTMetrics,
		LocalPort:              func() string { return globalOpenStorPort },
		LocalProxyIndex:        func() int { return GetProxyEndpointLocalIndex(globalProxyEndpoints) },
		BucketVersioned:        func(bucket string) bool { return globalBucketVersioningSys.Enabled(bucket) },
		BucketVersionSuspended: func(bucket string) bool { return globalBucketVersioningSys.Suspended(bucket) },
		DefaultStorageClass:    globalOpenStorDefaultStorageClass,
		ListQuorum: func() int {
			return globalAPIConfig.getListQuorum()
		},
		DataUpdateTracker: intDataUpdateTracker,
		ScannerSleeper:    scannerSleeper,
		ScannerCycle:      scannerCycle,
	}
}

func cmdXLDeps() xl.Deps {
	return xl.Deps{
		NewStorageAPI:   newStorageAPIForXL,
		NewLockAPI:      func(ep types.Endpoint) dsync.NetLocker { return xl.NewLockAPI(cmdXLRuntime(), ep) },
		LocalLockServer: globalLockServer,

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
		EnforceRetentionForDeletion: enforceRetentionForDeletion,
		TransitionDeletionPending:   transitionDeletionPending,
		ApplyActions: func(ctx context.Context, objLayer types.ObjectLayer, item *xl.ScannerItem, oi types.ObjectInfo, bitRotScan bool) int64 {
			ci := &scannerItem{
				Path:       item.Path,
				Typ:        item.Typ,
				bucket:     item.Bucket,
				prefix:     item.Prefix,
				objectName: item.ObjectName,
				lifeCycle:  item.LifeCycle,
				heal:       item.Heal,
				debug:      item.Debug,
			}
			return ci.applyActions(ctx, objLayer, actionMeta{oi: oi, bitRotScan: bitRotScan})
		},
		HealReplication: func(ctx context.Context, objLayer types.ObjectLayer, item *xl.ScannerItem, oi types.ObjectInfo, sizeS *types.SizeSummary) {
			ci := &scannerItem{
				Path:       item.Path,
				Typ:        item.Typ,
				bucket:     item.Bucket,
				prefix:     item.Prefix,
				objectName: item.ObjectName,
				lifeCycle:  item.LifeCycle,
				heal:       item.Heal,
				debug:      item.Debug,
			}
			ci.healReplication(ctx, objLayer, oi, sizeS)
		},
		ApplyTransition: func(ctx context.Context, objLayer types.ObjectLayer, obj types.ObjectInfo) bool {
			queued, err := prepareTransition(ctx, objLayer, obj)
			if err != nil {
				if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
					globalLogger.LogIf(ctx, err)
				}
				return false
			}
			if queued.TransitionStatus != lifecycle.TransitionPending {
				return false
			}
			globalTransitionState.QueueTransitionTask(queued)
			return true
		},
		ExecuteExpiry: func(ctx context.Context, objLayer types.ObjectLayer, queued types.ObjectInfo, restored, applyOnVersion bool, expected *types.ObjectInfo) (bool, error) {
			return executeExpiry(ctx, objLayer, queued, restored, applyOnVersion, expected)
		},
		QueueExpiryTask: func(obj types.ObjectInfo, rmVersion bool) {
			globalExpiryState.QueueExpiryTask(obj, rmVersion)
		},
		QueueTransitionTask: func(obj types.ObjectInfo) {
			globalTransitionState.QueueTransitionTask(obj)
		},
		QueueReplicaTask: func(ctx context.Context, ri types.ReplicateObjectInfo) {
			globalReplicationPool.QueueReplicaTask(ctx, ri)
		},
		QueueReplicaDeleteTask: func(ctx context.Context, doi types.DeletedObjectVersionInfo) {
			globalReplicationPool.QueueReplicaDeleteTask(ctx, doi)
		},
		UpdateBloomFilter: func(ctx context.Context, current uint64) (*types.BloomFilter, error) {
			return serverState.notify.updateBloomFilter(ctx, current)
		},
		FindEarliestCleanBloomFilter: func(ctx context.Context, dir string) uint64 {
			return serverState.notify.findEarliestCleanBloomFilter(ctx, dir)
		},
		ObjectPathUpdated: func(path string) {
			ObjectPathUpdated(path)
		},
		NewGetObjectReader: func(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
			return NewGetObjectReader(rs, oi, opts, cleanUpFns...)
		},
		NewGetObjectReaderFromReader: func(r io.Reader, oi types.ObjectInfo, opts types.ObjectOptions, cleanupFns ...func()) (*types.GetObjectReader, error) {
			return NewGetObjectReaderFromReader(r, oi, opts, cleanupFns...)
		},
		TransitionedObjectReader: func(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, oi types.ObjectInfo, opts types.ObjectOptions) (*types.GetObjectReader, error) {
			return getTransitionedObjectReader(ctx, bucket, object, rs, h, oi, opts)
		},
		TransitionStorageClass: transitionSC,
		RequireNewObject:       requireNewErasureObject,
		QueueObjectHeal: func(bucket, object, versionID string, scan madmin.HealScanMode) {
			if globalBackgroundHealState != nil {
				globalBackgroundHealState.QueueHealObject(bucket, object, versionID, scan)
			}
		},
		CleanupTransitionBeforeDelete: cleanupTransitionBeforeDelete,
		CheckDeletePreconditions:      checkObjectDeletePreconditions,
		CheckListMultipartArgs: func(ctx context.Context, bucket, prefix, keyMarker, uploadIDMarker, delimiter string, obj types.ObjectLayer) error {
			return checkListMultipartArgs(ctx, bucket, prefix, keyMarker, uploadIDMarker, delimiter, obj)
		},
		CheckNewMultipartArgs:      checkNewMultipartArgs,
		CheckPutObjectPartArgs:     checkPutObjectPartArgs,
		CheckListPartsArgs:         checkListPartsArgs,
		CheckAbortMultipartArgs:    checkAbortMultipartArgs,
		CheckCompleteMultipartArgs: checkCompleteMultipartArgs,
		GetAggregatedHealState: func(ctx context.Context, o types.ObjectLayer) (madmin.BgHealState, error) {
			return getAggregatedBackgroundHealState(ctx, o)
		},
		DeleteBucketMetadata: func(ctx context.Context, obj xl.ObjectDeleter, bucket string) error {
			return deleteBucketMetadata(ctx, obj, bucket)
		},
		SendObjectEvent: func(eventName event.Name, bucket string, obj types.ObjectInfo, host string) {
			sendEvent(notifypkg.EventArgs{EventName: eventName, BucketName: bucket, Object: obj, Host: host})
		},
		CheckListArgs: func(ctx context.Context, bucket, prefix, marker string, obj interface {
			GetBucketInfo(context.Context, string) (types.BucketInfo, error)
		}) error {
			return checkListObjsArgs(ctx, bucket, prefix, marker, obj)
		},
		CheckGetObjArgs: checkGetObjArgs,
		CheckDelObjArgs: checkDelObjArgs,
		CheckPutObjectArgs: func(ctx context.Context, bucket, object string, obj interface {
			GetBucketInfo(context.Context, string) (types.BucketInfo, error)
		}) error {
			return checkPutObjectArgs(ctx, bucket, object, obj)
		},
		CheckConditionalCopyOptions: checkConditionalCopyOptions,
		CheckWritePreconditions:     checkObjectWritePreconditions,
		SaveBucketMetadata: func(ctx context.Context, objLayer types.ObjectLayer, bucket string, opts types.BucketOptions) error {
			meta := newBucketMetadata(bucket)
			if opts.LockEnabled {
				meta.VersioningConfigXML = bucketpkg.EnabledBucketVersioningConfig()
				meta.ObjectLockConfigXML = bucketpkg.EnabledBucketObjectLockConfig()
			}
			if err := meta.Save(ctx, objLayer); err != nil {
				return err
			}
			globalBucketMetadataSys.Set(bucket, meta)
			return nil
		},
		BucketCreatedTime: func(bucket string) (time.Time, bool) {
			meta, err := globalBucketMetadataSys.Get(bucket)
			if err != nil {
				return time.Time{}, false
			}
			return meta.Created, true
		},
		EnforceFIFOQuota: enforceFIFOQuotaBucket,
		BucketMetadataTransactionKey: func(bucket string) string {
			return bucketpkg.MetadataTransactionKey(bucket)
		},
		UpdateHealingTracker: func(h *types.HealingTracker) {
			if globalBackgroundHealState != nil {
				globalBackgroundHealState.UpdateHealStatus(h)
			}
		},
		LookupDiskLoc: func(diskID string) (int, int, int) {
			if api := newObjectLayerFn(); api != nil {
				if ep, ok := api.(*xl.ErasureServerPools); ok {
					if pool, set, disk, err := ep.GetPoolAndSet(diskID); err == nil {
						return pool, set, disk
					}
				}
			}
			return -1, -1, -1
		},
		GetLocalDiskIDs: func(ctx context.Context) [][]string {
			return serverState.notify.GetLocalDiskIDs(ctx)
		},
		GetHealSequence: func(token string) (xl.HealSequenceHooks, bool) {
			state := cmdBackgroundHealState()
			if state == nil {
				return nil, false
			}
			seq, ok := state.GetHealSequenceByToken(token)
			if !ok {
				return nil, false
			}
			return seq, true
		},
		QueueHealTask: func(task xl.HealTask) {
			if globalBackgroundHealRoutine != nil {
				globalBackgroundHealRoutine.QueueHealTask(task)
			}
		},
		HealErrorDetail: func(ctx context.Context, err error) string {
			apiErr := toAdminAPIErr(ctx, err)
			return fmt.Sprintf("%s: %s", apiErr.Code, apiErr.Description)
		},
		Peer: cmdPeerHooks(),
	}
}

func newStorageAPIForXL(endpoint types.Endpoint, healthcheck bool) (types.StorageAPI, error) {
	storage, err := xl.NewXLStorage(endpoint, cmdXLRuntime())
	if err != nil {
		return nil, err
	}
	if !healthcheck {
		return xl.NewXLStorageDiskIDCheck(storage, cmdXLRuntime()), nil
	}
	return xl.NewXLStorageDiskIDCheck(storage, cmdXLRuntime()), nil
}
