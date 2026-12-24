/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package cmd

import (
	"context"
	"crypto/x509"
	"net/http"
	"sync"
	"time"

	"github.com/openstor/openstor/internal/config/heal"
	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/auth"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/event"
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
	return xl.NewRuntime(xl.Config{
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
		ListingRPC:              func(s string) metacache.ListingRPC { return metacacheRPC(globalNotificationSys.restClientFromHash(s)) },
		NewContext:              newContext,
		ActiveCredentials:       func() auth.Credentials { return globalActiveCred },
		NewAuthToken:            newAuthToken,
		ValidateRequest: func(r *http.Request) error {
			return storageServerRequestValidate(r)
		},
		BucketVersioned:        func(bucket string) bool { return globalBucketVersioningSys.Enabled(bucket) },
		BucketVersionSuspended: func(bucket string) bool { return globalBucketVersioningSys.Suspended(bucket) },
		DefaultStorageClass:    globalOpenStorDefaultStorageClass,
		DataUpdateTracker:      intDataUpdateTracker,
		ScannerSleeper:         scannerSleeper,
		ScannerCycle:           scannerCycle,
	}, cmdXLDeps())
}

func cmdXLDeps() xl.Deps {
	return xl.Deps{
		NewStorageAPI:   newStorageAPIForXL,
		NewLockAPI:      newLockAPI,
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
			globalTransitionState.queueTransitionTask(queued)
			return true
		},
		ExecuteExpiry: func(ctx context.Context, objLayer types.ObjectLayer, queued types.ObjectInfo, restored, applyOnVersion bool, expected *types.ObjectInfo) (bool, error) {
			return executeExpiry(ctx, objLayer, queued, restored, applyOnVersion, expected)
		},
		QueueExpiryTask: func(obj types.ObjectInfo, rmVersion bool) {
			globalExpiryState.queueExpiryTask(obj, rmVersion)
		},
		QueueTransitionTask: func(obj types.ObjectInfo) {
			globalTransitionState.queueTransitionTask(obj)
		},
		QueueReplicaTask: func(ctx context.Context, ri types.ReplicateObjectInfo) {
			globalReplicationPool.queueReplicaTask(ctx, ri)
		},
		QueueReplicaDeleteTask: func(ctx context.Context, doi types.DeletedObjectVersionInfo) {
			globalReplicationPool.queueReplicaDeleteTask(ctx, doi)
		},
		UpdateBloomFilter: func(ctx context.Context, current uint64) (*types.BloomFilter, error) {
			return globalNotificationSys.updateBloomFilter(ctx, current)
		},
		FindEarliestCleanBloomFilter: func(ctx context.Context, dir string) uint64 {
			return globalNotificationSys.findEarliestCleanBloomFilter(ctx, dir)
		},
		SendObjectEvent: func(eventName event.Name, bucket string, obj types.ObjectInfo, host string) {
			sendEvent(eventArgs{EventName: eventName, BucketName: bucket, Object: obj, Host: host})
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
				meta.VersioningConfigXML = enabledBucketVersioningConfig
				meta.ObjectLockConfigXML = enabledBucketObjectLockConfig
			}
			if err := meta.Save(ctx, objLayer); err != nil {
				return err
			}
			globalBucketMetadataSys.Set(bucket, meta)
			return nil
		},
		BucketCreatedTime: func(bucket string) (int64, bool) {
			meta, err := globalBucketMetadataSys.Get(bucket)
			if err != nil {
				return 0, false
			}
			return meta.Created.UnixNano(), true
		},
		UpdateHealingTracker: func(h *types.HealingTracker) {
			globalBackgroundHealState.updateHealStatus(h)
		},
		LookupDiskLoc: func(diskID string) (int, int, int) {
			if api := newObjectLayerFn(); api != nil {
				if ep, ok := api.(*erasureServerPools); ok {
					if pool, set, disk, err := ep.getPoolAndSet(diskID); err == nil {
						return pool, set, disk
					}
				}
			}
			return -1, -1, -1
		},
		GetLocalDiskIDs: func(ctx context.Context) [][]string {
			return globalNotificationSys.GetLocalDiskIDs(ctx)
		},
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
