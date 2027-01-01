/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"time"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	notifypkg "github.com/openstor/openstor/internal/notify"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/config/heal"
	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/s3api"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/dsync"
	"github.com/openstor/openstor/pkg/event"
)

// protocolHandler returns the initialized protocol handler, or a minimal
// validation-only handler while the object layer is still being constructed.
func (rt *App) protocolHandler() *s3api.Handler {
	rt.protocolMu.Lock()
	defer rt.protocolMu.Unlock()
	if rt.s3 != nil {
		return rt.s3
	}
	return s3api.NewHandler(s3api.Deps{Logger: rt.logger, Context: rt.ctx})
}

func (rt *App) initLocalCaches() {
	rt.metacacheMgr = xl.NewLocalMetacacheManager(metacache.Config{
		Logger:         rt.logger,
		DebugEnabled:   func() bool { return rt.debugLog },
		ExtendListLife: func() time.Duration { return rt.apiConfig.GetExtendListLife() },
		CurrentCycle: func() uint64 {
			if rt.dataUpdateTracker == nil {
				return 0
			}
			return rt.dataUpdateTracker.CurrentIndex()
		},
		IsReservedOrInvalidBucket: types.IsReservedOrInvalidBucket,
		IsErasure:                 func() bool { return rt.isErasure },
		ContextFunc:               func() context.Context { return rt.ctx },
	}, xl.NewRuntime(xl.Config{
		Logger:      rt.logger,
		ObjectLayer: rt.newObjectLayerFn,
		ContextFunc: func() context.Context { return rt.ctx },
		IsErasure:   func() bool { return rt.isErasure },
	}, xl.Deps{}))
	rt.dataUpdateTracker = xl.NewDataUpdateTracker(xl.NewRuntime(xl.Config{
		Logger:      rt.logger,
		ContextFunc: func() context.Context { return rt.ctx },
	}, xl.Deps{}), rt.debugLog)
}

// startSharedDataUpdateTracker starts the shared, package-level data update
// tracker exactly once for the lifetime of the process.
func (rt *App) startSharedDataUpdateTracker(ctx context.Context, drives ...string) {
	rt.dataUpdateTrackerOnce.Do(func() {
		go rt.dataUpdateTracker.Start(ctx, drives...)
	})
}

// ObjectPathUpdated marks a path as updated in the shared tracker.
func (rt *App) ObjectPathUpdated(s string) {
	if rt.dataUpdateTracker != nil {
		rt.dataUpdateTracker.MarkDirty(s)
	}
}

func (rt *App) cmdHealConfig() heal.Config {
	return rt.currentRuntimeConfig().Heal()
}

func (rt *App) cmdXLRuntime() *xl.Runtime {
	return xl.NewRuntime(rt.cmdXLConfig(), rt.cmdXLDeps())
}

func (rt *App) cmdXLConfig() xl.Config {
	rc := rt.currentRuntimeConfig()
	return xl.Config{
		Logger:                 rt.logger,
		OperationTimeout:       rt.operationTimeout,
		DeleteOperationTimeout: rt.deleteOperationTimeout,
		StorageClass:           rc,
		ContextFunc:            func() context.Context { return rt.ctx },
		DebugFunc:              func() bool { return rt.debugLog },
		LocalNodeName:          func() string { return rt.localNodeName },
		TraceEnabled:           func() bool { return rt.trace.NumSubscribers() > 0 },
		PublishTrace:           func(v interface{}) { rt.trace.Publish(v) },
		HTTPListenSubscribers:  func() int { return int(rt.httpListen.NumSubscribers()) },
		TraceSubscribers:       func() int { return int(rt.trace.NumSubscribers()) },
		HTTPRequestCount: func() (int, bool) {
			if srv := rt.newHTTPServerFn(); srv != nil {
				return srv.GetRequestCount(), true
			}
			return 0, false
		},
		CustomErasureDriveCount: rt.customErasureDriveCount,
		IsTLS:                   func() bool { return rt.isTLS },
		RootCAs:                 func() *x509.CertPool { return rt.rootCAs },
		DeploymentID:            func() string { return rt.deploymentID },
		SetDeploymentID:         func(id string) { rt.deploymentID = id },
		OSStopCh:                rt.osSignalCh,
		IsErasure:               func() bool { return rt.isErasure },
		IsDistErasure:           func() bool { return rt.isDistErasure },
		HealConfig:              rt.cmdHealConfig,
		ObjectLayer:             rt.newObjectLayerFn,
		Metacache:               rt.metacacheMgr,
		ListingRPC: func(s string) metacache.ListingRPC {
			if client := rt.notify.restClientFromHash(s); client != nil {
				return client
			}
			return nil
		},
		NewContext:         rt.newContext,
		ActiveCredentials:  func() auth.Credentials { return rt.activeCred },
		NewAuthToken:       rt.newAuthToken,
		ValidateRequest:    rt.storageServerRequestValidate,
		InternodeTransport: func() http.RoundTripper { return rt.internodeTransport }(),
		RESTMetrics:        rt.restMetrics,
		LocalPort:          func() string { return rt.openStorPort },
		LocalProxyIndex:    func() int { return GetProxyEndpointLocalIndex(rt.proxyEndpoints) },
		BucketVersioned: func(bucket string) bool {
			if rt.bucketVersioningSys == nil {
				return false
			}
			return rt.bucketVersioningSys.Enabled(bucket)
		},
		BucketVersionSuspended: func(bucket string) bool {
			if rt.bucketVersioningSys == nil {
				return false
			}
			return rt.bucketVersioningSys.Suspended(bucket)
		},
		DefaultStorageClass: globalOpenStorDefaultStorageClass,
		ListQuorum: func() int {
			return rt.apiConfig.GetListQuorum()
		},
		DataUpdateTracker: rt.dataUpdateTracker,
		ScannerSleeper:    rc.scannerSleeper,
		ScannerCycle:      rc.scannerCycle,
	}
}

func (rt *App) cmdXLDeps() xl.Deps {
	return xl.Deps{
		NewStorageAPI:   rt.newStorageAPIForXL,
		NewLockAPI:      func(ep types.Endpoint) dsync.NetLocker { return xl.NewLockAPI(rt.cmdXLRuntime(), ep) },
		LocalLockServer: rt.lockServer,

		LifecycleGet: func(bucket string) (*lifecycle.Lifecycle, error) {
			if rt.lifecycleSys == nil {
				return nil, nil
			}
			return rt.lifecycleSys.Get(bucket)
		},
		BucketObjectLockEnabled: func(bucket string) bool {
			if rt.bucketObjectLockSys == nil {
				return false
			}
			rcfg, _ := rt.bucketObjectLockSys.Get(bucket)
			return rcfg.LockEnabled
		},
		EnforceRetentionForDeletion: func(ctx context.Context, obj types.ObjectInfo) bool {
			if rt.bucket == nil {
				return false
			}
			return rt.bucket.EnforceRetentionForDeletion(ctx, obj)
		},
		TransitionDeletionPending: bucketpkg.TransitionDeletionPending,
		ApplyActions: func(ctx context.Context, objLayer types.ObjectLayer, item *xl.ScannerItem, oi types.ObjectInfo, bitRotScan bool) int64 {
			ci := &scannerItem{
				app:        rt,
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
				app:        rt,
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
			if rt.bucket == nil || rt.transitionState == nil {
				return false
			}
			queued, err := rt.bucket.PrepareTransition(ctx, objLayer, obj)
			if err != nil {
				if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
					rt.logger.LogIf(ctx, err)
				}
				return false
			}
			if queued.TransitionStatus != lifecycle.TransitionPending {
				return false
			}
			rt.transitionState.QueueTransitionTask(queued)
			return true
		},
		ExecuteExpiry: func(ctx context.Context, objLayer types.ObjectLayer, queued types.ObjectInfo, restored, applyOnVersion bool, expected *types.ObjectInfo) (bool, error) {
			return rt.executeExpiry(ctx, objLayer, queued, restored, applyOnVersion, expected)
		},
		QueueExpiryTask: func(obj types.ObjectInfo, rmVersion bool) {
			if rt.expiryState != nil {
				rt.expiryState.QueueExpiryTask(obj, rmVersion)
			}
		},
		QueueTransitionTask: func(obj types.ObjectInfo) {
			if rt.transitionState != nil {
				rt.transitionState.QueueTransitionTask(obj)
			}
		},
		QueueReplicaTask: func(ctx context.Context, ri types.ReplicateObjectInfo) {
			if rt.replicationPool != nil {
				rt.replicationPool.QueueReplicaTask(ctx, ri)
			}
		},
		QueueReplicaDeleteTask: func(ctx context.Context, doi types.DeletedObjectVersionInfo) {
			if rt.replicationPool != nil {
				rt.replicationPool.QueueReplicaDeleteTask(ctx, doi)
			}
		},
		UpdateBloomFilter: func(ctx context.Context, current uint64) (*types.BloomFilter, error) {
			return rt.notify.updateBloomFilter(ctx, current)
		},
		FindEarliestCleanBloomFilter: func(ctx context.Context, dir string) uint64 {
			return rt.notify.findEarliestCleanBloomFilter(ctx, dir)
		},
		ObjectPathUpdated: func(path string) {
			rt.ObjectPathUpdated(path)
		},
		NewGetObjectReader: func(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
			return rt.protocolHandler().NewGetObjectReader(rs, oi, opts, cleanUpFns...)
		},
		NewGetObjectReaderFromReader: func(r io.Reader, oi types.ObjectInfo, opts types.ObjectOptions, cleanupFns ...func()) (*types.GetObjectReader, error) {
			return rt.protocolHandler().NewGetObjectReaderFromReader(r, oi, opts, cleanupFns...)
		},
		TransitionedObjectReader: func(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, oi types.ObjectInfo, opts types.ObjectOptions) (*types.GetObjectReader, error) {
			if rt.bucket == nil {
				return nil, types.ErrServerNotInitialized
			}
			return rt.bucket.GetTransitionedObjectReader(ctx, bucket, object, rs, h, oi, opts)
		},
		TransitionStorageClass: func(ctx context.Context, bucket string) string {
			if rt.bucket == nil {
				return ""
			}
			return rt.bucket.TransitionSC(ctx, bucket)
		},
		RequireNewObject: func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			return rt.protocolHandler().RequireNewErasureObject(ctx, bucket, object, opts, get)
		},
		QueueObjectHeal: func(bucket, object, versionID string, scan admin.HealScanMode) {
			if state := rt.cmdBackgroundHealState(); state != nil {
				state.QueueHealObject(bucket, object, versionID, scan)
			}
		},
		CleanupTransitionBeforeDelete: func(ctx context.Context, oi types.ObjectInfo, opts types.ObjectOptions) error {
			if rt.bucket == nil {
				return types.ErrServerNotInitialized
			}
			return rt.bucket.CleanupTransitionBeforeDelete(ctx, oi, opts)
		},
		CheckDeletePreconditions: func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			return rt.protocolHandler().CheckObjectDeletePreconditions(ctx, bucket, object, opts, get)
		},
		CheckListMultipartArgs: func(ctx context.Context, bucket, prefix, keyMarker, uploadIDMarker, delimiter string, obj types.ObjectLayer) error {
			return rt.protocolHandler().CheckListMultipartArgs(ctx, bucket, prefix, keyMarker, uploadIDMarker, delimiter, obj)
		},
		CheckNewMultipartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return rt.protocolHandler().CheckNewMultipartArgs(ctx, bucket, object, obj)
		},
		CheckPutObjectPartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return rt.protocolHandler().CheckPutObjectPartArgs(ctx, bucket, object, obj)
		},
		CheckListPartsArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return rt.protocolHandler().CheckListPartsArgs(ctx, bucket, object, obj)
		},
		CheckAbortMultipartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return rt.protocolHandler().CheckAbortMultipartArgs(ctx, bucket, object, obj)
		},
		CheckCompleteMultipartArgs: func(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
			return rt.protocolHandler().CheckCompleteMultipartArgs(ctx, bucket, object, obj)
		},
		GetAggregatedHealState: func(ctx context.Context, o types.ObjectLayer) (admin.BgHealState, error) {
			return rt.getAggregatedBackgroundHealState(ctx, o)
		},
		DeleteBucketMetadata: func(ctx context.Context, obj xl.ObjectDeleter, bucket string) error {
			if rt.bucket == nil {
				return types.ErrServerNotInitialized
			}
			return rt.bucket.DeleteBucketMetadata(ctx, obj, bucket)
		},
		SendObjectEvent: func(eventName event.Name, bucket string, obj types.ObjectInfo, host string) {
			rt.sendEvent(notifypkg.EventArgs{EventName: eventName, BucketName: bucket, Object: obj, Host: host})
		},
		CheckListArgs: func(ctx context.Context, bucket, prefix, marker string, obj interface {
			GetBucketInfo(context.Context, string) (types.BucketInfo, error)
		}) error {
			return rt.protocolHandler().CheckListObjsArgs(ctx, bucket, prefix, marker, obj)
		},
		CheckGetObjArgs: func(ctx context.Context, bucket, object string) error {
			return rt.protocolHandler().CheckGetObjArgs(ctx, bucket, object)
		},
		CheckDelObjArgs: func(ctx context.Context, bucket, object string) error {
			return rt.protocolHandler().CheckDelObjArgs(ctx, bucket, object)
		},
		CheckPutObjectArgs: func(ctx context.Context, bucket, object string, obj interface {
			GetBucketInfo(context.Context, string) (types.BucketInfo, error)
		}) error {
			return rt.protocolHandler().CheckPutObjectArgs(ctx, bucket, object, obj)
		},
		CheckConditionalCopyOptions: func(opts types.ObjectOptions) error {
			return rt.protocolHandler().CheckConditionalCopyOptions(opts)
		},
		CheckWritePreconditions: func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			return rt.protocolHandler().CheckObjectWritePreconditions(ctx, bucket, object, opts, get)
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
			if rt.bucketMetadataSys != nil {
				rt.bucketMetadataSys.Set(bucket, meta)
			}
			return nil
		},
		BucketCreatedTime: func(bucket string) (time.Time, bool) {
			if rt.bucketMetadataSys == nil {
				return time.Time{}, false
			}
			meta, err := rt.bucketMetadataSys.Get(bucket)
			if err != nil {
				return time.Time{}, false
			}
			return meta.Created, true
		},
		EnforceFIFOQuota: func(ctx context.Context, api types.ObjectLayer, bucket string, usage admin.BucketUsageInfo) {
			if rt.bucket == nil {
				return
			}
			rt.bucket.EnforceFIFOQuotaBucket(ctx, api, bucket, usage)
		},
		BucketMetadataTransactionKey: func(bucket string) string {
			return bucketpkg.MetadataTransactionKey(bucket)
		},
		PushHealLocalDisks: func(disks ...types.Endpoint) {
			if state := rt.cmdBackgroundHealState(); state != nil {
				state.PushHealLocalDisks(disks...)
			}
		},
		GetLocalHealingDisks: func() map[string]admin.HealingDisk {
			if state := rt.cmdBackgroundHealState(); state != nil {
				return state.GetLocalHealingDisks()
			}
			return map[string]admin.HealingDisk{}
		},
		GetLocalDisksToHeal: func() types.Endpoints {
			return rt.getLocalDisksToHeal()
		},
		UpdateHealingTracker: func(h *types.HealingTracker) {
			if state := rt.cmdBackgroundHealState(); state != nil {
				state.UpdateHealStatus(h)
			}
		},
		LookupDiskLoc: func(diskID string) (int, int, int) {
			if api := rt.newObjectLayerFn(); api != nil {
				if ep, ok := api.(*xl.ErasureServerPools); ok {
					if pool, set, disk, err := ep.GetPoolAndSet(diskID); err == nil {
						return pool, set, disk
					}
				}
			}
			return -1, -1, -1
		},
		GetLocalDiskIDs: func(ctx context.Context) [][]string {
			return rt.notify.GetLocalDiskIDs(ctx)
		},
		GetHealSequence: func(token string) (xl.HealSequenceHooks, bool) {
			state := rt.cmdBackgroundHealState()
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
			if rt.backgroundHealRoutine != nil {
				rt.backgroundHealRoutine.QueueHealTask(task)
			}
		},
		HealErrorDetail: func(ctx context.Context, err error) string {
			apiErr := rt.toAdminAPIErr(ctx, err)
			return fmt.Sprintf("%s: %s", apiErr.Code, apiErr.Description)
		},
		Peer: rt.cmdPeerHooks(),
	}
}

func (rt *App) newStorageAPIForXL(endpoint types.Endpoint, healthcheck bool) (types.StorageAPI, error) {
	if endpoint.IsLocal {
		storage, err := xl.NewXLStorage(endpoint, rt.cmdXLRuntime())
		if err != nil {
			return nil, err
		}
		return xl.NewXLStorageDiskIDCheck(storage, rt.cmdXLRuntime()), nil
	}
	return xl.NewStorageRESTClient(rt.cmdXLRuntime(), endpoint, healthcheck), nil
}
