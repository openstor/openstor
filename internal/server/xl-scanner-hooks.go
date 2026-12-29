/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"errors"
	"os"
	"path"
	"strings"
	"time"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	notifypkg "github.com/openstor/openstor/internal/notify"

	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/color"
	"github.com/openstor/openstor/pkg/console"
	"github.com/openstor/openstor/pkg/event"
)

const (
	healDeleteDangling = true
)

// scannerItem represents each file while walking for lifecycle/replication actions.
type scannerItem struct {
	app  *App
	Path string
	Typ  os.FileMode

	bucket     string
	prefix     string
	objectName string
	lifeCycle  *lifecycle.Lifecycle
	heal       bool
	debug      bool
}

func (i *scannerItem) transformMetaDir() {
	split := strings.Split(i.prefix, types.SlashSeparator)
	if len(split) > 1 {
		i.prefix = path.Join(split[:len(split)-1]...)
	} else {
		i.prefix = ""
	}
	i.objectName = split[len(split)-1]
}

func (i *scannerItem) objectPath() string {
	return path.Join(i.prefix, i.objectName)
}

// actionMeta contains information used to apply actions.
type actionMeta struct {
	oi         types.ObjectInfo
	bitRotScan bool // indicates if bitrot check was requested.
}

func applyActionsLogPrefix() string { return color.Green("applyActions:") }

func (i *scannerItem) applyHealing(ctx context.Context, o types.ObjectLayer, meta actionMeta) (size int64) {
	if i.debug {
		if meta.oi.VersionID != "" {
			console.Debugf(applyActionsLogPrefix()+" heal checking: %v/%v v(%s)\n", i.bucket, i.objectPath(), meta.oi.VersionID)
		} else {
			console.Debugf(applyActionsLogPrefix()+" heal checking: %v/%v\n", i.bucket, i.objectPath())
		}
	}
	healOpts := admin.HealOpts{Remove: healDeleteDangling}
	if meta.bitRotScan {
		healOpts.ScanMode = admin.HealDeepScan
	}
	res, err := o.HealObject(ctx, i.bucket, i.objectPath(), meta.oi.VersionID, healOpts)
	if types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err) {
		return 0
	}
	if err != nil && !errors.Is(err, types.NotImplemented{}) {
		i.app.logger.LogIf(ctx, err)
		return 0
	}
	return res.ObjectSize
}

func (i *scannerItem) applyLifecycle(ctx context.Context, o types.ObjectLayer, meta actionMeta) (applied bool, size int64) {
	size, err := crypto.GetActualSize(meta.oi)
	if i.debug {
		i.app.logger.LogIf(ctx, err)
	}
	// Pending transitions, permanent deletes and restored-copy expiry outlive the lifecycle
	// document that initiated them. Continue checking these persisted states
	// when no currently active rule covers this prefix.
	var lc lifecycle.Lifecycle
	if i.lifeCycle != nil {
		lc = *i.lifeCycle
	}
	versionID := meta.oi.VersionID
	scanned := meta.oi
	scanned.Name = i.objectPath()
	deletionPending, err := bucketpkg.TransitionDeletionPending(scanned)
	if err != nil {
		i.app.logger.LogIf(ctx, err)
		return false, size
	}
	action := lifecycleActionForObject(lc, scanned)
	if deletionPending {
		// This permanent deletion was authorized before its remote side effect.
		// Retry its exact source even when no current lifecycle rule applies.
		action = lifecycle.DeleteVersionAction
		if versionID == "" {
			versionID = types.NullVersionID
		}
	}
	if i.debug {
		if versionID != "" {
			console.Debugf(applyActionsLogPrefix()+" lifecycle: %q (version-id=%s), Initial scan: %v\n", i.objectPath(), versionID, action)
		} else {
			console.Debugf(applyActionsLogPrefix()+" lifecycle: %q Initial scan: %v\n", i.objectPath(), action)
		}
	}
	switch action {
	case lifecycle.DeleteAction, lifecycle.DeleteVersionAction:
	case lifecycle.TransitionAction, lifecycle.TransitionVersionAction:
	case lifecycle.DeleteRestoredAction, lifecycle.DeleteRestoredVersionAction:
	default:
		// No action.
		if i.debug {
			console.Debugf(applyActionsLogPrefix()+" object not expirable: %q\n", i.objectPath())
		}
		return false, size
	}

	obj, err := o.GetObjectInfo(ctx, i.bucket, i.objectPath(), types.ObjectOptions{
		VersionID: versionID,
	})
	if err != nil {
		switch err.(type) {
		case types.MethodNotAllowed: // This happens usually for a delete marker
			if !obj.DeleteMarker { // if this is not a delete marker log and return
				// Do nothing - heal in the future.
				i.app.logger.LogIf(ctx, err)
				return false, size
			}
		case types.ObjectNotFound, types.VersionNotFound:
			// object not found or version not found return 0
			return false, 0
		default:
			// All other errors proceed.
			i.app.logger.LogIf(ctx, err)
			return false, size
		}
	}

	deletionPending, err = bucketpkg.TransitionDeletionPending(obj)
	if err != nil {
		i.app.logger.LogIf(ctx, err)
		return false, size
	}
	if deletionPending {
		i.app.expiryState.QueueExpiryTask(obj, true)
		// Enqueueing does not remove the source. Keep accounting for its bytes
		// until a later scan observes the worker's successful local commit.
		return true, size
	}
	action = i.app.evalActionFromLifecycle(ctx, lc, obj, i.debug)
	if action != lifecycle.NoneAction {
		applied = i.app.applyLifecycleAction(ctx, action, o, obj)
	}

	if applied {
		switch action {
		case lifecycle.TransitionAction, lifecycle.TransitionVersionAction:
			return true, size
		}
		// For all other lifecycle actions that remove data
		return true, 0
	}

	return false, size
}

// applyActions will apply lifecycle checks on to a scanned item.
// The resulting size on disk will always be returned.
// The metadata will be compared to consensus on the object layer before any changes are applied.
// If no metadata is supplied, -1 is returned if no action is taken.
func (i *scannerItem) applyActions(ctx context.Context, o types.ObjectLayer, meta actionMeta) int64 {
	applied, size := i.applyLifecycle(ctx, o, meta)
	// For instance, an applied lifecycle means we remove/transitioned an object
	// from the current deployment, which means we don't have to call healing
	// routine even if we are asked to do via heal flag.
	if !applied && i.heal {
		size = i.applyHealing(ctx, o, meta)
	}
	return size
}

func lifecycleActionForObject(lc lifecycle.Lifecycle, obj types.ObjectInfo) lifecycle.Action {
	lcOpts := lifecycle.ObjectOpts{
		Name:             obj.Name,
		UserTags:         obj.UserTags,
		ModTime:          obj.ModTime,
		VersionID:        obj.VersionID,
		DeleteMarker:     obj.DeleteMarker,
		IsLatest:         obj.IsLatest,
		NumVersions:      obj.NumVersions,
		SuccessorModTime: obj.SuccessorModTime,
		RestoreOngoing:   obj.RestoreOngoing,
		RestoreExpires:   obj.RestoreExpires,
		TransitionStatus: obj.TransitionStatus,
	}

	action := lc.ComputeAction(lcOpts)
	if action == lifecycle.NoneAction && !obj.DeleteMarker &&
		(obj.TransitionStatus == lifecycle.TransitionPending || obj.TransitionStatus == lifecycle.TransitionComplete && obj.RestoreOngoing) {
		// The pending locator freezes the transition destination. A later rule
		// edit, tag edit or promotion/demotion must not strand that operation.
		if obj.VersionID != "" && !obj.IsLatest {
			return lifecycle.TransitionVersionAction
		}
		return lifecycle.TransitionAction
	}
	return action
}

func (rt *App) evalActionFromLifecycle(ctx context.Context, lc lifecycle.Lifecycle, obj types.ObjectInfo, debug bool) (action lifecycle.Action) {
	action = lifecycleActionForObject(lc, obj)
	if debug {
		console.Debugf(applyActionsLogPrefix()+" lifecycle: Secondary scan: %v\n", action)
	}

	if action == lifecycle.NoneAction {
		return action
	}

	switch action {
	case lifecycle.DeleteVersionAction:
		// Defensive code, should never happen
		if obj.VersionID == "" {
			return lifecycle.NoneAction
		}
		if rcfg, _ := rt.bucketObjectLockSys.Get(obj.Bucket); rcfg.LockEnabled {
			locked := rt.bucket.EnforceRetentionForDeletion(ctx, obj)
			if locked {
				if debug {
					if obj.VersionID != "" {
						console.Debugf(applyActionsLogPrefix()+" lifecycle: %s v(%s) is locked, not deleting\n", obj.Name, obj.VersionID)
					} else {
						console.Debugf(applyActionsLogPrefix()+" lifecycle: %s is locked, not deleting\n", obj.Name)
					}
				}
				return lifecycle.NoneAction
			}
		}
	}

	return action
}

func (rt *App) applyTransitionAction(ctx context.Context, _ lifecycle.Action, objLayer types.ObjectLayer, obj types.ObjectInfo) bool {
	if obj.TransitionStatus == lifecycle.TransitionComplete && obj.RestoreOngoing && !obj.DeleteMarker {
		// The persisted restore request also survives rule removal and process
		// restart. The worker rechecks the request under the object lock.
		rt.transitionState.QueueTransitionTask(obj)
		return true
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

}

// executeExpiry serializes rule selection with lifecycle edits, then fences the
// exact source under its write lock through remote cleanup and local commit.
// Restored-copy expiry follows its persisted deadline even after rule removal.
func (rt *App) executeExpiry(ctx context.Context, objLayer types.ObjectLayer, queued types.ObjectInfo, restoredObject, applyOnVersion bool, expected *types.ObjectInfo) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	targetLock := bucketpkg.LifecycleTargetLock(objLayer, queued.Bucket)
	ctx, err := targetLock.GetRLock(ctx, rt.operationTimeout)
	if err != nil {
		return false, err
	}
	defer targetLock.RUnlock()
	objectLock := objLayer.NewNSLock(queued.Bucket, types.EncodeDirObject(queued.Name))
	ctx, err = objectLock.GetLock(ctx, rt.operationTimeout)
	if err != nil {
		return false, err
	}
	defer objectLock.Unlock()
	versionID := queued.VersionID
	if versionID == "" && queued.UserDefined[types.TransitionDeleteIntentKey] != "" {
		versionID = types.NullVersionID
	}
	fresh, err := objLayer.GetObjectInfo(ctx, queued.Bucket, queued.Name, types.ObjectOptions{VersionID: versionID, NoLock: true})
	if err != nil {
		if _, marker := err.(types.MethodNotAllowed); !marker || !fresh.DeleteMarker {
			return false, err
		}
	}
	if expected != nil && (fresh.DeleteMarker != expected.DeleteMarker ||
		!fresh.ModTime.Equal(expected.ModTime) || fresh.ETag != expected.ETag || fresh.Size != expected.Size ||
		types.NormalizeTransitionVersion(fresh.VersionID) != types.NormalizeTransitionVersion(expected.VersionID)) ||
		!queued.ModTime.IsZero() && !fresh.ModTime.Equal(queued.ModTime) {
		return false, types.PreConditionFailed{}
	}
	deletionPending, err := bucketpkg.TransitionDeletionPending(fresh)
	if err != nil {
		return false, err
	}
	opts := types.ObjectOptions{NoLock: true}
	if deletionPending {
		// The remote delete may already have committed. Finish the original
		// permanent deletion rather than applying a newly edited rule, creating
		// a marker or treating the source as a recoverable restored cache.
		opts.VersionID, opts.TransitionExpected = fresh.VersionID, &fresh
		if opts.VersionID == "" {
			opts.VersionID = types.NullVersionID
		}
		restoredObject = false
	} else if restoredObject {
		if fresh.DeleteMarker || fresh.TransitionStatus != lifecycle.TransitionComplete || fresh.RestoreOngoing ||
			fresh.RestoreExpires.IsZero() || time.Now().Before(fresh.RestoreExpires) {
			return false, types.PreConditionFailed{}
		}
		opts.VersionID, opts.TransitionStatus = fresh.VersionID, lifecycle.TransitionComplete
		opts.TransitionedObject, opts.TransitionExpected = fresh.TransitionedObject, &fresh
	} else {
		meta, lerr := rt.bucket.LoadBucketMetadata(ctx, objLayer, queued.Bucket)
		if lerr != nil {
			return false, lerr
		}
		if meta.GetLifecycleConfig() == nil {
			return false, types.BucketLifecycleNotFound{Bucket: queued.Bucket}
		}
		want := lifecycle.DeleteAction
		if applyOnVersion {
			want = lifecycle.DeleteVersionAction
		}
		if meta.GetLifecycleConfig().Select(bucketpkg.LifecycleObjectOpts(fresh)).Action != want {
			return false, types.PreConditionFailed{}
		}
		if applyOnVersion {
			if fresh.VersionID == "" {
				return false, types.PreConditionFailed{}
			}
			opts.VersionID = fresh.VersionID
		} else {
			opts.Versioned, opts.VersionSuspended = meta.GetVersioningConfig().Enabled(), meta.GetVersioningConfig().Suspended()
		}
		// A current version in an enabled bucket gains a marker. Suspended
		// buckets retain named versions but replace their null version.
		permanent := applyOnVersion || !opts.Versioned && (!opts.VersionSuspended || types.NormalizeTransitionVersion(fresh.VersionID) == "")
		if permanent && !fresh.DeleteMarker && rt.bucket.EnforceRetentionForDeletion(ctx, fresh) {
			return false, types.PreConditionFailed{}
		}
	}
	deleted, err := objLayer.DeleteObject(ctx, queued.Bucket, queued.Name, opts)
	if err != nil {
		return false, err
	}
	if !restoredObject {
		eventName := event.ObjectRemovedDelete
		if deleted.DeleteMarker {
			eventName = event.ObjectRemovedDeleteMarkerCreated
		}
		rt.sendEvent(notifypkg.EventArgs{EventName: eventName, BucketName: queued.Bucket, Object: deleted, Host: "Internal: [ILM-EXPIRY]"})
	}
	return true, nil
}

// Apply a queued expiration only while its fresh source and rule still agree.
func (rt *App) applyExpiryRule(ctx context.Context, objLayer types.ObjectLayer, obj types.ObjectInfo, restoredObject, applyOnVersion bool) bool {
	applied, err := rt.executeExpiry(ctx, objLayer, obj, restoredObject, applyOnVersion, &obj)
	if err != nil && !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) && !types.IsErrPreconditionFailed(err) {
		if _, missing := err.(types.BucketLifecycleNotFound); !missing {
			rt.logger.LogIf(ctx, err)
		}
	}
	return applied
}

// Perform actions (removal or transitioning of objects), return true the action is successfully performed
func (rt *App) applyLifecycleAction(ctx context.Context, action lifecycle.Action, objLayer types.ObjectLayer, obj types.ObjectInfo) (success bool) {
	switch action {
	case lifecycle.DeleteVersionAction, lifecycle.DeleteAction:
		success = rt.applyExpiryRule(ctx, objLayer, obj, false, action == lifecycle.DeleteVersionAction)
	case lifecycle.DeleteRestoredAction, lifecycle.DeleteRestoredVersionAction:
		success = rt.applyExpiryRule(ctx, objLayer, obj, true, action == lifecycle.DeleteRestoredVersionAction)
	case lifecycle.TransitionAction, lifecycle.TransitionVersionAction:
		success = rt.applyTransitionAction(ctx, action, objLayer, obj)
	}
	return
}

// healReplication will heal a scanned item that has failed replication.
func (i *scannerItem) healReplication(ctx context.Context, o types.ObjectLayer, oi types.ObjectInfo, sizeS *types.SizeSummary) {
	if oi.DeleteMarker || !oi.VersionPurgeStatus.Empty() {
		// heal delete marker replication failure or versioned delete replication failure
		if oi.ReplicationStatus == replication.Pending ||
			oi.ReplicationStatus == replication.Failed ||
			oi.VersionPurgeStatus == types.Failed || oi.VersionPurgeStatus == types.Pending {
			i.healReplicationDeletes(ctx, o, oi)
			return
		}
	}
	switch oi.ReplicationStatus {
	case replication.Pending:
		sizeS.PendingCount++
		sizeS.PendingSize += oi.Size
		i.app.replicationPool.QueueReplicaTask(ctx, types.ReplicateObjectInfo{ObjectInfo: oi, OpType: replication.HealReplicationType})
	case replication.Failed:
		sizeS.FailedSize += oi.Size
		sizeS.FailedCount++
		i.app.replicationPool.QueueReplicaTask(ctx, types.ReplicateObjectInfo{ObjectInfo: oi, OpType: replication.HealReplicationType})
	case replication.Completed, "COMPLETE":
		sizeS.ReplicatedSize += oi.Size
	case replication.Replica:
		sizeS.ReplicaSize += oi.Size
	}
}

// healReplicationDeletes will heal a scanned deleted item that failed to replicate deletes.
func (i *scannerItem) healReplicationDeletes(ctx context.Context, _ types.ObjectLayer, oi types.ObjectInfo) {
	// handle soft delete and permanent delete failures here.
	if oi.DeleteMarker || !oi.VersionPurgeStatus.Empty() {
		versionID := ""
		dmVersionID := ""
		if oi.VersionPurgeStatus.Empty() {
			dmVersionID = oi.VersionID
		} else {
			versionID = oi.VersionID
		}
		i.app.replicationPool.QueueReplicaDeleteTask(ctx, types.DeletedObjectVersionInfo{
			DeletedObject: types.DeletedObject{
				ObjectName:                    oi.Name,
				DeleteMarkerVersionID:         dmVersionID,
				VersionID:                     versionID,
				DeleteMarkerReplicationStatus: string(oi.ReplicationStatus),
				DeleteMarkerMTime:             types.DeleteMarkerMTime{Time: oi.ModTime},
				DeleteMarker:                  oi.DeleteMarker,
				VersionPurgeStatus:            oi.VersionPurgeStatus,
			},
			Bucket: oi.Bucket,
		})
	}
}
