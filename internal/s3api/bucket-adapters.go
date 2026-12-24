/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package s3api

import (
	"context"
	openstorgo "github.com/openstor/openstor-sdk/v8"
	openstorgopolicy "github.com/openstor/openstor-sdk/v8/pkg/policy"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"io"
	"net/http"
	"time"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	bucketsse "github.com/openstor/openstor/pkg/bucket/encryption"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/madmin"
)

const (
	bucketMetadataFile    = ".metadata.bin"
	bucketMetadataFormat  = 1
	bucketMetadataVersion = 1
)

func (s3 *Handler) lifecycleRegistryKey(bucket string) string {
	return bucketpkg.LifecycleRegistryKey(bucket)
}

func (s3 *Handler) newBucketMetadata(name string) bucketpkg.BucketMetadata {
	return bucketpkg.NewBucketMetadata(name)
}
func (s3 *Handler) loadBucketMetadata(ctx context.Context, obj types.ObjectLayer, bucket string) (bucketpkg.BucketMetadata, error) {
	return s3.Bucket.LoadBucketMetadata(ctx, obj, bucket)
}
func (s3 *Handler) deleteBucketMetadata(ctx context.Context, obj types.ObjectDeleter, bucket string) error {
	return s3.Bucket.DeleteBucketMetadata(ctx, obj, bucket)
}
func (s3 *Handler) parseBucketQuota(bucket string, data []byte) (*madmin.BucketQuota, error) {
	return bucketpkg.ParseBucketQuota(bucket, data)
}
func (s3 *Handler) enforceBucketQuota(ctx context.Context, bucket string, size int64) error {
	return s3.Bucket.EnforceBucketQuota(ctx, bucket, size)
}
func (s3 *Handler) enforceFIFOQuotaBucket(ctx context.Context, api types.ObjectLayer, bucket string, bui madmin.BucketUsageInfo) {
	s3.Bucket.EnforceFIFOQuotaBucket(ctx, api, bucket, bui)
}
func (s3 *Handler) enforceRetentionForDeletion(ctx context.Context, oi types.ObjectInfo) bool {
	return s3.Bucket.EnforceRetentionForDeletion(ctx, oi)
}
func (s3 *Handler) validateBucketSSEConfig(r interface{ Read([]byte) (int, error) }) (*bucketsse.BucketSSEConfig, error) {
	return bucketpkg.ValidateBucketSSEConfig(r)
}
func (s3 *Handler) lifecycleTransitionSupported(_ types.ObjectLayer) bool {
	return s3.Capabilities.LifecycleTransition()
}
func (s3 *Handler) validateLifecycleTransition(ctx context.Context, bucket string, lfc *lifecycle.Lifecycle) error {
	return s3.Bucket.ValidateLifecycleTransition(ctx, bucket, lfc)
}
func (s3 *Handler) transitionSC(ctx context.Context, bucket string) string {
	return s3.Bucket.TransitionSC(ctx, bucket)
}
func (s3 *Handler) transitionDeletionPending(oi types.ObjectInfo) (bool, error) {
	return bucketpkg.TransitionDeletionPending(oi)
}
func (s3 *Handler) cleanupTransitionBeforeDelete(ctx context.Context, oi types.ObjectInfo, opts types.ObjectOptions) error {
	return s3.Bucket.CleanupTransitionBeforeDelete(ctx, oi, opts)
}
func (s3 *Handler) prepareTransition(ctx context.Context, api types.ObjectLayer, queued types.ObjectInfo) (types.ObjectInfo, error) {
	return s3.Bucket.PrepareTransition(ctx, api, queued)
}
func (s3 *Handler) transitionObject(ctx context.Context, api types.ObjectLayer, queued types.ObjectInfo) error {
	return s3.Bucket.TransitionObject(ctx, api, queued)
}
func (s3 *Handler) getTransitionedObjectReader(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, oi types.ObjectInfo, opts types.ObjectOptions) (*types.GetObjectReader, error) {
	return s3.Bucket.GetTransitionedObjectReader(ctx, bucket, object, rs, h, oi, opts)
}
func (s3 *Handler) parseRestoreRequest(r io.Reader) (*bucketpkg.RestoreObjectRequest, error) {
	return bucketpkg.ParseRestoreRequest(r)
}
func (s3 *Handler) putRestoreOpts(bucket, object string, rreq *bucketpkg.RestoreObjectRequest, oi types.ObjectInfo) types.ObjectOptions {
	return s3.Bucket.PutRestoreOpts(bucket, object, rreq, oi)
}
func (s3 *Handler) restoreTransitionedObject(ctx context.Context, bucket, object string, api types.ObjectLayer, oi types.ObjectInfo, rreq *bucketpkg.RestoreObjectRequest, expiry time.Time) error {
	return s3.Bucket.RestoreTransitionedObject(ctx, bucket, object, api, oi, rreq, expiry)
}
func (s3 *Handler) restoreTransitionedObjectLocked(ctx context.Context, bucket, object string, api types.ObjectLayer, oi types.ObjectInfo, rreq *bucketpkg.RestoreObjectRequest, expiry time.Time) error {
	return s3.Bucket.RestoreTransitionedObjectLocked(ctx, bucket, object, api, oi, rreq, expiry)
}
func (s3 *Handler) beginTransitionRestore(ctx context.Context, api types.ObjectLayer, bucket, object string, expected types.ObjectInfo, days int) (types.ObjectInfo, bool, error) {
	return s3.Bucket.BeginTransitionRestore(ctx, api, bucket, object, expected, days)
}
func (s3 *Handler) withTransitionRestoreEvent(ctx context.Context, args notifypkg.EventArgs) context.Context {
	args.ReqParams = types.CloneMSS(args.ReqParams)
	args.RespElements = types.CloneMSS(args.RespElements)
	return bucketpkg.WithRestoreEvent(ctx, args)
}
func (s3 *Handler) mustReplicater(ctx context.Context, bucket, object string, meta map[string]string, replStatus string) (bool, bool) {
	return s3.Bucket.MustReplicater(ctx, bucket, object, meta, replStatus)
}
func (s3 *Handler) hasReplicationRules(ctx context.Context, bucket string, objects []types.ObjectToDelete) bool {
	return s3.Bucket.HasReplicationRules(ctx, bucket, objects)
}
func (s3 *Handler) checkReplicateDelete(ctx context.Context, bucket string, dobj types.ObjectToDelete, oi types.ObjectInfo, gerr error) (bool, bool) {
	return s3.Bucket.CheckReplicateDelete(ctx, bucket, dobj, oi, gerr)
}
func (s3 *Handler) replicateDelete(ctx context.Context, dobj types.DeletedObjectVersionInfo, api types.ObjectLayer) {
	s3.Bucket.ReplicateDelete(ctx, dobj, api)
}
func (s3 *Handler) replicateObject(ctx context.Context, ri types.ReplicateObjectInfo, api types.ObjectLayer) {
	s3.Bucket.ReplicateObject(ctx, ri, api)
}
func (s3 *Handler) scheduleReplication(ctx context.Context, oi types.ObjectInfo, api types.ObjectLayer, sync bool, opType replication.Type) {
	s3.Bucket.ScheduleReplication(ctx, oi, api, sync, opType)
}
func (s3 *Handler) scheduleReplicationDelete(ctx context.Context, dv types.DeletedObjectVersionInfo, api types.ObjectLayer, sync bool) {
	s3.Bucket.ScheduleReplicationDelete(ctx, dv, api, sync)
}
func (s3 *Handler) proxyGetToReplicationTarget(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, opts types.ObjectOptions) (*types.GetObjectReader, bool) {
	return s3.Bucket.ProxyGetToReplicationTarget(ctx, bucket, object, rs, h, opts)
}
func (s3 *Handler) proxyHeadToReplicationTarget(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, bool, error) {
	return s3.Bucket.ProxyHeadToReplicationTarget(ctx, bucket, object, opts)
}
func (s3 *Handler) isProxyable(ctx context.Context, bucket string) bool {
	return s3.Bucket.IsProxyable(ctx, bucket)
}
func (s3 *Handler) validateReplicationDestination(ctx context.Context, bucket string, cfg *replication.Config) (bool, error) {
	return s3.Bucket.ValidateReplicationDestination(ctx, bucket, cfg)
}
func (s3 *Handler) getReplicationConfig(ctx context.Context, bucket string) (*replication.Config, error) {
	return s3.Bucket.GetReplicationConfig(ctx, bucket)
}
func (s3 *Handler) initBackgroundReplication(ctx context.Context, api types.ObjectLayer) {
	s3.Bucket.InitBackgroundReplication(ctx, api)
	s3.Bucket.Replication = s3.Bucket.Replication
	s3.Bucket.ReplicationStats = s3.Bucket.ReplicationStats
}
func (s3 *Handler) initBackgroundTransition(ctx context.Context, api types.ObjectLayer) {
	if s3.Bucket.Transition == nil {
		return
	}
	s3.Bucket.InitBackgroundTransition(ctx, api)
}
func (s3 *Handler) initBackgroundExpiry(ctx context.Context, api types.ObjectLayer) {
	s3.Bucket.InitBackgroundExpiry(ctx, api)
}
func (s3 *Handler) initBackgroundExpiryLegacy() {}

func (s3 *Handler) bucketConfigRevision(file string, data []byte) string {
	return bucketpkg.ConfigRevision(file, data)
}
func (s3 *Handler) freshBucketTargets(ctx context.Context, obj types.ObjectLayer, bucketName string) (bucketpkg.BucketMetadata, *madmin.BucketTargets, error) {
	return s3.Bucket.FreshBucketTargets(ctx, obj, bucketName)
}
func (s3 *Handler) pinLifecycleTarget(ctx context.Context, obj types.ObjectLayer, bucketName string, oi types.ObjectInfo, ref *types.TransitionedObject) error {
	return s3.Bucket.PinLifecycleTarget(ctx, obj, bucketName, oi, ref)
}
func (s3 *Handler) readLifecycleTargetRegistry(ctx context.Context, obj types.ObjectLayer, bucketName string, targets *madmin.BucketTargets) (bucketpkg.LifecycleTargetRegistry, bool, error) {
	return bucketpkg.ReadLifecycleTargetRegistry(ctx, obj, bucketName, targets)
}
func (s3 *Handler) saveLifecycleTargetRegistry(ctx context.Context, obj types.ObjectLayer, bucketName string, registry bucketpkg.LifecycleTargetRegistry) error {
	return bucketpkg.SaveLifecycleTargetRegistry(ctx, obj, bucketName, registry)
}
func (s3 *Handler) reclaimLifecycleTargetPins(ctx context.Context, obj types.ObjectLayer, bucketName string, registry *bucketpkg.LifecycleTargetRegistry, lockedKey, keepIdentity string) error {
	return bucketpkg.ReclaimLifecycleTargetPins(ctx, obj, bucketName, registry, lockedKey, keepIdentity)
}
func (s3 *Handler) lifecycleTargetReferenced(ctx context.Context, obj types.ObjectLayer, bucketName, arn string, registry *bucketpkg.LifecycleTargetRegistry) (bool, error) {
	return bucketpkg.LifecycleTargetReferenced(ctx, obj, bucketName, arn, registry)
}
func (s3 *Handler) lifecycleTargetMutationContext(ctx context.Context, obj types.ObjectLayer, bucketName string) (context.Context, func(), error) {
	return bucketpkg.LifecycleTargetMutationContext(ctx, obj, bucketName)
}
func (s3 *Handler) generateARN(t *madmin.BucketTarget) string { return bucketpkg.GenerateARN(t) }
func (s3 *Handler) cloneBucketTarget(t madmin.BucketTarget) madmin.BucketTarget {
	return bucketpkg.CloneBucketTarget(t)
}
func (s3 *Handler) publicBucketTarget(t madmin.BucketTarget) madmin.BucketTarget {
	return bucketpkg.PublicBucketTarget(t)
}
func (s3 *Handler) parseBucketTargetConfig(bucketName string, cdata, cmetadata []byte) (*madmin.BucketTargets, error) {
	return bucketpkg.ParseBucketTargetConfig(s3.Crypto.KMS, bucketName, cdata, cmetadata)
}

func (s3 *Handler) putTransitionOpts(oi types.ObjectInfo) (openstorgo.PutObjectOptions, error) {
	return bucketpkg.PutTransitionOpts(oi)
}

func (s3 *Handler) deleteTransitionedObject(ctx context.Context, api types.ObjectLayer, bucketName, object string, lcOpts lifecycle.ObjectOpts, restoredObject, isDeleteTierOnly bool, expected ...types.ObjectInfo) error {
	return s3.Bucket.DeleteTransitionedObject(ctx, api, bucketName, object, lcOpts, restoredObject, isDeleteTierOnly, expected...)
}

func (s3 *Handler) PolicyToBucketAccessPolicy(p *policy.Policy) (*openstorgopolicy.BucketAccessPolicy, error) {
	return bucketpkg.PolicyToBucketAccessPolicy(p)
}
func (s3 *Handler) BucketAccessPolicyToPolicy(p *openstorgopolicy.BucketAccessPolicy) (*policy.Policy, error) {
	return bucketpkg.BucketAccessPolicyToPolicy(p)
}

func (s3 *Handler) GetTotalCapacity(diskInfo []madmin.Disk) uint64 {
	return notifypkg.GetTotalCapacity(diskInfo)
}
func (s3 *Handler) GetTotalUsableCapacity(diskInfo []madmin.Disk, s types.StorageInfo) float64 {
	return notifypkg.GetTotalUsableCapacity(diskInfo, s)
}
func (s3 *Handler) GetTotalCapacityFree(diskInfo []madmin.Disk) uint64 {
	return notifypkg.GetTotalCapacityFree(diskInfo)
}
func (s3 *Handler) GetTotalUsableCapacityFree(diskInfo []madmin.Disk, s types.StorageInfo) float64 {
	return notifypkg.GetTotalUsableCapacityFree(diskInfo, s)
}

func (s3 *Handler) sendEvent(args notifypkg.EventArgs) {
	if s3.Notify != nil {
		s3.Notify.SendEvent(args)
	}
}
