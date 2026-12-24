/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package cmd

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
	"github.com/openstor/openstor/internal/storage/xl"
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

func lifecycleRegistryKey(bucket string) string { return bucketpkg.LifecycleRegistryKey(bucket) }

func newBucketMetadata(name string) bucketpkg.BucketMetadata {
	return bucketpkg.NewBucketMetadata(name)
}
func loadBucketMetadata(ctx context.Context, obj types.ObjectLayer, bucket string) (bucketpkg.BucketMetadata, error) {
	return serverState.bucket.LoadBucketMetadata(ctx, obj, bucket)
}
func deleteBucketMetadata(ctx context.Context, obj types.ObjectDeleter, bucket string) error {
	return serverState.bucket.DeleteBucketMetadata(ctx, obj, bucket)
}
func parseBucketQuota(bucket string, data []byte) (*madmin.BucketQuota, error) {
	return bucketpkg.ParseBucketQuota(bucket, data)
}
func enforceBucketQuota(ctx context.Context, bucket string, size int64) error {
	return serverState.bucket.EnforceBucketQuota(ctx, bucket, size)
}
func enforceFIFOQuotaBucket(ctx context.Context, api types.ObjectLayer, bucket string, bui madmin.BucketUsageInfo) {
	serverState.bucket.EnforceFIFOQuotaBucket(ctx, api, bucket, bui)
}
func enforceRetentionForDeletion(ctx context.Context, oi types.ObjectInfo) bool {
	return serverState.bucket.EnforceRetentionForDeletion(ctx, oi)
}
func validateBucketSSEConfig(r interface{ Read([]byte) (int, error) }) (*bucketsse.BucketSSEConfig, error) {
	return bucketpkg.ValidateBucketSSEConfig(r)
}
func lifecycleTransitionSupported(obj types.ObjectLayer) bool {
	backend, ok := obj.(*xl.ErasureServerPools)
	return ok && backend.SinglePool() && !globalIsDistErasure
}
func validateLifecycleTransition(ctx context.Context, bucket string, lfc *lifecycle.Lifecycle) error {
	return serverState.bucket.ValidateLifecycleTransition(ctx, bucket, lfc)
}
func transitionSC(ctx context.Context, bucket string) string {
	return serverState.bucket.TransitionSC(ctx, bucket)
}
func transitionDeletionPending(oi types.ObjectInfo) (bool, error) {
	return bucketpkg.TransitionDeletionPending(oi)
}
func cleanupTransitionBeforeDelete(ctx context.Context, oi types.ObjectInfo, opts types.ObjectOptions) error {
	return serverState.bucket.CleanupTransitionBeforeDelete(ctx, oi, opts)
}
func prepareTransition(ctx context.Context, api types.ObjectLayer, queued types.ObjectInfo) (types.ObjectInfo, error) {
	return serverState.bucket.PrepareTransition(ctx, api, queued)
}
func transitionObject(ctx context.Context, api types.ObjectLayer, queued types.ObjectInfo) error {
	return serverState.bucket.TransitionObject(ctx, api, queued)
}
func getTransitionedObjectReader(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, oi types.ObjectInfo, opts types.ObjectOptions) (*types.GetObjectReader, error) {
	return serverState.bucket.GetTransitionedObjectReader(ctx, bucket, object, rs, h, oi, opts)
}
func parseRestoreRequest(r io.Reader) (*bucketpkg.RestoreObjectRequest, error) {
	return bucketpkg.ParseRestoreRequest(r)
}
func putRestoreOpts(bucket, object string, rreq *bucketpkg.RestoreObjectRequest, oi types.ObjectInfo) types.ObjectOptions {
	return serverState.bucket.PutRestoreOpts(bucket, object, rreq, oi)
}
func restoreTransitionedObject(ctx context.Context, bucket, object string, api types.ObjectLayer, oi types.ObjectInfo, rreq *bucketpkg.RestoreObjectRequest, expiry time.Time) error {
	return serverState.bucket.RestoreTransitionedObject(ctx, bucket, object, api, oi, rreq, expiry)
}
func restoreTransitionedObjectLocked(ctx context.Context, bucket, object string, api types.ObjectLayer, oi types.ObjectInfo, rreq *bucketpkg.RestoreObjectRequest, expiry time.Time) error {
	return serverState.bucket.RestoreTransitionedObjectLocked(ctx, bucket, object, api, oi, rreq, expiry)
}
func beginTransitionRestore(ctx context.Context, api types.ObjectLayer, bucket, object string, expected types.ObjectInfo, days int) (types.ObjectInfo, bool, error) {
	return serverState.bucket.BeginTransitionRestore(ctx, api, bucket, object, expected, days)
}
func withTransitionRestoreEvent(ctx context.Context, args notifypkg.EventArgs) context.Context {
	args.ReqParams = types.CloneMSS(args.ReqParams)
	args.RespElements = types.CloneMSS(args.RespElements)
	return bucketpkg.WithRestoreEvent(ctx, args)
}
func mustReplicater(ctx context.Context, bucket, object string, meta map[string]string, replStatus string) (bool, bool) {
	return serverState.bucket.MustReplicater(ctx, bucket, object, meta, replStatus)
}
func hasReplicationRules(ctx context.Context, bucket string, objects []types.ObjectToDelete) bool {
	return serverState.bucket.HasReplicationRules(ctx, bucket, objects)
}
func checkReplicateDelete(ctx context.Context, bucket string, dobj types.ObjectToDelete, oi types.ObjectInfo, gerr error) (bool, bool) {
	return serverState.bucket.CheckReplicateDelete(ctx, bucket, dobj, oi, gerr)
}
func replicateDelete(ctx context.Context, dobj types.DeletedObjectVersionInfo, api types.ObjectLayer) {
	serverState.bucket.ReplicateDelete(ctx, dobj, api)
}
func replicateObject(ctx context.Context, ri types.ReplicateObjectInfo, api types.ObjectLayer) {
	serverState.bucket.ReplicateObject(ctx, ri, api)
}
func scheduleReplication(ctx context.Context, oi types.ObjectInfo, api types.ObjectLayer, sync bool, opType replication.Type) {
	serverState.bucket.ScheduleReplication(ctx, oi, api, sync, opType)
}
func scheduleReplicationDelete(ctx context.Context, dv types.DeletedObjectVersionInfo, api types.ObjectLayer, sync bool) {
	serverState.bucket.ScheduleReplicationDelete(ctx, dv, api, sync)
}
func proxyGetToReplicationTarget(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, opts types.ObjectOptions) (*types.GetObjectReader, bool) {
	return serverState.bucket.ProxyGetToReplicationTarget(ctx, bucket, object, rs, h, opts)
}
func proxyHeadToReplicationTarget(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, bool, error) {
	return serverState.bucket.ProxyHeadToReplicationTarget(ctx, bucket, object, opts)
}
func isProxyable(ctx context.Context, bucket string) bool {
	return serverState.bucket.IsProxyable(ctx, bucket)
}
func validateReplicationDestination(ctx context.Context, bucket string, cfg *replication.Config) (bool, error) {
	return serverState.bucket.ValidateReplicationDestination(ctx, bucket, cfg)
}
func getReplicationConfig(ctx context.Context, bucket string) (*replication.Config, error) {
	return serverState.bucket.GetReplicationConfig(ctx, bucket)
}
func initBackgroundReplication(ctx context.Context, api types.ObjectLayer) {
	serverState.bucket.InitBackgroundReplication(ctx, api)
	globalReplicationPool = serverState.bucket.Replication
	globalReplicationStats = serverState.bucket.ReplicationStats
}
func initBackgroundTransition(ctx context.Context, api types.ObjectLayer) {
	if globalTransitionState == nil {
		return
	}
	serverState.bucket.InitBackgroundTransition(ctx, api)
}
func initBackgroundExpiry(ctx context.Context, api types.ObjectLayer) {
	serverState.bucket.InitBackgroundExpiry(ctx, api)
}
func initBackgroundExpiryLegacy() {}

func toXLReplicationStats(stats bucketpkg.BucketReplicationStats) xl.BucketReplicationStats {
	return xl.BucketReplicationStats{
		PendingSize: stats.PendingSize, ReplicatedSize: stats.ReplicatedSize,
		ReplicaSize: stats.ReplicaSize, FailedSize: stats.FailedSize,
		PendingCount: stats.PendingCount, FailedCount: stats.FailedCount,
	}
}

func bucketConfigRevision(file string, data []byte) string {
	return bucketpkg.ConfigRevision(file, data)
}
func freshBucketTargets(ctx context.Context, obj types.ObjectLayer, bucketName string) (bucketpkg.BucketMetadata, *madmin.BucketTargets, error) {
	return serverState.bucket.FreshBucketTargets(ctx, obj, bucketName)
}
func pinLifecycleTarget(ctx context.Context, obj types.ObjectLayer, bucketName string, oi types.ObjectInfo, ref *types.TransitionedObject) error {
	return serverState.bucket.PinLifecycleTarget(ctx, obj, bucketName, oi, ref)
}
func readLifecycleTargetRegistry(ctx context.Context, obj types.ObjectLayer, bucketName string, targets *madmin.BucketTargets) (bucketpkg.LifecycleTargetRegistry, bool, error) {
	return bucketpkg.ReadLifecycleTargetRegistry(ctx, obj, bucketName, targets)
}
func saveLifecycleTargetRegistry(ctx context.Context, obj types.ObjectLayer, bucketName string, registry bucketpkg.LifecycleTargetRegistry) error {
	return bucketpkg.SaveLifecycleTargetRegistry(ctx, obj, bucketName, registry)
}
func reclaimLifecycleTargetPins(ctx context.Context, obj types.ObjectLayer, bucketName string, registry *bucketpkg.LifecycleTargetRegistry, lockedKey, keepIdentity string) error {
	return bucketpkg.ReclaimLifecycleTargetPins(ctx, obj, bucketName, registry, lockedKey, keepIdentity)
}
func lifecycleTargetReferenced(ctx context.Context, obj types.ObjectLayer, bucketName, arn string, registry *bucketpkg.LifecycleTargetRegistry) (bool, error) {
	return bucketpkg.LifecycleTargetReferenced(ctx, obj, bucketName, arn, registry)
}
func lifecycleTargetMutationContext(ctx context.Context, obj types.ObjectLayer, bucketName string) (context.Context, func(), error) {
	return bucketpkg.LifecycleTargetMutationContext(ctx, obj, bucketName)
}
func generateARN(t *madmin.BucketTarget) string { return bucketpkg.GenerateARN(t) }
func cloneBucketTarget(t madmin.BucketTarget) madmin.BucketTarget {
	return bucketpkg.CloneBucketTarget(t)
}
func publicBucketTarget(t madmin.BucketTarget) madmin.BucketTarget {
	return bucketpkg.PublicBucketTarget(t)
}
func parseBucketTargetConfig(bucketName string, cdata, cmetadata []byte) (*madmin.BucketTargets, error) {
	return bucketpkg.ParseBucketTargetConfig(GlobalKMS, bucketName, cdata, cmetadata)
}

func putTransitionOpts(oi types.ObjectInfo) (openstorgo.PutObjectOptions, error) {
	return bucketpkg.PutTransitionOpts(oi)
}

func deleteTransitionedObject(ctx context.Context, api types.ObjectLayer, bucketName, object string, lcOpts lifecycle.ObjectOpts, restoredObject, isDeleteTierOnly bool, expected ...types.ObjectInfo) error {
	return serverState.bucket.DeleteTransitionedObject(ctx, api, bucketName, object, lcOpts, restoredObject, isDeleteTierOnly, expected...)
}

func PolicyToBucketAccessPolicy(p *policy.Policy) (*openstorgopolicy.BucketAccessPolicy, error) {
	return bucketpkg.PolicyToBucketAccessPolicy(p)
}
func BucketAccessPolicyToPolicy(p *openstorgopolicy.BucketAccessPolicy) (*policy.Policy, error) {
	return bucketpkg.BucketAccessPolicyToPolicy(p)
}

func GetTotalCapacity(diskInfo []madmin.Disk) uint64 { return notifypkg.GetTotalCapacity(diskInfo) }
func GetTotalUsableCapacity(diskInfo []madmin.Disk, s types.StorageInfo) float64 {
	return notifypkg.GetTotalUsableCapacity(diskInfo, s)
}
func GetTotalCapacityFree(diskInfo []madmin.Disk) uint64 {
	return notifypkg.GetTotalCapacityFree(diskInfo)
}
func GetTotalUsableCapacityFree(diskInfo []madmin.Disk, s types.StorageInfo) float64 {
	return notifypkg.GetTotalUsableCapacityFree(diskInfo, s)
}

func sendEvent(args notifypkg.EventArgs) {
	if serverState.notify != nil && serverState.notify.Sys != nil {
		serverState.notify.SendEvent(args)
	}
}
