package bucket

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	stdhash "hash"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"time"

	openstor "github.com/openstor/openstor-sdk/v8"
	openstorgo "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/encrypt"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/bandwidth"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/madmin"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// gets replication config associated to a given bucket name.
func (s *Sys) GetReplicationConfig(ctx context.Context, bucketName string) (rc *replication.Config, err error) {
	return s.Metadata.GetReplicationConfig(ctx, bucketName)
}

// validateReplicationDestination returns error if replication destination bucket missing or not configured
// It also returns true if replication destination is same as this server.
func (s *Sys) ValidateReplicationDestination(ctx context.Context, bucket string, rCfg *replication.Config) (bool, error) {
	arn, err := madmin.ParseARN(rCfg.RoleArn)
	if err != nil {
		return false, types.BucketRemoteArnInvalid{}
	}
	if arn.Type != madmin.ReplicationService {
		return false, types.BucketRemoteArnTypeInvalid{}
	}
	clnt := s.Targets.GetRemoteTargetClient(ctx, rCfg.RoleArn)
	if clnt == nil {
		return false, types.BucketRemoteTargetNotFound{Bucket: bucket}
	}
	if found, _ := clnt.BucketExists(ctx, rCfg.GetDestination().Bucket); !found {
		return false, types.BucketRemoteDestinationNotFound{Bucket: rCfg.GetDestination().Bucket}
	}
	if ret, err := s.ObjectLock.Get(bucket); err == nil {
		if ret.LockEnabled {
			lock, _, _, _, err := clnt.GetObjectLockConfig(ctx, rCfg.GetDestination().Bucket)
			if err != nil || lock != "Enabled" {
				return false, types.BucketReplicationDestinationMissingLock{Bucket: rCfg.GetDestination().Bucket}
			}
		}
	}
	// validate replication ARN against target endpoint
	c, ok := s.Targets.arnRemotesMap[rCfg.RoleArn]
	if ok {
		if c.EndpointURL().String() == clnt.EndpointURL().String() {
			sameTarget, _ := s.deps.IsLocalHost(clnt.EndpointURL().Hostname(), clnt.EndpointURL().Port(), s.deps.LocalPort)
			return sameTarget, nil
		}
	}
	return false, types.BucketRemoteTargetNotFound{Bucket: bucket}
}

// mustReplicater returns 2 booleans - true if object meets replication criteria and true if replication is to be done in
// a synchronous manner.
func (s *Sys) MustReplicater(ctx context.Context, bucket, object string, meta map[string]string, replStatus string) (replicate bool, sync bool) {
	if rs, ok := meta[xhttp.AmzBucketReplicationStatus]; ok {
		replStatus = rs
	}
	if replication.StatusType(replStatus) == replication.Replica {
		return replicate, sync
	}
	cfg, err := s.GetReplicationConfig(ctx, bucket)
	if err != nil {
		return replicate, sync
	}
	opts := replication.ObjectOpts{
		Name: object,
		SSEC: crypto.SSEC.IsEncrypted(meta),
	}
	tagStr, ok := meta[xhttp.AmzObjectTagging]
	if ok {
		opts.UserTags = tagStr
	}
	tgt := s.Targets.GetRemoteTargetClient(ctx, cfg.RoleArn)
	// the target online status should not be used here while deciding
	// whether to replicate as the target could be temporarily down
	if tgt != nil {
		return cfg.Replicate(opts), tgt.replicateSync
	}
	return cfg.Replicate(opts), false
}

// Standard headers that needs to be extracted from User metadata.
func standardHeaders() []string {
	return []string{
		xhttp.ContentType,
		xhttp.CacheControl,
		xhttp.ContentEncoding,
		xhttp.ContentLanguage,
		xhttp.ContentDisposition,
		xhttp.AmzStorageClass,
		xhttp.AmzObjectTagging,
		xhttp.AmzBucketReplicationStatus,
		xhttp.AmzObjectLockMode,
		xhttp.AmzObjectLockRetainUntilDate,
		xhttp.AmzObjectLockLegalHold,
		xhttp.AmzTagCount,
		xhttp.AmzServerSideEncryption,
	}
}

// returns true if any of the objects being deleted qualifies for replication.
func (s *Sys) HasReplicationRules(ctx context.Context, bucket string, objects []types.ObjectToDelete) bool {
	c, err := s.GetReplicationConfig(ctx, bucket)
	if err != nil || c == nil {
		return false
	}
	for _, obj := range objects {
		if c.HasActiveRules(obj.ObjectName, true) {
			return true
		}
	}
	return false
}

// isStandardHeader returns true if header is a supported header and not a custom header
func isStandardHeader(matchHeaderKey string) bool {
	return types.Equals(matchHeaderKey, standardHeaders()...)
}

// returns whether object version is a deletemarker and if object qualifies for replication
func (s *Sys) CheckReplicateDelete(ctx context.Context, bucket string, dobj types.ObjectToDelete, oi types.ObjectInfo, gerr error) (replicate, sync bool) {
	rcfg, err := s.GetReplicationConfig(ctx, bucket)
	if err != nil || rcfg == nil {
		return false, sync
	}
	opts := replication.ObjectOpts{
		Name:         dobj.ObjectName,
		SSEC:         crypto.SSEC.IsEncrypted(oi.UserDefined),
		UserTags:     oi.UserTags,
		DeleteMarker: oi.DeleteMarker,
		VersionID:    dobj.VersionID,
		OpType:       replication.DeleteReplicationType,
	}
	replicate = rcfg.Replicate(opts)
	// when incoming delete is removal of a delete marker( a.k.a versioned delete),
	// GetObjectInfo returns extra information even though it returns errFileNotFound
	if gerr != nil {
		validReplStatus := false
		switch oi.ReplicationStatus {
		case replication.Pending, replication.Completed, replication.Failed:
			validReplStatus = true
		}
		if oi.DeleteMarker && (validReplStatus || replicate) {
			return true, sync
		}
		// can be the case that other cluster is down and duplicate `mc rm --vid`
		// is issued - this still needs to be replicated back to the other target
		return oi.VersionPurgeStatus == types.Pending || oi.VersionPurgeStatus == types.Failed, sync
	}
	tgt := s.Targets.GetRemoteTargetClient(ctx, rcfg.RoleArn)
	// the target online status should not be used here while deciding
	// whether to replicate deletes as the target could be temporarily down
	if tgt == nil {
		return false, false
	}
	return replicate, tgt.replicateSync
}

// replicate deletes to the designated replication target if replication configuration
// has delete marker replication or delete replication (OpenStor extension to allow deletes where version id
// is specified) enabled.
// Similar to bucket replication for PUT operation, soft delete (a.k.a setting delete marker) and
// permanent deletes (by specifying a version ID in the delete operation) have three states "Pending", "Complete"
// and "Failed" to mark the status of the replication of "DELETE" operation. All failed operations can
// then be retried by healing. In the case of permanent deletes, until the replication is completed on the
// target cluster, the object version is marked deleted on the source and hidden from listing. It is permanently
// deleted from the source when the VersionPurgeStatus changes to "Complete", i.e after replication succeeds
// on target.
func (s *Sys) ReplicateDelete(ctx context.Context, dobj types.DeletedObjectVersionInfo, objectAPI types.ObjectLayer) {
	bucket := dobj.Bucket
	versionID := dobj.DeleteMarkerVersionID
	if versionID == "" {
		versionID = dobj.VersionID
	}

	rcfg, err := s.GetReplicationConfig(ctx, bucket)
	if err != nil || rcfg == nil {
		s.deps.logger().LogIf(ctx, err)
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, bucket, types.ObjectInfo{
			Bucket:       bucket,
			Name:         dobj.ObjectName,
			VersionID:    versionID,
			DeleteMarker: dobj.DeleteMarker,
		})
		return
	}

	tgt := s.Targets.GetRemoteTargetClient(ctx, rcfg.RoleArn)
	if tgt == nil {
		s.deps.logger().LogIf(ctx, fmt.Errorf("failed to get target for bucket:%s arn:%s", bucket, rcfg.RoleArn))
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, bucket, types.ObjectInfo{
			Bucket:       bucket,
			Name:         dobj.ObjectName,
			VersionID:    versionID,
			DeleteMarker: dobj.DeleteMarker,
		})
		return
	}

	rmErr := tgt.RemoveObject(ctx, rcfg.GetDestination().Bucket, dobj.ObjectName, openstorgo.RemoveObjectOptions{
		VersionID: versionID,
		Internal: openstorgo.AdvancedRemoveOptions{
			ReplicationDeleteMarker: dobj.DeleteMarkerVersionID != "",
			ReplicationMTime:        dobj.DeleteMarkerMTime.Time,
			ReplicationStatus:       openstorgo.ReplicationStatusReplica,
			ReplicationRequest:      true, // always set this to distinguish between `mc mirror` replication and serverside
		},
	})

	replicationStatus := dobj.DeleteMarkerReplicationStatus
	versionPurgeStatus := dobj.VersionPurgeStatus

	if rmErr != nil {
		if dobj.VersionID == "" {
			replicationStatus = string(replication.Failed)
		} else {
			versionPurgeStatus = types.Failed
		}
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to replicate delete marker to %s/%s(%s): %s", rcfg.GetDestination().Bucket, dobj.ObjectName, versionID, rmErr))
	} else {
		if dobj.VersionID == "" {
			replicationStatus = string(replication.Completed)
		} else {
			versionPurgeStatus = types.Complete
		}
	}
	prevStatus := dobj.DeleteMarkerReplicationStatus
	currStatus := replicationStatus
	if dobj.VersionID != "" {
		prevStatus = string(dobj.VersionPurgeStatus)
		currStatus = string(versionPurgeStatus)
	}
	// to decrement pending count later.
	s.ReplicationStats.Update(dobj.Bucket, 0, replication.StatusType(currStatus), replication.StatusType(prevStatus), replication.DeleteReplicationType)

	var eventName = event.ObjectReplicationComplete
	if replicationStatus == string(replication.Failed) || versionPurgeStatus == types.Failed {
		eventName = event.ObjectReplicationFailed
	}

	// Update metadata on the delete marker or purge permanent delete if replication success.
	dobjInfo, err := objectAPI.DeleteObject(ctx, bucket, dobj.ObjectName, types.ObjectOptions{
		VersionID:                     versionID,
		DeleteMarkerReplicationStatus: replicationStatus,
		VersionPurgeStatus:            versionPurgeStatus,
		Versioned:                     s.Versioning.Enabled(bucket),
		VersionSuspended:              s.Versioning.Suspended(bucket),
	})
	if err != nil && !types.IsErrVersionNotFound(err) { // VersionNotFound would be reported by pool that object version is missing on.
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to update replication metadata for %s/%s(%s): %s", bucket, dobj.ObjectName, versionID, err))
		s.emitEvent(ctx, eventName, bucket, types.ObjectInfo{
			Bucket:       bucket,
			Name:         dobj.ObjectName,
			VersionID:    versionID,
			DeleteMarker: dobj.DeleteMarker,
		})
	} else {
		s.emitEvent(ctx, eventName, bucket, dobjInfo)
	}
}

func getCopyObjMetadata(oi types.ObjectInfo, dest replication.Destination) map[string]string {
	meta := make(map[string]string, len(oi.UserDefined)+4)
	_, eventHoldPresent, _ := objectlock.GetEventHoldStateMeta(oi.UserDefined)
	for k, v := range oi.UserDefined {
		if strings.HasPrefix(strings.ToLower(k), types.ReservedMetadataPrefixLower) {
			continue
		}

		if types.Equals(k, xhttp.AmzBucketReplicationStatus) {
			continue
		}
		if eventHoldPresent && types.Equals(k, xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate) {
			continue
		}

		// https://github.com/google/security-research/security/advisories/GHSA-76wf-9vgp-pj7w
		if types.Equals(k, xhttp.AmzMetaUnencryptedContentLength, xhttp.AmzMetaUnencryptedContentMD5) {
			continue
		}

		meta[k] = v
	}
	meta[xhttp.AmzMetadataDirective] = "REPLACE"

	if oi.ContentEncoding != "" {
		meta[xhttp.ContentEncoding] = oi.ContentEncoding
	}

	if !oi.Expires.IsZero() {
		meta[xhttp.Expires] = oi.Expires.UTC().Format(http.TimeFormat)
	}

	if oi.ContentType != "" {
		meta[xhttp.ContentType] = oi.ContentType
	}

	if oi.UserTags != "" {
		meta[xhttp.AmzObjectTagging] = oi.UserTags
		meta[xhttp.AmzTagDirective] = "REPLACE"
	}

	sc := dest.StorageClass
	if sc == "" {
		sc = oi.StorageClass
	}
	if sc != "" {
		meta[xhttp.AmzStorageClass] = sc
	}
	meta[xhttp.OpenStorSourceETag] = oi.ETag
	meta[xhttp.OpenStorSourceMTime] = oi.ModTime.Format(time.RFC3339Nano)
	meta[xhttp.AmzBucketReplicationStatus] = replication.Replica.String()
	return meta
}

func replicationInternalOptions(plan *replicationPlan, objInfo types.ObjectInfo) openstorgo.AdvancedPutOptions {
	internal := openstorgo.AdvancedPutOptions{
		SourceVersionID:    objInfo.VersionID,
		ReplicationStatus:  openstorgo.ReplicationStatusReplica,
		SourceMTime:        objInfo.ModTime,
		SourceETag:         objInfo.ETag,
		ReplicationRequest: true, // always set this to distinguish between `mc mirror` replication and serverside
	}
	if plan != nil {
		if plan.checksumMetadata != nil {
			internal.SourceChecksumAlgorithm = plan.checksumMetadata.Algorithm.String()
			internal.SourceChecksumType = plan.checksumMetadata.Type.String()
		}
		internal.SourceEventHold = plan.eventHoldEncoded
		internal.SourceUploadIdentity = plan.identityEncoded
	}
	return internal
}

// replicationCopyInternalOptions keeps event-hold state out of ordinary
// CopyObject metadata inheritance; event-hold changes use the dedicated
// authenticated replication-retention update.
func replicationCopyInternalOptions(plan *replicationPlan, objInfo types.ObjectInfo) openstorgo.AdvancedPutOptions {
	internal := replicationInternalOptions(plan, objInfo)
	internal.SourceEventHold = ""
	return internal
}

func putReplicationOpts(_ context.Context, dest replication.Destination, objInfo types.ObjectInfo) (putOpts openstorgo.PutObjectOptions, err error) {
	plan, err := buildReplicationPlan(objInfo)
	if err != nil {
		return putOpts, err
	}
	meta := make(map[string]string)
	_, eventHoldPresent, _ := objectlock.GetEventHoldStateMeta(objInfo.UserDefined)
	for k, v := range objInfo.UserDefined {
		if strings.HasPrefix(strings.ToLower(k), types.ReservedMetadataPrefixLower) {
			continue
		}
		if isStandardHeader(k) {
			continue
		}
		if eventHoldPresent && types.Equals(k, xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate) {
			continue
		}
		meta[k] = v
	}

	sc := dest.StorageClass
	if sc == "" {
		sc = objInfo.StorageClass
	}
	putOpts = openstorgo.PutObjectOptions{
		UserMetadata:    meta,
		ContentType:     objInfo.ContentType,
		ContentEncoding: objInfo.ContentEncoding,
		Expires:         objInfo.Expires,
		StorageClass:    sc,
		Internal:        replicationInternalOptions(plan, objInfo),
	}
	if objInfo.UserTags != "" {
		tag, _ := tags.ParseObjectTags(objInfo.UserTags)
		if tag != nil {
			putOpts.UserTags = tag.ToMap()
		}
	}

	lkMap := types.CaseInsensitiveMap(objInfo.UserDefined)
	if lang, ok := lkMap.Lookup(xhttp.ContentLanguage); ok {
		putOpts.ContentLanguage = lang
	}
	if disp, ok := lkMap.Lookup(xhttp.ContentDisposition); ok {
		putOpts.ContentDisposition = disp
	}
	if cc, ok := lkMap.Lookup(xhttp.CacheControl); ok {
		putOpts.CacheControl = cc
	}
	if !eventHoldPresent {
		if mode, ok := lkMap.Lookup(xhttp.AmzObjectLockMode); ok {
			rmode := openstorgo.RetentionMode(mode)
			putOpts.Mode = rmode
		}
		if retainDateStr, ok := lkMap.Lookup(xhttp.AmzObjectLockRetainUntilDate); ok {
			rdate, err := time.Parse(time.RFC3339, retainDateStr)
			if err != nil {
				return putOpts, err
			}
			putOpts.RetainUntilDate = rdate
		}
	}
	if lhold, ok := lkMap.Lookup(xhttp.AmzObjectLockLegalHold); ok {
		putOpts.LegalHold = openstorgo.LegalHoldStatus(lhold)
	}
	if crypto.S3.IsEncrypted(objInfo.UserDefined) {
		putOpts.ServerSideEncryption = encrypt.NewSSE()
	}
	return
}

type replicationAction string

const (
	replicateMetadata replicationAction = "metadata"
	replicateNone     replicationAction = "none"
	replicateAll      replicationAction = "all"
)

func comparableExpires(value time.Time) time.Time {
	if value.IsZero() {
		return time.Time{}
	}
	return value.UTC().Truncate(time.Second)
}

func sourceContentEncoding(oi types.ObjectInfo) string {
	if encoding := strings.TrimSpace(oi.ContentEncoding); encoding != "" {
		return encoding
	}
	for key, value := range oi.UserDefined {
		if strings.EqualFold(key, xhttp.ContentEncoding) {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func destinationContentEncoding(oi openstorgo.ObjectInfo) string {
	if encoding := strings.TrimSpace(oi.ContentEncoding); encoding != "" {
		return encoding
	}
	for key, values := range oi.Metadata {
		if !strings.EqualFold(key, xhttp.ContentEncoding) {
			continue
		}
		parts := make([]string, 0, len(values))
		for _, value := range values {
			if value = strings.TrimSpace(value); value != "" {
				parts = append(parts, value)
			}
		}
		return strings.Join(parts, ",")
	}
	return ""
}

// returns replicationAction by comparing metadata between source and target
func metadataComparableDiffers(oi1 types.ObjectInfo, oi2 openstor.ObjectInfo, eventHoldPresent bool) bool {
	if oi1.ContentType != oi2.ContentType {
		return true
	}
	if sourceContentEncoding(oi1) != destinationContentEncoding(oi2) {
		return true
	}
	if !comparableExpires(oi1.Expires).Equal(comparableExpires(oi2.Expires)) {
		return true
	}
	t, _ := tags.ParseObjectTags(oi1.UserTags)
	sourceTags := t.ToMap()
	destTags := map[string]string(oi2.UserTags)
	if len(sourceTags) != 0 || len(destTags) != 0 {
		if !reflect.DeepEqual(destTags, sourceTags) {
			return true
		}
	}
	compareKeys := []string{
		"Cache-Control",
		"Content-Language",
		"Content-Disposition",
		"X-Amz-Object-Lock-Mode",
		"X-Amz-Object-Lock-Retain-Until-Date",
		"X-Amz-Object-Lock-Legal-Hold",
		"X-Amz-Website-Redirect-Location",
		"X-Amz-Meta-",
	}
	compareMeta1 := make(map[string]string)
	for k, v := range oi1.UserDefined {
		if eventHoldPresent && types.Equals(k, xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate) {
			continue
		}
		for _, prefix := range compareKeys {
			if !strings.HasPrefix(strings.ToLower(k), strings.ToLower(prefix)) {
				continue
			}
			compareMeta1[strings.ToLower(k)] = v
			break
		}
	}
	compareMeta2 := make(map[string]string)
	for k, v := range oi2.Metadata {
		if eventHoldPresent && types.Equals(k, xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate) {
			continue
		}
		for _, prefix := range compareKeys {
			if !strings.HasPrefix(strings.ToLower(k), strings.ToLower(prefix)) {
				continue
			}
			compareMeta2[strings.ToLower(k)] = strings.Join(v, ",")
			break
		}
	}
	return !reflect.DeepEqual(compareMeta1, compareMeta2)
}

// getReplicationAction returns replicationAction by comparing metadata and
// explicit checksum/part-state/upload-identity/event-hold state between source
// and target.
func getReplicationAction(oi1 types.ObjectInfo, oi2 openstor.ObjectInfo) replicationAction {
	// needs full replication
	if oi1.ETag != oi2.ETag ||
		oi1.VersionID != oi2.VersionID ||
		oi1.Size != oi2.Size ||
		oi1.DeleteMarker != oi2.IsDeleteMarker ||
		!destinationModTimeEqual(oi2, oi1.ModTime) {
		return replicateAll
	}
	plan, err := buildReplicationPlan(oi1)
	if err != nil {
		return replicateAll
	}
	if plan.checksumMetadata != nil && !destinationChecksumMatches(*plan.checksumMetadata, oi2) {
		return replicateAll
	}
	action := replicateNone
	if plan.checksumMetadata == nil && destinationChecksumStatePresent(oi2) {
		action = replicateMetadata
	}
	if plan.partState != nil && !destinationPartStateMatches(plan.partState, oi2) {
		if !canMetadataRebuildPartState(plan) {
			return replicateAll
		}
		action = replicateMetadata
	}
	if plan.partState == nil && destinationPartStatePresent(oi2) {
		if plan.checksumMetadata != nil {
			return replicateAll
		}
		action = replicateMetadata
	}
	if plan.uploadIdentity != nil && !destinationIdentityMatches(plan.uploadIdentity, oi2) {
		action = replicateMetadata
	}
	if plan.uploadIdentity == nil && destinationIdentityPresent(oi2) {
		action = replicateMetadata
	}
	if plan.eventHold != nil {
		if !destinationEventHoldMatches(plan.eventHold, oi2) {
			action = replicateMetadata
		}
	} else if oi2.Headers != nil && strings.TrimSpace(oi2.Headers.Get(objectlock.AmzObjectLockEventHold)) != "" {
		action = replicateMetadata
	}
	if metadataComparableDiffers(oi1, oi2, plan.eventHold != nil) {
		action = replicateMetadata
	}
	return action
}

// replicateObject replicates the specified version of the object to destination bucket
// The source object is then updated to reflect the replication status.
func (s *Sys) updateReplicationMetadataLocked(ctx context.Context, objectAPI types.ObjectLayer, bucket, object string, updateInfo types.ObjectInfo, isObjectReplication bool) error {
	if s.deps.UpdateReplicationMetadata == nil {
		return nil
	}
	// Keep verification and status mutation under one short final lock on the
	// owning pool/set. Revalidate after acquisition so a delete/recreate
	// migration to another pool retries under the new owning-pool lock.
	const maxPoolRetries = 8
	lockOpts := types.ObjectOptions{VersionID: updateInfo.VersionID}
	var lock types.ObjectNSLock
	var lockedCtx context.Context
	var err error
	for attempt := 0; ; attempt++ {
		lock, err = objectAPI.NewObjectNSLock(ctx, bucket, object, lockOpts)
		if err != nil {
			return err
		}
		lockedCtx, err = lock.GetLock(ctx, s.deps.OperationTimeout)
		if err != nil {
			return err
		}
		revalidateErr := lock.Revalidate(lockedCtx)
		if revalidateErr == nil {
			break
		}
		lock.Unlock()
		if errors.Is(revalidateErr, types.ErrObjectLockPoolChanged) && attempt < maxPoolRetries {
			continue
		}
		return revalidateErr
	}
	defer lock.Unlock()
	current, infoErr := objectAPI.GetObjectInfo(lockedCtx, bucket, object, types.ObjectOptions{VersionID: updateInfo.VersionID, NoLock: true})
	if infoErr != nil {
		return infoErr
	}
	if err := replicationSnapshotMatches(current, updateInfo); err != nil {
		return err
	}
	merged := current.Clone()
	if merged.UserDefined == nil {
		merged.UserDefined = make(map[string]string)
	}
	merged.UserDefined[xhttp.AmzBucketReplicationStatus] = updateInfo.UserDefined[xhttp.AmzBucketReplicationStatus]
	if merged.UserTags != "" {
		merged.UserDefined[xhttp.AmzObjectTagging] = merged.UserTags
	}
	updateInfo = merged
	return s.deps.UpdateReplicationMetadata(lockedCtx, objectAPI, bucket, object, updateInfo, isObjectReplication)
}

func abortReplicationUpload(core *openstorgo.Core, bucket, object, uploadID string) error {
	abortCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return core.AbortMultipartUpload(abortCtx, bucket, object, uploadID)
}
func completePartFromObjectPart(part openstorgo.ObjectPart) openstorgo.CompletePart {
	return openstorgo.CompletePart{
		ETag:              part.ETag,
		PartNumber:        part.PartNumber,
		ChecksumCRC32:     part.ChecksumCRC32,
		ChecksumCRC32C:    part.ChecksumCRC32C,
		ChecksumSHA1:      part.ChecksumSHA1,
		ChecksumSHA256:    part.ChecksumSHA256,
		ChecksumCRC64NVME: part.ChecksumCRC64NVME,
		ChecksumMD5:       part.ChecksumMD5,
		ChecksumSHA512:    part.ChecksumSHA512,
		ChecksumXXHash64:  part.ChecksumXXHash64,
		ChecksumXXHash3:   part.ChecksumXXHash3,
		ChecksumXXHash128: part.ChecksumXXHash128,
	}
}

// replicateObject replicates the specified version of the object to destination bucket
// The source object is then updated to reflect the replication status.
type objectReplicationExecution struct {
	bucket       string
	object       string
	cfg          *replication.Config
	tgt          *TargetClient
	destination  replication.Destination
	target       madmin.BucketTarget
	sourceInfo   types.ObjectInfo
	plan         *replicationPlan
	destInfo     openstorgo.ObjectInfo
	action       replicationAction
	core         *openstorgo.Core
	putOpts      openstorgo.PutObjectOptions
	sourceReader *types.GetObjectReader
	sourceClosed bool
}

func (e *objectReplicationExecution) closeSource() {
	if !e.sourceClosed && e.sourceReader != nil {
		_ = e.sourceReader.Close()
		e.sourceClosed = true
	}
}

// ReplicateObject replicates the specified version of the object to the
// destination bucket. The public method retains per-version serialization and
// delegates ordered validation/transfer/publication phases.
func (s *Sys) ReplicateObject(ctx context.Context, ri types.ReplicateObjectInfo, objectAPI types.ObjectLayer) {
	objInfo := ri.ObjectInfo
	bucket := objInfo.Bucket
	object := objInfo.Name
	releaseReplication, lockErr := s.acquireReplicationSerialization(ctx, bucket, object, objInfo.VersionID)
	if lockErr != nil {
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, bucket, objInfo)
		s.deps.logger().LogIf(ctx, fmt.Errorf("Replication cancelled before source snapshot %s/%s(%s): %w", bucket, object, objInfo.VersionID, lockErr))
		return
	}
	defer releaseReplication()
	execution, ok := s.prepareObjectReplication(ctx, ri, objectAPI)
	if !ok {
		return
	}
	status, publish := s.executeObjectReplication(ctx, execution, objectAPI)
	if !publish {
		return
	}
	s.publishObjectReplicationResult(ctx, ri, execution, objectAPI, status)
}

func (s *Sys) prepareObjectReplication(ctx context.Context, ri types.ReplicateObjectInfo, objectAPI types.ObjectLayer) (*objectReplicationExecution, bool) {
	objInfo := ri.ObjectInfo
	bucket := objInfo.Bucket
	object := objInfo.Name
	cfg, err := s.GetReplicationConfig(ctx, bucket)
	if err != nil {
		s.deps.logger().LogIf(ctx, err)
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, bucket, objInfo)
		return nil, false
	}
	tgt := s.Targets.GetRemoteTargetClient(ctx, cfg.RoleArn)
	if tgt == nil {
		s.deps.logger().LogIf(ctx, fmt.Errorf("failed to get target for bucket:%s arn:%s", bucket, cfg.RoleArn))
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, bucket, objInfo)
		return nil, false
	}
	sourceInfo, infoErr := objectAPI.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{VersionID: objInfo.VersionID})
	if infoErr != nil {
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, bucket, objInfo)
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to read replication source %s/%s(%s): %w", bucket, object, objInfo.VersionID, infoErr))
		return nil, false
	}
	objInfo = sourceInfo
	plan, planErr := buildReplicationPlan(objInfo)
	if planErr != nil {
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, bucket, objInfo)
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to prepare replication state for %s/%s(%s): %w", bucket, object, objInfo.VersionID, planErr))
		return nil, false
	}
	if plan.eventHold != nil {
		retentionCfg, lockErr := s.ObjectLock.Get(bucket)
		if lockErr != nil || !retentionCfg.LockEnabled {
			s.emitEvent(ctx, event.ObjectReplicationNotTracked, bucket, objInfo)
			s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to replicate event hold for %s/%s(%s): source Object Lock is not enabled", bucket, object, objInfo.VersionID))
			return nil, false
		}
	}
	dest := cfg.GetDestination()
	if dest.Bucket == "" {
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to replicate object %s(%s), bucket is empty", objInfo.Name, objInfo.VersionID))
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, bucket, objInfo)
		return nil, false
	}
	rtype := replicateAll
	oi, statErr := tgt.StatObject(ctx, dest.Bucket, object, openstorgo.StatObjectOptions{
		VersionID: objInfo.VersionID,
		Checksum:  true,
		Internal: openstorgo.AdvancedGetOptions{
			ReplicationProxyRequest:    "false",
			ReplicationMetadataRequest: true,
		}})
	if statErr == nil {
		rtype = getReplicationAction(objInfo, oi)
	}
	return &objectReplicationExecution{
		bucket: bucket, object: object, cfg: cfg, tgt: tgt, destination: dest,
		sourceInfo: objInfo, plan: plan, destInfo: oi, action: rtype,
		core: &openstorgo.Core{Client: tgt.Client},
	}, true
}

func (s *Sys) executeObjectReplication(ctx context.Context, execution *objectReplicationExecution, objectAPI types.ObjectLayer) (replication.StatusType, bool) {
	switch execution.action {
	case replicateNone:
		if execution.sourceInfo.ReplicationStatus == replication.Completed {
			return replication.Completed, false
		}
		status := replication.Completed
		if verifyErr := verifyReplicatedDestination(ctx, execution.tgt, execution.destination, execution.object, execution.sourceInfo, execution.plan, true); verifyErr != nil {
			status = replication.Failed
			s.deps.logger().LogIf(ctx, fmt.Errorf("Destination no longer matches source for %s/%s(%s): %w", execution.bucket, execution.sourceInfo.Name, execution.sourceInfo.VersionID, verifyErr))
		}
		return status, true
	case replicateAll:
		return s.replicateFullObject(ctx, execution, objectAPI)
	default:
		return s.replicateMetadataObject(ctx, execution), true
	}
}

func (s *Sys) replicateFullObject(ctx context.Context, execution *objectReplicationExecution, objectAPI types.ObjectLayer) (replication.StatusType, bool) {
	target, targetErr := s.Metadata.GetBucketTarget(execution.bucket, execution.cfg.RoleArn)
	if targetErr != nil {
		s.deps.logger().LogIf(ctx, fmt.Errorf("failed to get target for replication bucket:%s cfg:%s err:%s", execution.bucket, execution.cfg.RoleArn, targetErr))
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, execution.bucket, execution.sourceInfo)
		return replication.Failed, false
	}
	execution.target = target
	lockType := types.ReadLock
	if execution.sourceInfo.VersionID != "" && execution.sourceInfo.VersionID != types.NullVersionID {
		lockType = types.NoLock
	}
	gr, readErr := objectAPI.GetObjectNInfo(ctx, execution.bucket, execution.object, nil, http.Header{}, lockType, types.ObjectOptions{VersionID: execution.sourceInfo.VersionID})
	if readErr != nil {
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, execution.bucket, execution.sourceInfo)
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to read replicate source for %s/%s(%s): %w", execution.bucket, execution.object, execution.sourceInfo.VersionID, readErr))
		return replication.Failed, false
	}
	execution.sourceReader = gr
	execution.sourceClosed = false
	defer execution.closeSource()
	execution.sourceInfo = gr.ObjInfo
	plan, planErr := buildReplicationPlan(execution.sourceInfo)
	if planErr != nil {
		execution.closeSource()
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, execution.bucket, execution.sourceInfo)
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to prepare replication snapshot for %s/%s(%s): %w", execution.bucket, execution.object, execution.sourceInfo.VersionID, planErr))
		return replication.Failed, false
	}
	execution.plan = plan
	if plan.eventHold != nil {
		retentionCfg, lockErr := s.ObjectLock.Get(execution.bucket)
		if lockErr != nil || !retentionCfg.LockEnabled {
			execution.closeSource()
			s.emitEvent(ctx, event.ObjectReplicationNotTracked, execution.bucket, execution.sourceInfo)
			s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to replicate event hold for %s/%s(%s): source Object Lock is not enabled", execution.bucket, execution.object, execution.sourceInfo.VersionID))
			return replication.Failed, false
		}
	}
	putOpts, prepErr := putReplicationOpts(ctx, execution.destination, execution.sourceInfo)
	if prepErr != nil {
		execution.closeSource()
		s.deps.logger().LogIf(ctx, fmt.Errorf("failed to prepare replication options for bucket:%s cfg:%s err:%w", execution.bucket, execution.cfg.RoleArn, prepErr))
		s.emitEvent(ctx, event.ObjectReplicationNotTracked, execution.bucket, execution.sourceInfo)
		return replication.Failed, false
	}
	execution.putOpts = putOpts
	if plan.useMultipart {
		return s.replicateMultipartObject(ctx, execution), true
	}
	return s.replicateSingleObject(ctx, execution), true
}

func (s *Sys) replicateMultipartObject(ctx context.Context, execution *objectReplicationExecution) replication.StatusType {
	uploadInfo, startErr := execution.core.NewMultipartUploadWithResult(ctx, execution.destination.Bucket, execution.object, execution.putOpts)
	if startErr != nil {
		execution.closeSource()
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to start replicated multipart upload for %s/%s(%s): %w", execution.bucket, execution.object, execution.sourceInfo.VersionID, startErr))
		return replication.Failed
	}
	uploadID := uploadInfo.UploadID
	completedUpload := false
	abortUpload := func() {
		if completedUpload || uploadID == "" {
			return
		}
		var abortErr error
		for attempt := 0; attempt < 2; attempt++ {
			if abortErr = abortReplicationUpload(execution.core, execution.destination.Bucket, execution.object, uploadID); abortErr == nil {
				completedUpload = true
				return
			}
		}
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to abort replicated multipart upload %s/%s(%s): %w", execution.bucket, execution.object, uploadID, abortErr))
	}
	if uploadInfo.VersionID != execution.sourceInfo.VersionID {
		abortUpload()
		execution.closeSource()
		s.deps.logger().LogIf(ctx, fmt.Errorf("replicated multipart version mismatch for %s/%s(%s): got %s", execution.bucket, execution.object, execution.sourceInfo.VersionID, uploadInfo.VersionID))
		return replication.Failed
	}
	completeParts := make([]openstorgo.CompletePart, 0, len(execution.plan.logicalPartSizes))
	partFailure := error(nil)
	for i, partSize := range execution.plan.logicalPartSizes {
		if ctxErr := ctx.Err(); ctxErr != nil {
			partFailure = ctxErr
			break
		}
		partNumber := i + 1
		partReader := io.LimitReader(execution.sourceReader, partSize)
		var partHasher stdhash.Hash
		partAlgorithm := checksum.AlgorithmNone
		if execution.plan.checksumMetadata != nil {
			partAlgorithm = execution.plan.checksumMetadata.Algorithm
			partHasher = partAlgorithm.New()
		}
		partStream := io.Reader(partReader)
		if partHasher != nil {
			partStream = io.TeeReader(partReader, partHasher)
		}
		partOpts := openstorgo.PutObjectPartOptions{
			SSE:      execution.putOpts.ServerSideEncryption,
			Internal: execution.putOpts.Internal,
		}
		part, uploadErr := execution.core.PutObjectPart(ctx, execution.destination.Bucket, execution.object, uploadID, partNumber, partStream, partSize, partOpts)
		if uploadErr != nil {
			partFailure = uploadErr
			break
		}
		if execution.plan.checksumMetadata != nil {
			destDigest := partChecksumDigest(part, partAlgorithm)
			if destDigest == "" {
				partFailure = errors.New("destination did not return part checksum for selected algorithm")
				break
			}
			destRaw, decodeErr := partAlgorithm.Decode(destDigest)
			if decodeErr != nil {
				partFailure = fmt.Errorf("destination returned invalid part checksum: %w", decodeErr)
				break
			}
			computedRaw := partHasher.Sum(nil)
			if !bytes.Equal(computedRaw, destRaw) {
				partFailure = fmt.Errorf("destination part %d checksum does not match source bytes", partNumber)
				break
			}
			if execution.plan.partState != nil {
				expectedRaw := execution.plan.partState.Parts[i].Digest
				if !bytes.Equal(computedRaw, expectedRaw) || !bytes.Equal(destRaw, expectedRaw) {
					partFailure = fmt.Errorf("replicated part %d checksum does not match authoritative source part digest", partNumber)
					break
				}
			}
		}
		completeParts = append(completeParts, completePartFromObjectPart(part))
	}
	execution.closeSource()
	if partFailure != nil {
		abortUpload()
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to replicate multipart object %s/%s(%s): %w", execution.bucket, execution.sourceInfo.Name, execution.sourceInfo.VersionID, partFailure))
		return replication.Failed
	}
	completeOpts := openstorgo.PutObjectOptions{
		ServerSideEncryption: execution.putOpts.ServerSideEncryption,
		Internal:             execution.putOpts.Internal,
	}
	completeInfo, completeErr := execution.core.CompleteMultipartUpload(ctx, execution.destination.Bucket, execution.object, uploadID, completeParts, completeOpts)
	if completeErr != nil {
		abortUpload()
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to complete replicated multipart object %s/%s(%s): %w", execution.bucket, execution.sourceInfo.Name, execution.sourceInfo.VersionID, completeErr))
		return replication.Failed
	}
	completedUpload = true
	if execution.plan.checksumMetadata != nil && !uploadInfoChecksumMatches(completeInfo, *execution.plan.checksumMetadata) {
		s.deps.logger().LogIf(ctx, fmt.Errorf("Destination completion checksum mismatch for %s/%s(%s)", execution.bucket, execution.sourceInfo.Name, execution.sourceInfo.VersionID))
		return replication.Failed
	}
	if verifyErr := verifyReplicatedDestination(ctx, execution.tgt, execution.destination, execution.object, execution.sourceInfo, execution.plan, false); verifyErr != nil {
		s.deps.logger().LogIf(ctx, fmt.Errorf("Destination metadata verification failed for %s/%s(%s): %w", execution.bucket, execution.sourceInfo.Name, execution.sourceInfo.VersionID, verifyErr))
		return replication.Failed
	}
	return replication.Completed
}

func (s *Sys) replicateSingleObject(ctx context.Context, execution *objectReplicationExecution) replication.StatusType {
	totalNodesCount := 1
	if s.deps.TotalNodes != nil {
		totalNodesCount = s.deps.TotalNodes()
	}
	if totalNodesCount == 0 {
		totalNodesCount = 1
	}
	var headerSize int
	for k, v := range execution.putOpts.Header() {
		headerSize += len(k) + len(v)
	}
	opts := &bandwidth.MonitorReaderOptions{
		Bucket:               execution.sourceInfo.Bucket,
		Object:               execution.sourceInfo.Name,
		HeaderSize:           headerSize,
		BandwidthBytesPerSec: execution.target.BandwidthLimit / int64(totalNodesCount),
		ClusterBandwidth:     execution.target.BandwidthLimit,
	}
	reader := bandwidth.NewMonitoredReader(ctx, s.deps.BandwidthMonitor, execution.sourceReader, opts)
	putInfo, putErr := execution.core.PutObject(ctx, execution.destination.Bucket, execution.object, reader, execution.plan.actualSize, "", "", execution.putOpts)
	execution.closeSource()
	if putErr != nil {
		s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to replicate for object %s/%s(%s): %w", execution.bucket, execution.sourceInfo.Name, execution.sourceInfo.VersionID, putErr))
		return replication.Failed
	}
	if execution.plan.checksumMetadata != nil && !uploadInfoChecksumMatches(putInfo, *execution.plan.checksumMetadata) {
		s.deps.logger().LogIf(ctx, fmt.Errorf("Destination PUT checksum mismatch for %s/%s(%s)", execution.bucket, execution.sourceInfo.Name, execution.sourceInfo.VersionID))
		return replication.Failed
	}
	if verifyErr := verifyReplicatedDestination(ctx, execution.tgt, execution.destination, execution.object, execution.sourceInfo, execution.plan, false); verifyErr != nil {
		s.deps.logger().LogIf(ctx, fmt.Errorf("Destination metadata verification failed for %s/%s(%s): %w", execution.bucket, execution.sourceInfo.Name, execution.sourceInfo.VersionID, verifyErr))
		return replication.Failed
	}
	return replication.Completed
}

func (s *Sys) replicateMetadataObject(ctx context.Context, execution *objectReplicationExecution) replication.StatusType {
	status := replication.Completed
	plan := execution.plan
	oi := execution.destInfo
	objInfo := execution.sourceInfo
	eventMismatch := false
	if plan.eventHold != nil {
		eventMismatch = !destinationEventHoldMatches(plan.eventHold, oi)
	} else if oi.Headers != nil && strings.TrimSpace(oi.Headers.Get(objectlock.AmzObjectLockEventHold)) != "" {
		eventMismatch = true
	}
	stateDiffers := replicationStateMetadataDiffers(plan, oi)
	metadataComparable := metadataComparableDiffers(objInfo, oi, plan.eventHold != nil)
	metadataDiffers := metadataComparable || stateDiffers
	if metadataDiffers {
		srcOpts := openstorgo.CopySrcOptions{Bucket: execution.destination.Bucket, Object: execution.object, VersionID: objInfo.VersionID}
		dstOpts := openstorgo.PutObjectOptions{Internal: replicationCopyInternalOptions(plan, objInfo)}
		if _, err := execution.core.CopyObject(ctx, execution.destination.Bucket, execution.object, execution.destination.Bucket, execution.object, getCopyObjMetadata(objInfo, execution.destination), srcOpts, dstOpts); err != nil {
			status = replication.Failed
			s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to replicate metadata for object %s/%s(%s): %s", execution.bucket, objInfo.Name, objInfo.VersionID, err))
		} else if !eventMismatch {
			if verifyErr := verifyReplicatedDestination(ctx, execution.tgt, execution.destination, execution.object, objInfo, plan, true); verifyErr != nil {
				status = replication.Failed
				s.deps.logger().LogIf(ctx, fmt.Errorf("Destination metadata verification failed for %s/%s(%s): %w", execution.bucket, objInfo.Name, objInfo.VersionID, verifyErr))
			}
		}
	}
	if status == replication.Completed && eventMismatch {
		if plan.eventHold == nil {
			status = replication.Failed
			s.deps.logger().LogIf(ctx, fmt.Errorf("Destination event hold state for %s/%s(%s) has no source state to replicate", execution.bucket, objInfo.Name, objInfo.VersionID))
		} else {
			putOpts, prepErr := putReplicationOpts(ctx, execution.destination, objInfo)
			if prepErr != nil {
				status = replication.Failed
				s.deps.logger().LogIf(ctx, prepErr)
			} else if err := execution.core.UpdateReplicationRetention(ctx, execution.destination.Bucket, execution.object, putOpts); err != nil {
				status = replication.Failed
				s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to replicate retention for object %s/%s(%s): %w", execution.bucket, objInfo.Name, objInfo.VersionID, err))
			} else if verifyErr := verifyReplicatedDestination(ctx, execution.tgt, execution.destination, execution.object, objInfo, plan, true); verifyErr != nil {
				status = replication.Failed
				s.deps.logger().LogIf(ctx, fmt.Errorf("Destination retention verification failed for %s/%s(%s): %w", execution.bucket, objInfo.Name, objInfo.VersionID, verifyErr))
			}
		}
	}
	return status
}

func (s *Sys) publishObjectReplicationResult(ctx context.Context, ri types.ReplicateObjectInfo, execution *objectReplicationExecution, objectAPI types.ObjectLayer, status replication.StatusType) {
	objInfo := execution.sourceInfo
	prevReplStatus := objInfo.ReplicationStatus
	updateInfo := objInfo.Clone()
	updateInfo.UserDefined[xhttp.AmzBucketReplicationStatus] = status.String()
	if updateInfo.UserTags != "" {
		updateInfo.UserDefined[xhttp.AmzObjectTagging] = updateInfo.UserTags
	}
	eventName := event.ObjectReplicationComplete
	if status == replication.Failed {
		eventName = event.ObjectReplicationFailed
	}
	if ri.OpType == replication.HealReplicationType || status == replication.Completed {
		if s.deps.UpdateReplicationMetadata != nil {
			if err := s.updateReplicationMetadataLocked(ctx, objectAPI, execution.bucket, execution.object, updateInfo, execution.action == replicateAll); err != nil {
				status = replication.Failed
				eventName = event.ObjectReplicationFailed
				s.deps.logger().LogIf(ctx, fmt.Errorf("Unable to update replication metadata for %s/%s(%s): %w", execution.bucket, objInfo.Name, objInfo.VersionID, err))
			}
		}
		opType := replication.MetadataReplicationType
		if execution.action == replicateAll {
			opType = replication.ObjectReplicationType
		}
		s.ReplicationStats.Update(execution.bucket, execution.plan.actualSize, status, prevReplStatus, opType)
		s.emitEvent(ctx, eventName, execution.bucket, objInfo)
	}
	if status == replication.Failed && ri.RetryCount < 1 {
		ri.OpType = replication.HealReplicationType
		ri.RetryCount++
		s.Replication.QueueReplicaTask(ctx, ri)
	}
}

// filterReplicationStatusMetadata filters replication status metadata for COPY
func FilterReplicationStatusMetadata(metadata map[string]string) map[string]string {
	// Copy on write
	dst := metadata
	var copied bool
	delKey := func(key string) {
		if _, ok := metadata[key]; !ok {
			return
		}
		if !copied {
			dst = make(map[string]string, len(metadata))
			for k, v := range metadata {
				dst[k] = v
			}
			copied = true
		}
		delete(dst, key)
	}

	delKey(xhttp.AmzBucketReplicationStatus)
	return dst
}

// ReplicationPool describes replication pool
type ReplicationPool struct {
	owner              *Sys
	once               sync.Once
	mu                 sync.Mutex
	size               int
	replicaCh          chan types.ReplicateObjectInfo
	replicaDeleteCh    chan types.DeletedObjectVersionInfo
	mrfReplicaCh       chan types.ReplicateObjectInfo
	mrfReplicaDeleteCh chan types.DeletedObjectVersionInfo
	killCh             chan struct{}
	wg                 sync.WaitGroup
	ctx                context.Context
	objLayer           types.ObjectLayer
}

// NewReplicationPool creates a pool of replication workers of specified size
func newReplicationPool(owner *Sys, ctx context.Context, o types.ObjectLayer, sz int) *ReplicationPool {
	pool := &ReplicationPool{
		owner:              owner,
		replicaCh:          make(chan types.ReplicateObjectInfo, 1000),
		replicaDeleteCh:    make(chan types.DeletedObjectVersionInfo, 1000),
		mrfReplicaCh:       make(chan types.ReplicateObjectInfo, 100000),
		mrfReplicaDeleteCh: make(chan types.DeletedObjectVersionInfo, 100000),
		ctx:                ctx,
		objLayer:           o,
	}
	pool.Resize(sz)
	// add long running worker for handling most recent failures/pending replications
	go pool.AddMRFWorker()
	return pool
}

// AddMRFWorker adds a pending/failed replication worker to handle requests that could not be queued
// to the other workers
func (p *ReplicationPool) AddMRFWorker() {
	for {
		select {
		case <-p.ctx.Done():
			return
		case oi, ok := <-p.mrfReplicaCh:
			if !ok {
				return
			}
			p.owner.ReplicateObject(p.ctx, oi, p.objLayer)
		case doi, ok := <-p.mrfReplicaDeleteCh:
			if !ok {
				return
			}
			p.owner.ReplicateDelete(p.ctx, doi, p.objLayer)
		}
	}
}

// AddWorker adds a replication worker to the pool
func (p *ReplicationPool) AddWorker() {
	defer p.wg.Done()
	for {
		select {
		case <-p.ctx.Done():
			return
		case oi, ok := <-p.replicaCh:
			if !ok {
				return
			}
			p.owner.ReplicateObject(p.ctx, oi, p.objLayer)
		case doi, ok := <-p.replicaDeleteCh:
			if !ok {
				return
			}
			p.owner.ReplicateDelete(p.ctx, doi, p.objLayer)
		case <-p.killCh:
			return
		}
	}

}

// Resize replication pool to new size
func (p *ReplicationPool) Resize(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()

	for p.size < n {
		p.size++
		p.wg.Add(1)
		go p.AddWorker()
	}
	for p.size > n {
		p.size--
		go func() { p.killCh <- struct{}{} }()
	}
}

func (p *ReplicationPool) QueueReplicaTask(ctx context.Context, ri types.ReplicateObjectInfo) {
	if p == nil {
		return
	}
	select {
	case <-ctx.Done():
		p.once.Do(func() {
			close(p.replicaCh)
			close(p.mrfReplicaCh)
		})
	case p.replicaCh <- ri:
	case p.mrfReplicaCh <- ri:
		// queue all overflows into the mrfReplicaCh to handle incoming pending/failed operations
	default:
	}
}

func (p *ReplicationPool) QueueReplicaDeleteTask(ctx context.Context, doi types.DeletedObjectVersionInfo) {
	if p == nil {
		return
	}
	select {
	case <-ctx.Done():
		p.once.Do(func() {
			close(p.replicaDeleteCh)
			close(p.mrfReplicaDeleteCh)
		})
	case p.replicaDeleteCh <- doi:
	case p.mrfReplicaDeleteCh <- doi:
		// queue all overflows into the mrfReplicaDeleteCh to handle incoming pending/failed operations
	default:
	}
}

func (s *Sys) InitBackgroundReplication(ctx context.Context, objectAPI types.ObjectLayer) {
	if s.deps.ObjectLayer == nil && s.deps.ObjectLayerFunc == nil {
		s.deps.ObjectLayer = objectAPI
	}
	s.Replication = newReplicationPool(s, ctx, objectAPI, s.deps.ReplicationWorkers)
	s.ReplicationStats = newReplicationStats(s.deps)
}

// get Reader from replication target if active-active replication is in place and
// this node returns a 404
func (s *Sys) ProxyGetToReplicationTarget(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, opts types.ObjectOptions) (gr *types.GetObjectReader, proxy bool) {
	tgt, oi, proxy, err := s.proxyHeadToRepTarget(ctx, bucket, object, opts)
	if !proxy || err != nil {
		return nil, false
	}
	if s.deps.NewGetObjectReader == nil {
		return nil, false
	}
	fn, off, length, err := s.deps.NewGetObjectReader(rs, oi, opts)
	if err != nil {
		return nil, false
	}
	gopts := openstorgo.GetObjectOptions{
		VersionID:            opts.VersionID,
		ServerSideEncryption: opts.ServerSideEncryption,
		Internal: openstorgo.AdvancedGetOptions{
			ReplicationProxyRequest: "true",
		},
	}
	// get correct offsets for encrypted object
	if off >= 0 && length >= 0 {
		if err := gopts.SetRange(off, off+length-1); err != nil {
			return nil, false
		}
	}
	// Make sure to match ETag when proxying.
	if err = gopts.SetMatchETag(oi.ETag); err != nil {
		return nil, false
	}
	c := openstorgo.Core{Client: tgt.Client}
	obj, _, _, err := c.GetObject(ctx, bucket, object, gopts)
	if err != nil {
		return nil, false
	}
	closeReader := func() { obj.Close() }

	reader, err := fn(obj, h, opts.CheckPrecondFn, closeReader)
	if err != nil {
		return nil, false
	}
	reader.ObjInfo = oi.Clone()
	return reader, true
}

// isProxyable returns true if replication config found for this bucket
func (s *Sys) IsProxyable(ctx context.Context, bucket string) bool {
	cfg, err := s.GetReplicationConfig(ctx, bucket)
	if err != nil {
		return false
	}
	dest := cfg.GetDestination()
	return dest.Bucket == bucket
}

func (s *Sys) proxyHeadToRepTarget(ctx context.Context, bucket, object string, opts types.ObjectOptions) (tgt *TargetClient, oi types.ObjectInfo, proxy bool, err error) {
	// this option is set when active-active replication is in place between site A -> B,
	// and site B does not have the object yet.
	if opts.ProxyRequest || (opts.ProxyHeaderSet && !opts.ProxyRequest) { // true only when site B sets OpenStorSourceProxyRequest header
		return nil, oi, false, nil
	}
	cfg, err := s.GetReplicationConfig(ctx, bucket)
	if err != nil {
		return nil, oi, false, err
	}
	dest := cfg.GetDestination()
	if dest.Bucket != bucket { // not active-active
		return nil, oi, false, err
	}
	ssec := false
	if opts.ServerSideEncryption != nil {
		ssec = opts.ServerSideEncryption.Type() == encrypt.SSEC
	}
	ropts := replication.ObjectOpts{
		Name: object,
		SSEC: ssec,
	}
	if !cfg.Replicate(ropts) { // no matching rule for object prefix
		return nil, oi, false, nil
	}
	tgt = s.Targets.GetRemoteTargetClient(ctx, cfg.RoleArn)
	if tgt == nil || tgt.isOffline() {
		return nil, oi, false, fmt.Errorf("target is offline or not configured")
	}

	gopts := openstorgo.GetObjectOptions{
		VersionID:            opts.VersionID,
		ServerSideEncryption: opts.ServerSideEncryption,
		Internal: openstorgo.AdvancedGetOptions{
			ReplicationProxyRequest: "true",
		},
	}

	objInfo, err := tgt.StatObject(ctx, dest.Bucket, object, gopts)
	if err != nil {
		return nil, oi, false, err
	}

	tags, _ := tags.MapToObjectTags(objInfo.UserTags)
	oi = types.ObjectInfo{
		Bucket:            bucket,
		Name:              object,
		ModTime:           objInfo.LastModified,
		Size:              objInfo.Size,
		ETag:              objInfo.ETag,
		VersionID:         objInfo.VersionID,
		IsLatest:          objInfo.IsLatest,
		DeleteMarker:      objInfo.IsDeleteMarker,
		ContentType:       objInfo.ContentType,
		Expires:           objInfo.Expires,
		StorageClass:      objInfo.StorageClass,
		ReplicationStatus: replication.StatusType(objInfo.ReplicationStatus),
		UserTags:          tags.String(),
	}
	oi.UserDefined = make(map[string]string, len(objInfo.Metadata))
	for k, v := range objInfo.Metadata {
		oi.UserDefined[k] = v[0]
	}
	ce, ok := oi.UserDefined[xhttp.ContentEncoding]
	if !ok {
		ce, ok = oi.UserDefined[strings.ToLower(xhttp.ContentEncoding)]
	}
	if ok {
		oi.ContentEncoding = ce
	}
	return tgt, oi, true, nil
}

// get object info from replication target if active-active replication is in place and
// this node returns a 404
func (s *Sys) ProxyHeadToReplicationTarget(ctx context.Context, bucket, object string, opts types.ObjectOptions) (oi types.ObjectInfo, proxy bool, err error) {
	_, oi, proxy, err = s.proxyHeadToRepTarget(ctx, bucket, object, opts)
	return oi, proxy, err
}

func (s *Sys) ScheduleReplication(ctx context.Context, objInfo types.ObjectInfo, o types.ObjectLayer, sync bool, opType replication.Type) {
	if sync {
		s.ReplicateObject(ctx, types.ReplicateObjectInfo{ObjectInfo: objInfo, OpType: opType}, o)
	} else {
		s.Replication.QueueReplicaTask(s.deps.context(), types.ReplicateObjectInfo{ObjectInfo: objInfo, OpType: opType})
	}
	if sz, err := crypto.GetActualSize(objInfo); err == nil {
		s.ReplicationStats.Update(objInfo.Bucket, sz, objInfo.ReplicationStatus, replication.StatusType(""), opType)
	}
}

func (s *Sys) ScheduleReplicationDelete(_ context.Context, dv types.DeletedObjectVersionInfo, _ types.ObjectLayer, _ bool) {
	s.Replication.QueueReplicaDeleteTask(s.deps.context(), dv)
	s.ReplicationStats.Update(dv.Bucket, 0, replication.Pending, replication.StatusType(""), replication.DeleteReplicationType)
}

func (s *Sys) emitEvent(ctx context.Context, eventName event.Name, bucket string, obj types.ObjectInfo) {
	if s.deps.SendEvent != nil {
		s.deps.SendEvent(ctx, eventName, bucket, obj, "Internal: [Replication]")
	}
}
