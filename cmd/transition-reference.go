package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"

	openstorgo "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/madmin"
)

// transitionDeletionPending binds an irreversible delete to the exact durable
// destination. A malformed or mismatched record must never authorize deletion.
func transitionDeletionPending(oi types.ObjectInfo) (bool, error) {
	raw := oi.UserDefined[types.TransitionDeleteIntentKey]
	if raw == "" {
		return false, nil
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	value, err := decodeUniqueBucketJSON(decoder, 0)
	fields, ok := value.(map[string]interface{})
	if err != nil || !ok || !bucketJSONKeys(fields, "arn", "key", "versionId", "storageClass") {
		return false, fmt.Errorf("invalid persisted transition deletion intent")
	}
	var intent types.TransitionedObject
	if json.Unmarshal([]byte(raw), &intent) != nil || !intent.Validate() || oi.DeleteMarker ||
		(oi.TransitionStatus != lifecycle.TransitionPending && oi.TransitionStatus != lifecycle.TransitionComplete) ||
		oi.TransitionedObject == nil || intent != *oi.TransitionedObject {
		return false, fmt.Errorf("transition deletion intent does not match its persisted destination")
	}
	return true, nil
}

// lifecycleTransitionSupported bounds the durable target protocol to backends
// that share the bucket metadata transaction used by conditional settings.
func lifecycleTransitionSupported(object types.ObjectLayer) bool {
	backend, ok := object.(*xl.ErasureServerPools)
	return ok && backend.SinglePool() && !globalIsDistErasure
}

func lifecycleTargetLock(objAPI types.ObjectLayer, bucket string) storagelock.RWLocker {
	return objAPI.NewNSLock(types.OpenStorMetaBucket, types.PathJoin(bucketConfigPrefix, bucket, ".targets.lock"))
}

func lifecycleObjectOpts(oi types.ObjectInfo) lifecycle.ObjectOpts {
	return lifecycle.ObjectOpts{
		Name: oi.Name, UserTags: oi.UserTags, ModTime: oi.ModTime,
		VersionID: oi.VersionID, IsLatest: oi.IsLatest, DeleteMarker: oi.DeleteMarker,
		NumVersions: oi.NumVersions, SuccessorModTime: oi.SuccessorModTime,
		TransitionStatus: oi.TransitionStatus, RestoreOngoing: oi.RestoreOngoing,
		RestoreExpires: oi.RestoreExpires,
	}
}

// Legacy records have no durable destination. Only an unambiguous matching
// current-transition target can be used; a missing or ambiguous configuration
// fails without changing source metadata or guessing another destination.
func transitionReference(ctx context.Context, bucket, object string, oi types.ObjectInfo) (*types.TransitionedObject, error) {
	if oi.TransitionedObject != nil {
		if !oi.TransitionedObject.Validate() {
			return nil, fmt.Errorf("invalid persisted transition reference")
		}
		ref := *oi.TransitionedObject
		return &ref, nil
	}
	if oi.UserDefined[types.TransitionReferenceKey] != "" {
		return nil, fmt.Errorf("corrupt persisted transition reference")
	}
	lc, err := globalLifecycleSys.Get(bucket)
	if err != nil {
		return nil, err
	}
	var ref *types.TransitionedObject
	for _, rule := range lc.FilterActionableRules(lifecycleObjectOpts(oi)) {
		if rule.Transition.StorageClass == "" {
			continue
		}
		arn := globalBucketTargetSys.GetRemoteArnWithLabel(ctx, bucket, rule.Transition.StorageClass)
		if arn == nil || arn.Type != madmin.ILMService {
			return nil, types.BucketRemoteTargetNotFound{Bucket: bucket}
		}
		if ref != nil && ref.ARN != arn.String() {
			return nil, fmt.Errorf("legacy transition destination is ambiguous")
		}
		ref = &types.TransitionedObject{ARN: arn.String(), Key: object, VersionID: oi.VersionID, StorageClass: rule.Transition.StorageClass}
	}
	if ref == nil {
		return nil, types.BucketRemoteTargetNotFound{Bucket: bucket}
	}
	return ref, nil
}

func transitionClient(ctx context.Context, sourceBucket string, ref *types.TransitionedObject) (*TargetClient, string, error) {
	if !ref.Validate() {
		return nil, "", fmt.Errorf("invalid transition reference")
	}
	arn, _ := madmin.ParseARN(ref.ARN)
	clnt := globalBucketTargetSys.GetRemoteTargetClientForBucket(ctx, sourceBucket, ref.ARN)
	if clnt == nil {
		return nil, "", types.BucketRemoteTargetNotFound{Bucket: arn.Bucket}
	}
	return clnt, arn.Bucket, nil
}

func isRemoteObjectMissing(err error) bool {
	code := openstorgo.ToErrorResponse(err).Code
	return code == "NoSuchKey" || code == "NoSuchVersion" || code == "NoSuchObject"
}

// The backend invokes this while holding the source object's write lock and
// before removing its metadata. A failed remote operation leaves the durable
// reference available for a retry. Creating a source delete marker retains the
// old version and therefore must not delete its remote data.
func cleanupTransitionBeforeDelete(ctx context.Context, oi types.ObjectInfo, opts types.ObjectOptions) error {
	if opts.TransitionStatus != "" || oi.TransitionStatus == "" || oi.DeleteMarker ||
		(!opts.VersionPurgeStatus.Empty() && opts.VersionPurgeStatus != types.Complete) ||
		(opts.VersionID == "" && (opts.Versioned || opts.VersionSuspended && types.NormalizeTransitionVersion(oi.VersionID) != "")) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ref, err := transitionReference(ctx, oi.Bucket, oi.Name, oi)
	if err != nil {
		return err
	}
	pending, err := transitionDeletionPending(oi)
	if err != nil {
		return err
	}
	clnt, bucket, err := transitionClient(ctx, oi.Bucket, ref)
	if err != nil {
		return err
	}
	// A pending upload can have committed before its acknowledgement was lost.
	// Its unique key and deterministic native version ID still identify it.
	if oi.TransitionStatus == lifecycle.TransitionPending {
		remote, serr := clnt.StatObject(ctx, bucket, ref.Key, openstorgo.StatObjectOptions{VersionID: ref.VersionID})
		if isRemoteObjectMissing(serr) && ref.VersionID != "" {
			remote, serr = clnt.StatObject(ctx, bucket, ref.Key, openstorgo.StatObjectOptions{})
		}
		if serr != nil {
			if isRemoteObjectMissing(serr) {
				return nil
			}
			return serr
		}
		if remote.Size != oi.Size || !remoteTransitionIdentity(remote.Metadata, ref.Key) {
			return fmt.Errorf("remote transition identity does not match source")
		}
		ref.VersionID = remote.VersionID
	}
	if !pending {
		// Persist the irreversible operation before touching the tier. If the
		// subsequent local commit fails, scanning can finish without relying on
		// the continued existence of the lifecycle rule or a remote HEAD guess.
		obj := newObjectLayerFn()
		if obj == nil {
			return types.ErrServerNotInitialized
		}
		intent, err := json.Marshal(ref)
		if err != nil {
			return err
		}
		_, err = obj.PutObjectMetadata(ctx, oi.Bucket, oi.Name, types.ObjectOptions{
			VersionID: oi.VersionID, MTime: oi.ModTime, NoLock: true,
			TransitionExpected: &oi, TransitionedObject: ref,
			UserDefined: map[string]string{types.TransitionDeleteIntentKey: string(intent)},
		})
		if err != nil {
			return err
		}
	}
	err = clnt.RemoveObject(ctx, bucket, ref.Key, openstorgo.RemoveObjectOptions{VersionID: ref.VersionID})
	if isRemoteObjectMissing(err) {
		return nil
	}
	return err
}

func remoteTransitionIdentity(meta map[string][]string, key string) bool {
	for name, values := range meta {
		if strings.EqualFold(name, "X-Amz-Meta-"+types.TransitionIdentityMetadata) && len(values) == 1 && values[0] == key {
			return true
		}
	}
	return false
}
