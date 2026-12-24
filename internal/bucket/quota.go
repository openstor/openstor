package bucket

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/madmin"
)

// moved from cmd/bucket-quota.go

// BucketQuotaSys - map of bucket and quota configuration.
type BucketQuotaSys struct {
	bucketStorageCache types.TimedValue
	owner              *Sys
}

// Get - Get quota configuration.
func (sys *BucketQuotaSys) Get(bucketName string) (*madmin.BucketQuota, error) {
	return sys.owner.Metadata.GetQuotaConfig(bucketName)
}

// parseBucketQuota parses BucketQuota from json
func ParseBucketQuota(_ string, data []byte) (quotaCfg *madmin.BucketQuota, err error) {
	quotaCfg = &madmin.BucketQuota{}
	if err = json.Unmarshal(data, quotaCfg); err != nil {
		return quotaCfg, err
	}
	if !quotaCfg.IsValid() {
		return quotaCfg, fmt.Errorf("Invalid quota config %#v", quotaCfg)
	}
	return
}

func (sys *BucketQuotaSys) check(ctx context.Context, bucket string, size int64) error {
	objAPI := sys.owner.deps.objectLayer()
	if objAPI == nil {
		return types.ErrServerNotInitialized
	}

	sys.bucketStorageCache.Once.Do(func() {
		sys.bucketStorageCache.TTL = 1 * time.Second
		sys.bucketStorageCache.Update = func() (interface{}, error) {
			ctx, done := context.WithTimeout(context.Background(), 5*time.Second)
			defer done()
			if sys.owner.deps.LoadDataUsage == nil {
				return madmin.DataUsageInfo{}, nil
			}
			return sys.owner.deps.LoadDataUsage(ctx, objAPI)
		}
	})

	q, err := sys.Get(bucket)
	if err != nil {
		return err
	}

	if q != nil && q.Type == madmin.HardQuota && q.Quota > 0 {
		v, err := sys.bucketStorageCache.Get()
		if err != nil {
			return err
		}

		dui := v.(madmin.DataUsageInfo)

		bui, ok := dui.BucketsUsage[bucket]
		if !ok {
			// bucket not found, cannot enforce quota
			// call will fail anyways later.
			return nil
		}

		if (bui.Size + uint64(size)) >= q.Quota {
			return types.BucketQuotaExceeded{Bucket: bucket}
		}
	}

	return nil
}

func (s *Sys) EnforceBucketQuota(ctx context.Context, bucket string, size int64) error {
	if size < 0 {
		return nil
	}
	return s.Quota.check(ctx, bucket, size)
}

// enforceFIFOQuota deletes objects in FIFO order until sufficient objects
// have been deleted so as to bring bucket usage within quota.
func (s *Sys) EnforceFIFOQuotaBucket(ctx context.Context, objectAPI types.ObjectLayer, bucket string, bui madmin.BucketUsageInfo) {
	// Check if the current bucket has quota restrictions, if not skip it
	cfg, err := s.Quota.Get(bucket)
	if err != nil {
		return
	}

	if cfg.Type != madmin.FIFOQuota {
		return
	}

	var toFree uint64
	if bui.Size > cfg.Quota && cfg.Quota > 0 {
		toFree = bui.Size - cfg.Quota
	}

	if toFree <= 0 {
		return
	}

	// Allocate new results channel to receive ObjectInfo.
	objInfoCh := make(chan types.ObjectInfo)

	versioned := s.Versioning.Enabled(bucket)

	// Walk through all objects
	if err := objectAPI.Walk(ctx, bucket, "", objInfoCh, types.ObjectOptions{WalkVersions: versioned}); err != nil {
		s.deps.logger().LogIf(ctx, err)
		return
	}

	// reuse the fileScorer used by disk cache to score entries by
	// ModTime to find the oldest objects in bucket to delete. In
	// the context of bucket quota enforcement - number of hits are
	// irrelevant.
	scorer, err := newQuotaObjectScorer(toFree, time.Now().Unix(), 1)
	if err != nil {
		s.deps.logger().LogIf(ctx, err)
		return
	}

	rcfg, _ := s.ObjectLock.Get(bucket)
	for obj := range objInfoCh {
		if obj.DeleteMarker {
			// Delete markers are automatically added for FIFO purge.
			scorer.addFileWithObjInfo(obj, 1)
			continue
		}
		// skip objects currently under retention
		if rcfg.LockEnabled && s.EnforceRetentionForDeletion(ctx, obj) {
			continue
		}
		scorer.addFileWithObjInfo(obj, 1)
	}

	// If we saw less than quota we are good.
	if scorer.seenBytes <= cfg.Quota {
		return
	}
	// Calculate how much we want to delete now.
	toFreeNow := scorer.seenBytes - cfg.Quota
	// We were less over quota than we thought. Adjust so we delete less.
	// If we are more over, leave it for the next run to pick up.
	if toFreeNow < toFree {
		if !scorer.adjustSaveBytes(int64(toFreeNow) - int64(toFree)) {
			// We got below or at quota.
			return
		}
	}

	var objects []types.ObjectToDelete
	numKeys := len(scorer.fileObjInfos())
	for i, obj := range scorer.fileObjInfos() {
		objects = append(objects, types.ObjectToDelete{
			ObjectName: obj.Name,
			VersionID:  obj.VersionID,
		})
		if len(objects) < MaxDeleteList && (i < numKeys-1) {
			// skip deletion until MaxDeleteList or end of slice
			continue
		}

		if len(objects) == 0 {
			break
		}

		// Deletes a list of objects.
		_, deleteErrs := objectAPI.DeleteObjects(ctx, bucket, objects, types.ObjectOptions{
			Versioned: versioned,
		})
		for i := range deleteErrs {
			if deleteErrs[i] != nil {
				s.deps.logger().LogIf(ctx, deleteErrs[i])
				continue
			}

			// Notify object deleted event.
			if s.deps.SendEvent != nil {
				s.deps.SendEvent(ctx, event.ObjectRemovedDelete, bucket, obj, "Internal: [FIFO-QUOTA-EXPIRY]")
			}
		}
		objects = nil
	}
}
