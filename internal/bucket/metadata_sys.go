/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package bucket

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/openstor/openstor/internal/storage/types"

	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	bucketsse "github.com/openstor/openstor/pkg/bucket/encryption"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/bucket/versioning"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/madmin"
	"github.com/openstor/openstor/pkg/sync/errgroup"
)

// BucketMetadataSys captures all bucket metadata for a given cluster.
type BucketMetadataSys struct {
	sync.RWMutex
	metadataMap map[string]BucketMetadata
	owner       *Sys
}

// Remove bucket metadata from memory.
func (sys *BucketMetadataSys) Remove(bucket string) {
	sys.Lock()
	delete(sys.metadataMap, bucket)
	if sys.owner.deps.BandwidthMonitor != nil {
		sys.owner.deps.BandwidthMonitor.DeleteBucket(bucket)
	}
	sys.Unlock()
}

// Set - sets a new metadata in-memory.
// Only a shallow copy is saved and fields with references
// cannot be modified without causing a race condition,
// so they should be replaced atomically and not appended to, etc.
// Data is not persisted to disk.
func (sys *BucketMetadataSys) Set(bucket string, meta BucketMetadata) {

	if bucket != types.OpenStorMetaBucket {
		sys.Lock()
		sys.metadataMap[bucket] = meta
		sys.Unlock()
	}
}

// Update update bucket metadata for the specified config file.
// The configData data should not be modified after being sent here.
func (sys *BucketMetadataSys) Update(bucket string, configFile string, configData []byte) error {
	return sys.update(sys.owner.deps.context(), bucket, configFile, configData, "", nil)
}

// UpdateWithContext also supports an optional revision checked inside the same
// transaction as persistence. An empty revision preserves legacy semantics.
func (sys *BucketMetadataSys) UpdateWithContext(ctx context.Context, bucket, configFile string, configData []byte, expected string) error {
	return sys.update(ctx, bucket, configFile, configData, expected, nil)
}

func (sys *BucketMetadataSys) update(ctx context.Context, bucket string, configFile string, configData []byte, expected string, commit *ConfigCommit) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	objAPI := sys.owner.deps.objectLayer()
	if objAPI == nil {
		return types.ErrServerNotInitialized
	}

	if expected != "" && !sys.owner.deps.BucketConfigSupported(configFile) {
		return types.NotImplemented{}
	}

	if bucket == types.OpenStorMetaBucket {
		return types.ErrInvalidArgument
	}

	// Serialize the complete metadata read/modify/write, including updates to
	// different settings. This key differs from the metadata object's own lock.
	lock := objAPI.NewNSLock(types.OpenStorMetaBucket, MetadataTransactionKey(bucket))
	ctx, err := lock.GetLock(ctx, newMetadataLockTimeout())
	if err != nil {
		return err
	}
	locked := true
	defer func() {
		if locked {
			lock.Unlock()
		}
	}()
	if _, err := objAPI.GetBucketInfo(ctx, bucket); err != nil {
		return err
	}

	meta, err := sys.owner.loadBucketMetadataUnlocked(ctx, objAPI, bucket)
	if err != nil {
		return err
	}

	if expected != "" && ConfigRevision(configFile, ConfigBytes(meta, configFile)) != expected {
		return types.PreConditionFailed{}
	}

	switch configFile {
	case BucketPolicyConfig:
		meta.PolicyConfigJSON = configData
	case BucketNotificationConfig:
		meta.NotificationConfigXML = configData
	case BucketLifecycleConfig:
		meta.LifecycleConfigXML = configData
	case BucketSSEConfig:
		meta.EncryptionConfigXML = configData
	case BucketTaggingConfig:
		meta.TaggingConfigXML = configData
	case BucketQuotaConfigFile:
		meta.QuotaConfigJSON = configData
	case ObjectLockConfig:
		if !sys.owner.deps.IsErasure && !sys.owner.deps.IsDistErasure && !sys.owner.deps.BucketMetadataErasureBackend(objAPI) {
			return types.NotImplemented{}
		}
		meta.ObjectLockConfigXML = configData
	case BucketVersioningConfig:
		if !sys.owner.deps.IsErasure && !sys.owner.deps.IsDistErasure && !sys.owner.deps.BucketMetadataErasureBackend(objAPI) {
			return types.NotImplemented{}
		}
		requested, err := versioning.ParseConfig(bytes.NewReader(configData))
		if err != nil {
			return err
		}
		// A peer's cache may lag a different setting. Recheck dependencies in
		// the same fresh transaction that will commit the versioning document.
		if requested.Suspended() && ((meta.objectLockConfig != nil && meta.objectLockConfig.ObjectLockEnabled == "Enabled") || meta.replicationConfig != nil) {
			return ErrBucketConfigInvalidState
		}
		meta.VersioningConfigXML = configData
	case BucketReplicationConfig:
		if !sys.owner.deps.IsErasure && !sys.owner.deps.IsDistErasure && !sys.owner.deps.BucketMetadataErasureBackend(objAPI) {
			return types.NotImplemented{}
		}
		// Replication's handler checks versioning before reading the body and
		// contacting its destination. A concurrent suspension may have won
		// since that check, so validate the fresh state inside this transaction.
		if len(configData) != 0 && (meta.versioningConfig == nil || !meta.versioningConfig.Enabled()) {
			return ErrBucketConfigInvalidState
		}
		meta.ReplicationConfigXML = configData
	case BucketTargetsFile:
		meta.BucketTargetsConfigJSON, meta.BucketTargetsConfigMetaJSON, err = encryptBucketMetadata(sys.owner.deps.KMS, meta.Name, configData, bucketTargetsCtx(meta.Name))
		if err != nil {
			return fmt.Errorf("Error encrypting bucket target metadata %w", err)
		}
	default:
		return fmt.Errorf("Unknown bucket %s metadata update requested %s", bucket, configFile)
	}

	if err := meta.Save(ctx, objAPI, sys.owner.deps.KMS); err != nil {
		return err
	}

	if commit != nil {
		data := ConfigBytes(meta, configFile)
		commit.Revision, commit.Exists = ConfigRevision(configFile, data), len(data) != 0
	}
	sys.Set(bucket, meta)
	// A peer reload acquires this same distributed lock. Release it before
	// waiting for peer acknowledgments. Persistence/cache/ACK are captured.
	lock.Unlock()
	locked = false
	if sys.owner.deps.NotifyLoadBucketMetadata != nil {
		sys.owner.deps.NotifyLoadBucketMetadata(ctx, bucket)
	}

	return nil
}

// Get metadata for a bucket.
// If no metadata exists types.ErrConfigNotFound is returned and a new metadata is returned.
// Only a shallow copy is returned, so referenced data should not be modified,
// but can be replaced atomically.
//
// This function should only be used with
// - GetBucketInfo
// - ListBuckets
// For all other bucket specific metadata, use the relevant
// calls implemented specifically for each of those features.
func (sys *BucketMetadataSys) Get(bucket string) (BucketMetadata, error) {
	if bucket == types.OpenStorMetaBucket {
		return NewBucketMetadata(bucket), types.ErrConfigNotFound
	}

	sys.RLock()
	defer sys.RUnlock()

	meta, ok := sys.metadataMap[bucket]
	if !ok {
		return NewBucketMetadata(bucket), types.ErrConfigNotFound
	}

	return meta, nil
}

// GetVersioningConfig returns configured versioning config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetVersioningConfig(bucket string) (*versioning.Versioning, error) {
	meta, err := sys.GetConfig(bucket)
	if err != nil {
		return nil, err
	}
	return meta.versioningConfig, nil
}

// GetTaggingConfig returns configured tagging config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetTaggingConfig(bucket string) (*tags.Tags, error) {
	meta, err := sys.GetConfig(bucket)
	if err != nil {
		if errors.Is(err, types.ErrConfigNotFound) {
			return nil, types.BucketTaggingNotFound{Bucket: bucket}
		}
		return nil, err
	}
	if meta.taggingConfig == nil {
		return nil, types.BucketTaggingNotFound{Bucket: bucket}
	}
	return meta.taggingConfig, nil
}

// GetObjectLockConfig returns configured object lock config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetObjectLockConfig(bucket string) (*objectlock.Config, error) {
	meta, err := sys.GetConfig(bucket)
	if err != nil {
		if errors.Is(err, types.ErrConfigNotFound) {
			return nil, types.BucketObjectLockConfigNotFound{Bucket: bucket}
		}
		return nil, err
	}
	if meta.objectLockConfig == nil {
		return nil, types.BucketObjectLockConfigNotFound{Bucket: bucket}
	}
	return meta.objectLockConfig, nil
}

// GetLifecycleConfig returns configured lifecycle config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetLifecycleConfig(bucket string) (*lifecycle.Lifecycle, error) {
	meta, err := sys.GetConfig(bucket)
	if err != nil {
		if errors.Is(err, types.ErrConfigNotFound) {
			return nil, types.BucketLifecycleNotFound{Bucket: bucket}
		}
		return nil, err
	}
	if meta.lifecycleConfig == nil {
		return nil, types.BucketLifecycleNotFound{Bucket: bucket}
	}
	return meta.lifecycleConfig, nil
}

// GetNotificationConfig returns configured notification config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetNotificationConfig(bucket string) (*event.Config, error) {

	meta, err := sys.GetConfig(bucket)
	if err != nil {
		return nil, err
	}
	return meta.notificationConfig, nil
}

// GetSSEConfig returns configured SSE config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetSSEConfig(bucket string) (*bucketsse.BucketSSEConfig, error) {
	meta, err := sys.GetConfig(bucket)
	if err != nil {
		if errors.Is(err, types.ErrConfigNotFound) {
			return nil, types.BucketSSEConfigNotFound{Bucket: bucket}
		}
		return nil, err
	}
	if meta.sseConfig == nil {
		return nil, types.BucketSSEConfigNotFound{Bucket: bucket}
	}
	return meta.sseConfig, nil
}

// GetPolicyConfig returns configured bucket policy
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetPolicyConfig(bucket string) (*policy.Policy, error) {

	meta, err := sys.GetConfig(bucket)
	if err != nil {
		if errors.Is(err, types.ErrConfigNotFound) {
			return nil, types.BucketPolicyNotFound{Bucket: bucket}
		}
		return nil, err
	}
	if meta.policyConfig == nil {
		return nil, types.BucketPolicyNotFound{Bucket: bucket}
	}
	return meta.policyConfig, nil
}

// GetQuotaConfig returns configured bucket quota
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetQuotaConfig(bucket string) (*madmin.BucketQuota, error) {
	meta, err := sys.GetConfig(bucket)
	if err != nil {
		return nil, err
	}
	return meta.quotaConfig, nil
}

// GetReplicationConfig returns configured bucket replication config
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetReplicationConfig(_ context.Context, bucket string) (*replication.Config, error) {
	meta, err := sys.GetConfig(bucket)
	if err != nil {
		if errors.Is(err, types.ErrConfigNotFound) {
			return nil, types.BucketReplicationConfigNotFound{Bucket: bucket}
		}
		return nil, err
	}

	if meta.replicationConfig == nil {
		return nil, types.BucketReplicationConfigNotFound{Bucket: bucket}
	}
	return meta.replicationConfig, nil
}

// GetBucketTargetsConfig returns configured bucket targets for this bucket
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetBucketTargetsConfig(bucket string) (*madmin.BucketTargets, error) {
	meta, err := sys.GetConfig(bucket)
	if err != nil {
		return nil, err
	}
	if meta.bucketTargetConfig == nil {
		return nil, types.BucketRemoteTargetNotFound{Bucket: bucket}
	}
	return meta.bucketTargetConfig, nil
}

// GetBucketTarget returns the target for the bucket and arn.
func (sys *BucketMetadataSys) GetBucketTarget(bucket string, arn string) (madmin.BucketTarget, error) {
	targets, err := sys.GetBucketTargetsConfig(bucket)
	if err != nil {
		return madmin.BucketTarget{}, err
	}
	for _, t := range targets.Targets {
		if t.Arn == arn {
			return t, nil
		}
	}
	return madmin.BucketTarget{}, types.ErrConfigNotFound
}

// GetConfig returns a specific configuration from the bucket metadata.
// The returned object may not be modified.
func (sys *BucketMetadataSys) GetConfig(bucket string) (BucketMetadata, error) {
	objAPI := sys.owner.deps.objectLayer()
	if objAPI == nil {
		return NewBucketMetadata(bucket), types.ErrServerNotInitialized
	}

	if bucket == types.OpenStorMetaBucket {
		return NewBucketMetadata(bucket), types.ErrInvalidArgument
	}

	sys.RLock()
	meta, ok := sys.metadataMap[bucket]
	sys.RUnlock()
	if ok {
		return meta, nil
	}
	return sys.loadConfig(sys.owner.deps.context(), objAPI, bucket)
}

// Loading can write migrations. Publish the resulting cache before releasing
// the transaction, so an older load cannot overwrite a newer committed cache.
func (sys *BucketMetadataSys) loadConfig(ctx context.Context, obj types.ObjectLayer, bucket string) (BucketMetadata, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if sys.owner.deps.BucketMetadataTransactionSupported != nil && sys.owner.deps.BucketMetadataTransactionSupported(obj) {
		lock := obj.NewNSLock(types.OpenStorMetaBucket, MetadataTransactionKey(bucket))
		locked, err := lock.GetLock(ctx, newMetadataLockTimeout())
		if err != nil {
			return NewBucketMetadata(bucket), err
		}
		ctx = locked
		defer lock.Unlock()
		if _, err := obj.GetBucketInfo(ctx, bucket); err != nil {
			return NewBucketMetadata(bucket), err
		}
	}
	meta, err := sys.owner.loadBucketMetadataUnlocked(ctx, obj, bucket)
	if err == nil {
		sys.Set(bucket, meta)
	}
	return meta, err
}

// Init - initializes bucket metadata system for all buckets.
func (sys *BucketMetadataSys) Init(ctx context.Context, buckets []types.BucketInfo, objAPI types.ObjectLayer) error {
	if objAPI == nil {
		return types.ErrServerNotInitialized
	}

	// Load bucket metadata sys in background
	go sys.load(ctx, buckets, objAPI)
	return nil
}

// concurrently load bucket metadata to speed up loading bucket metadata.
func (sys *BucketMetadataSys) ConcurrentLoad(ctx context.Context, buckets []types.BucketInfo, objAPI types.ObjectLayer) {
	g := errgroup.WithNErrs(len(buckets))
	for index := range buckets {
		index := index
		g.Go(func() error {
			_, _ = objAPI.HealBucket(ctx, buckets[index].Name, madmin.HealOpts{
				// Ensure heal opts for bucket metadata be deep healed all the time.
				ScanMode: madmin.HealDeepScan,
			})
			_, err := sys.loadConfig(ctx, objAPI, buckets[index].Name)
			if err != nil {
				return err
			}
			return nil
		}, index)
	}
	for _, err := range g.Wait() {
		if err != nil {
			sys.owner.deps.logger().LogIf(ctx, err)
		}
	}
}

// Loads bucket metadata for all buckets into BucketMetadataSys.
func (sys *BucketMetadataSys) load(ctx context.Context, buckets []types.BucketInfo, objAPI types.ObjectLayer) {
	count := 100 // load 100 bucket metadata at a time.
	for {
		if len(buckets) < count {
			sys.ConcurrentLoad(ctx, buckets, objAPI)
			return
		}
		sys.ConcurrentLoad(ctx, buckets[:count], objAPI)
		buckets = buckets[count:]
	}
}

// Reset the state of the BucketMetadataSys.
func (sys *BucketMetadataSys) Reset() {
	sys.Lock()
	for k := range sys.metadataMap {
		delete(sys.metadataMap, k)
	}
	sys.Unlock()
}

// UpdateConditional updates a bucket configuration and returns the commit revision.
func (sys *BucketMetadataSys) UpdateConditional(ctx context.Context, bucket, configFile string, configData []byte, expected string) (ConfigCommit, error) {
	var commit ConfigCommit
	err := sys.update(ctx, bucket, configFile, configData, expected, &commit)
	return commit, err
}

// LoadConfig loads fresh bucket metadata under the metadata transaction lock.
func (sys *BucketMetadataSys) LoadConfig(ctx context.Context, obj types.ObjectLayer, bucket string) (BucketMetadata, error) {
	return sys.loadConfig(ctx, obj, bucket)
}
