/*
 * MinIO Cloud Storage, (C) 2016-2020 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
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

package cmd

import (
	"context"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"io"
	"time"

	"github.com/openstor/openstor/internal/storage/fs"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/color"
	"github.com/openstor/openstor/pkg/madmin"
)

func newFSConfig() fs.Config {
	return fs.Config{
		Logger:                      globalLogger,
		OperationTimeout:            globalOperationTimeout,
		OSync:                       globalFSOSync,
		DefaultStorageClass:         globalOpenStorDefaultStorageClass,
		LookupTimeout:               30 * time.Minute,
		StaleUploadsCleanupInterval: GlobalStaleUploadsCleanupInterval,
		StaleUploadsExpiry:          GlobalStaleUploadsExpiry,
		Debug:                       serverDebugLog,
		BucketMetadata:              fsBucketMetadataHooks{},
		Runtime:                     fsRuntimeHooks{},
	}
}

type fsBucketMetadataHooks struct{}

func (fsBucketMetadataHooks) CreateBucket(ctx context.Context, api types.ObjectLayer, bucket string) error {
	meta := newBucketMetadata(bucket)
	if err := meta.Save(ctx, api); err != nil {
		return err
	}
	globalBucketMetadataSys.Set(bucket, meta)
	return nil
}

func (fsBucketMetadataHooks) DeleteBucket(ctx context.Context, api types.ObjectLayer, bucket string) error {
	return deleteBucketMetadata(ctx, api, bucket)
}

func (fsBucketMetadataHooks) CreatedTime(bucket string) (time.Time, bool) {
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err == nil {
		return meta.Created, true
	}
	return time.Time{}, false
}

func (fsBucketMetadataHooks) TransactionKey(bucket string) string {
	return bucketpkg.MetadataTransactionKey(bucket)
}

type fsRuntimeHooks struct{}

func (fsRuntimeHooks) ScanBucket(ctx context.Context, api types.ObjectLayer, fsPath, bucket string, cache types.DataUsageCache) (types.DataUsageCache, error) {
	if lc, err := globalLifecycleSys.Get(bucket); err == nil && lc.HasActiveRules("", true) {
		if serverDebugLog {
			globalLogger.Info(color.Green("scanBucket:") + " lifecycle: Active rules found")
		}
		cache.Info.LifeCycle = lc
	}

	provider, ok := api.(*fs.FSObjects)
	if !ok {
		return cache, types.ErrInvalidArgument
	}
	return cmdXLRuntime().ScanDataFolder(ctx, fsPath, cache, func(item *xl.ScannerItem) (types.SizeSummary, error) {
		oi, size, err := provider.UsageObjectInfo(item.Bucket, item.ObjectPath())
		if err != nil {
			return types.SizeSummary{}, types.ErrSkipFile
		}
		sz := cmdXLRuntime().ApplyActions(ctx, api, item, oi, false)
		if sz >= 0 {
			return types.SizeSummary{TotalSize: sz}, nil
		}
		return types.SizeSummary{TotalSize: size}, nil
	})
}

func (fsRuntimeHooks) EnforceFIFOQuota(ctx context.Context, api types.ObjectLayer, bucket string, usage madmin.BucketUsageInfo) {
	enforceFIFOQuotaBucket(ctx, api, bucket, usage)
}

func (fsRuntimeHooks) ObjectPathUpdated(path string) {
	ObjectPathUpdated(path)
}

func (fsRuntimeHooks) StartDataUpdateTracker(ctx context.Context, path string) {
	startSharedDataUpdateTracker(ctx, path)
}

func (fsRuntimeHooks) SetDeploymentID(id string) {
	globalDeploymentID = id
}

func (fsRuntimeHooks) Healthy() bool {
	return newObjectLayerFn() != nil
}

func (fsRuntimeHooks) CheckWritePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	return checkObjectWritePreconditions(ctx, bucket, object, opts, get)
}

func (fsRuntimeHooks) CheckDeletePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	return checkObjectDeletePreconditions(ctx, bucket, object, opts, get)
}

func (fsRuntimeHooks) NewGetObjectReader(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
	return NewGetObjectReader(rs, oi, opts, cleanUpFns...)
}

func (fsRuntimeHooks) NewGetObjectReaderFromReader(r io.Reader, oi types.ObjectInfo, opts types.ObjectOptions, cleanupFns ...func()) (*types.GetObjectReader, error) {
	return NewGetObjectReaderFromReader(r, oi, opts, cleanupFns...)
}
