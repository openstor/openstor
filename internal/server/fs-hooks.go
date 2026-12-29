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

package server

import (
	"context"
	"io"
	"time"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/crypto"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/storage/fs"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/color"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func (rt *App) newFSConfig() fs.Config {
	return fs.Config{
		Logger:                      rt.logger,
		OperationTimeout:            rt.operationTimeout,
		OSync:                       rt.fsOSync,
		DefaultStorageClass:         globalOpenStorDefaultStorageClass,
		LookupTimeout:               30 * time.Minute,
		StaleUploadsCleanupInterval: GlobalStaleUploadsCleanupInterval,
		StaleUploadsExpiry:          GlobalStaleUploadsExpiry,
		Debug:                       rt.debugLog,
		BucketMetadata:              fsBucketMetadataHooks{app: rt},
		Runtime:                     fsRuntimeHooks{app: rt},
	}
}

type fsBucketMetadataHooks struct{ app *App }

func (r fsBucketMetadataHooks) CreateBucket(ctx context.Context, api types.ObjectLayer, bucket string) error {
	meta := bucketpkg.NewBucketMetadata(bucket)
	if err := meta.Save(ctx, api); err != nil {
		return err
	}
	r.app.bucketMetadataSys.Set(bucket, meta)
	return nil
}

func (r fsBucketMetadataHooks) DeleteBucket(ctx context.Context, api types.ObjectLayer, bucket string) error {
	return r.app.bucket.DeleteBucketMetadata(ctx, api, bucket)
}

func (r fsBucketMetadataHooks) CreatedTime(bucket string) (time.Time, bool) {
	meta, err := r.app.bucketMetadataSys.Get(bucket)
	if err == nil {
		return meta.Created, true
	}
	return time.Time{}, false
}

func (fsBucketMetadataHooks) TransactionKey(bucket string) string {
	return bucketpkg.MetadataTransactionKey(bucket)
}

type fsRuntimeHooks struct{ app *App }

func (r fsRuntimeHooks) ScanBucket(ctx context.Context, api types.ObjectLayer, fsPath, bucket string, cache types.DataUsageCache) (types.DataUsageCache, error) {
	if lc, err := r.app.lifecycleSys.Get(bucket); err == nil && lc.HasActiveRules("", true) {
		if r.app.debugLog {
			r.app.logger.Info(color.Green("scanBucket:") + " lifecycle: Active rules found")
		}
		cache.Info.LifeCycle = lc
	}

	provider, ok := api.(*fs.FSObjects)
	if !ok {
		return cache, types.ErrInvalidArgument
	}
	return r.app.cmdXLRuntime().ScanDataFolder(ctx, fsPath, cache, func(item *xl.ScannerItem) (types.SizeSummary, error) {
		oi, size, err := provider.UsageObjectInfo(item.Bucket, item.ObjectPath())
		if err != nil {
			return types.SizeSummary{}, types.ErrSkipFile
		}
		sz := r.app.cmdXLRuntime().ApplyActions(ctx, api, item, oi, false)
		if sz >= 0 {
			return types.SizeSummary{TotalSize: sz}, nil
		}
		return types.SizeSummary{TotalSize: size}, nil
	})
}

func (r fsRuntimeHooks) EnforceFIFOQuota(ctx context.Context, api types.ObjectLayer, bucket string, usage admin.BucketUsageInfo) {
	if r.app.bucket == nil {
		return
	}
	r.app.bucket.EnforceFIFOQuotaBucket(ctx, api, bucket, usage)
}

func (r fsRuntimeHooks) ObjectPathUpdated(path string) {
	r.app.ObjectPathUpdated(path)
}

func (r fsRuntimeHooks) StartDataUpdateTracker(ctx context.Context, path string) {
	r.app.startSharedDataUpdateTracker(ctx, path)
}

func (r fsRuntimeHooks) SetDeploymentID(id string) {
	r.app.deploymentID = id
}

func (r fsRuntimeHooks) Healthy() bool {
	return r.app.newObjectLayerFn() != nil
}

func (r fsRuntimeHooks) CheckWritePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	return r.app.s3.CheckObjectWritePreconditions(ctx, bucket, object, opts, get)
}

func (r fsRuntimeHooks) CheckDeletePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	return r.app.s3.CheckObjectDeletePreconditions(ctx, bucket, object, opts, get)
}

func (r fsRuntimeHooks) ValidatePartReadEncryption(metadata map[string]string, identity checksum.UploadIdentity, bucket, object string) error {
	return crypto.ValidateReadEncryption(metadata, identity, bucket, object)
}

func (r fsRuntimeHooks) LogicalPartGeometry(base types.ObjectInfo, item checksum.PartChecksum, etag string) types.ObjectPartInfo {
	return crypto.LogicalPartGeometry(base, item, etag)
}

func (r fsRuntimeHooks) PartObjectInfoForRead(base types.ObjectInfo, identity checksum.UploadIdentity, part types.ObjectPartInfo, modTime time.Time) types.ObjectInfo {
	return crypto.PartObjectInfoForRead(base, identity, part, modTime)
}

func (r fsRuntimeHooks) NewGetObjectReader(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
	return r.app.s3.NewGetObjectReader(rs, oi, opts, cleanUpFns...)
}

func (h fsRuntimeHooks) NewGetObjectReaderFromReader(r io.Reader, oi types.ObjectInfo, opts types.ObjectOptions, cleanupFns ...func()) (*types.GetObjectReader, error) {
	return h.app.s3.NewGetObjectReaderFromReader(r, oi, opts, cleanupFns...)
}
