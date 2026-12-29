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

package fs

import (
	"context"
	"io"
	"time"

	"github.com/google/uuid"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/logger"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// BucketMetadataHooks abstracts bucket metadata creation and timestamps.
type BucketMetadataHooks interface {
	CreateBucket(ctx context.Context, api types.ObjectLayer, bucket string) error
	DeleteBucket(ctx context.Context, api types.ObjectLayer, bucket string) error
	CreatedTime(bucket string) (time.Time, bool)
	TransactionKey(bucket string) string
}

// RuntimeHooks supplies control-plane callbacks used by the FS backend.
type RuntimeHooks interface {
	ScanBucket(ctx context.Context, api types.ObjectLayer, fsPath, bucket string, cache types.DataUsageCache) (types.DataUsageCache, error)
	EnforceFIFOQuota(ctx context.Context, api types.ObjectLayer, bucket string, usage admin.BucketUsageInfo)
	ObjectPathUpdated(path string)
	StartDataUpdateTracker(ctx context.Context, path string)
	SetDeploymentID(id string)
	Healthy() bool
	CheckWritePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error
	CheckDeletePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error
	ValidatePartReadEncryption(metadata map[string]string, identity checksum.UploadIdentity, bucket, object string) error
	LogicalPartGeometry(base types.ObjectInfo, item checksum.PartChecksum, etag string) types.ObjectPartInfo
	PartObjectInfoForRead(base types.ObjectInfo, identity checksum.UploadIdentity, part types.ObjectPartInfo, modTime time.Time) types.ObjectInfo
	NewGetObjectReader(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error)
	NewGetObjectReaderFromReader(r io.Reader, oi types.ObjectInfo, opts types.ObjectOptions, cleanupFns ...func()) (*types.GetObjectReader, error)
}

// Config holds explicit runtime dependencies for an FS object layer.
type Config struct {
	Logger                      *logger.Runtime
	OperationTimeout            *storagelock.DynamicTimeout
	OSync                       bool
	DefaultStorageClass         string
	LookupTimeout               time.Duration
	StaleUploadsCleanupInterval time.Duration
	StaleUploadsExpiry          time.Duration
	Debug                       bool
	BucketMetadata              BucketMetadataHooks
	Runtime                     RuntimeHooks
}

func logIf(log *logger.Runtime, ctx context.Context, err error, kinds ...interface{}) {
	if log != nil && err != nil {
		log.LogIf(ctx, err, kinds...)
	}
}

func infoIf(log *logger.Runtime, format string, data ...interface{}) {
	if log != nil {
		log.Info(format, data...)
	}
}

func (fs *FSObjects) logIf(ctx context.Context, err error, kinds ...interface{}) {
	logIf(fs.cfg.Logger, ctx, err, kinds...)
}

func (fs *FSObjects) info(format string, data ...interface{}) {
	infoIf(fs.cfg.Logger, format, data...)
}

func (fs *FSObjects) context() context.Context {
	if fs.cancelCtx != nil {
		return fs.cancelCtx
	}
	return context.Background()
}

func newUUID() string {
	return uuid.NewString()
}

func (fs *FSObjects) objectPathUpdated(path string) {
	if fs.cfg.Runtime != nil {
		fs.cfg.Runtime.ObjectPathUpdated(path)
	}
}

func (fs *FSObjects) transactionKey(bucket string) string {
	if fs.cfg.BucketMetadata != nil {
		return fs.cfg.BucketMetadata.TransactionKey(bucket)
	}
	return ""
}

const slashSeparator = types.SlashSeparator

func cloneMSS(v map[string]string) map[string]string {
	r := make(map[string]string, len(v))
	for k, v := range v {
		r[k] = v
	}
	return r
}
