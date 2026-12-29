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
	"net/http"
	"os"
	"path"
	"reflect"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/crypto"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/logger"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func testConfig() Config {
	return Config{
		Logger:                      logger.NewRuntime(),
		OperationTimeout:            storagelock.NewDynamicTimeout(10*time.Second, time.Second),
		DefaultStorageClass:         "STANDARD",
		LookupTimeout:               time.Minute,
		StaleUploadsCleanupInterval: time.Hour,
		StaleUploadsExpiry:          24 * time.Hour,
		BucketMetadata:              testBucketMetadataHooks{},
		Runtime:                     testRuntimeHooks{},
	}
}

func testFSObjects() *FSObjects {
	return &FSObjects{cfg: testConfig()}
}

type testBucketMetadataHooks struct{}

func (testBucketMetadataHooks) CreateBucket(context.Context, types.ObjectLayer, string) error {
	return nil
}
func (testBucketMetadataHooks) DeleteBucket(context.Context, types.ObjectLayer, string) error {
	return nil
}
func (testBucketMetadataHooks) CreatedTime(string) (time.Time, bool) { return time.Time{}, false }
func (testBucketMetadataHooks) TransactionKey(bucket string) string {
	return path.Join("buckets", bucket, ".transaction.lock")
}

type testRuntimeHooks struct{}

func (testRuntimeHooks) ScanBucket(ctx context.Context, api types.ObjectLayer, fsPath, bucket string, cache types.DataUsageCache) (types.DataUsageCache, error) {
	return cache, nil
}
func (testRuntimeHooks) EnforceFIFOQuota(context.Context, types.ObjectLayer, string, admin.BucketUsageInfo) {
}
func (testRuntimeHooks) ObjectPathUpdated(string)                       {}
func (testRuntimeHooks) StartDataUpdateTracker(context.Context, string) {}
func (testRuntimeHooks) SetDeploymentID(string)                         {}
func (testRuntimeHooks) Healthy() bool                                  { return true }

func (testRuntimeHooks) CheckWritePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	if opts.IfMatch == nil {
		if opts.RequireNewObject {
			if err := types.RequireNewObject(ctx, bucket, object, func(ctx context.Context, bucket, object string) (types.ObjectInfo, error) {
				return get(ctx, bucket, object, types.ObjectOptions{NoLock: true, Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended})
			}); err != nil {
				return err
			}
		}
		if opts.MutationPrecondition != nil {
			return opts.MutationPrecondition(ctx, bucket, object, opts, get)
		}
		return nil
	}
	if opts.RequireNewObject || opts.VersionID != "" {
		return types.NotImplemented{Message: "If-Match cannot be combined with create-only or explicit-version writes"}
	}
	current, err := get(ctx, bucket, object, types.ObjectOptions{NoLock: true, Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended})
	missing := types.IsErrObjectNotFound(types.ToObjectErr(err, bucket, object))
	if err != nil && !missing {
		return err
	}
	if current.DeleteMarker {
		missing = true
	}
	if opts.IfMatch.Authorize != nil {
		authoritative := current
		if missing {
			authoritative = types.ObjectInfo{}
		}
		if err := opts.IfMatch.Authorize(authoritative); err != nil {
			return err
		}
	}
	if missing {
		return types.ObjectNotFound{Bucket: bucket, Object: object}
	}
	if opts.IfMatch.Any {
		return nil
	}
	if current.ETag != opts.IfMatch.ETag {
		return types.PreConditionFailed{}
	}
	if opts.MutationPrecondition != nil {
		return opts.MutationPrecondition(ctx, bucket, object, opts, get)
	}
	return nil
}

func (testRuntimeHooks) CheckDeletePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	if opts.RequireNewObject {
		return types.NotImplemented{Message: "If-None-Match is not supported for DELETE"}
	}
	if opts.IfMatch == nil {
		if opts.MutationPrecondition != nil {
			return opts.MutationPrecondition(ctx, bucket, object, opts, get)
		}
		return nil
	}
	return testRuntimeHooks{}.CheckWritePreconditions(ctx, bucket, object, opts, get)
}

func (testRuntimeHooks) ValidatePartReadEncryption(metadata map[string]string, identity checksum.UploadIdentity, bucket, object string) error {
	return crypto.ValidateReadEncryption(metadata, identity, bucket, object)
}
func (testRuntimeHooks) LogicalPartGeometry(base types.ObjectInfo, item checksum.PartChecksum, etag string) types.ObjectPartInfo {
	return crypto.LogicalPartGeometry(base, item, etag)
}
func (testRuntimeHooks) PartObjectInfoForRead(base types.ObjectInfo, identity checksum.UploadIdentity, part types.ObjectPartInfo, modTime time.Time) types.ObjectInfo {
	return crypto.PartObjectInfoForRead(base, identity, part, modTime)
}
func (testRuntimeHooks) NewGetObjectReader(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
	var off, length int64
	var err error
	if rs != nil {
		off, length, err = rs.GetOffsetLength(oi.Size)
		if err != nil {
			for i := len(cleanUpFns) - 1; i >= 0; i-- {
				cleanUpFns[i]()
			}
			return nil, 0, 0, err
		}
	} else {
		off, length = 0, oi.Size
	}
	fn := func(input io.Reader, _ http.Header, _ types.CheckPreconditionFn, cFns ...func()) (*types.GetObjectReader, error) {
		all := append(append([]func(){}, cleanUpFns...), cFns...)
		if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(oi) {
			for i := len(all) - 1; i >= 0; i-- {
				all[i]()
			}
			return nil, types.PreConditionFailed{}
		}
		return &types.GetObjectReader{ObjInfo: oi, PReader: input, CleanUpFns: all, Opts: opts}, nil
	}
	return fn, off, length, nil
}

func (testRuntimeHooks) NewGetObjectReaderFromReader(r io.Reader, oi types.ObjectInfo, opts types.ObjectOptions, cleanupFns ...func()) (*types.GetObjectReader, error) {
	if (opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(oi)) || (opts.CheckPrecondFn != nil && opts.CheckPrecondFn(oi)) {
		for i := len(cleanupFns) - 1; i >= 0; i-- {
			cleanupFns[i]()
		}
		return nil, types.PreConditionFailed{}
	}
	return &types.GetObjectReader{ObjInfo: oi, PReader: r, CleanUpFns: cleanupFns, Opts: opts}, nil
}

func nextSuffix() string {
	return newUUID()
}

func isSameType(obj1, obj2 interface{}) bool {
	return reflect.TypeOf(obj1) == reflect.TypeOf(obj2)
}

func mustGetPutObjReader(t testing.TB, data io.Reader, size int64, md5hex, sha256hex string) *types.PutObjReader {
	t.Helper()
	hr, err := hash.NewReader(data, size, md5hex, sha256hex, size)
	if err != nil {
		t.Fatal(err)
	}
	return types.NewPutObjReader(hr)
}

func initFSObjects(disk string, t *testing.T) types.ObjectLayer {
	t.Helper()
	obj, err := New(context.Background(), disk, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = obj.Shutdown(ctx)
		cancel()
	})
	return obj
}

func prepareFS(tb testing.TB) (types.ObjectLayer, string, error) {
	disk, err := os.MkdirTemp("", "openstor-")
	if err != nil {
		return nil, "", err
	}
	obj, err := New(context.Background(), disk, testConfig())
	if err != nil {
		os.RemoveAll(disk)
		return nil, "", err
	}
	if tb != nil {
		tb.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = obj.Shutdown(ctx)
			cancel()
		})
	}
	return obj, disk, nil
}

func newTestFSDirSetup() (*FSObjects, string, error) {
	dir, err := os.MkdirTemp("", "openstor-")
	if err != nil {
		return nil, "", err
	}
	return testFSObjects(), dir, nil
}
