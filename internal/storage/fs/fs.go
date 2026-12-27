/*
 * MinIO Cloud Storage, (C) 2016, 2017, 2018 MinIO, Inc.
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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"

	jsoniter "github.com/json-iterator/go"
	"github.com/openstor/openstor-sdk/v8/pkg/s3utils"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/logger"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/color"
	xioutil "github.com/openstor/openstor/pkg/ioutil"
	"github.com/openstor/openstor/pkg/lock"
	"github.com/openstor/openstor/pkg/madmin"
	"github.com/openstor/openstor/pkg/mimedb"
	"github.com/openstor/openstor/pkg/mountinfo"
)

// FSObjects - Implements fs object layer.
type FSObjects struct {
	cfg Config

	// The count of concurrent calls on FSObjects API
	activeIOCount int64

	// Path to be exported over S3 API.
	fsPath string
	// meta json filename, varies by fs / cache backend.
	metaJSONFile string
	// Unique value to be used for all
	// temporary transactions.
	fsUUID string

	// This value shouldn't be touched, once initialized.
	fsFormatRlk *lock.RLockedFile // Is a read lock on `format.json`.

	// FS rw pool.
	rwPool *fsIOPool

	// ListObjects pool management.
	listPool *TreeWalkPool

	diskMount bool

	appendFileMap   map[string]*fsAppendFile
	appendFileMapMu sync.Mutex

	// To manage the appendRoutine go-routines
	nsMutex *storagelock.NSLockMap

	// Lifecycle management for goroutines started in NewFSObjectLayer.
	cancelCtx context.Context
	cancelFn  context.CancelFunc
	wg        sync.WaitGroup
}

// Represents the background append file.
type fsAppendFile struct {
	sync.Mutex
	parts    []types.PartInfo // List of parts appended.
	filePath string           // Absolute path of the file in the temp location.
}

// Initializes meta volume on all the fs path.
func initMetaVolumeFS(fsPath, fsUUID string) error {
	// This happens for the first time, but keep this here since this
	// is the only place where it can be made less expensive
	// optimizing all other calls. Create openstor meta volume,
	// if it doesn't exist yet.
	metaBucketPath := types.PathJoin(fsPath, types.OpenStorMetaBucket)

	if err := os.MkdirAll(metaBucketPath, 0777); err != nil {
		return err
	}

	metaTmpPath := types.PathJoin(fsPath, types.OpenStorMetaTmpBucket, fsUUID)
	if err := os.MkdirAll(metaTmpPath, 0777); err != nil {
		return err
	}

	if err := os.MkdirAll(types.PathJoin(fsPath, types.DataUsageBucket), 0777); err != nil {
		return err
	}

	metaMultipartPath := types.PathJoin(fsPath, types.OpenStorMetaMultipartBucket)
	return os.MkdirAll(metaMultipartPath, 0777)

}

// NewFSObjectLayer - initialize new fs object layer.
func New(ctx context.Context, fsPath string, cfg Config) (types.ObjectLayer, error) {
	if fsPath == "" {
		return nil, types.ErrInvalidArgument
	}

	var err error
	if fsPath, err = types.GetValidPath(fsPath); err != nil {
		if err == types.ErrMinDiskSize {
			return nil, config.ErrUnableToWriteInBackend(err).Hint("%s", err.Error())
		}

		// Show a descriptive error with a hint about how to fix it.
		var username string
		if u, err := user.Current(); err == nil {
			username = u.Username
		} else {
			username = "<your-username>"
		}
		hint := fmt.Sprintf("Use 'sudo chown -R %s %s && sudo chmod u+rxw %s' to provide sufficient permissions.", username, fsPath, fsPath)
		return nil, config.ErrUnableToWriteInBackend(err).Hint("%s", hint)
	}

	// Assign a new UUID for FS openstor mode. Each server instance
	// gets its own UUID for temporary file transaction.
	fsUUID := newUUID()

	// Initialize meta volume, if volume already exists ignores it.
	if err = initMetaVolumeFS(fsPath, fsUUID); err != nil {
		return nil, err
	}

	// Initialize `format.json`, this function also returns.
	rlk, err := initFormatFS(ctx, fsPath, cfg)
	if err != nil {
		return nil, err
	}

	// Initialize fs objects.
	fs := &FSObjects{
		cfg:          cfg,
		fsPath:       fsPath,
		metaJSONFile: fsMetaJSONFile,
		fsUUID:       fsUUID,
		rwPool: &fsIOPool{
			readersMap: make(map[string]*lock.RLockedFile),
			logger:     cfg.Logger,
			ctx:        ctx,
		},
		nsMutex:       storagelock.NewNSLockMap(false),
		listPool:      NewTreeWalkPool(cfg.LookupTimeout),
		appendFileMap: make(map[string]*fsAppendFile),
		diskMount:     mountinfo.IsLikelyMountPoint(fsPath),
	}
	fs.cancelCtx, fs.cancelFn = context.WithCancel(ctx)

	// Once the filesystem has initialized hold the read lock for
	// the life time of the server. This is done to ensure that under
	// shared backend mode for FS, remote servers do not migrate
	// or cause changes on backend format.
	fs.fsFormatRlk = rlk

	fs.wg.Add(1)
	go func() {
		defer fs.wg.Done()
		fs.cleanupStaleUploads(fs.cancelCtx, cfg.StaleUploadsCleanupInterval, cfg.StaleUploadsExpiry)
	}()
	// The shared dataUpdateTracker goroutines are owned by the runtime hooks.
	if cfg.Runtime != nil {
		cfg.Runtime.StartDataUpdateTracker(fs.cancelCtx, fsPath)
	}

	// Return successfully initialized object layer.
	return fs, nil
}

// NewNSLock - initialize a new namespace storagelock.RWLocker instance.
func (fs *FSObjects) NewNSLock(bucket string, objects ...string) storagelock.RWLocker {
	// lockers are explicitly 'nil' for FS mode since there are only local lockers
	return fs.nsMutex.NewNSLock(nil, bucket, objects...)
}

type fsObjectNSLock struct {
	storagelock.RWLocker
}

// Revalidate is a no-op for the single shared FS namespace.
func (fsObjectNSLock) Revalidate(context.Context) error { return nil }

// NewObjectNSLock returns the namespace lock for the selected object version.
func (fs *FSObjects) NewObjectNSLock(_ context.Context, bucket, object string, _ types.ObjectOptions) (types.ObjectNSLock, error) {
	return fsObjectNSLock{RWLocker: fs.NewNSLock(bucket, object)}, nil
}

// SetDriveCounts no-op
func (fs *FSObjects) SetDriveCounts() []int {
	return nil
}

// Shutdown - should be called when process shuts down.
func (fs *FSObjects) Shutdown(ctx context.Context) error {
	if fs.cancelFn != nil {
		fs.cancelFn()
	}

	waitDone := make(chan struct{})
	go func() {
		fs.wg.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(30 * time.Second):
		fs.logIf(ctx, errors.New("FSObjects.Shutdown: timed out waiting for background goroutines"))
	}

	fs.fsFormatRlk.Close()

	// Cleanup and delete tmp uuid.
	return fs.fsRemoveAll(ctx, types.PathJoin(fs.fsPath, types.OpenStorMetaTmpBucket, fs.fsUUID))
}

// BackendInfo - returns backend information
func (fs *FSObjects) BackendInfo() madmin.BackendInfo {
	return madmin.BackendInfo{Type: madmin.FS}
}

// LocalStorageInfo - returns underlying storage statistics.
func (fs *FSObjects) LocalStorageInfo(ctx context.Context) (types.StorageInfo, []error) {
	return fs.StorageInfo(ctx)
}

// StorageInfo - returns underlying storage statistics.
func (fs *FSObjects) StorageInfo(_ context.Context) (types.StorageInfo, []error) {
	atomic.AddInt64(&fs.activeIOCount, 1)
	defer func() {
		atomic.AddInt64(&fs.activeIOCount, -1)
	}()

	di, err := types.GetDiskInfo(fs.fsPath)
	if err != nil {
		return types.StorageInfo{}, []error{err}
	}
	storageInfo := types.StorageInfo{
		Disks: []madmin.Disk{
			{
				TotalSpace:     di.Total,
				UsedSpace:      di.Used,
				AvailableSpace: di.Free,
				DrivePath:      fs.fsPath,
			},
		},
	}
	storageInfo.Backend.Type = madmin.FS
	return storageInfo, nil
}

// NSScanner returns data usage stats of the current FS deployment
func (fs *FSObjects) NSScanner(ctx context.Context, bf *types.BloomFilter, updates chan<- madmin.DataUsageInfo) error {
	// Load bucket totals
	var totalCache types.DataUsageCache
	err := totalCache.Load(ctx, fs, types.DataUsageCacheName)
	if err != nil {
		return err
	}
	totalCache.Info.Name = types.DataUsageRoot
	buckets, err := fs.ListBuckets(ctx)
	if err != nil {
		return err
	}
	totalCache.Info.BloomFilter = bf.Bytes()

	// Clear totals.
	var root types.DataUsageEntry
	if r := totalCache.Root(); r != nil {
		root.Children = r.Children
	}
	totalCache.Replace(types.DataUsageRoot, "", root)

	// Delete all buckets that does not exist anymore.
	totalCache.KeepBuckets(buckets)

	for _, b := range buckets {
		// Load bucket cache.
		var bCache types.DataUsageCache
		err := bCache.Load(ctx, fs, path.Join(b.Name, types.DataUsageCacheName))
		if err != nil {
			return err
		}
		if bCache.Info.Name == "" {
			bCache.Info.Name = b.Name
		}
		bCache.Info.BloomFilter = totalCache.Info.BloomFilter

		cache, err := fs.scanBucket(ctx, b.Name, bCache)
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		fs.logIf(ctx, err)
		cache.Info.BloomFilter = nil

		if cache.Root() == nil {
			if fs.cfg.Debug {
				fs.info(color.Green("NSScanner:") + " No root added. Adding empty")
			}
			cache.Replace(cache.Info.Name, types.DataUsageRoot, types.DataUsageEntry{})
		}
		if cache.Info.LastUpdate.After(bCache.Info.LastUpdate) {
			if fs.cfg.Debug {
				fs.info(color.Green("NSScanner:")+" Saving bucket %q cache with %d entries", b.Name, len(cache.Cache))
			}
			fs.logIf(ctx, cache.Save(ctx, fs, path.Join(b.Name, types.DataUsageCacheName)))
		}
		// Merge, save and send update.
		// We do it even if unchanged.
		cl := cache.Clone()
		entry := cl.Flatten(*cl.Root())
		totalCache.Replace(cl.Info.Name, types.DataUsageRoot, entry)
		if fs.cfg.Debug {
			fs.info(color.Green("NSScanner:")+" Saving totals cache with %d entries", len(totalCache.Cache))
		}
		totalCache.Info.LastUpdate = time.Now()
		fs.logIf(ctx, totalCache.Save(ctx, fs, types.DataUsageCacheName))
		cloned := totalCache.Clone()
		updates <- cloned.DUI(types.DataUsageRoot, buckets)
		if fs.cfg.Runtime != nil {
			fs.cfg.Runtime.EnforceFIFOQuota(ctx, fs, b.Name, cloned.BucketUsageInfo(b.Name))
		}
	}

	return nil
}

// scanBucket scans a single bucket in FS mode.
// The updated cache for the bucket is returned.
// A partially updated bucket may be returned.
// UsageObjectInfo reads FS object metadata and returns the object info and
// physical file size for data usage scanning.
func (fs *FSObjects) UsageObjectInfo(bucket, object string) (types.ObjectInfo, int64, error) {
	fsMetaBytes, err := xioutil.ReadFile(types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile))
	if err != nil && !types.IsNotExist(err) {
		if fs.cfg.Debug {
			fs.info(color.Green("scanBucket:")+" object return unexpected error: %v/%v: %w", bucket, object, err)
		}
		return types.ObjectInfo{}, 0, types.ErrSkipFile
	}

	fsMeta := newFSMetaV1()
	metaOk := false
	if len(fsMetaBytes) > 0 {
		var json = jsoniter.ConfigCompatibleWithStandardLibrary
		if err = json.Unmarshal(fsMetaBytes, &fsMeta); err == nil {
			metaOk = true
		}
	}
	if !metaOk {
		fsMeta = fs.defaultFsJSON(object)
	}

	fi, fiErr := os.Stat(types.PathJoin(fs.fsPath, bucket, object))
	if fiErr != nil {
		if fs.cfg.Debug {
			fs.info(color.Green("scanBucket:")+" object path missing: %v: %w", types.PathJoin(fs.fsPath, bucket, object), fiErr)
		}
		return types.ObjectInfo{}, 0, types.ErrSkipFile
	}

	oi := fsMeta.ToObjectInfo(bucket, object, fi, fs.cfg.DefaultStorageClass)
	return oi, fi.Size(), nil
}

// scanBucket scans a single bucket in FS mode through the injected scanner.
func (fs *FSObjects) scanBucket(ctx context.Context, bucket string, cache types.DataUsageCache) (types.DataUsageCache, error) {
	if fs.cfg.Runtime == nil {
		return cache, types.NotImplemented{}
	}
	return fs.cfg.Runtime.ScanBucket(ctx, fs, fs.fsPath, bucket, cache)
}

/// Bucket operations

// getBucketDir - will convert incoming bucket names to
// corresponding valid bucket names on the backend in a platform
// compatible way for all operating systems.
func (fs *FSObjects) getBucketDir(_ context.Context, bucket string) (string, error) {
	if bucket == "" || bucket == "." || bucket == ".." {
		return "", types.ErrVolumeNotFound
	}
	bucketDir := types.PathJoin(fs.fsPath, bucket)
	return bucketDir, nil
}

func (fs *FSObjects) statBucketDir(ctx context.Context, bucket string) (os.FileInfo, error) {
	bucketDir, err := fs.getBucketDir(ctx, bucket)
	if err != nil {
		return nil, err
	}
	st, err := fs.fsStatVolume(ctx, bucketDir)
	if err != nil {
		return nil, err
	}
	return st, nil
}

// MakeBucketWithLocation - create a new bucket, returns if it already exists.
func (fs *FSObjects) MakeBucketWithLocation(ctx context.Context, bucket string, opts types.BucketOptions) error {
	transaction := fs.NewNSLock(types.OpenStorMetaBucket, fs.transactionKey(bucket))
	locked, err := transaction.GetLock(ctx, storagelock.NewDynamicTimeout(10*time.Second, time.Second))
	if err != nil {
		return err
	}
	ctx = locked
	defer transaction.Unlock()

	if opts.LockEnabled || opts.VersioningEnabled {
		return types.NotImplemented{}
	}

	// Verify if bucket is valid.
	if s3utils.CheckValidBucketNameStrict(bucket) != nil {
		return types.BucketNameInvalid{Bucket: bucket}
	}

	defer fs.objectPathUpdated(bucket + slashSeparator)
	atomic.AddInt64(&fs.activeIOCount, 1)
	defer func() {
		atomic.AddInt64(&fs.activeIOCount, -1)
	}()

	bucketDir, err := fs.getBucketDir(ctx, bucket)
	if err != nil {
		return types.ToObjectErr(err, bucket)
	}

	if err = fs.fsMkdir(ctx, bucketDir); err != nil {
		return types.ToObjectErr(err, bucket)
	}

	if fs.cfg.BucketMetadata == nil {
		return types.ErrServerNotInitialized
	}
	if err := fs.cfg.BucketMetadata.CreateBucket(ctx, fs, bucket); err != nil {
		return types.ToObjectErr(err, bucket)
	}

	return nil
}

// GetBucketPolicy - only needed for FS in NAS mode

// SetBucketPolicy - only needed for FS in NAS mode

// DeleteBucketPolicy - only needed for FS in NAS mode

// GetBucketInfo - fetch bucket metadata info.
func (fs *FSObjects) GetBucketInfo(ctx context.Context, bucket string) (bi types.BucketInfo, e error) {
	atomic.AddInt64(&fs.activeIOCount, 1)
	defer func() {
		atomic.AddInt64(&fs.activeIOCount, -1)
	}()

	st, err := fs.statBucketDir(ctx, bucket)
	if err != nil {
		return bi, types.ToObjectErr(err, bucket)
	}

	createdTime := st.ModTime()
	if fs.cfg.BucketMetadata != nil {
		if created, ok := fs.cfg.BucketMetadata.CreatedTime(bucket); ok {
			createdTime = created
		}
	}

	return types.BucketInfo{
		Name:    bucket,
		Created: createdTime,
	}, nil
}

// ListBuckets - list all s3 compatible buckets (directories) at fsPath.
func (fs *FSObjects) ListBuckets(ctx context.Context) ([]types.BucketInfo, error) {
	if err := types.CheckPathLength(fs.fsPath); err != nil {
		fs.logIf(ctx, err)
		return nil, err
	}

	atomic.AddInt64(&fs.activeIOCount, 1)
	defer func() {
		atomic.AddInt64(&fs.activeIOCount, -1)
	}()

	entries, err := types.ReadDir(fs.fsPath)
	if err != nil {
		fs.logIf(ctx, types.ErrDiskNotFound)
		return nil, types.ToObjectErr(types.ErrDiskNotFound)
	}

	bucketInfos := make([]types.BucketInfo, 0, len(entries))
	for _, entry := range entries {
		// Ignore all reserved bucket names and invalid bucket names.
		if types.IsReservedOrInvalidBucket(entry, false) {
			continue
		}
		var fi os.FileInfo
		fi, err = fs.fsStatVolume(ctx, types.PathJoin(fs.fsPath, entry))
		// There seems like no practical reason to check for errors
		// at this point, if there are indeed errors we can simply
		// just ignore such buckets and list only those which
		// return proper Stat information instead.
		if err != nil {
			// Ignore any errors returned here.
			continue
		}
		var created = fi.ModTime()
		if fs.cfg.BucketMetadata != nil {
			if c, ok := fs.cfg.BucketMetadata.CreatedTime(fi.Name()); ok {
				created = c
			}
		}

		bucketInfos = append(bucketInfos, types.BucketInfo{
			Name:    fi.Name(),
			Created: created,
		})
	}

	// Sort bucket infos by bucket name.
	sort.Slice(bucketInfos, func(i, j int) bool {
		return bucketInfos[i].Name < bucketInfos[j].Name
	})

	// Success.
	return bucketInfos, nil
}

// DeleteBucket - delete a bucket and all the metadata associated
// with the bucket including pending multipart, object metadata.
func (fs *FSObjects) DeleteBucket(ctx context.Context, bucket string, forceDelete bool) error {
	transaction := fs.NewNSLock(types.OpenStorMetaBucket, fs.transactionKey(bucket))
	locked, err := transaction.GetLock(ctx, storagelock.NewDynamicTimeout(10*time.Second, time.Second))
	if err != nil {
		return err
	}
	ctx = locked
	defer transaction.Unlock()

	atomic.AddInt64(&fs.activeIOCount, 1)
	defer func() {
		atomic.AddInt64(&fs.activeIOCount, -1)
	}()

	bucketDir, err := fs.getBucketDir(ctx, bucket)
	if err != nil {
		return types.ToObjectErr(err, bucket)
	}

	if !forceDelete {
		// Attempt to delete regular bucket.
		if err = fs.fsRemoveDir(ctx, bucketDir); err != nil {
			return types.ToObjectErr(err, bucket)
		}
	} else {
		tmpBucketPath := types.PathJoin(fs.fsPath, types.OpenStorMetaTmpBucket, bucket+"."+newUUID())
		if err = fs.fsSimpleRenameFile(ctx, bucketDir, tmpBucketPath); err != nil {
			return types.ToObjectErr(err, bucket)
		}

		go func() {
			fs.fsRemoveAll(ctx, tmpBucketPath) // ignore returned error if any.
		}()
	}

	// Cleanup all the bucket metadata.
	openstorMetadataBucketDir := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket)
	if err = fs.fsRemoveAll(ctx, openstorMetadataBucketDir); err != nil {
		return types.ToObjectErr(err, bucket)
	}

	if err = fs.cleanupCompletedUploadRecordsForBucket(ctx, bucket); err != nil {
		return types.ToObjectErr(err, bucket)
	}

	// Delete all bucket metadata.
	if fs.cfg.BucketMetadata != nil {
		if err := fs.cfg.BucketMetadata.DeleteBucket(ctx, fs, bucket); err != nil {
			return types.ToObjectErr(err, bucket)
		}
	}

	return nil
}

/// Object Operations

// CopyObject - copy object source object to destination object.
// if source object and destination object are same we only
// update metadata.
func (fs *FSObjects) CopyObject(ctx context.Context, srcBucket, srcObject, dstBucket, dstObject string, srcInfo types.ObjectInfo, srcOpts, dstOpts types.ObjectOptions) (oi types.ObjectInfo, err error) {
	if dstOpts.RequireNewObject && dstOpts.VersionID != "" {
		return oi, types.NotImplemented{}
	}
	if srcOpts.VersionID != "" && srcOpts.VersionID != types.NullVersionID {
		return oi, types.VersionNotFound{
			Bucket:    srcBucket,
			Object:    srcObject,
			VersionID: srcOpts.VersionID,
		}
	}

	cpSrcDstSame := types.IsStringEqual(types.PathJoin(srcBucket, srcObject), types.PathJoin(dstBucket, dstObject))
	defer fs.objectPathUpdated(path.Join(dstBucket, dstObject))

	// Self-copy must serialize with ordinary PUT, conditional PUT and DELETE.
	// Its source reader deliberately uses noLock, so this does not upgrade a
	// held source read lock. Internal callers may already own this write lock.
	if !dstOpts.NoLock {
		objectDWLock := fs.NewNSLock(dstBucket, dstObject)
		ctx, err = objectDWLock.GetLock(ctx, fs.cfg.OperationTimeout)
		if err != nil {
			return oi, err
		}
		defer objectDWLock.Unlock()
	}

	atomic.AddInt64(&fs.activeIOCount, 1)
	defer func() {
		atomic.AddInt64(&fs.activeIOCount, -1)
	}()

	if _, err := fs.statBucketDir(ctx, srcBucket); err != nil {
		return oi, types.ToObjectErr(err, srcBucket)
	}
	if dstOpts.RequireNewObject {
		if err = types.RequireNewObject(ctx, dstBucket, dstObject, fs.getObjectInfo); err != nil {
			return oi, types.ToObjectErr(err, dstBucket, dstObject)
		}
	}
	if dstOpts.RequireNewObject || dstOpts.IfMatch != nil || dstOpts.MutationPrecondition != nil {
		if fs.cfg.Runtime == nil {
			return oi, types.NotImplemented{}
		}
		if err = fs.cfg.Runtime.CheckWritePreconditions(ctx, dstBucket, dstObject, dstOpts, func(ctx context.Context, bucket, object string, _ types.ObjectOptions) (types.ObjectInfo, error) {
			return fs.getObjectInfo(ctx, bucket, object)
		}); err != nil {
			return oi, types.ToObjectErr(err, dstBucket, dstObject)
		}
	}

	var currentCopySource types.ObjectInfo
	if cpSrcDstSame {
		expected := dstOpts.CopySourceExpected
		identityOnly := dstOpts.CopySourceIdentityOnly
		if expected == nil {
			expected = &srcInfo
			identityOnly = true
		}
		currentCopySource, err = fs.getObjectInfo(ctx, srcBucket, srcObject)
		if types.IsErrObjectNotFound(types.ToObjectErr(err, srcBucket, srcObject)) {
			return oi, types.PreConditionFailed{}
		}
		if err != nil {
			return oi, types.ToObjectErr(err, srcBucket, srcObject)
		}
		// The HTTP reader may have returned decrypted/compressed metadata;
		// CopySourceExpected carries the original storage snapshot instead.
		if !types.SameCopySource(currentCopySource, expected, identityOnly) {
			return oi, types.PreConditionFailed{}
		}
	}

	if cpSrcDstSame && srcInfo.MetadataOnly {
		fsMetaPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, srcBucket, srcObject, fs.metaJSONFile)
		wlk, err := fs.rwPool.Write(fsMetaPath)
		if err != nil {
			wlk, err = fs.rwPool.Create(fsMetaPath)
			if err != nil {
				fs.logIf(ctx, err)
				return oi, types.ToObjectErr(err, srcBucket, srcObject)
			}
		}
		// This close will allow for locks to be synchronized on `fs.json`.
		defer wlk.Close()

		// Save objects' metadata in `fs.json`.
		fsMeta := newFSMetaV1()
		if _, err = fsMeta.ReadFrom(ctx, wlk, fs.cfg.Logger); err != nil {
			// For any error to read fsMeta, set default ETag and proceed.
			fsMeta = fs.defaultFsJSON(srcObject)
		}

		fsMeta.Meta = cloneMSS(srcInfo.UserDefined)
		if fsMeta.Meta == nil {
			fsMeta.Meta = make(map[string]string)
		}
		if err = multipart.PreserveSelfCopyMetadata(fsMeta.Meta, currentCopySource.UserDefined); err != nil {
			return oi, err
		}
		for _, deleteKey := range dstOpts.DeleteMetadataKeys {
			for key := range fsMeta.Meta {
				if strings.EqualFold(key, deleteKey) {
					delete(fsMeta.Meta, key)
				}
			}
		}
		// Keep the stored validator, not the reader's possibly decrypted ETag.
		fsMeta.Meta["etag"] = currentCopySource.ETag
		// Metadata replacement does not rewrite the source bytes. Keep the
		// physical compression description attached to those same bytes.
		for _, key := range []string{types.ReservedMetadataPrefix + "compression", types.ReservedMetadataPrefix + "actual-size"} {
			if value, ok := currentCopySource.UserDefined[key]; ok {
				fsMeta.Meta[key] = value
			} else {
				delete(fsMeta.Meta, key)
			}
		}
		if _, err = fsMeta.WriteTo(wlk); err != nil {
			return oi, types.ToObjectErr(err, srcBucket, srcObject)
		}

		// Stat the file to get file size.
		fi, err := fs.fsStatFile(ctx, types.PathJoin(fs.fsPath, srcBucket, srcObject))
		if err != nil {
			return oi, types.ToObjectErr(err, srcBucket, srcObject)
		}

		// Return the new object info.
		return fsMeta.ToObjectInfo(srcBucket, srcObject, fi, fs.cfg.DefaultStorageClass), nil
	}

	if err := checkPutObjectArgs(ctx, dstBucket, dstObject, fs); err != nil {
		return types.ObjectInfo{}, err
	}

	copyMetadata := cloneMSS(srcInfo.UserDefined)
	if cpSrcDstSame {
		if err = multipart.PreserveSelfCopyStateMetadata(copyMetadata, currentCopySource.UserDefined, dstBucket, dstObject); err != nil {
			return oi, err
		}
	} else {
		logicalSize := multipart.LogicalCopySize(srcInfo)
		if err = multipart.SanitizeCrossCopyMetadata(copyMetadata, dstBucket, dstObject, logicalSize, dstOpts.DestinationObjectLockMetadata); err != nil {
			return oi, err
		}
		initiated := dstOpts.MTime
		if initiated.IsZero() {
			initiated = types.UTCNow()
		}
		dstOpts.MTime = initiated
		if err = multipart.EnsureFreshUploadIdentity(copyMetadata, dstBucket, dstObject, "", false, initiated, copyMetadata[xhttp.AmzStorageClass]); err != nil {
			return oi, err
		}
	}
	objInfo, err := fs.putObject(ctx, dstBucket, dstObject, srcInfo.PutObjReader, types.ObjectOptions{ServerSideEncryption: dstOpts.ServerSideEncryption, UserDefined: copyMetadata})
	if err != nil {
		return oi, types.ToObjectErr(err, dstBucket, dstObject)
	}
	if markerErr := fs.removeCompletionMarker(ctx, dstBucket, dstObject); markerErr != nil {
		return oi, types.ToObjectErr(markerErr, dstBucket, dstObject)
	}
	if cleanupErr := fs.cleanupCompletedUploadStateAfterObjectChange(ctx, dstBucket, dstObject); cleanupErr != nil {
		return oi, types.ToObjectErr(cleanupErr, dstBucket, dstObject)
	}

	return objInfo, nil
}

// GetObjectNInfo - returns object info and a reader for object
// content.
func (fs *FSObjects) GetObjectNInfo(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, lockType types.LockType, opts types.ObjectOptions) (gr *types.GetObjectReader, err error) {
	if opts.VersionID != "" && opts.VersionID != types.NullVersionID {
		return nil, types.VersionNotFound{
			Bucket:    bucket,
			Object:    object,
			VersionID: opts.VersionID,
		}
	}
	if err = checkGetObjArgs(ctx, bucket, object); err != nil {
		return nil, err
	}

	atomic.AddInt64(&fs.activeIOCount, 1)
	defer func() {
		atomic.AddInt64(&fs.activeIOCount, -1)
	}()

	if _, err = fs.statBucketDir(ctx, bucket); err != nil {
		return nil, types.ToObjectErr(err, bucket)
	}

	var nsUnlocker = func() {}

	if lockType != types.NoLock {
		// Lock the object before reading.
		lock := fs.NewNSLock(bucket, object)
		switch lockType {
		case types.WriteLock:
			ctx, err = lock.GetLock(ctx, fs.cfg.OperationTimeout)
			if err != nil {
				return nil, err
			}
			nsUnlocker = lock.Unlock
		case types.ReadLock:
			ctx, err = lock.GetRLock(ctx, fs.cfg.OperationTimeout)
			if err != nil {
				return nil, err
			}
			nsUnlocker = lock.RUnlock
		}
	}

	// Otherwise we get the object info
	var objInfo types.ObjectInfo
	if objInfo, err = fs.getObjectInfo(ctx, bucket, object); err != nil {
		nsUnlocker()
		return nil, types.ToObjectErr(err, bucket, object)
	}
	// For a directory, we need to return a reader that returns no bytes.
	if types.HasSuffix(object, types.SlashSeparator) {
		// The lock taken above is released when
		// objReader.Close() is called by the caller.
		if fs.cfg.Runtime == nil {
			nsUnlocker()
			return nil, types.NotImplemented{}
		}
		return fs.cfg.Runtime.NewGetObjectReaderFromReader(bytes.NewBuffer(nil), objInfo, opts, nsUnlocker)
	}
	// Take a rwPool lock for metadata update
	rwPoolUnlocker := func() {}
	if bucket != types.OpenStorMetaBucket && lockType != types.NoLock {
		fsMetaPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile)
		_, err = fs.rwPool.Open(fsMetaPath)
		if err != nil && err != types.ErrFileNotFound {
			fs.logIf(ctx, err)
			nsUnlocker()
			return nil, types.ToObjectErr(err, bucket, object)
		}
		// Need to clean up lock after getObject is
		// completed.
		rwPoolUnlocker = func() { fs.rwPool.Close(fsMetaPath) }
	}

	if fs.cfg.Runtime == nil {
		rwPoolUnlocker()
		nsUnlocker()
		return nil, types.NotImplemented{}
	}
	objReaderFn, off, length, err := fs.cfg.Runtime.NewGetObjectReader(rs, objInfo, opts, nsUnlocker, rwPoolUnlocker)
	if err != nil {
		return nil, err
	}

	// Read the object, doesn't exist returns an s3 compatible error.
	fsObjPath := types.PathJoin(fs.fsPath, bucket, object)
	readCloser, size, err := fs.fsOpenFile(ctx, fsObjPath, off)
	if err != nil {
		rwPoolUnlocker()
		nsUnlocker()
		return nil, types.ToObjectErr(err, bucket, object)
	}

	closeFn := func() {
		readCloser.Close()
	}
	reader := io.LimitReader(readCloser, length)

	// Check if range is valid
	if off > size || off+length > size {
		err = types.InvalidRange{OffsetBegin: off, OffsetEnd: length, ResourceSize: size}
		fs.logIf(ctx, err, logger.Application)
		closeFn()
		rwPoolUnlocker()
		nsUnlocker()
		return nil, err
	}

	return objReaderFn(reader, h, opts.CheckPrecondFn, closeFn)
}

// getObject - wrapper for GetObject
//
//nolint:unused
func (fs *FSObjects) getObject(ctx context.Context, bucket, object string, offset int64, length int64, writer io.Writer, etag string, lock bool) (err error) {
	if _, err = fs.statBucketDir(ctx, bucket); err != nil {
		return types.ToObjectErr(err, bucket)
	}

	// Offset cannot be negative.
	if offset < 0 {
		fs.logIf(ctx, types.ErrUnexpected, logger.Application)
		return types.ToObjectErr(types.ErrUnexpected, bucket, object)
	}

	// Writer cannot be nil.
	if writer == nil {
		fs.logIf(ctx, types.ErrUnexpected, logger.Application)
		return types.ToObjectErr(types.ErrUnexpected, bucket, object)
	}

	// If its a directory request, we return an empty body.
	if types.HasSuffix(object, types.SlashSeparator) {
		_, err = writer.Write([]byte(""))
		fs.logIf(ctx, err)
		return types.ToObjectErr(err, bucket, object)
	}

	if bucket != types.OpenStorMetaBucket {
		fsMetaPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile)
		if lock {
			_, err = fs.rwPool.Open(fsMetaPath)
			if err != nil && err != types.ErrFileNotFound {
				fs.logIf(ctx, err)
				return types.ToObjectErr(err, bucket, object)
			}
			defer fs.rwPool.Close(fsMetaPath)
		}
	}

	if etag != "" && etag != types.FSDefaultETag {
		objEtag, perr := fs.getObjectETag(ctx, bucket, object, lock)
		if perr != nil {
			return types.ToObjectErr(perr, bucket, object)
		}
		if objEtag != etag {
			fs.logIf(ctx, types.InvalidETag{}, logger.Application)
			return types.ToObjectErr(types.InvalidETag{}, bucket, object)
		}
	}

	// Read the object, doesn't exist returns an s3 compatible error.
	fsObjPath := types.PathJoin(fs.fsPath, bucket, object)
	reader, size, err := fs.fsOpenFile(ctx, fsObjPath, offset)
	if err != nil {
		return types.ToObjectErr(err, bucket, object)
	}
	defer reader.Close()

	// For negative length we read everything.
	if length < 0 {
		length = size - offset
	}

	// Reply back invalid range if the input offset and length fall out of range.
	if offset > size || offset+length > size {
		err = types.InvalidRange{OffsetBegin: offset, OffsetEnd: length, ResourceSize: size}
		fs.logIf(ctx, err, logger.Application)
		return err
	}

	_, err = io.Copy(writer, io.LimitReader(reader, length))
	// The writer will be closed incase of range queries, which will emit ErrClosedPipe.
	if err == io.ErrClosedPipe {
		err = nil
	}
	return types.ToObjectErr(err, bucket, object)
}

// Create a new fs.json file, if the existing one is corrupt. Should happen very rarely.
func (fs *FSObjects) createFsJSON(object, fsMetaPath string) error {
	fsMeta := newFSMetaV1()
	fsMeta.Meta = map[string]string{
		"etag":         genETag(),
		"content-type": mimedb.TypeByExtension(path.Ext(object)),
	}
	wlk, werr := fs.rwPool.Create(fsMetaPath)
	if werr == nil {
		_, err := fsMeta.WriteTo(wlk)
		wlk.Close()
		return err
	}
	return werr
}

// Used to return default etag values when a pre-existing object's meta data is queried.
func (fs *FSObjects) defaultFsJSON(object string) fsMetaV1 {
	fsMeta := newFSMetaV1()
	fsMeta.Meta = map[string]string{
		"etag":         types.FSDefaultETag,
		"content-type": mimedb.TypeByExtension(path.Ext(object)),
	}
	return fsMeta
}

func (fs *FSObjects) getObjectInfoNoFSLock(ctx context.Context, bucket, object string) (oi types.ObjectInfo, e error) {
	lk := fs.NewNSLock(bucket, object)
	lockedCtx, lockErr := lk.GetRLock(ctx, fs.cfg.OperationTimeout)
	if lockErr != nil {
		return oi, lockErr
	}
	ctx = lockedCtx
	defer lk.RUnlock()
	if pending, err := fs.completionMarkerPending(ctx, bucket, object); err != nil {
		return oi, err
	} else if pending {
		return oi, errFSCompletionPending
	}
	fsMeta := fsMetaV1{}
	fsMetaPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile)
	// Read `fs.json` to perhaps contend with
	// parallel Put() operations.

	rc, _, err := fs.fsOpenFile(ctx, fsMetaPath, 0)
	if err == nil {
		fsMetaBuf, rerr := io.ReadAll(rc)
		rc.Close()
		if rerr == nil {
			var json = jsoniter.ConfigCompatibleWithStandardLibrary
			if rerr = json.Unmarshal(fsMetaBuf, &fsMeta); rerr != nil {
				// For any error to read fsMeta, set default ETag and proceed.
				fsMeta = fs.defaultFsJSON(object)
			}
		} else {
			// For any error to read fsMeta, set default ETag and proceed.
			fsMeta = fs.defaultFsJSON(object)
		}
	}

	// Return a default etag and content-type based on the object's extension.
	if err == types.ErrFileNotFound {
		fsMeta = fs.defaultFsJSON(object)
	}

	// Ignore if `fs.json` is not available, this is true for pre-existing data.
	if err != nil && err != types.ErrFileNotFound {
		fs.logIf(ctx, err)
		return oi, err
	}

	// Stat the namespace entry to get file size and modification time.
	var fi os.FileInfo
	if types.HasSuffix(object, types.SlashSeparator) {
		fi, err = fs.fsStatDir(ctx, types.PathJoin(fs.fsPath, bucket, object))
	} else {
		fi, err = fs.fsStatFile(ctx, types.PathJoin(fs.fsPath, bucket, object))
	}
	if err != nil {
		return oi, err
	}

	return fsMeta.ToObjectInfo(bucket, object, fi, fs.cfg.DefaultStorageClass), nil
}

// getObjectInfo - wrapper for reading object metadata and constructs ObjectInfo.
func (fs *FSObjects) getObjectInfo(ctx context.Context, bucket, object string) (oi types.ObjectInfo, e error) {
	if strings.HasSuffix(object, types.SlashSeparator) && !fs.isObjectDir(bucket, object) {
		return oi, types.ErrFileNotFound
	}
	if pending, err := fs.completionMarkerPending(ctx, bucket, object); err != nil {
		return oi, err
	} else if pending {
		return oi, errFSCompletionPending
	}

	fsMeta := fsMetaV1{}
	fsMetaPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile)
	// Read `fs.json` to perhaps contend with
	// parallel Put() operations.

	rlk, err := fs.rwPool.Open(fsMetaPath)
	if err == nil {
		// Read from fs metadata only if it exists.
		_, rerr := fsMeta.ReadFrom(ctx, rlk.LockedFile, fs.cfg.Logger)
		fs.rwPool.Close(fsMetaPath)
		if rerr != nil {
			// For any error to read fsMeta, set default ETag and proceed.
			fsMeta = fs.defaultFsJSON(object)
		}
	}

	// Return a default etag and content-type based on the object's extension.
	if err == types.ErrFileNotFound {
		fsMeta = fs.defaultFsJSON(object)
	}

	// Ignore if `fs.json` is not available, this is true for pre-existing data.
	if err != nil && err != types.ErrFileNotFound {
		fs.logIf(ctx, err)
		return oi, err
	}

	// Stat the namespace entry to get file size and modification time.
	var fi os.FileInfo
	if types.HasSuffix(object, types.SlashSeparator) {
		fi, err = fs.fsStatDir(ctx, types.PathJoin(fs.fsPath, bucket, object))
	} else {
		fi, err = fs.fsStatFile(ctx, types.PathJoin(fs.fsPath, bucket, object))
	}
	if err != nil {
		return oi, err
	}

	return fsMeta.ToObjectInfo(bucket, object, fi, fs.cfg.DefaultStorageClass), nil
}

// getObjectInfoWithLock - reads object metadata and replies back ObjectInfo.
func (fs *FSObjects) getObjectInfoWithLock(ctx context.Context, bucket, object string) (oi types.ObjectInfo, err error) {
	// Lock the object before reading.
	lk := fs.NewNSLock(bucket, object)
	ctx, err = lk.GetRLock(ctx, fs.cfg.OperationTimeout)
	if err != nil {
		return oi, err
	}
	defer lk.RUnlock()

	if err := checkGetObjArgs(ctx, bucket, object); err != nil {
		return oi, err
	}

	if _, err := fs.statBucketDir(ctx, bucket); err != nil {
		return oi, err
	}

	if strings.HasSuffix(object, types.SlashSeparator) && !fs.isObjectDir(bucket, object) {
		return oi, types.ErrFileNotFound
	}

	return fs.getObjectInfo(ctx, bucket, object)
}

// GetObjectInfo - reads object metadata and replies back ObjectInfo.
func (fs *FSObjects) GetObjectInfo(ctx context.Context, bucket, object string, opts types.ObjectOptions) (oi types.ObjectInfo, e error) {
	if opts.VersionID != "" && opts.VersionID != types.NullVersionID {
		return oi, types.VersionNotFound{
			Bucket:    bucket,
			Object:    object,
			VersionID: opts.VersionID,
		}
	}

	atomic.AddInt64(&fs.activeIOCount, 1)
	defer func() {
		atomic.AddInt64(&fs.activeIOCount, -1)
	}()
	if opts.NoLock {
		return fs.getObjectInfo(ctx, bucket, object)
	}

	oi, err := fs.getObjectInfoWithLock(ctx, bucket, object)
	if err == types.ErrCorruptedFormat || err == io.EOF {
		lk := fs.NewNSLock(bucket, object)
		ctx, err = lk.GetLock(ctx, fs.cfg.OperationTimeout)
		if err != nil {
			return oi, types.ToObjectErr(err, bucket, object)
		}

		fsMetaPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile)
		err = fs.createFsJSON(object, fsMetaPath)
		lk.Unlock()
		if err != nil {
			return oi, types.ToObjectErr(err, bucket, object)
		}

		oi, err = fs.getObjectInfoWithLock(ctx, bucket, object)
	}
	return oi, types.ToObjectErr(err, bucket, object)
}

// This function does the following check, suppose
// object is "a/b/c/d", stat makes sure that objects ""a/b/c""
// "a/b" and "a" do not exist.
func (fs *FSObjects) parentDirIsObject(ctx context.Context, bucket, parent string) bool {
	var isParentDirObject func(string) bool
	isParentDirObject = func(p string) bool {
		if p == "." || p == types.SlashSeparator {
			return false
		}
		if fs.fsIsFile(ctx, types.PathJoin(fs.fsPath, bucket, p)) {
			// If there is already a file at prefix "p", return true.
			return true
		}

		// Check if there is a file as one of the parent paths.
		return isParentDirObject(path.Dir(p))
	}
	return isParentDirObject(parent)
}

// PutObject - creates an object upon reading from the input stream
// until EOF, writes data directly to configured filesystem path.
// Additionally writes `fs.json` which carries the necessary metadata
// for future object operations.
func (fs *FSObjects) PutObject(ctx context.Context, bucket string, object string, r *types.PutObjReader, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	if opts.Versioned || opts.TransitionRestore != nil || opts.TransitionStatus != "" || opts.TransitionedObject != nil || opts.TransitionExpected != nil {
		return objInfo, types.NotImplemented{}
	}

	if err := checkPutObjectArgs(ctx, bucket, object, fs); err != nil {
		return types.ObjectInfo{}, err
	}

	// Lock the object.
	lk := fs.NewNSLock(bucket, object)
	ctx, err = lk.GetLock(ctx, fs.cfg.OperationTimeout)
	if err != nil {
		fs.logIf(ctx, err)
		return objInfo, err
	}
	defer lk.Unlock()
	defer fs.objectPathUpdated(path.Join(bucket, object))
	if opts.RequireNewObject || opts.IfMatch != nil || opts.MutationPrecondition != nil {
		if fs.cfg.Runtime == nil {
			return objInfo, types.NotImplemented{}
		}
		if err = fs.cfg.Runtime.CheckWritePreconditions(ctx, bucket, object, opts, func(ctx context.Context, bucket, object string, _ types.ObjectOptions) (types.ObjectInfo, error) {
			return fs.getObjectInfo(ctx, bucket, object)
		}); err != nil {
			return objInfo, types.ToObjectErr(err, bucket, object)
		}
	}

	atomic.AddInt64(&fs.activeIOCount, 1)
	defer func() {
		atomic.AddInt64(&fs.activeIOCount, -1)
	}()

	objInfo, err = fs.putObject(ctx, bucket, object, r, opts)
	if err != nil {
		return objInfo, err
	}
	if markerErr := fs.removeCompletionMarker(ctx, bucket, object); markerErr != nil {
		return objInfo, types.ToObjectErr(markerErr, bucket, object)
	}
	if cleanupErr := fs.cleanupCompletedUploadStateAfterObjectChange(ctx, bucket, object); cleanupErr != nil {
		return objInfo, types.ToObjectErr(cleanupErr, bucket, object)
	}
	return objInfo, nil
}

// putObject - wrapper for PutObject
func (fs *FSObjects) putObject(ctx context.Context, bucket string, object string, r *types.PutObjReader, opts types.ObjectOptions) (objInfo types.ObjectInfo, retErr error) {
	data := r.Reader

	// No metadata is set, allocate a new one.
	meta := cloneMSS(opts.UserDefined)
	var err error

	// Validate if bucket name is valid and exists.
	if _, err = fs.statBucketDir(ctx, bucket); err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket)
	}

	fsMeta := newFSMetaV1()
	fsMeta.Meta = meta

	// This is a special case with size as '0' and object ends
	// with a slash separator, we treat it like a valid operation
	// and return success.
	if types.IsObjectDir(object, data.Size()) {
		if _, err = io.Copy(io.Discard, data); err != nil {
			return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
		}
		if err = r.Finalize(fsMeta.Meta); err != nil {
			return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
		}
		// Check if an object is present as one of the parent dir.
		if fs.parentDirIsObject(ctx, bucket, path.Dir(object)) {
			return types.ObjectInfo{}, types.ToObjectErr(types.ErrFileParentIsFile, bucket, object)
		}
		if err = types.MkdirAll(types.PathJoin(fs.fsPath, bucket, object), 0777); err != nil {
			fs.logIf(ctx, err)
			return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
		}
		var fi os.FileInfo
		if fi, err = fs.fsStatDir(ctx, types.PathJoin(fs.fsPath, bucket, object)); err != nil {
			return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
		}
		if bucket != types.OpenStorMetaBucket {
			fsMetaPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile)
			wlk, lockErr := fs.rwPool.Write(fsMetaPath)
			if lockErr != nil {
				wlk, lockErr = fs.rwPool.Create(fsMetaPath)
			}
			if lockErr != nil {
				return types.ObjectInfo{}, types.ToObjectErr(lockErr, bucket, object)
			}
			if _, err = fsMeta.WriteTo(wlk); err != nil {
				wlk.Close()
				return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
			}
			if err = wlk.Close(); err != nil {
				return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
			}
		}
		return fsMeta.ToObjectInfo(bucket, object, fi, fs.cfg.DefaultStorageClass), nil
	}

	// Check if an object is present as one of the parent dir.
	if fs.parentDirIsObject(ctx, bucket, path.Dir(object)) {
		return types.ObjectInfo{}, types.ToObjectErr(types.ErrFileParentIsFile, bucket, object)
	}

	// Validate input data size and it can never be less than zero.
	if data.Size() < -1 {
		fs.logIf(ctx, types.ErrInvalidArgument, logger.Application)
		return types.ObjectInfo{}, types.ErrInvalidArgument
	}

	var wlk *lock.LockedFile
	if bucket != types.OpenStorMetaBucket {
		bucketMetaDir := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix)
		fsMetaPath := types.PathJoin(bucketMetaDir, bucket, object, fs.metaJSONFile)
		wlk, err = fs.rwPool.Write(fsMetaPath)
		var freshFile bool
		if err != nil {
			wlk, err = fs.rwPool.Create(fsMetaPath)
			if err != nil {
				fs.logIf(ctx, err)
				return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
			}
			freshFile = true
		}
		// This close will allow for locks to be synchronized on `fs.json`.
		defer wlk.Close()
		defer func() {
			// Remove meta file when PutObject encounters
			// any error and it is a fresh file.
			//
			// We should preserve the `fs.json` of any
			// existing object
			if retErr != nil && freshFile {
				tmpDir := types.PathJoin(fs.fsPath, types.OpenStorMetaTmpBucket, fs.fsUUID)
				fs.fsRemoveMeta(ctx, bucketMetaDir, fsMetaPath, tmpDir)
			}
		}()
	}

	// Uploaded object will first be written to the temporary location which will eventually
	// be renamed to the actual location. It is first written to the temporary location
	// so that cleaning it up will be easy if the server goes down.
	tempObj := newUUID()

	fsTmpObjPath := types.PathJoin(fs.fsPath, types.OpenStorMetaTmpBucket, fs.fsUUID, tempObj)
	bytesWritten, err := fs.fsCreateFile(ctx, fsTmpObjPath, data, data.Size())

	// Delete the temporary object in the case of a
	// failure. If PutObject succeeds, then there would be
	// nothing to delete.
	defer fs.fsRemoveFile(ctx, fsTmpObjPath)

	if err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}
	if fsMeta.Meta["etag"] == "" {
		fsMeta.Meta["etag"] = r.MD5CurrentHexString()
	}

	// Should return IncompleteBody{} error when reader has fewer
	// bytes than specified in request header.
	if bytesWritten < data.Size() {
		return types.ObjectInfo{}, types.IncompleteBody{Bucket: bucket, Object: object}
	}

	if err = r.Finalize(fsMeta.Meta); err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}

	// Entire object was written to the temp location, now it's safe to rename it to the actual location.
	fsNSObjPath := types.PathJoin(fs.fsPath, bucket, object)
	if err = fs.fsRenameFile(ctx, fsTmpObjPath, fsNSObjPath); err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}

	if bucket != types.OpenStorMetaBucket {
		// Write FS metadata after a successful namespace operation.
		if _, err = fsMeta.WriteTo(wlk); err != nil {
			return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
		}
	}

	// Stat the file to fetch timestamp, size.
	fi, err := fs.fsStatFile(ctx, types.PathJoin(fs.fsPath, bucket, object))
	if err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}

	// Success.
	return fsMeta.ToObjectInfo(bucket, object, fi, fs.cfg.DefaultStorageClass), nil
}

// DeleteObjects - deletes an object from a bucket, this operation is destructive
// and there are no rollbacks supported.
func (fs *FSObjects) DeleteObjects(ctx context.Context, bucket string, objects []types.ObjectToDelete, opts types.ObjectOptions) ([]types.DeletedObject, []error) {
	errs := make([]error, len(objects))
	dobjects := make([]types.DeletedObject, len(objects))
	if len(objects) == 0 {
		return dobjects, errs
	}
	if !opts.NoLock {
		uniqueNames := make(map[string]struct{}, len(objects))
		names := make([]string, 0, len(objects))
		for _, object := range objects {
			if _, ok := uniqueNames[object.ObjectName]; ok {
				continue
			}
			uniqueNames[object.ObjectName] = struct{}{}
			names = append(names, object.ObjectName)
		}
		lk := fs.NewNSLock(bucket, names...)
		lockedCtx, err := lk.GetLock(ctx, fs.cfg.OperationTimeout)
		if err != nil {
			for i := range errs {
				errs[i] = err
			}
			return dobjects, errs
		}
		defer lk.Unlock()
		ctx = lockedCtx
		opts.NoLock = true
	}

	itemOptsList := make([]types.ObjectOptions, len(objects))
	preErrors := make([]error, len(objects))
	authorizationFailed := false
	for idx, object := range objects {
		itemOpts := opts
		itemOpts.IfMatch = object.ObjectIfMatchCondition
		itemOptsList[idx] = itemOpts
		if object.VersionID != "" {
			preErrors[idx] = types.VersionNotFound{
				Bucket:    bucket,
				Object:    object.ObjectName,
				VersionID: object.VersionID,
			}
			continue
		}
		if itemOpts.IfMatch == nil && itemOpts.MutationPrecondition == nil {
			continue
		}
		if fs.cfg.Runtime == nil {
			preErrors[idx] = types.NotImplemented{}
			continue
		}
		err := fs.cfg.Runtime.CheckDeletePreconditions(ctx, bucket, object.ObjectName, itemOpts, func(ctx context.Context, bucket, object string, _ types.ObjectOptions) (types.ObjectInfo, error) {
			return fs.getObjectInfo(ctx, bucket, object)
		})
		if err != nil {
			preErrors[idx] = types.ToObjectErr(err, bucket, object.ObjectName)
			if types.IsConditionalAuthorizationError(err) && !errors.Is(err, types.ErrConditionalAuthorizationAborted) {
				authorizationFailed = true
			}
		}
	}
	if authorizationFailed {
		for idx := range objects {
			if preErrors[idx] != nil {
				errs[idx] = preErrors[idx]
			} else {
				errs[idx] = types.ErrConditionalAuthorizationAborted
			}
		}
		return dobjects, errs
	}
	for idx, object := range objects {
		if preErrors[idx] != nil {
			errs[idx] = preErrors[idx]
			continue
		}
		_, err := fs.deleteObjectLocked(ctx, bucket, object.ObjectName, itemOptsList[idx], false)
		errs[idx] = err
		if errs[idx] == nil || (itemOptsList[idx].IfMatch == nil && types.IsErrObjectNotFound(errs[idx])) {
			dobjects[idx] = types.DeletedObject{
				ObjectName: object.ObjectName,
			}
			errs[idx] = nil
		}
	}
	return dobjects, errs
}

// DeleteObject - deletes an object from a bucket, this operation is destructive
// and there are no rollbacks supported.
func (fs *FSObjects) DeleteObject(ctx context.Context, bucket, object string, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	if opts.TransitionStatus != "" || opts.TransitionedObject != nil || opts.TransitionExpected != nil {
		return objInfo, types.NotImplemented{}
	}
	if opts.VersionID != "" && opts.VersionID != types.NullVersionID {
		return objInfo, types.VersionNotFound{
			Bucket:    bucket,
			Object:    object,
			VersionID: opts.VersionID,
		}
	}

	// Lifecycle expiry can already own the source write lock.
	if !opts.NoLock {
		lk := fs.NewNSLock(bucket, object)
		ctx, err = lk.GetLock(ctx, fs.cfg.OperationTimeout)
		if err != nil {
			return objInfo, err
		}
		defer lk.Unlock()
	}
	return fs.deleteObjectLocked(ctx, bucket, object, opts, true)
}

func (fs *FSObjects) deleteObjectLocked(ctx context.Context, bucket, object string, opts types.ObjectOptions, checkPreconditions bool) (objInfo types.ObjectInfo, err error) {
	if opts.TransitionStatus != "" || opts.TransitionedObject != nil || opts.TransitionExpected != nil {
		return objInfo, types.NotImplemented{}
	}
	if err = checkDelObjArgs(ctx, bucket, object); err != nil {
		return objInfo, err
	}

	defer fs.objectPathUpdated(path.Join(bucket, object))

	atomic.AddInt64(&fs.activeIOCount, 1)
	defer func() {
		atomic.AddInt64(&fs.activeIOCount, -1)
	}()

	if _, err = fs.statBucketDir(ctx, bucket); err != nil {
		return objInfo, types.ToObjectErr(err, bucket)
	}

	if fs.cfg.Runtime == nil {
		return objInfo, types.NotImplemented{}
	}
	if checkPreconditions {
		if err = fs.cfg.Runtime.CheckDeletePreconditions(ctx, bucket, object, opts, func(ctx context.Context, bucket, object string, _ types.ObjectOptions) (types.ObjectInfo, error) {
			return fs.getObjectInfo(ctx, bucket, object)
		}); err != nil {
			return objInfo, types.ToObjectErr(err, bucket, object)
		}
	}

	var rwlk *lock.LockedFile

	openstorMetaBucketDir := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket)
	fsMetaPath := types.PathJoin(openstorMetaBucketDir, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile)
	if bucket != types.OpenStorMetaBucket {
		rwlk, err = fs.rwPool.Write(fsMetaPath)
		if err != nil && err != types.ErrFileNotFound {
			fs.logIf(ctx, err)
			return objInfo, types.ToObjectErr(err, bucket, object)
		}
	}

	// Delete the object.
	if err = fs.fsDeleteFile(ctx, types.PathJoin(fs.fsPath, bucket), types.PathJoin(fs.fsPath, bucket, object)); err != nil {
		if rwlk != nil {
			rwlk.Close()
		}
		return objInfo, types.ToObjectErr(err, bucket, object)
	}

	// Close fsMetaPath before deletion
	if rwlk != nil {
		rwlk.Close()
	}

	if bucket != types.OpenStorMetaBucket {
		// Delete the metadata object.
		err = fs.fsDeleteFile(ctx, openstorMetaBucketDir, fsMetaPath)
		if err != nil && err != types.ErrFileNotFound {
			return objInfo, types.ToObjectErr(err, bucket, object)
		}
		if markerErr := fs.removeCompletionMarker(ctx, bucket, object); markerErr != nil {
			return objInfo, types.ToObjectErr(markerErr, bucket, object)
		}
		if cleanupErr := fs.cleanupCompletedUploadStateAfterObjectChange(ctx, bucket, object); cleanupErr != nil {
			return objInfo, types.ToObjectErr(cleanupErr, bucket, object)
		}
	}
	return types.ObjectInfo{Bucket: bucket, Name: object}, nil
}

func (fs *FSObjects) isLeafDir(bucket string, leafPath string) bool {
	return fs.isObjectDir(bucket, leafPath)
}

func (fs *FSObjects) isLeaf(_ string, leafPath string) bool {
	return !strings.HasSuffix(leafPath, slashSeparator)
}

// Returns function "listDir" of the type listDirFunc.
// isLeaf - is used by listDir function to check if an entry
// is a leaf or non-leaf entry.
func (fs *FSObjects) listDirFactory() ListDirFunc {
	// listDir - lists all the entries at a given prefix and given entry in the prefix.
	listDir := func(bucket, prefixDir, prefixEntry string) (emptyDir bool, entries []string, delayIsLeaf bool) {
		var err error
		entries, err = types.ReadDir(types.PathJoin(fs.fsPath, bucket, prefixDir))
		if err != nil && err != types.ErrFileNotFound {
			fs.logIf(fs.context(), err)
			return false, nil, false
		}
		if len(entries) == 0 {
			return true, nil, false
		}
		entries, delayIsLeaf = filterListEntries(bucket, prefixDir, entries, prefixEntry, fs.isLeaf)
		return false, entries, delayIsLeaf
	}

	// Return list factory instance.
	return listDir
}

// isObjectDir returns true if the specified bucket & prefix exists
// and the prefix represents an empty directory. An S3 empty directory
// is also an empty directory in the FS backend.
func (fs *FSObjects) isObjectDir(bucket, prefix string) bool {
	entries, err := types.ReadDirN(types.PathJoin(fs.fsPath, bucket, prefix), 1)
	if err != nil {
		return false
	}
	return len(entries) == 0
}

// getObjectETag is a helper function, which returns only the md5sum
// of the file on the disk.
//
//nolint:unused
func (fs *FSObjects) getObjectETag(ctx context.Context, bucket, entry string, lock bool) (string, error) {
	fsMetaPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, entry, fs.metaJSONFile)

	var reader io.Reader
	var fi os.FileInfo
	var size int64
	if lock {
		// Read `fs.json` to perhaps contend with
		// parallel Put() operations.
		rlk, err := fs.rwPool.Open(fsMetaPath)
		// Ignore if `fs.json` is not available, this is true for pre-existing data.
		if err != nil && err != types.ErrFileNotFound {
			fs.logIf(ctx, err)
			return "", types.ToObjectErr(err, bucket, entry)
		}

		// If file is not found, we don't need to proceed forward.
		if err == types.ErrFileNotFound {
			return "", nil
		}

		// Read from fs metadata only if it exists.
		defer fs.rwPool.Close(fsMetaPath)

		// Fetch the size of the underlying file.
		fi, err = rlk.LockedFile.Stat()
		if err != nil {
			fs.logIf(ctx, err)
			return "", types.ToObjectErr(err, bucket, entry)
		}

		size = fi.Size()
		reader = io.NewSectionReader(rlk.LockedFile, 0, fi.Size())
	} else {
		var err error
		reader, size, err = fs.fsOpenFile(ctx, fsMetaPath, 0)
		if err != nil {
			return "", types.ToObjectErr(err, bucket, entry)
		}
	}

	// `fs.json` can be empty due to previously failed
	// PutObject() transaction, if we arrive at such
	// a situation we just ignore and continue.
	if size == 0 {
		return "", nil
	}

	fsMetaBuf, err := io.ReadAll(reader)
	if err != nil {
		fs.logIf(ctx, err)
		return "", types.ToObjectErr(err, bucket, entry)
	}

	var fsMeta fsMetaV1
	var json = jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(fsMetaBuf, &fsMeta); err != nil {
		return "", err
	}

	// Check if FS metadata is valid, if not return error.
	if !isFSMetaValid(fsMeta.Version) {
		fs.logIf(ctx, types.ErrCorruptedFormat)
		return "", types.ToObjectErr(types.ErrCorruptedFormat, bucket, entry)
	}

	return types.ExtractETag(fsMeta.Meta), nil
}

// ListObjectVersions not implemented for FS mode.
func (fs *FSObjects) ListObjectVersions(_ context.Context, _, _, _, _, _ string, _ int) (loi types.ListObjectVersionsInfo, e error) {
	return loi, types.NotImplemented{}
}

// ListObjects - list all objects at prefix upto maxKeys., optionally delimited by '/'. Maintains the list pool
// state for future re-entrant list requests.
func (fs *FSObjects) ListObjects(ctx context.Context, bucket, prefix, marker, delimiter string, maxKeys int) (loi types.ListObjectsInfo, e error) {
	atomic.AddInt64(&fs.activeIOCount, 1)
	defer func() {
		atomic.AddInt64(&fs.activeIOCount, -1)
	}()

	return listObjects(ctx, fs, bucket, prefix, marker, delimiter, maxKeys, fs.listPool,
		fs.listDirFactory(), fs.isLeaf, fs.isLeafDir, fs.getObjectInfoNoFSLock, fs.getObjectInfoNoFSLock)
}

// PutObjectMetadata replaces metadata on an existing object.
func (fs *FSObjects) PutObjectMetadata(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	if opts.VersionID != "" && opts.VersionID != types.NullVersionID {
		return types.ObjectInfo{}, types.VersionNotFound{Bucket: bucket, Object: object, VersionID: opts.VersionID}
	}
	if !opts.NoLock {
		lk := fs.NewNSLock(bucket, object)
		var err error
		ctx, err = lk.GetLock(ctx, fs.cfg.OperationTimeout)
		if err != nil {
			return types.ObjectInfo{}, err
		}
		defer lk.Unlock()
	}
	fsMetaPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile)
	fsMeta := fsMetaV1{}
	wlk, err := fs.rwPool.Write(fsMetaPath)
	if err != nil {
		wlk, err = fs.rwPool.Create(fsMetaPath)
		if err != nil {
			fs.logIf(ctx, err)
			return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
		}
	}
	defer wlk.Close()
	if _, err = fsMeta.ReadFrom(ctx, wlk, fs.cfg.Logger); err != nil {
		fsMeta = fs.defaultFsJSON(object)
	}
	fi, err := fs.fsStatFile(ctx, types.PathJoin(fs.fsPath, bucket, object))
	if err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}
	o := fsMeta.ToObjectInfo(bucket, object, fi, fs.cfg.DefaultStorageClass)
	if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(o) {
		return types.ObjectInfo{}, types.PreConditionFailed{}
	}
	if opts.TransitionExpected != nil && !types.SameTransitionSource(o, opts.TransitionExpected) {
		return types.ObjectInfo{}, types.PreConditionFailed{}
	}
	if opts.MutationPrecondition != nil {
		if err := opts.MutationPrecondition(ctx, bucket, object,
			types.ObjectOptions{NoLock: true, VersionID: opts.VersionID, Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended},
			func(context.Context, string, string, types.ObjectOptions) (types.ObjectInfo, error) {
				return o, nil
			}); err != nil {
			return types.ObjectInfo{}, err
		}
	}
	for k, v := range opts.UserDefined {
		if v == "" && !strings.HasPrefix(strings.ToLower(k), types.ReservedMetadataPrefixLower) {
			delete(fsMeta.Meta, k)
			continue
		}
		fsMeta.Meta[k] = v
	}
	for _, key := range opts.DeleteMetadataKeys {
		delete(fsMeta.Meta, key)
	}
	if _, err = fsMeta.WriteTo(wlk); err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}
	return fsMeta.ToObjectInfo(bucket, object, fi, fs.cfg.DefaultStorageClass), nil
}

// GetObjectTags - get object tags from an existing object
func (fs *FSObjects) GetObjectTags(ctx context.Context, bucket, object string, opts types.ObjectOptions) (*tags.Tags, error) {
	if opts.VersionID != "" && opts.VersionID != types.NullVersionID {
		return nil, types.VersionNotFound{
			Bucket:    bucket,
			Object:    object,
			VersionID: opts.VersionID,
		}
	}
	oi, err := fs.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{})
	if err != nil {
		return nil, err
	}

	return tags.ParseObjectTags(oi.UserTags)
}

// PutObjectTags - replace or add tags to an existing object
func (fs *FSObjects) PutObjectTags(ctx context.Context, bucket, object string, tags string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	if opts.VersionID != "" && opts.VersionID != types.NullVersionID {
		return types.ObjectInfo{}, types.VersionNotFound{
			Bucket:    bucket,
			Object:    object,
			VersionID: opts.VersionID,
		}
	}

	// Tags participate in the same transaction as conditional destination
	// authorization and commit, before taking the metadata file lock.
	if !opts.NoLock {
		var err error
		lk := fs.NewNSLock(bucket, object)
		ctx, err = lk.GetLock(ctx, fs.cfg.OperationTimeout)
		if err != nil {
			return types.ObjectInfo{}, err
		}
		defer lk.Unlock()
	}

	fsMetaPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile)
	fsMeta := fsMetaV1{}
	wlk, err := fs.rwPool.Write(fsMetaPath)
	if err != nil {
		wlk, err = fs.rwPool.Create(fsMetaPath)
		if err != nil {
			fs.logIf(ctx, err)
			return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
		}
	}
	// This close will allow for locks to be synchronized on `fs.json`.
	defer wlk.Close()

	// Read objects' metadata in `fs.json`.
	if _, err = fsMeta.ReadFrom(ctx, wlk, fs.cfg.Logger); err != nil {
		// For any error to read fsMeta, set default ETag and proceed.
		fsMeta = fs.defaultFsJSON(object)
	}

	// Authorize the actual old metadata while the metadata write lock is held.
	fi, err := fs.fsStatFile(ctx, types.PathJoin(fs.fsPath, bucket, object))
	if err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}
	if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(fsMeta.ToObjectInfo(bucket, object, fi, fs.cfg.DefaultStorageClass)) {
		return types.ObjectInfo{}, types.PreConditionFailed{}
	}

	// clean fsMeta.Meta of tag key, before updating the new tags
	delete(fsMeta.Meta, xhttp.AmzObjectTagging)

	// Do not update for empty tags
	if tags != "" {
		fsMeta.Meta[xhttp.AmzObjectTagging] = tags
	}

	if _, err = fsMeta.WriteTo(wlk); err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}

	return fsMeta.ToObjectInfo(bucket, object, fi, fs.cfg.DefaultStorageClass), nil
}

// DeleteObjectTags - delete object tags from an existing object
func (fs *FSObjects) DeleteObjectTags(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	return fs.PutObjectTags(ctx, bucket, object, "", opts)
}

// HealFormat - no-op for fs, Valid only for Erasure.
func (fs *FSObjects) HealFormat(_ context.Context, _ bool) (madmin.HealResultItem, error) {
	return madmin.HealResultItem{}, types.NotImplemented{}
}

// HealObject - no-op for fs. Valid only for Erasure.
func (fs *FSObjects) HealObject(_ context.Context, _, _, _ string, _ madmin.HealOpts) (
	res madmin.HealResultItem, err error) {
	return res, types.NotImplemented{}
}

// HealBucket - no-op for fs, Valid only for Erasure.
func (fs *FSObjects) HealBucket(_ context.Context, _ string, _ madmin.HealOpts) (madmin.HealResultItem,
	error) {
	return madmin.HealResultItem{}, types.NotImplemented{}
}

// Walk a bucket, optionally prefix recursively, until we have returned
// all the content to objectInfo channel, it is callers responsibility
// to allocate a receive channel for ObjectInfo, upon any unhandled
// error walker returns error. Optionally if context.Done() is received
// then Walk() stops the walker.
func (fs *FSObjects) Walk(ctx context.Context, bucket, prefix string, results chan<- types.ObjectInfo, _ types.ObjectOptions) error {
	return fsWalk(ctx, fs, bucket, prefix, fs.listDirFactory(), fs.isLeaf, fs.isLeafDir, results, fs.getObjectInfoNoFSLock, fs.getObjectInfoNoFSLock)
}

// HealObjects - no-op for fs. Valid only for Erasure.
func (fs *FSObjects) HealObjects(ctx context.Context, _, _ string, _ madmin.HealOpts, _ types.HealObjectFn) (e error) {
	fs.logIf(ctx, types.NotImplemented{})
	return types.NotImplemented{}
}

// GetMetrics - no op
func (fs *FSObjects) GetMetrics(ctx context.Context) (*types.BackendMetrics, error) {
	fs.logIf(ctx, types.NotImplemented{})
	return &types.BackendMetrics{}, types.NotImplemented{}
}

// ListObjectsV2 lists all blobs in bucket filtered by prefix
func (fs *FSObjects) ListObjectsV2(ctx context.Context, bucket, prefix, continuationToken, delimiter string, maxKeys int, _ bool, startAfter string) (result types.ListObjectsV2Info, err error) {
	marker := continuationToken
	if marker == "" {
		marker = startAfter
	}

	loi, err := fs.ListObjects(ctx, bucket, prefix, marker, delimiter, maxKeys)
	if err != nil {
		return result, err
	}

	listObjectsV2Info := types.ListObjectsV2Info{
		IsTruncated:           loi.IsTruncated,
		ContinuationToken:     continuationToken,
		NextContinuationToken: loi.NextMarker,
		Objects:               loi.Objects,
		Prefixes:              loi.Prefixes,
	}
	return listObjectsV2Info, err
}

// IsNotificationSupported returns whether bucket notification is applicable for this layer.
func (fs *FSObjects) IsNotificationSupported() bool {
	return true
}

// IsListenSupported returns whether listen bucket notification is applicable for this layer.
func (fs *FSObjects) IsListenSupported() bool {
	return true
}

// IsEncryptionSupported returns whether server side encryption is implemented for this layer.
func (fs *FSObjects) IsEncryptionSupported() bool {
	return true
}

// IsCompressionSupported returns whether compression is applicable for this layer.
func (fs *FSObjects) IsCompressionSupported() bool {
	return true
}

// IsTaggingSupported returns true, object tagging is supported in fs object layer.
func (fs *FSObjects) IsTaggingSupported() bool {
	return true
}

// Health returns health of the object layer
func (fs *FSObjects) Health(_ context.Context, _ types.HealthOptions) types.HealthResult {
	if _, err := os.Stat(fs.fsPath); err != nil {
		return types.HealthResult{}
	}
	healthy := true
	if fs.cfg.Runtime != nil {
		healthy = fs.cfg.Runtime.Healthy()
	}
	return types.HealthResult{
		Healthy: healthy,
	}
}

// ReadHealth returns "read" health of the object layer
func (fs *FSObjects) ReadHealth(_ context.Context) bool {
	_, err := os.Stat(fs.fsPath)
	return err == nil
}
