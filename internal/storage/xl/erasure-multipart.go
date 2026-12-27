/*
 * MinIO Cloud Storage, (C) 2016-2020 MinIO, Inc.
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

package xl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/mimedb"
	"github.com/openstor/openstor/pkg/sync/errgroup"
)

func (er ErasureObjects) getUploadIDDir(bucket, object, uploadID string) string {
	return types.PathJoin(er.getMultipartSHADir(bucket, object), uploadID)
}

func (er ErasureObjects) getMultipartSHADir(bucket, object string) string {
	return types.SHA256Hex([]byte(types.PathJoin(bucket, object)))
}

func multipartUploadLockPath(object, uploadID string) string {
	return types.PathJoin(object, uploadID)
}

func multipartPartLockPath(object, uploadID string, partNumber int) string {
	return types.PathJoin(object, uploadID, "part", strconv.Itoa(partNumber))
}

func (er ErasureObjects) lockMultipartParts(ctx context.Context, bucket, object, uploadID string, partNumbers []int) (context.Context, func(), error) {
	if len(partNumbers) == 0 {
		return ctx, func() {}, nil
	}
	unique := make(map[int]struct{}, len(partNumbers))
	sorted := make([]int, 0, len(partNumbers))
	for _, number := range partNumbers {
		if _, ok := unique[number]; ok {
			continue
		}
		unique[number] = struct{}{}
		sorted = append(sorted, number)
	}
	sort.Ints(sorted)
	paths := make([]string, len(sorted))
	for i, number := range sorted {
		paths[i] = multipartPartLockPath(object, uploadID, number)
	}
	lk := er.NewNSLock(bucket, paths...)
	lockedCtx, err := lk.GetLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return ctx, nil, err
	}
	return lockedCtx, lk.Unlock, nil
}

func multipartPartsFromMetadata(metas []types.FileInfo) []int {
	seen := make(map[int]struct{})
	var numbers []int
	for _, meta := range metas {
		if !meta.IsValid() {
			continue
		}
		for _, part := range meta.Parts {
			if _, ok := seen[part.Number]; ok {
				continue
			}
			seen[part.Number] = struct{}{}
			numbers = append(numbers, part.Number)
		}
	}
	sort.Ints(numbers)
	return numbers
}

// checkUploadIDExists - verify if a given uploadID exists and is valid.
func (er ErasureObjects) checkUploadIDExists(ctx context.Context, bucket, object, uploadID string) (err error) {
	defer func() {
		if err == types.ErrFileNotFound {
			err = types.ErrUploadIDNotFound
		}
	}()

	disks := er.getDisks()

	// Read metadata associated with the object from all disks.
	metaArr, errs := ReadAllFileInfo(ctx, disks, types.OpenStorMetaMultipartBucket, er.getUploadIDDir(bucket, object, uploadID), "", false)

	readQuorum, _, err := er.rt.ObjectQuorumFromMeta(ctx, metaArr, errs, er.defaultParityCount)
	if err != nil {
		return err
	}

	if reducedErr := types.ReduceReadQuorumErrs(ctx, errs, objectOpIgnoredErrs(), readQuorum); reducedErr != nil {
		return reducedErr
	}

	// List all online disks.
	_, modTime, dataDir := ListOnlineDisks(disks, metaArr, errs)

	// Pick latest valid metadata.
	_, err = PickValidFileInfo(ctx, metaArr, modTime, dataDir, readQuorum)
	return err
}

// Removes part given by partName belonging to a multipart upload from openstorMetaBucket
func (er ErasureObjects) removeObjectPart(bucket, object, uploadID, dataDir string, partNumber int) {
	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)
	curpartPath := types.PathJoin(uploadIDPath, dataDir, fmt.Sprintf("part.%d", partNumber))
	storageDisks := er.getDisks()

	g := errgroup.WithNErrs(len(storageDisks))
	for index, disk := range storageDisks {
		if disk == nil {
			continue
		}
		index := index
		g.Go(func() error {
			// Ignoring failure to remove parts that weren't present in CompleteMultipartUpload
			// requests. meta is the authoritative source of truth on which parts constitute
			// the object. The presence of parts that don't belong in the object doesn't affect correctness.
			_ = storageDisks[index].Delete(context.TODO(), types.OpenStorMetaMultipartBucket, curpartPath, false)
			return nil
		}, index)
	}
	g.Wait()
}

// Clean-up the old multipart uploads. Should be run in a Go routine.
func (er ErasureObjects) cleanupStaleUploads(ctx context.Context, expiry time.Duration) {
	// run multiple cleanup's local to this server.
	var wg sync.WaitGroup
	for _, disk := range er.getLoadBalancedLocalDisks() {
		if disk != nil {
			wg.Add(1)
			go func(disk types.StorageAPI) {
				defer wg.Done()
				er.cleanupStaleUploadsOnDisk(ctx, disk, expiry)
			}(disk)
		}
	}
	wg.Wait()
}

func (er ErasureObjects) renameAll(ctx context.Context, bucket, prefix string) {
	var wg sync.WaitGroup
	for _, disk := range er.getDisks() {
		if disk == nil {
			continue
		}
		wg.Add(1)
		go func(disk types.StorageAPI) {
			defer wg.Done()
			disk.RenameFile(ctx, bucket, prefix, types.OpenStorMetaTmpBucket, types.MustGetUUID())
		}(disk)
	}
	wg.Wait()
}

func (er ErasureObjects) deleteAll(ctx context.Context, bucket, prefix string) {
	var wg sync.WaitGroup
	for _, disk := range er.getDisks() {
		if disk == nil {
			continue
		}
		wg.Add(1)
		go func(disk types.StorageAPI) {
			defer wg.Done()
			disk.Delete(ctx, bucket, prefix, true)
		}(disk)
	}
	wg.Wait()
}

// Remove the old multipart uploads on the given disk.
func (er ErasureObjects) cleanupStaleUploadsOnDisk(ctx context.Context, disk types.StorageAPI, expiry time.Duration) {
	now := time.Now()
	diskPath := disk.Endpoint().Path

	types.ReadDirFn(types.PathJoin(diskPath, types.OpenStorMetaMultipartBucket), func(shaDir string, _ os.FileMode) error {
		return types.ReadDirFn(types.PathJoin(diskPath, types.OpenStorMetaMultipartBucket, shaDir), func(uploadIDDir string, _ os.FileMode) error {
			uploadIDPath := types.PathJoin(shaDir, uploadIDDir)
			fi, err := disk.ReadVersion(ctx, types.OpenStorMetaMultipartBucket, uploadIDPath, "", false)
			if err != nil {
				return nil
			}
			wait := er.deletedCleanupSleeper.Timer(ctx)
			if now.Sub(fi.ModTime) > expiry {
				er.renameAll(ctx, types.OpenStorMetaMultipartBucket, uploadIDPath)
			}
			wait()
			return nil
		})
	})

	types.ReadDirFn(types.PathJoin(diskPath, types.OpenStorMetaTmpBucket), func(tmpDir string, _ os.FileMode) error {
		if tmpDir == ".trash/" { // do not remove .trash/ here, it has its own routines
			return nil
		}
		vi, err := disk.StatVol(ctx, types.PathJoin(types.OpenStorMetaTmpBucket, tmpDir))
		if err != nil {
			return nil
		}
		wait := er.deletedCleanupSleeper.Timer(ctx)
		if now.Sub(vi.Created) > expiry {
			er.deleteAll(ctx, types.OpenStorMetaTmpBucket, tmpDir)
		}
		wait()
		return nil
	})
}

// ListMultipartUploads - lists all the pending multipart
// uploads for a particular object in a bucket.
//
// Implements minimal S3 compatible ListMultipartUploads API. We do
// not support prefix based listing, this is a deliberate attempt
// towards simplification of multipart APIs.
// The resulting ListMultipartsInfo structure is unmarshalled directly as XML.
func (er ErasureObjects) ListMultipartUploads(ctx context.Context, bucket, object, keyMarker, uploadIDMarker, delimiter string, maxUploads int) (result types.ListMultipartsInfo, err error) {
	result.MaxUploads = maxUploads
	result.KeyMarker = keyMarker
	result.Prefix = object
	result.Delimiter = delimiter

	var uploadIDs []string
	var disk types.StorageAPI
	for _, disk = range er.getLoadBalancedDisks(true) {
		uploadIDs, err = disk.ListDir(ctx, types.OpenStorMetaMultipartBucket, er.getMultipartSHADir(bucket, object), -1)
		if err != nil {
			if err == types.ErrDiskNotFound {
				continue
			}
			if err == types.ErrFileNotFound {
				return result, nil
			}
			return result, types.ToObjectErr(err, bucket, object)
		}
		break
	}

	for i := range uploadIDs {
		uploadIDs[i] = strings.TrimSuffix(uploadIDs[i], types.SlashSeparator)
	}

	// S3 spec says uploadIDs should be sorted based on initiated time, we need
	// to read the metadata entry.
	var uploads []types.MultipartInfo

	populatedUploadIDs := set.NewStringSet()

	for _, uploadID := range uploadIDs {
		if populatedUploadIDs.Contains(uploadID) {
			continue
		}
		fi, err := disk.ReadVersion(ctx, types.OpenStorMetaMultipartBucket, types.PathJoin(er.getUploadIDDir(bucket, object, uploadID)), "", false)
		if err != nil {
			return result, types.ToObjectErr(err, bucket, object)
		}
		populatedUploadIDs.Add(uploadID)
		upload := types.MultipartInfo{Bucket: bucket, Object: object, UploadID: uploadID, Initiated: fi.ModTime}
		if err := multipart.PopulateMultipartInfo(&upload, fi.Metadata); err != nil {
			return result, types.ToObjectErr(err, bucket, object, uploadID)
		}
		uploads = append(uploads, upload)
	}

	sort.Slice(uploads, func(i int, j int) bool {
		return uploads[i].Initiated.Before(uploads[j].Initiated)
	})

	uploadIndex := 0
	if uploadIDMarker != "" {
		for uploadIndex < len(uploads) {
			if uploads[uploadIndex].UploadID != uploadIDMarker {
				uploadIndex++
				continue
			}
			if uploads[uploadIndex].UploadID == uploadIDMarker {
				uploadIndex++
				break
			}
			uploadIndex++
		}
	}
	for uploadIndex < len(uploads) {
		result.Uploads = append(result.Uploads, uploads[uploadIndex])
		result.NextUploadIDMarker = uploads[uploadIndex].UploadID
		uploadIndex++
		if len(result.Uploads) == maxUploads {
			break
		}
	}

	result.IsTruncated = uploadIndex < len(uploads)

	if !result.IsTruncated {
		result.NextKeyMarker = ""
		result.NextUploadIDMarker = ""
	}

	return result, nil
}

// newMultipartUpload - wrapper for initializing a new multipart
// request; returns a unique upload id.
//
// Internally this function creates 'uploads.json' associated for the
// incoming object at
// '.openstor.sys/multipart/bucket/object/uploads.json' on all the
// disks. `uploads.json` carries metadata regarding on-going multipart
// operation(s) on the object.
func (er ErasureObjects) newMultipartUpload(ctx context.Context, bucket string, object string, opts types.ObjectOptions) (types.MultipartInitiation, error) {
	uploadID := types.MustGetUUID()
	initiation, metadata, err := multipart.Initiate(bucket, object, uploadID, opts)
	if err != nil {
		return types.MultipartInitiation{}, err
	}
	opts.UserDefined = metadata
	onlineDisks := er.getDisks()
	parityDrives := er.rt.storageClass().GetParityForSC(opts.UserDefined[xhttp.AmzStorageClass])
	if parityDrives <= 0 {
		parityDrives = er.defaultParityCount
	}

	dataDrives := len(onlineDisks) - parityDrives
	// we now know the number of blocks this object needs for data and parity.
	// establish the writeQuorum using this data
	writeQuorum := dataDrives
	if dataDrives == parityDrives {
		writeQuorum++
	}

	// Initialize parts metadata
	partsMetadata := make([]types.FileInfo, len(onlineDisks))

	fi := types.NewFileInfo(types.PathJoin(bucket, object), dataDrives, parityDrives)
	fi.VersionID = initiation.VersionID
	if fi.VersionID == types.NullVersionID {
		fi.VersionID = ""
	}
	fi.DataDir = types.MustGetUUID()

	// Initialize erasure metadata.
	for index := range partsMetadata {
		partsMetadata[index] = fi
	}

	// Guess content-type from the extension if possible.
	if opts.UserDefined["content-type"] == "" {
		opts.UserDefined["content-type"] = mimedb.TypeByExtension(path.Ext(object))
	}

	modTime := initiation.Initiated

	onlineDisks, partsMetadata = shuffleDisksAndPartsMetadata(onlineDisks, partsMetadata, fi)

	// Fill all the necessary metadata.
	// Update `meta` content on each disks.
	for index := range partsMetadata {
		partsMetadata[index].Metadata = opts.UserDefined
		partsMetadata[index].ModTime = modTime
	}

	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)

	// Write updated `meta` to all disks.
	if _, err := WriteUniqueFileInfo(ctx, onlineDisks, types.OpenStorMetaMultipartBucket, uploadIDPath, partsMetadata, writeQuorum); err != nil {
		return types.MultipartInitiation{}, types.ToObjectErr(err, types.OpenStorMetaMultipartBucket, uploadIDPath)
	}

	// Return success.
	return initiation, nil
}

// NewMultipartUpload - initialize a new multipart upload, returns a
// unique id. The unique id returned here is of UUID form, for each
// subsequent request each UUID is unique.
//
// Implements S3 compatible initiate multipart API.
func (er ErasureObjects) NewMultipartUpload(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.MultipartInitiation, error) {
	// No metadata is set, allocate a new one.
	if opts.UserDefined == nil {
		opts.UserDefined = make(map[string]string)
	}
	return er.newMultipartUpload(ctx, bucket, object, opts)
}

// CopyObjectPart - reads incoming stream and internally erasure codes
// them. This call is similar to put object part operation but the source
// data is read from an existing object.
//
// Implements S3 compatible Upload Part Copy API.
func (er ErasureObjects) CopyObjectPart(ctx context.Context, _, _, dstBucket, dstObject, uploadID string, partID int, _ int64, _ int64, srcInfo types.ObjectInfo, _, dstOpts types.ObjectOptions) (pi types.PartInfo, e error) {
	reader := srcInfo.PutObjReader
	if reader == nil {
		reader = types.NewPutObjReader(srcInfo.Reader)
	}
	partInfo, err := er.PutObjectPart(ctx, dstBucket, dstObject, uploadID, partID, reader, dstOpts)
	if err != nil {
		return pi, types.ToObjectErr(err, dstBucket, dstObject)
	}

	// Success.
	return partInfo, nil
}

func multipartReplacementBackupID(uploadIDPath string) string {
	return types.SHA256Hex([]byte("multipart-replacement:" + uploadIDPath))
}

// multipartReplacementBackupExists reports whether a previous part generation
// is still staged in temporary storage. The upload lock prevents observing an
// in-progress replacement, so any remaining backup quarantines the upload
// until an operator restores a consistent generation or discards the upload.
func (er ErasureObjects) multipartReplacementBackupExists(ctx context.Context, disks []types.StorageAPI, uploadIDPath string) (bool, error) {
	backupID := multipartReplacementBackupID(uploadIDPath)
	ignored := []error{types.ErrFileNotFound, types.ErrVolumeNotFound, types.ErrDiskNotFound}
	for _, disk := range disks {
		if disk == nil {
			continue
		}
		entries, err := disk.ListDir(ctx, types.OpenStorMetaTmpBucket, backupID, -1)
		if err != nil {
			if types.IsErr(err, ignored...) {
				continue
			}
			return false, err
		}
		if len(entries) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func cloneMultipartFileInfos(files []types.FileInfo) []types.FileInfo {
	cloned := make([]types.FileInfo, len(files))
	for i, file := range files {
		cloned[i] = file
		cloned[i].Metadata = types.CloneMSS(file.Metadata)
		cloned[i].Parts = append([]types.ObjectPartInfo(nil), file.Parts...)
		cloned[i].Erasure.Checksums = append([]types.ChecksumInfo(nil), file.Erasure.Checksums...)
		for j := range cloned[i].Erasure.Checksums {
			cloned[i].Erasure.Checksums[j].Hash = append([]byte(nil), file.Erasure.Checksums[j].Hash...)
		}
	}
	return cloned
}

// PutObjectPart - reads incoming stream and internally erasure codes
// them. This call is similar to single put operation but it is part
// of the multipart transaction.
//
// Implements S3 compatible Upload Part API.
func (er ErasureObjects) PutObjectPart(ctx context.Context, bucket, object, uploadID string, partID int, r *types.PutObjReader, _ types.ObjectOptions) (pi types.PartInfo, err error) {
	uploadIDLock := er.NewNSLock(bucket, types.PathJoin(object, uploadID))
	ctx, err = uploadIDLock.GetRLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return types.PartInfo{}, err
	}
	readLocked := true
	defer func() {
		if readLocked {
			uploadIDLock.RUnlock()
		}
	}()

	data := r.Reader
	// Validate input data size and it can never be less than zero.
	if data.Size() < -1 {
		return pi, types.ToObjectErr(types.ErrInvalidArgument)
	}

	var partsMetadata []types.FileInfo
	var errs []error
	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)

	// Validates if upload ID exists.
	if err = er.checkUploadIDExists(ctx, bucket, object, uploadID); err != nil {
		return pi, types.ToObjectErr(err, bucket, object, uploadID)
	}

	storageDisks := er.getDisks()

	// Read metadata associated with the object from all disks.
	partsMetadata, errs = ReadAllFileInfo(ctx, storageDisks, types.OpenStorMetaMultipartBucket, uploadIDPath, "", false)

	// get Quorum for this object
	_, writeQuorum, err := er.rt.ObjectQuorumFromMeta(ctx, partsMetadata, errs, er.defaultParityCount)
	if err != nil {
		return pi, types.ToObjectErr(err, bucket, object)
	}

	reducedErr := types.ReduceWriteQuorumErrs(ctx, errs, objectOpIgnoredErrs(), writeQuorum)
	if reducedErr == types.ErrErasureWriteQuorum {
		return pi, types.ToObjectErr(reducedErr, bucket, object)
	}

	// List all online disks.
	onlineDisks, modTime, dataDir := ListOnlineDisks(storageDisks, partsMetadata, errs)

	// Pick one from the first valid metadata.
	fi, err := PickValidFileInfo(ctx, partsMetadata, modTime, dataDir, writeQuorum)
	if err != nil {
		return pi, err
	}

	onlineDisks = ShuffleDisks(onlineDisks, fi.Erasure.Distribution)

	// Need a unique name for the part being written in openstorMetaBucket to
	// accommodate concurrent PutObjectPart requests

	partSuffix := fmt.Sprintf("part.%d", partID)
	tmpPart := types.MustGetUUID()
	tmpPartPath := types.PathJoin(tmpPart, partSuffix)

	// Delete the temporary object part. If PutObjectPart succeeds there would be nothing to delete.
	var online int
	defer func() {
		if online != len(onlineDisks) {
			er.deleteObject(context.Background(), types.OpenStorMetaTmpBucket, tmpPart, writeQuorum)
		}
	}()

	erasure, err := NewErasure(ctx, fi.Erasure.DataBlocks, fi.Erasure.ParityBlocks, fi.Erasure.BlockSize)
	if err != nil {
		return pi, types.ToObjectErr(err, bucket, object)
	}

	// Fetch buffer for I/O, returns from the pool if not allocates a new one and returns.
	var buffer []byte
	switch size := data.Size(); {
	case size == 0:
		buffer = make([]byte, 1) // Allocate atleast a byte to reach EOF
	case size == -1:
		if size := data.ActualSize(); size > 0 && size < fi.Erasure.BlockSize {
			buffer = make([]byte, data.ActualSize()+256, data.ActualSize()*2+512)
		} else {
			buffer = er.bp.Get()
			defer er.bp.Put(buffer)
		}
	case size >= fi.Erasure.BlockSize:
		buffer = er.bp.Get()
		defer er.bp.Put(buffer)
	case size < fi.Erasure.BlockSize:
		// No need to allocate fully fi.Erasure.BlockSize buffer if the incoming data is smaller.
		buffer = make([]byte, size, 2*size+int64(fi.Erasure.ParityBlocks+fi.Erasure.DataBlocks-1))
	}

	if len(buffer) > int(fi.Erasure.BlockSize) {
		buffer = buffer[:fi.Erasure.BlockSize]
	}
	writers := make([]io.Writer, len(onlineDisks))
	for i, disk := range onlineDisks {
		if disk == nil {
			continue
		}
		writers[i] = NewBitrotWriter(disk, types.OpenStorMetaTmpBucket, tmpPartPath,
			erasure.ShardFileSize(data.Size()), types.DefaultBitrotAlgorithm, erasure.ShardSize(), false, er.rt.logger())
	}

	n, err := erasure.Encode(ctx, data, writers, buffer, writeQuorum)
	CloseBitrotWriters(writers)
	if err != nil {
		return pi, types.ToObjectErr(err, bucket, object)
	}

	// Should return IncompleteBody{} error when reader has fewer bytes
	// than specified in request header.
	if n < data.Size() {
		return pi, types.IncompleteBody{Bucket: bucket, Object: object}
	}
	for i := range writers {
		if writers[i] == nil {
			onlineDisks[i] = nil
		}
	}

	// Unlock here before acquiring write locks all concurrent
	// PutObjectParts would serialize here updating `meta`
	uploadIDLock.RUnlock()
	readLocked = false
	ctx, err = uploadIDLock.GetLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return types.PartInfo{}, err
	}
	defer uploadIDLock.Unlock()
	partLock := er.NewNSLock(bucket, multipartPartLockPath(object, uploadID, partID))
	ctx, err = partLock.GetLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return types.PartInfo{}, err
	}
	defer partLock.Unlock()

	// Validates if upload ID exists.
	if err = er.checkUploadIDExists(ctx, bucket, object, uploadID); err != nil {
		return pi, types.ToObjectErr(err, bucket, object, uploadID)
	}

	// Re-read under the write lock so each finalizer updates the latest
	// transactional part state instead of overwriting a concurrent part.
	partsMetadata, errs = ReadAllFileInfo(ctx, onlineDisks, types.OpenStorMetaMultipartBucket, uploadIDPath, "", false)
	reducedErr = types.ReduceWriteQuorumErrs(ctx, errs, objectOpIgnoredErrs(), writeQuorum)
	if reducedErr == types.ErrErasureWriteQuorum {
		return pi, types.ToObjectErr(reducedErr, bucket, object)
	}
	onlineDisks, modTime, dataDir = ListOnlineDisks(onlineDisks, partsMetadata, errs)
	fi, err = PickValidFileInfo(ctx, partsMetadata, modTime, dataDir, writeQuorum)
	if err != nil {
		return pi, err
	}
	if quarantined, checkErr := er.multipartReplacementBackupExists(ctx, storageDisks, uploadIDPath); checkErr != nil {
		return pi, types.ToObjectErr(checkErr, bucket, object, uploadID)
	} else if quarantined {
		return pi, types.ToObjectErr(fmt.Errorf("multipart upload has an unresolved replacement backup: %w", types.ErrFileCorrupt), bucket, object, uploadID)
	}
	originalPartsMetadata := cloneMultipartFileInfos(partsMetadata)
	finalizedMetadata := types.CloneMSS(fi.Metadata)
	if finalizedMetadata == nil {
		finalizedMetadata = make(map[string]string)
	}
	if r.FinalizeMetadata != nil {
		if err = r.Finalize(finalizedMetadata); err != nil {
			return pi, types.ToObjectErr(err, bucket, object, uploadID)
		}
	} else if err = multipart.RemovePartChecksum(finalizedMetadata, partID); err != nil {
		return pi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	fi.Metadata = finalizedMetadata
	fi.ModTime = types.UTCNow()

	md5hex := r.MD5CurrentHexString()
	replacingPart := ObjectPartIndex(fi.Parts, partID) != -1
	fi.AddObjectPart(partID, md5hex, n, data.ActualSize())
	pi = types.PartInfo{
		PartNumber: partID, ETag: md5hex, LastModified: fi.ModTime, Size: n, ActualSize: data.ActualSize(),
	}
	if err = multipart.ApplyPartInfo(&pi, fi.Metadata, bucket, object, uploadID); err != nil {
		return pi, types.ToObjectErr(err, bucket, object, uploadID)
	}

	// Preserve the previous generation until the new bytes and metadata both
	// meet write quorum. The upload write lock hides the intermediate renames.
	partPath := types.PathJoin(uploadIDPath, fi.DataDir, partSuffix)
	backupID := multipartReplacementBackupID(uploadIDPath)
	backupPartPath := types.PathJoin(backupID, partSuffix)
	var replacementDisks []types.StorageAPI
	cleanupBackup := false
	if replacingPart {
		onlineDisks, err = rename(ctx, er.rt, onlineDisks, types.OpenStorMetaMultipartBucket, partPath, types.OpenStorMetaTmpBucket, backupPartPath, false, writeQuorum, nil)
		if err != nil {
			return pi, types.ToObjectErr(err, types.OpenStorMetaMultipartBucket, partPath)
		}
		// Keep every disk holding the previous generation in the backup path;
		// a failed data rename returns only its successful subset as online.
		replacementDisks = append([]types.StorageAPI(nil), onlineDisks...)
		defer func() {
			if cleanupBackup {
				_ = er.deleteObject(context.Background(), types.OpenStorMetaTmpBucket, backupID, writeQuorum)
			}
		}()
	}

	restorePreviousPart := func(restoreMetadata bool, metadataDisks []types.StorageAPI) error {
		if restoreMetadata {
			// Restore original metadata before consuming the backup bytes so a
			// metadata restoration failure leaves the backup as the durable
			// quarantine marker instead of exposing old metadata with new bytes.
			restoredDisks, restoreErr := WriteUniqueFileInfo(ctx, metadataDisks, types.OpenStorMetaMultipartBucket, uploadIDPath, originalPartsMetadata, writeQuorum)
			if restoreErr != nil {
				return fmt.Errorf("restore previous multipart metadata: %w", restoreErr)
			}
			for index, disk := range metadataDisks {
				if disk != nil && (index >= len(restoredDisks) || restoredDisks[index] == nil) {
					return fmt.Errorf("restore previous multipart metadata: incomplete disk restoration")
				}
			}
		}
		restoredDisks, restoreErr := rename(ctx, er.rt, replacementDisks, types.OpenStorMetaTmpBucket, backupPartPath, types.OpenStorMetaMultipartBucket, partPath, false, writeQuorum, nil)
		if restoreErr != nil {
			return fmt.Errorf("restore previous multipart part: %w", restoreErr)
		}
		for index, disk := range replacementDisks {
			if disk != nil && (index >= len(restoredDisks) || restoredDisks[index] == nil) {
				return fmt.Errorf("restore previous multipart part: incomplete disk restoration")
			}
		}
		cleanupBackup = true
		return nil
	}

	onlineDisks, err = rename(ctx, er.rt, onlineDisks, types.OpenStorMetaTmpBucket, tmpPartPath, types.OpenStorMetaMultipartBucket, partPath, false, writeQuorum, nil)
	if err != nil {
		if replacingPart {
			if restoreErr := restorePreviousPart(false, nil); restoreErr != nil {
				err = errors.Join(err, restoreErr)
			}
		}
		return pi, types.ToObjectErr(err, types.OpenStorMetaMultipartBucket, partPath)
	}

	for i, disk := range onlineDisks {
		if disk == OfflineDisk {
			continue
		}
		partsMetadata[i].Size = fi.Size
		partsMetadata[i].ModTime = fi.ModTime
		partsMetadata[i].Metadata = fi.Metadata
		partsMetadata[i].Parts = fi.Parts
		partsMetadata[i].Erasure.AddChecksumInfo(types.ChecksumInfo{
			PartNumber: partID,
			Algorithm:  types.DefaultBitrotAlgorithm,
			Hash:       BitrotWriterSum(writers[i]),
		})
	}

	// Writes update `meta` format for each disk.
	if _, err = WriteUniqueFileInfo(ctx, onlineDisks, types.OpenStorMetaMultipartBucket, uploadIDPath, partsMetadata, writeQuorum); err != nil {
		if replacingPart {
			if restoreErr := restorePreviousPart(true, onlineDisks); restoreErr != nil {
				err = errors.Join(err, restoreErr)
			}
		} else {
			er.removeObjectPart(bucket, object, uploadID, fi.DataDir, partID)
			if _, restoreErr := WriteUniqueFileInfo(ctx, onlineDisks, types.OpenStorMetaMultipartBucket, uploadIDPath, originalPartsMetadata, writeQuorum); restoreErr != nil {
				err = errors.Join(err, fmt.Errorf("restore previous multipart metadata: %w", restoreErr))
			}
		}
		return pi, types.ToObjectErr(err, types.OpenStorMetaMultipartBucket, uploadIDPath)
	}

	cleanupBackup = true
	online = countOnlineDisks(onlineDisks)
	return pi, nil
}

// GetMultipartInfo returns multipart metadata uploaded during newMultipartUpload, used
// by callers to verify object states
// - encrypted
// - compressed
func (er ErasureObjects) GetMultipartInfo(ctx context.Context, bucket, object, uploadID string, opts types.ObjectOptions) (types.MultipartInfo, error) {
	result := types.MultipartInfo{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}

	var err error
	uploadIDLock := er.NewNSLock(bucket, types.PathJoin(object, uploadID))
	ctx, err = uploadIDLock.GetRLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return types.MultipartInfo{}, err
	}
	defer uploadIDLock.RUnlock()

	if err := er.checkUploadIDExists(ctx, bucket, object, uploadID); err != nil {
		return result, types.ToObjectErr(err, bucket, object, uploadID)
	}

	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)

	storageDisks := er.getDisks()

	// Read metadata associated with the object from all disks.
	partsMetadata, errs := ReadAllFileInfo(ctx, storageDisks, types.OpenStorMetaMultipartBucket, uploadIDPath, opts.VersionID, false)

	// get Quorum for this object
	readQuorum, _, err := er.rt.ObjectQuorumFromMeta(ctx, partsMetadata, errs, er.defaultParityCount)
	if err != nil {
		return result, types.ToObjectErr(err, types.OpenStorMetaMultipartBucket, uploadIDPath)
	}

	reducedErr := types.ReduceReadQuorumErrs(ctx, errs, objectOpIgnoredErrs(), readQuorum)
	if reducedErr == types.ErrErasureReadQuorum {
		return result, types.ToObjectErr(reducedErr, types.OpenStorMetaMultipartBucket, uploadIDPath)
	}

	_, modTime, dataDir := ListOnlineDisks(storageDisks, partsMetadata, errs)

	// Pick one from the first valid metadata.
	fi, err := PickValidFileInfo(ctx, partsMetadata, modTime, dataDir, readQuorum)
	if err != nil {
		return result, err
	}

	result.UserDefined = types.CloneMSS(fi.Metadata)
	if err := multipart.PopulateMultipartInfo(&result, fi.Metadata); err != nil {
		return result, types.ToObjectErr(err, bucket, object, uploadID)
	}
	return result, nil
}

// ListObjectParts - lists all previously uploaded parts for a given
// object and uploadID.  Takes additional input of part-number-marker
// to indicate where the listing should begin from.
//
// Implements S3 compatible ListObjectParts API. The resulting
// ListPartsInfo structure is marshaled directly into XML and
// replied back to the client.
func (er ErasureObjects) ListObjectParts(ctx context.Context, bucket, object, uploadID string, partNumberMarker, maxParts int, _ types.ObjectOptions) (result types.ListPartsInfo, err error) {
	uploadIDLock := er.NewNSLock(bucket, types.PathJoin(object, uploadID))
	ctx, err = uploadIDLock.GetRLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return types.ListPartsInfo{}, err
	}
	defer uploadIDLock.RUnlock()

	if err := er.checkUploadIDExists(ctx, bucket, object, uploadID); err != nil {
		return result, types.ToObjectErr(err, bucket, object, uploadID)
	}

	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)

	storageDisks := er.getDisks()

	// Read metadata associated with the object from all disks.
	partsMetadata, errs := ReadAllFileInfo(ctx, storageDisks, types.OpenStorMetaMultipartBucket, uploadIDPath, "", false)

	// get Quorum for this object
	readQuorum, _, err := er.rt.ObjectQuorumFromMeta(ctx, partsMetadata, errs, er.defaultParityCount)
	if err != nil {
		return result, types.ToObjectErr(err, types.OpenStorMetaMultipartBucket, uploadIDPath)
	}

	reducedErr := types.ReduceReadQuorumErrs(ctx, errs, objectOpIgnoredErrs(), readQuorum)
	if reducedErr != nil {
		return result, types.ToObjectErr(reducedErr, types.OpenStorMetaMultipartBucket, uploadIDPath)
	}

	_, modTime, dataDir := ListOnlineDisks(storageDisks, partsMetadata, errs)

	// Pick one from the first valid metadata.
	fi, err := PickValidFileInfo(ctx, partsMetadata, modTime, dataDir, readQuorum)
	if err != nil {
		return result, err
	}

	// Populate the result stub.
	result.Bucket = bucket
	result.Object = object
	result.UploadID = uploadID
	result.MaxParts = maxParts
	result.PartNumberMarker = partNumberMarker
	result.UserDefined = types.CloneMSS(fi.Metadata)

	// For empty number of parts or maxParts as zero, return right here.
	if len(fi.Parts) == 0 || maxParts == 0 {
		if err := multipart.PopulateListPartsInfo(&result, fi.Metadata); err != nil {
			return result, types.ToObjectErr(err, bucket, object, uploadID)
		}
		return result, nil
	}

	// Limit output to types.MaxPartsList.
	if maxParts > types.MaxPartsList {
		maxParts = types.MaxPartsList
	}

	// Only parts with higher part numbers will be listed.
	partIdx := ObjectPartIndex(fi.Parts, partNumberMarker)
	parts := fi.Parts
	if partIdx != -1 {
		parts = fi.Parts[partIdx+1:]
	}
	count := maxParts
	for _, part := range parts {
		partInfo := types.PartInfo{
			PartNumber:   part.Number,
			ETag:         part.ETag,
			LastModified: fi.ModTime,
			Size:         part.ActualSize,
			ActualSize:   part.ActualSize,
		}
		result.Parts = append(result.Parts, partInfo)
		count--
		if count == 0 {
			break
		}
	}
	// If listed entries are more than maxParts, we set IsTruncated as true.
	if len(parts) > len(result.Parts) {
		result.IsTruncated = true
		// Make sure to fill next part number marker if IsTruncated is
		// true for subsequent listing.
		nextPartNumberMarker := result.Parts[len(result.Parts)-1].PartNumber
		result.NextPartNumberMarker = nextPartNumberMarker
	}
	if err := multipart.PopulateListPartsInfo(&result, fi.Metadata); err != nil {
		return result, types.ToObjectErr(err, bucket, object, uploadID)
	}
	return result, nil
}

// CompleteMultipartUpload - completes an ongoing multipart
// transaction after receiving all the parts indicated by the client.
// Returns an md5sum calculated by concatenating all the individual
// md5sums of all the parts.
//
// Implements S3 compatible Complete multipart API.
func (er ErasureObjects) CompleteMultipartUpload(ctx context.Context, bucket string, object string, uploadID string, parts []types.CompletePart, opts types.ObjectOptions) (oi types.ObjectInfo, err error) {
	// Lock the destination object before its upload so a self UploadPartCopy
	// can finish its post-stream commit and close the source object reader.
	lk := er.NewNSLock(bucket, object)
	ctx, err = lk.GetLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return oi, err
	}
	defer lk.Unlock()

	// Completion consumes the upload metadata and parts. Serialize other
	// completions as well as part uploads and aborts, so a second completion
	// cannot recreate metadata for data already committed by the first.
	uploadIDLock := er.NewNSLock(bucket, types.PathJoin(object, uploadID))
	ctx, err = uploadIDLock.GetLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return oi, err
	}
	defer uploadIDLock.Unlock()

	if err = er.checkUploadIDExists(ctx, bucket, object, uploadID); err != nil {
		return oi, types.ToObjectErr(err, bucket, object, uploadID)
	}

	// Check if an object is present as one of the parent dir.
	// -- FIXME. (needs a new kind of lock).
	if opts.ParentIsObject != nil && opts.ParentIsObject(ctx, bucket, path.Dir(object)) {
		return oi, types.ToObjectErr(types.ErrFileParentIsFile, bucket, object)
	}

	defer er.rt.depsObjectPathUpdated(types.PathJoin(bucket, object))

	// Calculate s3 compatible md5sum for complete multipart.
	s3MD5 := types.CompleteMultipartMD5(parts)

	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)

	storageDisks := er.getDisks()
	if quarantined, checkErr := er.multipartReplacementBackupExists(ctx, storageDisks, uploadIDPath); checkErr != nil {
		return oi, types.ToObjectErr(checkErr, bucket, object, uploadID)
	} else if quarantined {
		return oi, types.ToObjectErr(fmt.Errorf("multipart upload has an unresolved replacement backup: %w", types.ErrFileCorrupt), bucket, object, uploadID)
	}

	// Read metadata associated with the object from all disks.
	partsMetadata, errs := ReadAllFileInfo(ctx, storageDisks, types.OpenStorMetaMultipartBucket, uploadIDPath, "", false)

	// get Quorum for this object
	_, writeQuorum, err := er.rt.ObjectQuorumFromMeta(ctx, partsMetadata, errs, er.defaultParityCount)
	if err != nil {
		return oi, types.ToObjectErr(err, bucket, object)
	}

	reducedErr := types.ReduceWriteQuorumErrs(ctx, errs, objectOpIgnoredErrs(), writeQuorum)
	if reducedErr == types.ErrErasureWriteQuorum {
		return oi, types.ToObjectErr(reducedErr, bucket, object)
	}

	onlineDisks, modTime, dataDir := ListOnlineDisks(storageDisks, partsMetadata, errs)

	// Pick one from the first valid metadata.
	fi, err := PickValidFileInfo(ctx, partsMetadata, modTime, dataDir, writeQuorum)
	if err != nil {
		return oi, err
	}
	identity, identityFound, err := multipart.Identity(fi.Metadata, bucket, object, uploadID)
	if err != nil {
		return oi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	if identityFound {
		fi.VersionID = identity.VersionID
		if fi.VersionID == types.NullVersionID {
			fi.VersionID = ""
			current, currentErr := er.getObjectInfo(ctx, bucket, object, types.ObjectOptions{NoLock: true, VersionSuspended: true})
			switch {
			case currentErr == nil:
				if err := multipart.CheckStaleNull(identity, current.VersionID, current.ModTime); err != nil {
					return oi, err
				}
			case !types.IsErrObjectNotFound(currentErr):
				return oi, types.ToObjectErr(currentErr, bucket, object)
			}
		}
	}
	partCtx, unlockParts, err := er.lockMultipartParts(ctx, bucket, object, uploadID, multipartPartsFromMetadata(partsMetadata))
	if err != nil {
		return oi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	ctx = partCtx
	defer unlockParts()

	// Calculate full object size.
	var objectSize int64

	// Calculate consolidated actual size.
	var objectActualSize int64

	// Order online disks in accordance with distribution order.
	// Order parts metadata in accordance with distribution order.
	onlineDisks, partsMetadata = shuffleDisksAndPartsMetadataByIndex(onlineDisks, partsMetadata, fi)

	// Save current erasure metadata for validation and index it once for all
	// completed-part and unused-part lookups.
	var currentFI = fi
	currentPartIndexes := make(map[int]int, len(currentFI.Parts))
	for i, part := range currentFI.Parts {
		currentPartIndexes[part.Number] = i
	}

	// Allocate parts similar to incoming slice.
	fi.Parts = make([]types.ObjectPartInfo, len(parts))

	// Validate each part and then commit to disk.
	for i, part := range parts {
		partIdx, found := currentPartIndexes[part.PartNumber]
		// All parts should have same part number.
		if !found {
			invp := types.InvalidPart{
				PartNumber: part.PartNumber,
				GotETag:    part.ETag,
			}
			return oi, invp
		}

		// ensure that part ETag is canonicalized to strip off extraneous quotes
		part.ETag = types.CanonicalizeETag(part.ETag)
		if currentFI.Parts[partIdx].ETag != part.ETag {
			invp := types.InvalidPart{
				PartNumber: part.PartNumber,
				ExpETag:    currentFI.Parts[partIdx].ETag,
				GotETag:    part.ETag,
			}
			return oi, invp
		}

		// All parts except the last part has to be atleast 5MB.
		if (i < len(parts)-1) && !types.IsMinAllowedPartSize(currentFI.Parts[partIdx].ActualSize) {
			return oi, types.PartTooSmall{
				PartNumber: part.PartNumber,
				PartSize:   currentFI.Parts[partIdx].ActualSize,
				PartETag:   part.ETag,
			}
		}

		// Save for total object size.
		objectSize += currentFI.Parts[partIdx].Size

		// Save the consolidated logical plaintext size, rejecting overflow or
		// excess before upload metadata is rewritten or data is renamed.
		partActualSize := currentFI.Parts[partIdx].ActualSize
		if partActualSize < 0 || partActualSize > types.MaxMultipartObjectSize-objectActualSize {
			return oi, types.ErrDataTooLarge
		}
		objectActualSize += partActualSize

		// Add incoming parts.
		fi.Parts[i] = types.ObjectPartInfo{
			ETag:       currentFI.Parts[partIdx].ETag,
			Number:     part.PartNumber,
			Size:       currentFI.Parts[partIdx].Size,
			ActualSize: currentFI.Parts[partIdx].ActualSize,
		}
	}

	checksumUpdates, _, err := multipart.Finalize(fi.Metadata, bucket, object, uploadID, parts)
	if err != nil {
		return oi, types.ToObjectErr(err, bucket, object, uploadID)
	}

	// Save the final object size and immutable initiation time. Quorum
	// metadata may advance during part writes, but version ordering cannot.
	fi.Size = objectSize
	if !opts.MTime.IsZero() {
		fi.ModTime = opts.MTime
	} else if identityFound {
		fi.ModTime = identity.Initiated
	} else {
		fi.ModTime = types.UTCNow()
	}

	// Save the consolidated actual size and calculated integrity identity.
	if fi.Metadata == nil {
		fi.Metadata = make(map[string]string)
	}
	fi.Metadata[types.ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(objectActualSize, 10)
	for key, value := range checksumUpdates {
		fi.Metadata[key] = value
	}
	// Completion options in the replication path carry the preserved source
	// ETag and upload identity. The multipart finalizer already wrote checksum
	// state from actual destination parts, so only authoritative completion
	// fields are overlaid.
	multipart.MergeCompletionMetadata(fi.Metadata, opts.UserDefined)

	// Save successfully calculated md5sum unless an authoritative completion
	// override or initiation ETag is already present.
	if override := opts.UserDefined["etag"]; override != "" {
		fi.Metadata["etag"] = override
	} else if fi.Metadata["etag"] == "" {
		fi.Metadata["etag"] = s3MD5
	}

	// Evaluate conditions before rewriting upload metadata or removing unused
	// parts, so a failed condition leaves the upload intact and can be retried.
	if opts.RequireNewObject || opts.IfMatch != nil || opts.MutationPrecondition != nil {
		if err = er.rt.CheckWritePreconditions(ctx, bucket, object, opts, er.getObjectInfo); err != nil {
			return oi, err
		}
	}

	// Update all erasure metadata, make sure to not modify fields like
	// checksum which are different on each disks.
	for index := range partsMetadata {
		if partsMetadata[index].IsValid() {
			partsMetadata[index].Size = fi.Size
			partsMetadata[index].ModTime = fi.ModTime
			partsMetadata[index].Metadata = fi.Metadata
			partsMetadata[index].Parts = fi.Parts
		}
	}

	// Write final `meta` at uploadID location
	if onlineDisks, err = WriteUniqueFileInfo(ctx, onlineDisks, types.OpenStorMetaMultipartBucket, uploadIDPath, partsMetadata, writeQuorum); err != nil {
		return oi, types.ToObjectErr(err, types.OpenStorMetaMultipartBucket, uploadIDPath)
	}

	// Remove parts that weren't present in CompleteMultipartUpload request.
	selectedPartNumbers := make(map[int]struct{}, len(fi.Parts))
	for _, part := range fi.Parts {
		selectedPartNumbers[part.Number] = struct{}{}
	}
	for _, curpart := range currentFI.Parts {
		if _, selected := selectedPartNumbers[curpart.Number]; !selected {
			// Delete the missing part files. e.g,
			// Request 1: NewMultipart
			// Request 2: PutObjectPart 1
			// Request 3: PutObjectPart 2
			// Request 4: CompleteMultipartUpload --part 2
			// N.B. 1st part is not present. This part should be removed from the storage.
			er.removeObjectPart(bucket, object, uploadID, fi.DataDir, curpart.Number)
		}
	}

	// Rename the multipart object to final location.
	if onlineDisks, err = renameData(ctx, er.rt, onlineDisks, types.OpenStorMetaMultipartBucket, uploadIDPath,
		partsMetadata, bucket, object, writeQuorum); err != nil {
		return oi, types.ToObjectErr(err, bucket, object)
	}

	// Check if there is any offline disk and add it to the MRF list
	for _, disk := range onlineDisks {
		if disk != nil && disk.IsOnline() {
			continue
		}
		er.addPartial(bucket, object, fi.VersionID)
		break
	}

	for i := 0; i < len(onlineDisks); i++ {
		if onlineDisks[i] != nil && onlineDisks[i].IsOnline() {
			// Object info is the same in all disks, so we can pick
			// the first meta from online disk
			fi = partsMetadata[i]
			break
		}
	}

	// Success, return object info.
	return er.rt.objectInfo(fi, bucket, object), nil
}

// AbortMultipartUpload - aborts an ongoing multipart operation
// signified by the input uploadID. This is an atomic operation
// doesn't require clients to initiate multiple such requests.
//
// All parts are purged from all disks and reference to the uploadID
// would be removed from the system, rollback is not possible on this
// operation.
func (er ErasureObjects) AbortMultipartUpload(ctx context.Context, bucket, object, uploadID string, _ types.ObjectOptions) (err error) {
	lk := er.NewNSLock(bucket, types.PathJoin(object, uploadID))
	ctx, err = lk.GetLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return err
	}
	defer lk.Unlock()

	// Validates if upload ID exists.
	if err := er.checkUploadIDExists(ctx, bucket, object, uploadID); err != nil {
		return types.ToObjectErr(err, bucket, object, uploadID)
	}

	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)

	// Read metadata associated with the object from all disks.
	partsMetadata, errs := ReadAllFileInfo(ctx, er.getDisks(), types.OpenStorMetaMultipartBucket, uploadIDPath, "", false)

	// get Quorum for this object
	_, writeQuorum, err := er.rt.ObjectQuorumFromMeta(ctx, partsMetadata, errs, er.defaultParityCount)
	if err != nil {
		return types.ToObjectErr(err, bucket, object, uploadID)
	}
	partCtx, unlockParts, err := er.lockMultipartParts(ctx, bucket, object, uploadID, multipartPartsFromMetadata(partsMetadata))
	if err != nil {
		return types.ToObjectErr(err, bucket, object, uploadID)
	}
	ctx = partCtx
	defer unlockParts()

	// Cleanup all uploaded parts.
	if err = er.deleteObject(ctx, types.OpenStorMetaMultipartBucket, uploadIDPath, writeQuorum); err != nil {
		return types.ToObjectErr(err, bucket, object, uploadID)
	}

	// Successfully purged.
	return nil
}
