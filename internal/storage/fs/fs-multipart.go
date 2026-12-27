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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	pathutil "path"
	"sort"
	"strconv"
	"strings"
	"time"

	jsoniter "github.com/json-iterator/go"
	"github.com/openstor/openstor/internal/logger"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	xioutil "github.com/openstor/openstor/pkg/ioutil"
	"github.com/openstor/openstor/pkg/s3/checksum"
	"github.com/openstor/openstor/pkg/trie"
)

// Returns EXPORT/.openstor.sys/multipart/SHA256/UPLOADID
func (fs *FSObjects) getUploadIDDir(bucket, object, uploadID string) string {
	return types.PathJoin(fs.fsPath, types.OpenStorMetaMultipartBucket, types.SHA256Hash([]byte(types.PathJoin(bucket, object))), uploadID)
}

// Returns EXPORT/.openstor.sys/multipart/SHA256
func (fs *FSObjects) getMultipartSHADir(bucket, object string) string {
	return types.PathJoin(fs.fsPath, types.OpenStorMetaMultipartBucket, types.SHA256Hash([]byte(types.PathJoin(bucket, object))))
}

func multipartUploadLockPath(bucket, object, uploadID string) string {
	return types.PathJoin(types.SHA256Hash([]byte(types.PathJoin(bucket, object))), uploadID)
}

func multipartPartLockPath(uploadPath string, partNumber int) string {
	return types.PathJoin(uploadPath, "part", strconv.Itoa(partNumber))
}

func (fs *FSObjects) newMultipartUploadLock(bucket, object, uploadID string) storagelock.RWLocker {
	return fs.NewNSLock(types.OpenStorMetaMultipartBucket, multipartUploadLockPath(bucket, object, uploadID))
}

func (fs *FSObjects) newMultipartPartLock(bucket, object, uploadID string, partNumber int) storagelock.RWLocker {
	uploadPath := multipartUploadLockPath(bucket, object, uploadID)
	return fs.NewNSLock(types.OpenStorMetaMultipartBucket, multipartPartLockPath(uploadPath, partNumber))
}

func (fs *FSObjects) lockMultipartPartPaths(ctx context.Context, uploadPath string, partNumbers []int) (context.Context, func(), error) {
	if len(partNumbers) == 0 {
		return ctx, func() {}, nil
	}
	paths := make([]string, len(partNumbers))
	for i, number := range partNumbers {
		paths[i] = multipartPartLockPath(uploadPath, number)
	}
	lk := fs.NewNSLock(types.OpenStorMetaMultipartBucket, paths...)
	lockedCtx, err := lk.GetLock(ctx, fs.cfg.OperationTimeout)
	if err != nil {
		return ctx, nil, err
	}
	return lockedCtx, lk.Unlock, nil
}

func (fs *FSObjects) multipartPartNumbers(uploadIDDir string) []int {
	entries, err := types.ReadDir(uploadIDDir)
	if err != nil {
		return nil
	}
	seen := make(map[int]struct{}, len(entries))
	numbers := make([]int, 0, len(entries))
	for _, entry := range entries {
		if entry == fs.metaJSONFile {
			continue
		}
		number, _, _, err := fs.decodePartFile(entry)
		if err != nil {
			continue
		}
		if _, ok := seen[number]; ok {
			continue
		}
		seen[number] = struct{}{}
		numbers = append(numbers, number)
	}
	sort.Ints(numbers)
	return numbers
}

func (fs *FSObjects) lockMultipartParts(ctx context.Context, bucket, object, uploadID string) (context.Context, func(), error) {
	uploadIDDir := fs.getUploadIDDir(bucket, object, uploadID)
	return fs.lockMultipartPartPaths(ctx, multipartUploadLockPath(bucket, object, uploadID), fs.multipartPartNumbers(uploadIDDir))
}

// Returns partNumber.etag
func (fs *FSObjects) encodePartFile(partNumber int, etag string, actualSize int64) string {
	return fmt.Sprintf("%.5d.%s.%d", partNumber, etag, actualSize)
}

// Returns partNumber and etag
func (fs *FSObjects) decodePartFile(name string) (partNumber int, etag string, actualSize int64, err error) {
	result := strings.Split(name, ".")
	if len(result) != 3 {
		return 0, "", 0, types.ErrUnexpected
	}
	partNumber, err = strconv.Atoi(result[0])
	if err != nil {
		return 0, "", 0, types.ErrUnexpected
	}
	actualSize, err = strconv.ParseInt(result[2], 10, 64)
	if err != nil {
		return 0, "", 0, types.ErrUnexpected
	}
	return partNumber, result[1], actualSize, nil
}

// Appends parts to an appendFile sequentially.
func (fs *FSObjects) backgroundAppend(ctx context.Context, bucket, object, uploadID string) {
	fs.appendFileMapMu.Lock()
	logger.GetReqInfo(ctx).AppendTags("uploadID", uploadID)
	file := fs.appendFileMap[uploadID]
	if file == nil {
		file = &fsAppendFile{
			filePath: types.PathJoin(fs.fsPath, types.OpenStorMetaTmpBucket, fs.fsUUID, fmt.Sprintf("%s.%s", uploadID, newUUID())),
		}
		fs.appendFileMap[uploadID] = file
	}
	fs.appendFileMapMu.Unlock()

	file.Lock()
	defer file.Unlock()

	// Since we append sequentially nextPartNumber will always be len(file.parts)+1
	nextPartNumber := len(file.parts) + 1
	uploadIDDir := fs.getUploadIDDir(bucket, object, uploadID)

	entries, err := types.ReadDir(uploadIDDir)
	if err != nil {
		logger.GetReqInfo(ctx).AppendTags("uploadIDDir", uploadIDDir)
		fs.logIf(ctx, err)
		return
	}
	sort.Strings(entries)

	for _, entry := range entries {
		if entry == fs.metaJSONFile {
			continue
		}
		partNumber, etag, actualSize, err := fs.decodePartFile(entry)
		if err != nil {
			// Skip part files whose name don't match expected format. These could be backend filesystem specific files.
			continue
		}
		if partNumber < nextPartNumber {
			// Part already appended.
			continue
		}
		if partNumber > nextPartNumber {
			// Required part number is not yet uploaded.
			return
		}

		partPath := types.PathJoin(uploadIDDir, entry)
		err = xioutil.AppendFile(file.filePath, partPath, fs.cfg.OSync)
		if err != nil {
			reqInfo := logger.GetReqInfo(ctx).AppendTags("partPath", partPath)
			reqInfo.AppendTags("filepath", file.filePath)
			fs.logIf(ctx, err)
			return
		}

		file.parts = append(file.parts, types.PartInfo{PartNumber: partNumber, ETag: etag, ActualSize: actualSize})
		nextPartNumber++
	}
}

// ListMultipartUploads - lists all the uploadIDs for the specified object.
// We do not support prefix based listing.
func (fs *FSObjects) ListMultipartUploads(ctx context.Context, bucket, object, keyMarker, uploadIDMarker, delimiter string, maxUploads int) (result types.ListMultipartsInfo, e error) {
	if err := checkListMultipartArgs(ctx, bucket, object, keyMarker, uploadIDMarker, delimiter, fs); err != nil {
		return result, types.ToObjectErr(err)
	}

	if _, err := fs.statBucketDir(ctx, bucket); err != nil {
		return result, types.ToObjectErr(err, bucket)
	}

	result.MaxUploads = maxUploads
	result.KeyMarker = keyMarker
	result.Prefix = object
	result.Delimiter = delimiter
	result.NextKeyMarker = object
	result.UploadIDMarker = uploadIDMarker

	uploadIDs, err := types.ReadDir(fs.getMultipartSHADir(bucket, object))
	if err != nil {
		if err == types.ErrFileNotFound {
			result.IsTruncated = false
			return result, nil
		}
		fs.logIf(ctx, err)
		return result, types.ToObjectErr(err)
	}

	// S3 spec says uploadIDs should be sorted based on initiated time. ModTime of fs.json
	// is the creation time of the uploadID, hence we will use that.
	var uploads []types.MultipartInfo
	for _, uploadID := range uploadIDs {
		trimmedUploadID := strings.TrimSuffix(uploadID, types.SlashSeparator)
		if _, recordFound, recordErr := fs.readCompletedUploadRecord(bucket, object, trimmedUploadID); recordErr != nil {
			return result, types.ToObjectErr(recordErr, bucket, object, trimmedUploadID)
		} else if recordFound {
			continue
		}
		metaFilePath := types.PathJoin(fs.getMultipartSHADir(bucket, object), uploadID, fs.metaJSONFile)
		fi, err := fs.fsStatFile(ctx, metaFilePath)
		if err != nil {
			return result, types.ToObjectErr(err, bucket, object)
		}
		upload := types.MultipartInfo{
			Bucket:    bucket,
			Object:    object,
			UploadID:  trimmedUploadID,
			Initiated: fi.ModTime(),
		}
		metadata, readErr := readFSMultipartMetadata(metaFilePath)
		if readErr != nil {
			return result, types.ToObjectErr(readErr, bucket, object)
		}
		if completionState, stateErr := metadata.completionState(); stateErr != nil || completionState != fsCompletionStateActive {
			continue
		}
		if identity, found, identityErr := multipart.Identity(metadata.Meta, bucket, object, trimmedUploadID); identityErr != nil {
			return result, types.ToObjectErr(identityErr, bucket, object, trimmedUploadID)
		} else if found && identity.Completed {
			continue
		}
		if err := multipart.PopulateMultipartInfo(&upload, metadata.Meta); err != nil {
			return result, types.ToObjectErr(err, bucket, object, upload.UploadID)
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

// NewMultipartUpload - initialize a new multipart upload, returns a
// unique id. The unique id returned here is of UUID form, for each
// subsequent request each UUID is unique.
//
// Implements S3 compatible initiate multipart API.
func (fs *FSObjects) NewMultipartUpload(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.MultipartInitiation, error) {
	if err := checkNewMultipartArgs(ctx, bucket, object, fs); err != nil {
		return types.MultipartInitiation{}, types.ToObjectErr(err, bucket)
	}

	if _, err := fs.statBucketDir(ctx, bucket); err != nil {
		return types.MultipartInitiation{}, types.ToObjectErr(err, bucket)
	}

	uploadID := newUUID()
	initiation, metadata, err := multipart.Initiate(bucket, object, uploadID, opts)
	if err != nil {
		return types.MultipartInitiation{}, err
	}
	uploadIDDir := fs.getUploadIDDir(bucket, object, uploadID)

	err = types.MkdirAll(uploadIDDir, 0755)
	if err != nil {
		fs.logIf(ctx, err)
		return types.MultipartInitiation{}, err
	}

	// Initialize fs.json values.
	fsMeta := newFSMetaV1()
	fsMeta.Meta = metadata
	fsMeta.setCompletionState(fsCompletionStateActive)

	fsMetaBytes, err := json.Marshal(fsMeta)
	if err != nil {
		fs.logIf(ctx, err)
		return types.MultipartInitiation{}, err
	}

	if err = os.WriteFile(types.PathJoin(uploadIDDir, fs.metaJSONFile), fsMetaBytes, 0644); err != nil {
		fs.logIf(ctx, err)
		return types.MultipartInitiation{}, err
	}

	return initiation, nil
}

func readFSMultipartMetadata(path string) (fsMetaV1, error) {
	raw, err := xioutil.ReadFile(path)
	if err != nil {
		return fsMetaV1{}, err
	}
	var metadata fsMetaV1
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return fsMetaV1{}, err
	}
	return metadata, nil
}

func upsertMultipartPartInfo(parts []types.ObjectPartInfo, next types.ObjectPartInfo) []types.ObjectPartInfo {
	for i := range parts {
		if parts[i].Number == next.Number {
			parts[i] = next
			sort.Slice(parts, func(a, b int) bool { return parts[a].Number < parts[b].Number })
			return parts
		}
	}
	parts = append(parts, next)
	sort.Slice(parts, func(a, b int) bool { return parts[a].Number < parts[b].Number })
	return parts
}

// CopyObjectPart - similar to PutObjectPart but reads data from an existing
// object. Internally incoming data is written to '.openstor.sys/tmp' location
// and safely renamed to '.openstor.sys/multipart' for reach parts.
func (fs *FSObjects) CopyObjectPart(ctx context.Context, srcBucket, srcObject, dstBucket, dstObject, uploadID string, partID int,
	_ int64, _ int64, srcInfo types.ObjectInfo, srcOpts, dstOpts types.ObjectOptions) (pi types.PartInfo, e error) {

	if srcOpts.VersionID != "" && srcOpts.VersionID != types.NullVersionID {
		return pi, types.VersionNotFound{
			Bucket:    srcBucket,
			Object:    srcObject,
			VersionID: srcOpts.VersionID,
		}
	}

	if err := checkNewMultipartArgs(ctx, srcBucket, srcObject, fs); err != nil {
		return pi, types.ToObjectErr(err)
	}

	partInfo, err := fs.PutObjectPart(ctx, dstBucket, dstObject, uploadID, partID, srcInfo.PutObjReader, dstOpts)
	if err != nil {
		return pi, types.ToObjectErr(err, dstBucket, dstObject)
	}

	return partInfo, nil
}

// PutObjectPart - reads incoming data until EOF for the part file on
// an ongoing multipart transaction. Internally incoming data is
// written to '.openstor.sys/tmp' location and safely renamed to
// '.openstor.sys/multipart' for reach parts.
func (fs *FSObjects) PutObjectPart(ctx context.Context, bucket, object, uploadID string, partID int, r *types.PutObjReader, opts types.ObjectOptions) (pi types.PartInfo, e error) {
	if opts.VersionID != "" && opts.VersionID != types.NullVersionID {
		return pi, types.VersionNotFound{
			Bucket:    bucket,
			Object:    object,
			VersionID: opts.VersionID,
		}
	}

	data := r.Reader
	if err := checkPutObjectPartArgs(ctx, bucket, object, fs); err != nil {
		return pi, types.ToObjectErr(err, bucket)
	}

	if _, err := fs.statBucketDir(ctx, bucket); err != nil {
		return pi, types.ToObjectErr(err, bucket)
	}

	// Validate input data size and it can never be less than -1.
	if data.Size() < -1 {
		fs.logIf(ctx, types.ErrInvalidArgument, logger.Application)
		return pi, types.ToObjectErr(types.ErrInvalidArgument)
	}

	uploadIDDir := fs.getUploadIDDir(bucket, object, uploadID)

	// Just check if the uploadID exists to avoid copy if it doesn't.
	_, err := fs.fsStatFile(ctx, types.PathJoin(uploadIDDir, fs.metaJSONFile))
	if err != nil {
		if err == types.ErrFileNotFound || err == types.ErrFileAccessDenied {
			return pi, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
		}
		return pi, types.ToObjectErr(err, bucket, object)
	}

	tmpPartPath := types.PathJoin(fs.fsPath, types.OpenStorMetaTmpBucket, fs.fsUUID, uploadID+"."+newUUID()+"."+strconv.Itoa(partID))
	bytesWritten, err := fs.fsCreateFile(ctx, tmpPartPath, data, data.Size())

	// Delete temporary part in case of failure. If
	// PutObjectPart succeeds then there would be nothing to
	// delete in which case we just ignore the error.
	defer fs.fsRemoveFile(ctx, tmpPartPath)

	if err != nil {
		return pi, types.ToObjectErr(err, types.OpenStorMetaTmpBucket, tmpPartPath)
	}

	// Should return IncompleteBody{} error when reader has fewer
	// bytes than specified in request header.
	if bytesWritten < data.Size() {
		return pi, types.IncompleteBody{Bucket: bucket, Object: object}
	}

	metadataPath := types.PathJoin(uploadIDDir, fs.metaJSONFile)
	var (
		originalMetadata  []byte
		metadataFinalized bool
		fsMeta            fsMetaV1
	)

	// Stream into the temporary directory before taking the upload lock. The
	// locked generation check and commit cannot publish into an aborted upload.
	uploadLock := fs.newMultipartUploadLock(bucket, object, uploadID)
	ctx, err = uploadLock.GetLock(ctx, fs.cfg.OperationTimeout)
	if err != nil {
		return pi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	defer uploadLock.Unlock()
	partLock := fs.newMultipartPartLock(bucket, object, uploadID, partID)
	ctx, err = partLock.GetLock(ctx, fs.cfg.OperationTimeout)
	if err != nil {
		return pi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	defer partLock.Unlock()
	if _, err = fs.fsStatFile(ctx, metadataPath); err != nil {
		if err == types.ErrFileNotFound || err == types.ErrFileAccessDenied {
			return pi, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
		}
		return pi, types.ToObjectErr(err, bucket, object, uploadID)
	}

	originalMetadata, err = xioutil.ReadFile(metadataPath)
	if err != nil {
		return pi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	if err = json.Unmarshal(originalMetadata, &fsMeta); err != nil {
		return pi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	if fsMeta.Meta == nil {
		fsMeta.Meta = make(map[string]string)
	}
	if err = fs.rejectCompletedUploadRecord(bucket, object, uploadID); err != nil {
		return pi, err
	}
	completionState, stateErr := fsMeta.completionState()
	if stateErr != nil || completionState != fsCompletionStateActive {
		return pi, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if identity, found, identityErr := multipart.Identity(fsMeta.Meta, bucket, object, uploadID); identityErr != nil {
		return pi, types.ToObjectErr(identityErr, bucket, object, uploadID)
	} else if found && identity.Completed {
		return pi, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	metadataChanged := false
	if r.FinalizeMetadata != nil {
		if err = r.Finalize(fsMeta.Meta); err != nil {
			return pi, types.ToObjectErr(err, bucket, object, uploadID)
		}
		metadataChanged = true
	} else if before := fsMeta.Meta[checksum.PartStateMetadataKey]; before != "" {
		if err = multipart.RemovePartChecksum(fsMeta.Meta, partID); err != nil {
			return pi, types.ToObjectErr(err, bucket, object, uploadID)
		}
		metadataChanged = fsMeta.Meta[checksum.PartStateMetadataKey] != before
	}

	etag := r.MD5CurrentHexString()

	if etag == "" {
		etag = genETag()
	}
	actualSize := data.ActualSize()
	fsMeta.Parts = upsertMultipartPartInfo(fsMeta.Parts, types.ObjectPartInfo{
		ETag:       etag,
		Number:     partID,
		Size:       bytesWritten,
		ActualSize: actualSize,
	})
	metadataChanged = true
	if metadataChanged {
		metadataBytes, marshalErr := json.Marshal(fsMeta)
		if marshalErr != nil {
			return pi, types.ToObjectErr(marshalErr, bucket, object, uploadID)
		}
		if err = writeFSMetadataAtomic(metadataPath, metadataBytes); err != nil {
			return pi, types.ToObjectErr(err, bucket, object, uploadID)
		}
		metadataFinalized = true
	}

	partPath := types.PathJoin(uploadIDDir, fs.encodePartFile(partID, etag, data.ActualSize()))
	pi = types.PartInfo{PartNumber: partID, ETag: etag, ActualSize: data.ActualSize()}
	if err = multipart.ApplyPartInfo(&pi, fsMeta.Meta, bucket, object, uploadID); err != nil {
		if metadataFinalized {
			if restoreErr := writeFSMetadataAtomic(metadataPath, originalMetadata); restoreErr != nil {
				return pi, types.ToObjectErr(errors.Join(err, fmt.Errorf("restore multipart metadata: %w", restoreErr)), bucket, object, uploadID)
			}
		}
		return pi, types.ToObjectErr(err, bucket, object, uploadID)
	}

	// Make sure not to create parent directories if they don't exist - the upload might have been aborted.
	if err = fs.fsSimpleRenameFile(ctx, tmpPartPath, partPath); err != nil {
		if metadataFinalized {
			if restoreErr := writeFSMetadataAtomic(metadataPath, originalMetadata); restoreErr != nil {
				return pi, types.ToObjectErr(errors.Join(err, fmt.Errorf("restore multipart metadata: %w", restoreErr)), bucket, object, uploadID)
			}
		}
		if err == types.ErrFileNotFound || err == types.ErrFileAccessDenied {
			return pi, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
		}
		return pi, types.ToObjectErr(err, types.OpenStorMetaMultipartBucket, partPath)
	}

	go fs.backgroundAppend(ctx, bucket, object, uploadID)

	fi, err := fs.fsStatFile(ctx, partPath)
	if err != nil {
		return pi, types.ToObjectErr(err, types.OpenStorMetaMultipartBucket, partPath)
	}
	pi.LastModified = fi.ModTime()
	pi.Size = fi.Size()
	return pi, nil
}

// GetMultipartInfo returns multipart metadata uploaded during newMultipartUpload, used
// by callers to verify object states
// - encrypted
// - compressed
func (fs *FSObjects) GetMultipartInfo(ctx context.Context, bucket, object, uploadID string, _ types.ObjectOptions) (types.MultipartInfo, error) {
	minfo := types.MultipartInfo{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}

	if err := checkListPartsArgs(ctx, bucket, object, fs); err != nil {
		return minfo, types.ToObjectErr(err)
	}

	// Check if bucket exists
	if _, err := fs.statBucketDir(ctx, bucket); err != nil {
		return minfo, types.ToObjectErr(err, bucket)
	}

	uploadLock := fs.newMultipartUploadLock(bucket, object, uploadID)
	lockedCtx, lockErr := uploadLock.GetRLock(ctx, fs.cfg.OperationTimeout)
	if lockErr != nil {
		return minfo, types.ToObjectErr(lockErr, bucket, object, uploadID)
	}
	ctx = lockedCtx
	defer uploadLock.RUnlock()

	if err := fs.rejectCompletedUploadRecord(bucket, object, uploadID); err != nil {
		return minfo, err
	}

	uploadIDDir := fs.getUploadIDDir(bucket, object, uploadID)
	if _, err := fs.fsStatFile(ctx, types.PathJoin(uploadIDDir, fs.metaJSONFile)); err != nil {
		if err == types.ErrFileNotFound || err == types.ErrFileAccessDenied {
			return minfo, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
		}
		return minfo, types.ToObjectErr(err, bucket, object)
	}

	fsMetaBytes, err := xioutil.ReadFile(types.PathJoin(uploadIDDir, fs.metaJSONFile))
	if err != nil {
		fs.logIf(ctx, err)
		return minfo, types.ToObjectErr(err, bucket, object)
	}

	var fsMeta fsMetaV1
	var json = jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(fsMetaBytes, &fsMeta); err != nil {
		return minfo, types.ToObjectErr(err, bucket, object)
	}
	if fsMeta.Meta == nil {
		fsMeta.Meta = make(map[string]string)
	}
	if completionState, stateErr := fsMeta.completionState(); stateErr != nil || completionState != fsCompletionStateActive {
		return minfo, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if identity, found, identityErr := multipart.Identity(fsMeta.Meta, bucket, object, uploadID); identityErr != nil {
		return minfo, types.ToObjectErr(identityErr, bucket, object, uploadID)
	} else if found && identity.Completed {
		return minfo, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}

	minfo.UserDefined = fsMeta.Meta
	if err := multipart.PopulateMultipartInfo(&minfo, fsMeta.Meta); err != nil {
		return minfo, types.ToObjectErr(err, bucket, object, uploadID)
	}
	return minfo, nil
}

// ListObjectParts - lists all previously uploaded parts for a given
// object and uploadID.  Takes additional input of part-number-marker
// to indicate where the listing should begin from.
//
// Implements S3 compatible ListObjectParts API. The resulting
// ListPartsInfo structure is unmarshalled directly into XML and
// replied back to the client.
func (fs *FSObjects) ListObjectParts(ctx context.Context, bucket, object, uploadID string, partNumberMarker, maxParts int, _ types.ObjectOptions) (result types.ListPartsInfo, e error) {
	if err := checkListPartsArgs(ctx, bucket, object, fs); err != nil {
		return result, types.ToObjectErr(err)
	}
	result.Bucket = bucket
	result.Object = object
	result.UploadID = uploadID
	result.MaxParts = maxParts
	result.PartNumberMarker = partNumberMarker

	// Check if bucket exists
	if _, err := fs.statBucketDir(ctx, bucket); err != nil {
		return result, types.ToObjectErr(err, bucket)
	}

	uploadLock := fs.newMultipartUploadLock(bucket, object, uploadID)
	lockedCtx, lockErr := uploadLock.GetRLock(ctx, fs.cfg.OperationTimeout)
	if lockErr != nil {
		return result, types.ToObjectErr(lockErr, bucket, object, uploadID)
	}
	ctx = lockedCtx
	defer uploadLock.RUnlock()

	if err := fs.rejectCompletedUploadRecord(bucket, object, uploadID); err != nil {
		return result, err
	}

	uploadIDDir := fs.getUploadIDDir(bucket, object, uploadID)
	if _, err := fs.fsStatFile(ctx, types.PathJoin(uploadIDDir, fs.metaJSONFile)); err != nil {
		if err == types.ErrFileNotFound || err == types.ErrFileAccessDenied {
			return result, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
		}
		return result, types.ToObjectErr(err, bucket, object)
	}
	fsMetaBytes, err := xioutil.ReadFile(types.PathJoin(uploadIDDir, fs.metaJSONFile))
	if err != nil {
		fs.logIf(ctx, err)
		return result, types.ToObjectErr(err, bucket, object)
	}
	var fsMeta fsMetaV1
	var json = jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(fsMetaBytes, &fsMeta); err != nil {
		return result, err
	}
	if fsMeta.Meta == nil {
		fsMeta.Meta = make(map[string]string)
	}
	if completionState, stateErr := fsMeta.completionState(); stateErr != nil || completionState != fsCompletionStateActive {
		return result, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if identity, found, identityErr := multipart.Identity(fsMeta.Meta, bucket, object, uploadID); identityErr != nil {
		return result, types.ToObjectErr(identityErr, bucket, object, uploadID)
	} else if found && identity.Completed {
		return result, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}

	entries, err := types.ReadDir(uploadIDDir)
	if err != nil {
		fs.logIf(ctx, err)
		return result, types.ToObjectErr(err, bucket)
	}

	partsMap := make(map[int]types.PartInfo)
	for _, entry := range entries {
		if entry == fs.metaJSONFile {
			continue
		}

		partNumber, currentEtag, actualSize, derr := fs.decodePartFile(entry)
		if derr != nil {
			// Skip part files whose name don't match expected format. These could be backend filesystem specific files.
			continue
		}

		entryStat, err := fs.fsStatFile(ctx, types.PathJoin(uploadIDDir, entry))
		if err != nil {
			continue
		}

		currentMeta := types.PartInfo{
			PartNumber:   partNumber,
			ETag:         currentEtag,
			ActualSize:   actualSize,
			Size:         entryStat.Size(),
			LastModified: entryStat.ModTime(),
		}

		cachedMeta, ok := partsMap[partNumber]
		if !ok {
			partsMap[partNumber] = currentMeta
			continue
		}

		if currentMeta.LastModified.After(cachedMeta.LastModified) {
			partsMap[partNumber] = currentMeta
		}
	}

	var parts []types.PartInfo
	for _, partInfo := range partsMap {
		parts = append(parts, partInfo)
	}

	sort.Slice(parts, func(i int, j int) bool {
		return parts[i].PartNumber < parts[j].PartNumber
	})

	i := 0
	if partNumberMarker != 0 {
		// If the marker was set, skip the entries till the marker.
		for _, part := range parts {
			i++
			if part.PartNumber == partNumberMarker {
				break
			}
		}
	}

	partsCount := 0
	for partsCount < maxParts && i < len(parts) {
		result.Parts = append(result.Parts, parts[i])
		i++
		partsCount++
	}
	if i < len(parts) {
		result.IsTruncated = true
		if partsCount != 0 {
			result.NextPartNumberMarker = result.Parts[partsCount-1].PartNumber
		}
	}

	result.UserDefined = fsMeta.Meta
	for i := range result.Parts {
		result.Parts[i].Size = result.Parts[i].ActualSize
	}
	if err := multipart.PopulateListPartsInfo(&result, fsMeta.Meta); err != nil {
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
func (fs *FSObjects) CompleteMultipartUpload(ctx context.Context, bucket string, object string, uploadID string, parts []types.CompletePart, opts types.ObjectOptions) (oi types.ObjectInfo, e error) {

	var actualSize int64

	if err := checkCompleteMultipartArgs(ctx, bucket, object, fs); err != nil {
		return oi, types.ToObjectErr(err)
	}

	// Check if an object is present as one of the parent dir.
	if fs.parentDirIsObject(ctx, bucket, pathutil.Dir(object)) {
		return oi, types.ToObjectErr(types.ErrFileParentIsFile, bucket, object)
	}

	if _, err := fs.statBucketDir(ctx, bucket); err != nil {
		return oi, types.ToObjectErr(err, bucket)
	}
	defer fs.objectPathUpdated(pathutil.Join(bucket, object))

	// Lock the destination object before its upload so a self UploadPartCopy
	// can finish its post-stream commit and close the source object reader.
	destLock := fs.NewNSLock(bucket, object)
	lockCtx, lockErr := destLock.GetLock(ctx, fs.cfg.OperationTimeout)
	if lockErr != nil {
		return oi, lockErr
	}
	ctx = lockCtx
	defer destLock.Unlock()

	uploadLock := fs.newMultipartUploadLock(bucket, object, uploadID)
	lockCtx, lockErr = uploadLock.GetLock(ctx, fs.cfg.OperationTimeout)
	if lockErr != nil {
		return oi, types.ToObjectErr(lockErr, bucket, object, uploadID)
	}
	ctx = lockCtx
	defer uploadLock.Unlock()

	uploadIDDir := fs.getUploadIDDir(bucket, object, uploadID)
	uploadMetaPath := types.PathJoin(uploadIDDir, fs.metaJSONFile)
	// Just check if the uploadID exists to avoid copy if it doesn't.
	_, err := fs.fsStatFile(ctx, uploadMetaPath)
	if err != nil {
		if err == types.ErrFileNotFound || err == types.ErrFileAccessDenied {
			return oi, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
		}
		return oi, types.ToObjectErr(err, bucket, object)
	}
	partCtx, unlockParts, err := fs.lockMultipartParts(ctx, bucket, object, uploadID)
	if err != nil {
		return oi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	ctx = partCtx
	defer unlockParts()

	// Calculate s3 compatible md5sum for complete multipart.
	s3MD5 := types.CompleteMultipartMD5(parts)

	// ensure that part ETag is canonicalized to strip off extraneous quotes
	for i := range parts {
		parts[i].ETag = types.CanonicalizeETag(parts[i].ETag)
	}

	activeUploadBytes, err := xioutil.ReadFile(uploadMetaPath)
	if err != nil {
		return oi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	var uploadMeta fsMetaV1
	if err = json.Unmarshal(activeUploadBytes, &uploadMeta); err != nil {
		return oi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	if err = fs.rejectCompletedUploadRecord(bucket, object, uploadID); err != nil {
		return oi, err
	}
	completionState, stateErr := uploadMeta.completionState()
	if stateErr != nil || completionState != fsCompletionStateActive {
		return oi, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	identity, identityFound, err := multipart.Identity(uploadMeta.Meta, bucket, object, uploadID)
	if err != nil {
		return oi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	if identityFound && identity.Completed {
		return oi, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if identityFound && identity.NullVersion {
		current, currentErr := fs.getObjectInfo(ctx, bucket, object)
		switch {
		case currentErr == nil:
			if err := multipart.CheckStaleNull(identity, current.VersionID, current.ModTime); err != nil {
				return oi, err
			}
		case !errors.Is(currentErr, types.ErrFileNotFound):
			return oi, types.ToObjectErr(currentErr, bucket, object)
		}
	}
	// Allocate parts similar to incoming slice.
	objectParts := make([]types.ObjectPartInfo, len(parts))

	entries, err := types.ReadDir(uploadIDDir)
	if err != nil {
		logger.GetReqInfo(ctx).AppendTags("uploadIDDir", uploadIDDir)
		fs.logIf(ctx, err)
		return oi, err
	}

	// Create entries trie structure for prefix match
	entriesTrie := trie.NewTrie()
	for _, entry := range entries {
		entriesTrie.Insert(entry)
	}

	// Save consolidated actual size.
	var objectActualSize int64
	// Validate all parts and then commit to disk.
	for i, part := range parts {
		partFile := types.PartFile(entriesTrie, part.PartNumber, part.ETag)
		if partFile == "" {
			return oi, types.InvalidPart{
				PartNumber: part.PartNumber,
				GotETag:    part.ETag,
			}
		}

		// Read the actualSize from the pathFileName.
		subParts := strings.Split(partFile, ".")
		actualSize, err = strconv.ParseInt(subParts[len(subParts)-1], 10, 64)
		if err != nil {
			return oi, types.InvalidPart{
				PartNumber: part.PartNumber,
				GotETag:    part.ETag,
			}
		}

		partPath := types.PathJoin(uploadIDDir, partFile)

		var fi os.FileInfo
		fi, err = fs.fsStatFile(ctx, partPath)
		if err != nil {
			if err == types.ErrFileNotFound || err == types.ErrFileAccessDenied {
				return oi, types.InvalidPart{}
			}
			return oi, err
		}

		objectParts[i] = types.ObjectPartInfo{
			ETag:       part.ETag,
			Number:     part.PartNumber,
			Size:       fi.Size(),
			ActualSize: actualSize,
		}

		// Consolidate logical plaintext size with overflow-safe 50 TB
		// enforcement before any merged data or metadata is committed.
		if actualSize < 0 || actualSize > types.MaxMultipartObjectSize-objectActualSize {
			return oi, types.ErrDataTooLarge
		}
		objectActualSize += actualSize

		if i == len(parts)-1 {
			break
		}

		// All parts except the last part has to be atleast 5MB.
		if !types.IsMinAllowedPartSize(actualSize) {
			return oi, types.PartTooSmall{
				PartNumber: part.PartNumber,
				PartSize:   actualSize,
				PartETag:   part.ETag,
			}
		}
	}

	checksumUpdates, _, err := multipart.Finalize(uploadMeta.Meta, bucket, object, uploadID, parts)
	if err != nil {
		return oi, types.ToObjectErr(err, bucket, object, uploadID)
	}
	if opts.RequireNewObject || opts.IfMatch != nil || opts.MutationPrecondition != nil {
		if fs.cfg.Runtime == nil {
			return oi, types.NotImplemented{}
		}
		if err = fs.cfg.Runtime.CheckWritePreconditions(ctx, bucket, object, opts, func(ctx context.Context, bucket, object string, _ types.ObjectOptions) (types.ObjectInfo, error) {
			return fs.getObjectInfo(ctx, bucket, object)
		}); err != nil {
			return oi, types.ToObjectErr(err, bucket, object)
		}
	}

	appendFallback := true // In case background-append did not append the required parts.
	appendFilePath := types.PathJoin(fs.fsPath, types.OpenStorMetaTmpBucket, fs.fsUUID, fmt.Sprintf("%s.%s", uploadID, newUUID()))

	// Most of the times appendFile would already be fully appended by now. We call fs.backgroundAppend()
	// to take care of the following corner case:
	// 1. The last PutObjectPart triggers go-routine fs.backgroundAppend, this go-routine has not started yet.
	// 2. Now CompleteMultipartUpload gets called which sees that lastPart is not appended and starts appending
	//    from the beginning
	fs.backgroundAppend(ctx, bucket, object, uploadID)

	fs.appendFileMapMu.Lock()
	file := fs.appendFileMap[uploadID]
	delete(fs.appendFileMap, uploadID)
	fs.appendFileMapMu.Unlock()

	if file != nil {
		file.Lock()
		defer file.Unlock()
		// Verify that appendFile has all the parts.
		if len(file.parts) == len(parts) {
			for i := range parts {
				if parts[i].ETag != file.parts[i].ETag {
					break
				}
				if parts[i].PartNumber != file.parts[i].PartNumber {
					break
				}
				if i == len(parts)-1 {
					appendFilePath = file.filePath
					appendFallback = false
				}
			}
		}
	}

	// The merged file is no longer tracked by appendFileMap. A failed
	// completion can reconstruct it from the original uploaded parts.
	defer func() {
		if e != nil {
			fs.fsRemoveFile(ctx, appendFilePath)
		}
	}()

	if appendFallback {
		if file != nil {
			fs.fsRemoveFile(ctx, file.filePath)
		}
		for _, part := range parts {
			partFile := types.PartFile(entriesTrie, part.PartNumber, part.ETag)
			if partFile == "" {
				fs.logIf(ctx, fmt.Errorf("%.5d.%s missing will not proceed",
					part.PartNumber, part.ETag))
				return oi, types.InvalidPart{
					PartNumber: part.PartNumber,
					GotETag:    part.ETag,
				}
			}
			if err = xioutil.AppendFile(appendFilePath, types.PathJoin(uploadIDDir, partFile), fs.cfg.OSync); err != nil {
				fs.logIf(ctx, err)
				return oi, types.ToObjectErr(err)
			}
		}
	}

	// Save additional metadata only after every part, digest, size and
	// destination condition has been validated. The object metadata is built
	// separately so upload completion state never leaks into the object.
	objectMeta := cloneFSMetaV1(uploadMeta)
	objectMeta.Completion = nil
	if objectMeta.Meta == nil {
		objectMeta.Meta = make(map[string]string)
	}
	for key, value := range checksumUpdates {
		objectMeta.Meta[key] = value
	}
	ledgerIdentity := objectMeta.Meta[checksum.UploadIdentityMetadataKey]
	multipart.MergeCompletionMetadata(objectMeta.Meta, opts.UserDefined)
	if override := opts.UserDefined["etag"]; override != "" {
		objectMeta.Meta["etag"] = override
	} else if objectMeta.Meta["etag"] == "" {
		objectMeta.Meta["etag"] = s3MD5
	}
	if !opts.MTime.IsZero() {
		updateIdentityTime := func(encoded string) string {
			if encoded == "" {
				return encoded
			}
			identity, decodeErr := checksum.DecodeUploadIdentity(encoded)
			if decodeErr != nil {
				return encoded
			}
			identity.Initiated = opts.MTime.UTC()
			updated, encodeErr := checksum.EncodeUploadIdentity(identity)
			if encodeErr != nil {
				return encoded
			}
			return updated
		}
		objectMeta.Meta[checksum.UploadIdentityMetadataKey] = updateIdentityTime(objectMeta.Meta[checksum.UploadIdentityMetadataKey])
		ledgerIdentity = updateIdentityTime(ledgerIdentity)
	}
	objectMeta.Meta[types.ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(objectActualSize, 10)
	objectMeta.Parts = objectParts
	completedUploadMeta := cloneFSMetaV1(objectMeta)
	if ledgerIdentity != "" {
		completedUploadMeta.Meta[checksum.UploadIdentityMetadataKey] = ledgerIdentity
	}
	completedUploadMeta.setCompletionState(fsCompletionStateCompleted)

	if err = fs.publishCompletedMultipart(ctx, bucket, object, uploadID, uploadMetaPath, activeUploadBytes, uploadMeta, objectMeta, completedUploadMeta, appendFilePath); err != nil {
		return oi, err
	}

	// Purge multipart folders
	{
		fsTmpObjPath := types.PathJoin(fs.fsPath, types.OpenStorMetaTmpBucket, fs.fsUUID, newUUID())
		defer fs.fsRemoveAll(ctx, fsTmpObjPath) // remove multipart temporary files in background.

		fs.fsSimpleRenameFile(ctx, uploadIDDir, fsTmpObjPath)

		// It is safe to ignore any directory not empty error (in case there were multiple uploadIDs on the same object)
		fs.fsRemoveDir(ctx, fs.getMultipartSHADir(bucket, object))
	}

	fi, err := fs.fsStatFile(ctx, types.PathJoin(fs.fsPath, bucket, object))
	if err != nil {
		return oi, types.ToObjectErr(err, bucket, object)
	}
	if cleanupErr := fs.cleanupCompletedUploadStateAfterObjectChange(ctx, bucket, object); cleanupErr != nil {
		return oi, types.ToObjectErr(cleanupErr, bucket, object)
	}

	return objectMeta.ToObjectInfo(bucket, object, fi, fs.cfg.DefaultStorageClass), nil
}

// AbortMultipartUpload - aborts an ongoing multipart operation
// signified by the input uploadID. This is an atomic operation
// doesn't require clients to initiate multiple such requests.
//
// All parts are purged from all disks and reference to the uploadID
// would be removed from the system, rollback is not possible on this
// operation.
//
// Implements S3 compatible Abort multipart API, slight difference is
// that this is an atomic idempotent operation. Subsequent calls have
// no affect and further requests to the same uploadID would not be
// honored.
func (fs *FSObjects) AbortMultipartUpload(ctx context.Context, bucket, object, uploadID string, _ types.ObjectOptions) error {
	if err := checkAbortMultipartArgs(ctx, bucket, object, fs); err != nil {
		return err
	}

	if _, err := fs.statBucketDir(ctx, bucket); err != nil {
		return types.ToObjectErr(err, bucket)
	}

	uploadLock := fs.newMultipartUploadLock(bucket, object, uploadID)
	lockCtx, lockErr := uploadLock.GetLock(ctx, fs.cfg.OperationTimeout)
	if lockErr != nil {
		return types.ToObjectErr(lockErr, bucket, object, uploadID)
	}
	ctx = lockCtx
	defer uploadLock.Unlock()

	if err := fs.rejectCompletedUploadRecord(bucket, object, uploadID); err != nil {
		return err
	}

	uploadIDDir := fs.getUploadIDDir(bucket, object, uploadID)
	uploadMetaPath := types.PathJoin(uploadIDDir, fs.metaJSONFile)
	// Just check if the uploadID exists to avoid copy if it doesn't.
	_, err := fs.fsStatFile(ctx, uploadMetaPath)
	if err != nil {
		if err == types.ErrFileNotFound || err == types.ErrFileAccessDenied {
			return types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
		}
		return types.ToObjectErr(err, bucket, object)
	}
	uploadMeta, err := readFSMultipartMetadata(uploadMetaPath)
	if err != nil {
		return types.ToObjectErr(err, bucket, object, uploadID)
	}
	completionState, stateErr := uploadMeta.completionState()
	if stateErr != nil || completionState != fsCompletionStateActive {
		return types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if identity, found, identityErr := multipart.Identity(uploadMeta.Meta, bucket, object, uploadID); identityErr != nil {
		return types.ToObjectErr(identityErr, bucket, object, uploadID)
	} else if found && identity.Completed {
		return types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}

	fs.appendFileMapMu.Lock()
	// Remove file in tmp folder
	file := fs.appendFileMap[uploadID]
	if file != nil {
		fs.fsRemoveFile(ctx, file.filePath)
	}
	delete(fs.appendFileMap, uploadID)
	fs.appendFileMapMu.Unlock()

	partCtx, unlockParts, err := fs.lockMultipartParts(ctx, bucket, object, uploadID)
	if err != nil {
		return types.ToObjectErr(err, bucket, object, uploadID)
	}
	ctx = partCtx
	defer unlockParts()

	// Purge multipart folders
	{
		fsTmpObjPath := types.PathJoin(fs.fsPath, types.OpenStorMetaTmpBucket, fs.fsUUID, newUUID())
		defer fs.fsRemoveAll(ctx, fsTmpObjPath) // remove multipart temporary files in background.

		fs.fsSimpleRenameFile(ctx, uploadIDDir, fsTmpObjPath)

		// It is safe to ignore any directory not empty error (in case there were multiple uploadIDs on the same object)
		fs.fsRemoveDir(ctx, fs.getMultipartSHADir(bucket, object))
	}

	return nil
}

// Removes multipart uploads if any older than `expiry` duration
// on all buckets for every `cleanupInterval`, this function is
// blocking and should be run in a go-routine.
func (fs *FSObjects) cleanupStaleUploads(ctx context.Context, cleanupInterval, expiry time.Duration) {
	timer := time.NewTimer(cleanupInterval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			// Reset for the next interval
			timer.Reset(cleanupInterval)

			fs.cleanupOrphanCompletedUploadRecords(ctx)
			now := time.Now()
			entries, err := types.ReadDir(types.PathJoin(fs.fsPath, types.OpenStorMetaMultipartBucket))
			if err != nil {
				continue
			}
			for _, entry := range entries {
				uploadIDs, err := types.ReadDir(types.PathJoin(fs.fsPath, types.OpenStorMetaMultipartBucket, entry))
				if err != nil {
					continue
				}

				// Remove the trailing slash separator
				for i := range uploadIDs {
					uploadIDs[i] = strings.TrimSuffix(uploadIDs[i], types.SlashSeparator)
				}

				for _, uploadID := range uploadIDs {
					func() {
						uploadLock := fs.NewNSLock(types.OpenStorMetaMultipartBucket, types.PathJoin(entry, uploadID))
						lockCtx, lockErr := uploadLock.GetLock(ctx, fs.cfg.OperationTimeout)
						if lockErr != nil {
							return
						}
						defer uploadLock.Unlock()

						uploadIDDir := types.PathJoin(fs.fsPath, types.OpenStorMetaMultipartBucket, entry, uploadID)
						fi, err := fs.fsStatDir(lockCtx, uploadIDDir)
						if err != nil || now.Sub(fi.ModTime()) <= expiry {
							return
						}
						lockedCtx, unlockParts, lockErr := fs.lockMultipartPartPaths(lockCtx, types.PathJoin(entry, uploadID), fs.multipartPartNumbers(uploadIDDir))
						if lockErr != nil {
							return
						}
						defer unlockParts()
						lockCtx = lockedCtx
						fs.fsRemoveAll(lockCtx, uploadIDDir)
						// It is safe to ignore any directory not empty error (in case there were multiple uploadIDs on the same object)
						fs.fsRemoveDir(lockCtx, types.PathJoin(fs.fsPath, types.OpenStorMetaMultipartBucket, entry))

						// Remove uploadID from the append file map and its corresponding temporary file
						fs.appendFileMapMu.Lock()
						bgAppend, ok := fs.appendFileMap[uploadID]
						if ok {
							_ = fs.fsRemoveFile(lockCtx, bgAppend.filePath)
							delete(fs.appendFileMap, uploadID)
						}
						fs.appendFileMapMu.Unlock()
					}()
				}
			}
		}
	}
}
