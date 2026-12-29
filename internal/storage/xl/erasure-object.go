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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"sync"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/mimedb"
	"github.com/openstor/openstor/pkg/sync/errgroup"
)

// list all errors which can be ignored in object operations.
func objectOpIgnoredErrs() []error {
	return append(append([]error(nil), types.BaseIgnoredErrs...), types.ErrDiskAccessDenied, types.ErrUnformattedDisk)
}

/// Object Operations

func countOnlineDisks(onlineDisks []types.StorageAPI) (online int) {
	for _, onlineDisk := range onlineDisks {
		if onlineDisk != nil && onlineDisk.IsOnline() {
			online++
		}
	}
	return online
}

// CopyObject - copy object source object to destination object.
// if source object and destination object are same we only
// update metadata.
func (er ErasureObjects) CopyObject(ctx context.Context, srcBucket, srcObject, dstBucket, dstObject string, srcInfo types.ObjectInfo, srcOpts, dstOpts types.ObjectOptions) (oi types.ObjectInfo, err error) {
	if err = er.rt.CheckConditionalCopyOptions(dstOpts); err != nil {
		return oi, err
	}
	// This call shouldn't be used for anything other than metadata updates or adding self referential versions.
	if !srcInfo.MetadataOnly {
		return oi, types.NotImplemented{}
	}

	defer er.rt.depsObjectPathUpdated(types.PathJoin(dstBucket, dstObject))

	if !dstOpts.NoLock {
		lk := er.NewNSLock(dstBucket, dstObject)
		ctx, err = lk.GetLock(ctx, er.rt.operationTimeout())
		if err != nil {
			return oi, err
		}
		defer lk.Unlock()
	}
	if dstOpts.RequireNewObject {
		if err = er.rt.RequireNewObject(ctx, dstBucket, dstObject, dstOpts, er.getObjectInfo); err != nil {
			return oi, err
		}
	}
	if dstOpts.RequireNewObject || dstOpts.IfMatch != nil || dstOpts.MutationPrecondition != nil {
		if err = er.rt.CheckWritePreconditions(ctx, dstBucket, dstObject, dstOpts, er.getObjectInfo); err != nil {
			return oi, err
		}
	}

	// Read metadata associated with the object from all disks.
	storageDisks := er.getDisks()
	metaArr, errs := ReadAllFileInfo(ctx, storageDisks, srcBucket, srcObject, srcOpts.VersionID, true)
	if (dstOpts.TransitionExpected != nil || dstOpts.CopySourceExpected != nil) && types.IsAllNotFound(errs) {
		return oi, types.PreConditionFailed{}
	}

	// get Quorum for this object
	readQuorum, writeQuorum, err := er.rt.ObjectQuorumFromMeta(ctx, metaArr, errs, er.defaultParityCount)
	if err != nil {
		return oi, types.ToObjectErr(err, srcBucket, srcObject)
	}

	// List all online disks.
	onlineDisks, modTime, dataDir := ListOnlineDisks(storageDisks, metaArr, errs)

	// Pick latest valid metadata.
	fi, err := PickValidFileInfo(ctx, metaArr, modTime, dataDir, readQuorum)
	if err != nil {
		return oi, types.ToObjectErr(err, srcBucket, srcObject)
	}
	if fi.Deleted {
		if srcOpts.VersionID == "" {
			return oi, types.ToObjectErr(types.ErrFileNotFound, srcBucket, srcObject)
		}
		return er.rt.objectInfo(fi, srcBucket, srcObject), types.ToObjectErr(types.ErrMethodNotAllowed, srcBucket, srcObject)
	}
	if !types.SameTransitionSource(er.rt.objectInfo(fi, srcBucket, srcObject), dstOpts.TransitionExpected) {
		return oi, types.PreConditionFailed{}
	}
	expected := dstOpts.CopySourceExpected
	identityOnly := dstOpts.CopySourceIdentityOnly
	if expected == nil {
		expected = &srcInfo
		identityOnly = true
	}
	currentCopySource := er.rt.objectInfo(fi, srcBucket, srcObject)
	if !types.SameCopySource(currentCopySource, expected, identityOnly) {
		return oi, types.PreConditionFailed{}
	}
	if srcInfo.VersionOnly && fi.TransitionStatus != "" {
		// A new version must not share the remote object whose deletion belongs
		// to the source version. Use the full copy path for tiered objects.
		return oi, types.NotImplemented{}
	}

	versionID := srcInfo.VersionID
	if srcInfo.VersionOnly {
		versionID = dstOpts.VersionID
		// preserve destination versionId if specified.
		if versionID == "" {
			versionID = types.MustGetUUID()
		}
		modTime = types.UTCNow()
	}
	fi.VersionID = versionID // set any new versionID we might have created
	fi.ModTime = modTime     // set modTime for the new versionID
	if !dstOpts.MTime.IsZero() {
		modTime = dstOpts.MTime
		fi.ModTime = dstOpts.MTime
	}
	metadata := types.CloneMSS(srcInfo.UserDefined)
	if metadata == nil {
		metadata = make(map[string]string)
	}
	if err = multipart.PreserveSelfCopyMetadata(metadata, currentCopySource.UserDefined); err != nil {
		return oi, err
	}
	for _, deleteKey := range dstOpts.DeleteMetadataKeys {
		for key := range metadata {
			if strings.EqualFold(key, deleteKey) {
				delete(metadata, key)
			}
		}
	}
	if err = multipart.BindUploadIdentityVersion(metadata, dstBucket, dstObject, versionID, dstOpts.VersionSuspended && !dstOpts.Versioned); err != nil {
		return oi, err
	}
	// A metadata-only copy retains the source data and its stored validator.
	// The reader's ETag can be a client-visible, decrypted representation.
	metadata["etag"] = currentCopySource.ETag
	// Metadata replacement retains the source bytes, including compression.
	for _, key := range []string{types.ReservedMetadataPrefix + "compression", types.ReservedMetadataPrefix + "actual-size"} {
		if value, ok := currentCopySource.UserDefined[key]; ok {
			metadata[key] = value
		} else {
			delete(metadata, key)
		}
	}
	if fi.TransitionStatus != "" {
		metadata[types.ReservedMetadataPrefixLower+"transition-status"] = fi.TransitionStatus
		for _, key := range []string{types.TransitionReferenceKey, types.TransitionRestorePartsKey, types.TransitionDeleteIntentKey} {
			if value, ok := fi.Metadata[key]; ok {
				metadata[key] = value
			}
		}
	}
	fi.Metadata = metadata

	// Update `meta` content on each disks.
	for index := range metaArr {
		if metaArr[index].IsValid() {
			metaArr[index].ModTime = modTime
			metaArr[index].VersionID = versionID
			metaArr[index].Metadata = metadata
		}
	}

	// Write unique `meta` for each disk.
	if _, err = WriteUniqueFileInfo(ctx, onlineDisks, srcBucket, srcObject, metaArr, writeQuorum); err != nil {
		return oi, types.ToObjectErr(err, srcBucket, srcObject)
	}

	return er.rt.objectInfo(fi, srcBucket, srcObject), nil
}

// GetObjectNInfo - returns object info and an object
// Read(Closer). When err != nil, the returned reader is always nil.
func (er ErasureObjects) GetObjectNInfo(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, lockType types.LockType, opts types.ObjectOptions) (gr *types.GetObjectReader, err error) {
	var unlockOnDefer bool
	var nsUnlocker = func() {}
	defer func() {
		if unlockOnDefer {
			nsUnlocker()
		}
	}()

	// Acquire lock
	if lockType != types.NoLock {
		lock := er.NewNSLock(bucket, object)
		switch lockType {
		case types.WriteLock:
			ctx, err = lock.GetLock(ctx, er.rt.operationTimeout())
			if err != nil {
				return nil, err
			}
			nsUnlocker = lock.Unlock
		case types.ReadLock:
			ctx, err = lock.GetRLock(ctx, er.rt.operationTimeout())
			if err != nil {
				return nil, err
			}
			nsUnlocker = lock.RUnlock
		}
		unlockOnDefer = true
	}

	fi, metaArr, onlineDisks, err := er.getObjectFileInfo(ctx, bucket, object, opts, true)
	if err != nil {
		return nil, types.ToObjectErr(err, bucket, object)
	}

	objInfo := er.rt.objectInfo(fi, bucket, object)
	// Tier references and delete-marker errors can precede reader creation.
	// Authorize the selected metadata before either path returns information.
	if opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(objInfo) {
		return nil, types.PreConditionFailed{}
	}
	if objInfo.DeleteMarker {
		if opts.VersionID == "" {
			return &types.GetObjectReader{
				ObjInfo: objInfo,
			}, types.ToObjectErr(types.ErrFileNotFound, bucket, object)
		}
		// Make sure to return object info to provide extra information.
		return &types.GetObjectReader{
			ObjInfo: objInfo,
		}, types.ToObjectErr(types.ErrMethodNotAllowed, bucket, object)
	}
	if objInfo.TransitionStatus == lifecycle.TransitionComplete {
		// Use the same validated local-copy state as metadata quorum selection.
		if !xlmeta.TransitionHasLocalData(fi) {
			return er.rt.TransitionedObjectReader(ctx, bucket, object, rs, h, objInfo, opts)
		}
	}
	unlockOnDefer = false
	fn, off, length, nErr := er.rt.NewGetObjectReader(rs, objInfo, opts, nsUnlocker)
	if nErr != nil {
		return nil, nErr
	}
	pr, pw := io.Pipe()
	go func() {
		err := er.getObjectWithFileInfo(ctx, bucket, object, off, length, pw, fi, metaArr, onlineDisks)
		pw.CloseWithError(err)
	}()

	// Cleanup function to cause the go routine above to exit, in
	// case of incomplete read.
	pipeCloser := func() { pr.Close() }

	return fn(pr, h, opts.CheckPrecondFn, pipeCloser)
}

// GetObject - reads an object erasured coded across multiple
// disks. Supports additional parameters like offset and length
// which are synonymous with HTTP Range requests.
//
// startOffset indicates the starting read location of the object.
// length indicates the total length of the object.
func (er ErasureObjects) GetObject(ctx context.Context, bucket, object string, startOffset int64, length int64, writer io.Writer, _ string, opts types.ObjectOptions) (err error) {
	// Lock the object before reading.
	lk := er.NewNSLock(bucket, object)
	ctx, err = lk.GetRLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return err
	}
	defer lk.RUnlock()

	// Start offset cannot be negative.
	if startOffset < 0 {
		return types.ErrUnexpected
	}

	// Writer cannot be nil.
	if writer == nil {
		return types.ErrUnexpected
	}

	return er.getObject(ctx, bucket, object, startOffset, length, writer, opts)
}

func (er ErasureObjects) getObjectWithFileInfo(ctx context.Context, bucket, object string, startOffset int64, length int64, writer io.Writer, fi types.FileInfo, metaArr []types.FileInfo, onlineDisks []types.StorageAPI) error {
	// Reorder online disks based on erasure distribution order.
	// Reorder parts metadata based on erasure distribution order.
	onlineDisks, metaArr = shuffleDisksAndPartsMetadataByIndex(onlineDisks, metaArr, fi)

	// For negative length read everything.
	if length < 0 {
		length = fi.Size - startOffset
	}

	// Reply back invalid range if the input offset and length fall out of range.
	if startOffset > fi.Size || startOffset+length > fi.Size {
		return types.InvalidRange{OffsetBegin: startOffset, OffsetEnd: length, ResourceSize: fi.Size}
	}

	// Get start part index and offset.
	partIndex, partOffset, err := fi.ObjectToPartOffset(ctx, startOffset)
	if err != nil {
		return types.InvalidRange{OffsetBegin: startOffset, OffsetEnd: length, ResourceSize: fi.Size}
	}

	// Calculate endOffset according to length
	endOffset := startOffset
	if length > 0 {
		endOffset += length - 1
	}

	// Get last part index to read given length.
	lastPartIndex, _, err := fi.ObjectToPartOffset(ctx, endOffset)
	if err != nil {
		return types.InvalidRange{OffsetBegin: startOffset, OffsetEnd: length, ResourceSize: fi.Size}
	}

	var totalBytesRead int64
	erasure, err := NewErasure(ctx, fi.Erasure.DataBlocks, fi.Erasure.ParityBlocks, fi.Erasure.BlockSize)
	if err != nil {
		return types.ToObjectErr(err, bucket, object)
	}
	var healOnce sync.Once

	for ; partIndex <= lastPartIndex; partIndex++ {
		if length == totalBytesRead {
			break
		}

		partNumber := fi.Parts[partIndex].Number

		// Save the current part name and size.
		partSize := fi.Parts[partIndex].Size

		partLength := partSize - partOffset
		// partLength should be adjusted so that we don't write more data than what was requested.
		if partLength > (length - totalBytesRead) {
			partLength = length - totalBytesRead
		}

		tillOffset := erasure.ShardFileOffset(partOffset, partLength, partSize)
		// Get the checksums of the current part.
		readers := make([]io.ReaderAt, len(onlineDisks))
		prefer := make([]bool, len(onlineDisks))
		for index, disk := range onlineDisks {
			if disk == OfflineDisk {
				continue
			}
			if !metaArr[index].IsValid() {
				continue
			}
			checksumInfo := metaArr[index].Erasure.GetChecksumInfo(partNumber)
			partPath := types.PathJoin(object, metaArr[index].DataDir, fmt.Sprintf("part.%d", partNumber))
			data := metaArr[index].Data
			readers[index] = NewBitrotReader(disk, data, bucket, partPath, tillOffset,
				checksumInfo.Algorithm, checksumInfo.Hash, erasure.ShardSize(), er.rt.logger())

			// Prefer local disks
			prefer[index] = disk.Hostname() == ""
		}

		written, err := erasure.Decode(ctx, writer, readers, partOffset, partLength, partSize, prefer)
		// Note: we should not be defer'ing the following CloseBitrotReaders() call as
		// we are inside a for loop i.e if we use defer, we would accumulate a lot of open files by the time
		// we return from this function.
		CloseBitrotReaders(readers)
		if err != nil {
			// If we have successfully written all the content that was asked
			// by the client, but we still see an error - this would mean
			// that we have some parts or data blocks missing or corrupted
			// - attempt a heal to successfully heal them for future calls.
			if written == partLength {
				var scan admin.HealScanMode
				if errors.Is(err, types.ErrFileNotFound) {
					scan = admin.HealNormalScan
				} else if errors.Is(err, types.ErrFileCorrupt) {
					scan = admin.HealDeepScan
				}
				if scan != admin.HealUnknownScan {
					healOnce.Do(func() {
						if _, healing := er.getOnlineDisksWithHealing(); !healing {
							go er.rt.QueueObjectHeal(bucket, object, fi.VersionID, scan)
						}
					})
				}
			}
			if err != nil {
				return types.ToObjectErr(err, bucket, object)
			}
		}
		for i, r := range readers {
			if r == nil {
				onlineDisks[i] = OfflineDisk
			}
		}
		// Track total bytes read from disk and written to the client.
		totalBytesRead += partLength
		// partOffset will be valid only for the first part, hence reset it to 0 for
		// the remaining parts.
		partOffset = 0
	} // End of read all parts loop.
	// Return success.
	return nil
}

// getObject wrapper for erasure GetObject
func (er ErasureObjects) getObject(ctx context.Context, bucket, object string, startOffset, length int64, writer io.Writer, opts types.ObjectOptions) error {
	fi, metaArr, onlineDisks, err := er.getObjectFileInfo(ctx, bucket, object, opts, true)
	if err != nil {
		return types.ToObjectErr(err, bucket, object)
	}
	if fi.Deleted {
		if opts.VersionID == "" {
			return types.ToObjectErr(types.ErrFileNotFound, bucket, object)
		}
		// Make sure to return object info to provide extra information.
		return types.ToObjectErr(types.ErrMethodNotAllowed, bucket, object)
	}

	return er.getObjectWithFileInfo(ctx, bucket, object, startOffset, length, writer, fi, metaArr, onlineDisks)
}

// GetObjectInfo - reads object metadata and replies back ObjectInfo.
func (er ErasureObjects) GetObjectInfo(ctx context.Context, bucket, object string, opts types.ObjectOptions) (info types.ObjectInfo, err error) {
	if !opts.NoLock {
		// Lock the object before reading.
		lk := er.NewNSLock(bucket, object)
		ctx, err = lk.GetRLock(ctx, er.rt.operationTimeout())
		if err != nil {
			return types.ObjectInfo{}, err
		}
		defer lk.RUnlock()
	}

	return er.getObjectInfo(ctx, bucket, object, opts)
}

func (er ErasureObjects) getObjectFileInfo(ctx context.Context, bucket, object string, opts types.ObjectOptions, readData bool) (fi types.FileInfo, metaArr []types.FileInfo, onlineDisks []types.StorageAPI, err error) {
	disks := er.getDisks()

	// Read metadata associated with the object from all disks.
	metaArr, errs := ReadAllFileInfo(ctx, disks, bucket, object, opts.VersionID, readData)

	readQuorum, _, err := er.rt.ObjectQuorumFromMeta(ctx, metaArr, errs, er.defaultParityCount)
	if err != nil {
		return fi, nil, nil, err
	}

	if reducedErr := types.ReduceReadQuorumErrs(ctx, errs, objectOpIgnoredErrs(), readQuorum); reducedErr != nil {
		if reducedErr == types.ErrErasureReadQuorum && bucket != types.OpenStorMetaBucket {
			if _, ok := IsObjectDangling(metaArr, errs, nil); ok {
				reducedErr = types.ErrFileNotFound
				if opts.VersionID != "" {
					reducedErr = types.ErrFileVersionNotFound
				}
				// Remove the dangling object only when:
				//  - This is a non versioned bucket
				//  - This is a versioned bucket and the version ID is passed, the reason
				//    is that we cannot fetch the ID of the latest version when we don't trust meta
				if !opts.Versioned || opts.VersionID != "" {
					er.deleteObjectVersion(ctx, bucket, object, 1, types.FileInfo{
						Name:      object,
						VersionID: opts.VersionID,
					}, false)
				}
			}
		}
		return fi, nil, nil, types.ToObjectErr(reducedErr, bucket, object)
	}

	// List all online disks.
	onlineDisks, modTime, dataDir := ListOnlineDisks(disks, metaArr, errs)

	// Pick latest valid metadata.
	fi, err = PickValidFileInfo(ctx, metaArr, modTime, dataDir, readQuorum)
	if err != nil {
		return fi, nil, nil, err
	}

	var missingBlocks int
	for i, err := range errs {
		if err != nil && errors.Is(err, types.ErrFileNotFound) {
			missingBlocks++
			continue
		}
		if metaArr[i].IsValid() && metaArr[i].ModTime.Equal(fi.ModTime) && metaArr[i].DataDir == fi.DataDir {
			continue
		}
		missingBlocks++
	}

	// if missing metadata can be reconstructed, attempt to reconstruct.
	if missingBlocks > 0 && missingBlocks < readQuorum {
		if _, healing := er.getOnlineDisksWithHealing(); !healing {
			go er.rt.QueueObjectHeal(bucket, object, fi.VersionID, admin.HealNormalScan)
		}
	}

	return fi, metaArr, onlineDisks, nil
}

// getObjectInfo - wrapper for reading object metadata and constructs ObjectInfo.
func (er ErasureObjects) getObjectInfo(ctx context.Context, bucket, object string, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	fi, _, _, err := er.getObjectFileInfo(ctx, bucket, object, opts, false)
	if err != nil {
		return objInfo, types.ToObjectErr(err, bucket, object)

	}
	objInfo = er.rt.objectInfo(fi, bucket, object)
	if objInfo.TransitionStatus == lifecycle.TransitionComplete && (objInfo.TransitionedObject == nil || objInfo.TransitionedObject.StorageClass == "") {
		// Legacy metadata has no durable storage class; use its existing rule.
		if sc := er.rt.TransitionStorageClass(ctx, bucket); sc != "" {
			objInfo.StorageClass = sc
		}
	}
	if !fi.VersionPurgeStatus.Empty() && opts.VersionID != "" {
		// Make sure to return object info to provide extra information.
		return objInfo, types.ToObjectErr(types.ErrMethodNotAllowed, bucket, object)
	}

	if fi.Deleted {
		if opts.VersionID == "" || opts.DeleteMarker {
			return objInfo, types.ToObjectErr(types.ErrFileNotFound, bucket, object)
		}
		// Make sure to return object info to provide extra information.
		return objInfo, types.ToObjectErr(types.ErrMethodNotAllowed, bucket, object)
	}

	return objInfo, nil
}

func undoRename(disks []types.StorageAPI, srcBucket, srcEntry, dstBucket, dstEntry string, isDir bool, errs []error) {
	// Undo rename object on disks where RenameFile succeeded.

	// If srcEntry/dstEntry are objects then add a trailing slash to copy
	// over all the parts inside the object directory
	if isDir {
		srcEntry = types.RetainSlash(srcEntry)
		dstEntry = types.RetainSlash(dstEntry)
	}
	g := errgroup.WithNErrs(len(disks))
	for index, disk := range disks {
		if disk == nil {
			continue
		}
		index := index
		g.Go(func() error {
			if errs[index] == nil {
				_ = disks[index].RenameFile(context.TODO(), dstBucket, dstEntry, srcBucket, srcEntry)
			}
			return nil
		}, index)
	}
	g.Wait()
}

// Similar to rename but renames data from srcEntry to dstEntry at dataDir
func renameData(ctx context.Context, rt *Runtime, disks []types.StorageAPI, srcBucket, srcEntry string, metadata []types.FileInfo, dstBucket, dstEntry string, writeQuorum int) ([]types.StorageAPI, error) {
	defer rt.depsObjectPathUpdated(types.PathJoin(srcBucket, srcEntry))
	defer rt.depsObjectPathUpdated(types.PathJoin(dstBucket, dstEntry))

	g := errgroup.WithNErrs(len(disks))

	// Rename file on all underlying storage disks.
	for index := range disks {
		index := index
		g.Go(func() error {
			if disks[index] == nil {
				return types.ErrDiskNotFound
			}
			// Pick one FileInfo for a disk at index.
			fi := metadata[index]
			// Assign index when index is initialized
			if fi.Erasure.Index == 0 {
				fi.Erasure.Index = index + 1
			}
			if fi.IsValid() {
				return disks[index].RenameData(ctx, srcBucket, srcEntry, fi, dstBucket, dstEntry)
			}
			return types.ErrFileCorrupt
		}, index)
	}

	// Wait for all renames to finish.
	errs := g.Wait()

	// We can safely allow RenameFile errors up to len(er.getDisks()) - writeQuorum
	// otherwise return failure. Cleanup successful renames.
	err := types.ReduceWriteQuorumErrs(ctx, errs, objectOpIgnoredErrs(), writeQuorum)
	return evalDisks(disks, errs), err
}

// rename - common function that renamePart and renameObject use to rename
// the respective underlying storage layer representations.
func rename(ctx context.Context, rt *Runtime, disks []types.StorageAPI, srcBucket, srcEntry, dstBucket, dstEntry string, isDir bool, writeQuorum int, ignoredErr []error) ([]types.StorageAPI, error) {
	if isDir {
		dstEntry = types.RetainSlash(dstEntry)
		srcEntry = types.RetainSlash(srcEntry)
	}
	defer rt.depsObjectPathUpdated(types.PathJoin(srcBucket, srcEntry))
	defer rt.depsObjectPathUpdated(types.PathJoin(dstBucket, dstEntry))

	g := errgroup.WithNErrs(len(disks))

	// Rename file on all underlying storage disks.
	for index := range disks {
		index := index
		g.Go(func() error {
			if disks[index] == nil {
				return types.ErrDiskNotFound
			}
			if err := disks[index].RenameFile(ctx, srcBucket, srcEntry, dstBucket, dstEntry); err != nil {
				if !types.IsErrIgnored(err, ignoredErr...) {
					return err
				}
			}
			return nil
		}, index)
	}

	// Wait for all renames to finish.
	errs := g.Wait()

	// We can safely allow RenameFile errors up to len(er.getDisks()) - writeQuorum
	// otherwise return failure. Cleanup successful renames.
	err := types.ReduceWriteQuorumErrs(ctx, errs, objectOpIgnoredErrs(), writeQuorum)
	if err == types.ErrErasureWriteQuorum {
		// Undo all the partial rename operations.
		undoRename(disks, srcBucket, srcEntry, dstBucket, dstEntry, isDir, errs)
	}
	return evalDisks(disks, errs), err
}

// PutObject - creates an object upon reading from the input stream
// until EOF, erasure codes the data across all disk and additionally
// writes `meta` which carries the necessary metadata for future
// object operations.
func (er ErasureObjects) PutObject(ctx context.Context, bucket string, object string, data *types.PutObjReader, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	return er.putObject(ctx, bucket, object, data, opts)
}

// putObject wrapper for ErasureObjects PutObject
func (er ErasureObjects) putObject(ctx context.Context, bucket string, object string, r *types.PutObjReader, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	defer func() {
		er.rt.depsObjectPathUpdated(types.PathJoin(bucket, object))
	}()

	data := r.Reader

	uniqueID := types.MustGetUUID()
	tempObj := uniqueID
	// No metadata is set, allocate a new one.
	if opts.UserDefined == nil {
		opts.UserDefined = make(map[string]string)
	}
	if opts.TransitionRestore == nil {
		// A full copy/new upload owns its own local bytes. It cannot inherit
		// another version's remote destination or temporary restore state.
		opts.UserDefined = types.CloneMSS(opts.UserDefined)
		xlmeta.ClearTransitionMetadata(opts.UserDefined)
	}

	storageDisks := er.getDisks()

	parityDrives := len(storageDisks) / 2
	if !opts.MaxParity {
		// Get parity and data drive count based on storage class metadata
		parityDrives = er.rt.storageClass().GetParityForSC(opts.UserDefined[xhttp.AmzStorageClass])
		if parityDrives <= 0 {
			parityDrives = er.defaultParityCount
		}
	}
	dataDrives := len(storageDisks) - parityDrives

	// we now know the number of blocks this object needs for data and parity.
	// writeQuorum is DataBlocks + 1
	writeQuorum := dataDrives
	if dataDrives == parityDrives {
		writeQuorum++
	}

	// Validate input data size and it can never be less than zero.
	if data.Size() < -1 {
		return types.ObjectInfo{}, types.ToObjectErr(types.ErrInvalidArgument)
	}

	// Check if an object is present as one of the parent dir.
	// -- FIXME. (needs a new kind of lock).
	// -- FIXME (this also causes performance issue when disks are down).
	if opts.ParentIsObject != nil && opts.ParentIsObject(ctx, bucket, path.Dir(object)) {
		return types.ObjectInfo{}, types.ToObjectErr(types.ErrFileParentIsFile, bucket, object)
	}

	// Initialize parts metadata
	partsMetadata := make([]types.FileInfo, len(storageDisks))

	fi := types.NewFileInfo(types.PathJoin(bucket, object), dataDrives, parityDrives)

	if opts.Versioned {
		fi.VersionID = opts.VersionID
		if fi.VersionID == "" {
			fi.VersionID = types.MustGetUUID()
		}
	}
	fi.DataDir = types.MustGetUUID()

	// Initialize erasure metadata.
	for index := range partsMetadata {
		partsMetadata[index] = fi
	}

	// Order disks according to erasure distribution
	var onlineDisks []types.StorageAPI
	onlineDisks, partsMetadata = shuffleDisksAndPartsMetadata(storageDisks, partsMetadata, fi)

	erasure, err := NewErasure(ctx, fi.Erasure.DataBlocks, fi.Erasure.ParityBlocks, fi.Erasure.BlockSize)
	if err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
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
		// No need to allocate fully blockSizeV1 buffer if the incoming data is smaller.
		buffer = make([]byte, size, 2*size+int64(fi.Erasure.ParityBlocks+fi.Erasure.DataBlocks-1))
	}

	if len(buffer) > int(fi.Erasure.BlockSize) {
		buffer = buffer[:fi.Erasure.BlockSize]
	}

	partName := "part.1"
	tempErasureObj := types.PathJoin(uniqueID, fi.DataDir, partName)

	// Delete temporary object in the event of failure.
	// If PutObject succeeded there would be no temporary
	// object to delete.
	var online int
	defer func() {
		if online != len(onlineDisks) {
			er.deleteObject(context.Background(), types.OpenStorMetaTmpBucket, tempObj, writeQuorum)
		}
	}()

	shardFileSize := erasure.ShardFileSize(data.Size())
	writers := make([]io.Writer, len(onlineDisks))
	var inlineBuffers []*bytes.Buffer
	if shardFileSize >= 0 {
		if !opts.Versioned && shardFileSize < types.SmallFileThreshold {
			inlineBuffers = make([]*bytes.Buffer, len(onlineDisks))
		} else if shardFileSize < types.SmallFileThreshold/8 {
			inlineBuffers = make([]*bytes.Buffer, len(onlineDisks))
		}
	}
	for i, disk := range onlineDisks {
		if disk == nil {
			continue
		}

		if len(inlineBuffers) > 0 {
			inlineBuffers[i] = bytes.NewBuffer(make([]byte, 0, shardFileSize))
			writers[i] = NewStreamingBitrotWriterBuffer(inlineBuffers[i], types.DefaultBitrotAlgorithm, erasure.ShardSize())
			continue
		}
		writers[i] = NewBitrotWriter(disk, types.OpenStorMetaTmpBucket, tempErasureObj,
			shardFileSize, types.DefaultBitrotAlgorithm, erasure.ShardSize(), false, er.rt.logger())
	}

	n, erasureErr := erasure.Encode(ctx, data, writers, buffer, writeQuorum)
	CloseBitrotWriters(writers)
	if erasureErr != nil {
		return types.ObjectInfo{}, types.ToObjectErr(erasureErr, types.OpenStorMetaTmpBucket, tempErasureObj)
	}

	// Should return IncompleteBody{} error when reader has fewer bytes
	// than specified in request header.
	if n < data.Size() {
		return types.ObjectInfo{}, types.IncompleteBody{Bucket: bucket, Object: object}
	}
	if err = r.Finalize(opts.UserDefined); err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}

	if !opts.NoLock {
		var err error
		lk := er.NewNSLock(bucket, object)
		ctx, err = lk.GetLock(ctx, er.rt.operationTimeout())
		if err != nil {
			return types.ObjectInfo{}, err
		}
		defer lk.Unlock()
	}
	if opts.RequireNewObject || opts.IfMatch != nil || opts.MutationPrecondition != nil {
		if err := er.rt.CheckWritePreconditions(ctx, bucket, object, opts, er.getObjectInfo); err != nil {
			return types.ObjectInfo{}, err
		}
	}
	if opts.CopySourceExpected != nil {
		current, readErr := er.getObjectInfo(ctx, bucket, object, types.ObjectOptions{VersionID: opts.CopySourceVersionID, NoLock: true})
		if types.IsErrObjectNotFound(readErr) || types.IsErrVersionNotFound(readErr) {
			return types.ObjectInfo{}, types.PreConditionFailed{}
		}
		if readErr != nil {
			return types.ObjectInfo{}, readErr
		}
		if !types.SameCopySource(current, opts.CopySourceExpected, opts.CopySourceIdentityOnly) {
			return types.ObjectInfo{}, types.PreConditionFailed{}
		}
	}
	if opts.TransitionExpected != nil {
		current, readErr := er.getObjectInfo(ctx, bucket, object, types.ObjectOptions{VersionID: opts.VersionID, NoLock: true})
		if readErr != nil || !types.SameTransitionSource(current, opts.TransitionExpected) {
			return types.ObjectInfo{}, types.PreConditionFailed{}
		}
	}
	if opts.TransitionRestore != nil {
		if opts.TransitionExpected == nil || opts.TransitionRestore.TransitionStatus != lifecycle.TransitionComplete {
			return types.ObjectInfo{}, types.PreConditionFailed{}
		}
		if n != opts.TransitionRestore.Size || !types.SameTransitionSource(*opts.TransitionRestore, opts.TransitionExpected) {
			return types.ObjectInfo{}, types.PreConditionFailed{}
		}
		opts.MTime = opts.TransitionRestore.ModTime
		fi.VersionID = opts.TransitionRestore.VersionID
		if fi.VersionID == types.NullVersionID {
			fi.VersionID = ""
		}
		if err := xlmeta.SetTransitionedObject(opts.UserDefined, opts.TransitionedObject); err != nil {
			return types.ObjectInfo{}, err
		}
		if err := xlmeta.SetTransitionRestoreParts(opts.UserDefined, opts.TransitionRestore); err != nil {
			return types.ObjectInfo{}, err
		}
		opts.UserDefined[types.ReservedMetadataPrefixLower+"transition-status"] = lifecycle.TransitionComplete
		for i := range partsMetadata {
			partsMetadata[i].VersionID = fi.VersionID
			partsMetadata[i].TransitionStatus = lifecycle.TransitionComplete
		}
	} else if !opts.Versioned || opts.VersionID != "" {
		// Never overwrite the only durable reference to a tiered object. An
		// explicit deletion cleans its remote object before removing metadata.
		// Inspect every readable copy without requiring read quorum: ordinary
		// uploads may replace inconsistent local metadata, while even a partial
		// transition commit must keep its recovery reference. renameData below
		// remains responsible for enforcing write quorum.
		versionID := opts.VersionID
		if opts.VersionSuspended && versionID == "" {
			versionID = types.NullVersionID
		}
		current, readErrs := ReadAllFileInfo(ctx, storageDisks, bucket, object, versionID, false)
		for i, fi := range current {
			if readErrs[i] == nil && !fi.Deleted && fi.TransitionStatus != "" {
				return types.ObjectInfo{}, types.NotImplemented{}
			}
		}
	}

	if err = multipart.BindUploadIdentityVersion(opts.UserDefined, bucket, object, fi.VersionID, opts.VersionSuspended && !opts.Versioned); err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}
	for i, w := range writers {
		if w == nil {
			onlineDisks[i] = nil
			continue
		}
		if len(inlineBuffers) > 0 && inlineBuffers[i] != nil {
			partsMetadata[i].Data = inlineBuffers[i].Bytes()
		} else {
			partsMetadata[i].Data = nil
		}
		partsMetadata[i].AddObjectPart(1, "", n, data.ActualSize())
		partsMetadata[i].Erasure.AddChecksumInfo(types.ChecksumInfo{
			PartNumber: 1,
			Algorithm:  types.DefaultBitrotAlgorithm,
			Hash:       BitrotWriterSum(w),
		})
	}
	if opts.UserDefined["etag"] == "" {
		opts.UserDefined["etag"] = r.MD5CurrentHexString()
	}

	// Guess content-type from the extension if possible.
	if opts.UserDefined["content-type"] == "" {
		opts.UserDefined["content-type"] = mimedb.TypeByExtension(path.Ext(object))
	}

	modTime := opts.MTime
	if opts.MTime.IsZero() {
		modTime = types.UTCNow()
	}

	// Fill all the necessary metadata.
	// Update `meta` content on each disks.
	for index := range partsMetadata {
		partsMetadata[index].Metadata = opts.UserDefined
		partsMetadata[index].Size = n
		partsMetadata[index].ModTime = modTime
	}

	// Rename the successfully written temporary object to final location.
	if onlineDisks, err = renameData(ctx, er.rt, onlineDisks, types.OpenStorMetaTmpBucket, tempObj, partsMetadata, bucket, object, writeQuorum); err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}

	// Whether a disk was initially or becomes offline
	// during this upload, send it to the MRF list.
	for i := 0; i < len(onlineDisks); i++ {
		if onlineDisks[i] != nil && onlineDisks[i].IsOnline() {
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
	online = countOnlineDisks(onlineDisks)

	return er.rt.objectInfo(fi, bucket, object), nil
}

func (er ErasureObjects) deleteObjectVersion(ctx context.Context, bucket, object string, writeQuorum int, fi types.FileInfo, forceDelMarker bool) error {
	defer er.rt.depsObjectPathUpdated(types.PathJoin(bucket, object))
	disks := er.getDisks()
	g := errgroup.WithNErrs(len(disks))
	for index := range disks {
		index := index
		g.Go(func() error {
			if disks[index] == nil {
				return types.ErrDiskNotFound
			}
			return disks[index].DeleteVersion(ctx, bucket, object, fi, forceDelMarker)
		}, index)
	}
	// return errors if any during deletion
	return types.ReduceWriteQuorumErrs(ctx, g.Wait(), objectOpIgnoredErrs(), writeQuorum)
}

// deleteEmptyDir knows only how to remove an empty directory (not the empty object with a
// trailing slash), this is called for the healing code to remove such directories.
//
//nolint:unused
func (er ErasureObjects) deleteEmptyDir(ctx context.Context, bucket, object string) error {
	defer er.rt.depsObjectPathUpdated(types.PathJoin(bucket, object))

	if bucket == types.OpenStorMetaTmpBucket {
		return nil
	}

	disks := er.getDisks()
	g := errgroup.WithNErrs(len(disks))
	for index := range disks {
		index := index
		g.Go(func() error {
			if disks[index] == nil {
				return types.ErrDiskNotFound
			}
			return disks[index].Delete(ctx, bucket, object, false)
		}, index)
	}

	// return errors if any during deletion
	return types.ReduceWriteQuorumErrs(ctx, g.Wait(), objectOpIgnoredErrs(), len(disks)/2+1)
}

// deleteObject - wrapper for delete object, deletes an object from
// all the disks in parallel, including `meta` associated with the
// object.
func (er ErasureObjects) deleteObject(ctx context.Context, bucket, object string, writeQuorum int) error {
	var err error
	defer er.rt.depsObjectPathUpdated(types.PathJoin(bucket, object))

	disks := er.getDisks()
	tmpObj := types.MustGetUUID()
	if bucket == types.OpenStorMetaTmpBucket {
		tmpObj = object
	} else {
		// Rename the current object while requiring write quorum, but also consider
		// that a non found object in a given disk as a success since it already
		// confirms that the object doesn't have a part in that disk (already removed)
		disks, err = rename(ctx, er.rt, disks, bucket, object, types.OpenStorMetaTmpBucket, tmpObj, true, writeQuorum,
			[]error{types.ErrFileNotFound})
		if err != nil {
			return types.ToObjectErr(err, bucket, object)
		}
	}

	g := errgroup.WithNErrs(len(disks))
	for index := range disks {
		index := index
		g.Go(func() error {
			if disks[index] == nil {
				return types.ErrDiskNotFound
			}
			return disks[index].Delete(ctx, types.OpenStorMetaTmpBucket, tmpObj, true)
		}, index)
	}

	// return errors if any during deletion
	return types.ReduceWriteQuorumErrs(ctx, g.Wait(), objectOpIgnoredErrs(), writeQuorum)
}

type preparedErasureDelete struct {
	version  types.FileInfo
	itemOpts types.ObjectOptions
	current  types.ObjectInfo
	cleanup  bool
	err      error
}

// prepareDeleteObjects evaluates every locked condition and lookup before any
// transition cleanup or disk mutation. Authentication denial from one callback
// is reported separately so the caller can suppress the entire batch.
func (er ErasureObjects) prepareDeleteObjects(ctx context.Context, bucket string, objects []types.ObjectToDelete, opts types.ObjectOptions) ([]preparedErasureDelete, bool) {
	prepared := make([]preparedErasureDelete, len(objects))
	authorizationFailed := false
	for i := range objects {
		var version types.FileInfo
		if objects[i].VersionID == "" {
			modTime := opts.MTime
			if opts.MTime.IsZero() {
				modTime = types.UTCNow()
			}
			uuid := opts.VersionID
			if uuid == "" {
				uuid = types.MustGetUUID()
			}
			if opts.Versioned || opts.VersionSuspended {
				version = types.FileInfo{
					Name:                          objects[i].ObjectName,
					ModTime:                       modTime,
					Deleted:                       true, // delete marker
					DeleteMarkerReplicationStatus: objects[i].DeleteMarkerReplicationStatus,
					VersionPurgeStatus:            objects[i].VersionPurgeStatus,
				}
				if opts.Versioned {
					version.VersionID = uuid
				}
			}
		}
		if version.Name == "" {
			version = types.FileInfo{
				Name:                          objects[i].ObjectName,
				VersionID:                     objects[i].VersionID,
				DeleteMarkerReplicationStatus: objects[i].DeleteMarkerReplicationStatus,
				VersionPurgeStatus:            objects[i].VersionPurgeStatus,
			}
		}
		prepared[i].version = version
		itemOpts := opts
		itemOpts.VersionID = objects[i].VersionID
		itemOpts.VersionPurgeStatus = objects[i].VersionPurgeStatus
		itemOpts.DeleteMarkerReplicationStatus = objects[i].DeleteMarkerReplicationStatus
		itemOpts.NoLock = true
		if condition := objects[i].ObjectIfMatchCondition; condition != nil {
			itemOpts.IfMatch = condition
		}
		if itemOpts.IfMatch != nil || itemOpts.MutationPrecondition != nil {
			prepared[i].itemOpts = itemOpts
			get := func(ctx context.Context, bucket, object string, lookupOpts types.ObjectOptions) (types.ObjectInfo, error) {
				lookupOpts.NoLock = true
				lookupOpts.Versioned = opts.Versioned
				lookupOpts.VersionSuspended = opts.VersionSuspended
				if lookupOpts.VersionID == "" {
					lookupOpts.VersionID = itemOpts.VersionID
				}
				return er.getObjectInfo(ctx, bucket, object, lookupOpts)
			}
			if err := er.rt.CheckDeletePreconditions(ctx, bucket, objects[i].ObjectName, itemOpts, get); err != nil {
				prepared[i].err = err
				if types.IsConditionalAuthorizationError(err) && !errors.Is(err, types.ErrConditionalAuthorizationAborted) {
					authorizationFailed = true
				}
				continue
			}
		}
		prepared[i].itemOpts = itemOpts
		if !version.Deleted || opts.VersionSuspended && !opts.Versioned {
			current, readErr := er.getObjectInfo(ctx, bucket, objects[i].ObjectName, itemOpts)
			if readErr != nil && !types.IsErrObjectNotFound(readErr) && !types.IsErrVersionNotFound(readErr) && !current.DeleteMarker {
				prepared[i].err = readErr
				continue
			}
			if readErr == nil {
				prepared[i].current = current
				prepared[i].cleanup = true
			}
		}
	}
	return prepared, authorizationFailed
}

func (er ErasureObjects) deletePreparedObjects(ctx context.Context, bucket string, objects []types.ObjectToDelete, opts types.ObjectOptions, prepared []preparedErasureDelete, authorizationFailed bool) ([]types.DeletedObject, []error) {
	errs := make([]error, len(objects))
	dobjects := make([]types.DeletedObject, len(objects))
	if authorizationFailed {
		for i := range objects {
			if prepared[i].err != nil {
				errs[i] = prepared[i].err
			} else {
				errs[i] = types.ErrConditionalAuthorizationAborted
			}
		}
		return dobjects, errs
	}
	for i := range objects {
		errs[i] = prepared[i].err
	}
	storageDisks := er.getDisks()
	writeQuorums := make([]int, len(objects))
	for i := range objects {
		writeQuorums[i] = types.GetWriteQuorum(len(storageDisks))
	}

	deletingVersions := make([]types.FileInfo, 0, len(objects))
	versionIndexes := make([]int, len(objects))
	for i := range objects {
		if errs[i] != nil {
			continue
		}
		if prepared[i].cleanup {
			if err := er.rt.CleanupTransitionBeforeDelete(ctx, prepared[i].current, prepared[i].itemOpts); err != nil {
				errs[i] = err
				continue
			}
		}
		versionIndexes[i] = len(deletingVersions)
		deletingVersions = append(deletingVersions, prepared[i].version)
	}

	// Initialize list of errors.
	var delObjErrs = make([][]error, len(storageDisks))

	var wg sync.WaitGroup
	// Remove versions in bulk for each disk
	for index, disk := range storageDisks {
		wg.Add(1)
		go func(index int, disk types.StorageAPI) {
			defer wg.Done()
			if disk == nil {
				delObjErrs[index] = make([]error, len(deletingVersions))
				for i := range deletingVersions {
					delObjErrs[index][i] = types.ErrDiskNotFound
				}
				return
			}
			delObjErrs[index] = disk.DeleteVersions(ctx, bucket, deletingVersions)
		}(index, disk)
	}

	wg.Wait()

	// Reduce errors for each object
	for objIndex := range objects {
		if errs[objIndex] != nil {
			continue
		}
		diskErrs := make([]error, len(storageDisks))
		// Iterate over disks to fetch the error
		// of deleting of the current object
		for i := range delObjErrs {
			// delObjErrs[i] is not nil when disks[i] is also not nil
			if delObjErrs[i] != nil {
				diskErrs[i] = delObjErrs[i][versionIndexes[objIndex]]
			}
		}
		err := types.ReduceWriteQuorumErrs(ctx, diskErrs, objectOpIgnoredErrs(), writeQuorums[objIndex])
		if objects[objIndex].VersionID != "" {
			errs[objIndex] = types.ToObjectErr(err, bucket, objects[objIndex].ObjectName, objects[objIndex].VersionID)
		} else {
			errs[objIndex] = types.ToObjectErr(err, bucket, objects[objIndex].ObjectName)
		}

		if errs[objIndex] == nil {
			er.rt.depsObjectPathUpdated(types.PathJoin(bucket, objects[objIndex].ObjectName))
		}

		version := prepared[objIndex].version
		if version.Deleted {
			dobjects[objIndex] = types.DeletedObject{
				DeleteMarker:                  version.Deleted,
				DeleteMarkerVersionID:         version.VersionID,
				DeleteMarkerMTime:             types.DeleteMarkerMTime{Time: version.ModTime},
				DeleteMarkerReplicationStatus: version.DeleteMarkerReplicationStatus,
				ObjectName:                    version.Name,
				VersionPurgeStatus:            version.VersionPurgeStatus,
				PurgeTransitioned:             objects[objIndex].PurgeTransitioned,
			}
		} else {
			dobjects[objIndex] = types.DeletedObject{
				ObjectName:                    version.Name,
				VersionID:                     version.VersionID,
				VersionPurgeStatus:            version.VersionPurgeStatus,
				DeleteMarkerReplicationStatus: version.DeleteMarkerReplicationStatus,
				PurgeTransitioned:             objects[objIndex].PurgeTransitioned,
			}
		}
	}

	// Check failed deletes across multiple objects
	for _, preparedObj := range prepared {
		version := preparedObj.version
		// Check if there is any offline disk and add it to the MRF list
		for _, disk := range storageDisks {
			if disk != nil && disk.IsOnline() {
				// Skip attempted heal on online disks.
				continue
			}

			// all other direct versionId references we should
			// ensure no dangling file is left over.
			er.addPartial(bucket, version.Name, version.VersionID)
			break
		}
	}

	return dobjects, errs
}

// DeleteObjects deletes objects/versions in bulk, this function will still automatically split objects list
// into smaller bulks if some object names are found to be duplicated in the delete list, splitting
// into smaller bulks will avoid holding twice the write lock of the duplicated object names.
func (er ErasureObjects) DeleteObjects(ctx context.Context, bucket string, objects []types.ObjectToDelete, opts types.ObjectOptions) ([]types.DeletedObject, []error) {
	prepared, authorizationFailed := er.prepareDeleteObjects(ctx, bucket, objects, opts)
	return er.deletePreparedObjects(ctx, bucket, objects, opts, prepared, authorizationFailed)
}

// DeleteObject - deletes an object, this call doesn't necessary reply
// any error as it is not necessary for the handler to reply back a
// response to the client request.
func (er ErasureObjects) DeleteObject(ctx context.Context, bucket, object string, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	if !opts.NoLock {
		lk := er.NewNSLock(bucket, object)
		ctx, err = lk.GetLock(ctx, er.rt.deleteOperationTimeout())
		if err != nil {
			return types.ObjectInfo{}, err
		}
		defer lk.Unlock()
	}
	versionFound := true
	objInfo = types.ObjectInfo{VersionID: opts.VersionID} // version id needed in Delete API response.
	goi, gerr := er.getObjectInfo(ctx, bucket, object, opts)
	if err = er.rt.CheckDeletePreconditions(ctx, bucket, object, opts, func(context.Context, string, string, types.ObjectOptions) (types.ObjectInfo, error) {
		return goi, gerr
	}); err != nil {
		return objInfo, types.ToObjectErr(err, bucket, object)
	}
	if opts.TransitionExpected != nil && (types.IsErrObjectNotFound(gerr) || types.IsErrVersionNotFound(gerr)) {
		return objInfo, types.PreConditionFailed{}
	}
	if gerr != nil && goi.Name == "" {
		switch gerr.(type) {
		case types.InsufficientReadQuorum:
			return objInfo, types.InsufficientWriteQuorum{}
		}
		// For delete marker replication, versionID being replicated will not exist on disk
		if opts.DeleteMarker {
			versionFound = false
		} else {
			return objInfo, gerr
		}
	}
	if !types.SameTransitionSource(goi, opts.TransitionExpected) {
		return objInfo, types.PreConditionFailed{}
	}
	if opts.TransitionStatus == "" && (opts.VersionID != "" || !opts.Versioned && (!opts.VersionSuspended || types.NormalizeTransitionVersion(goi.VersionID) == "")) {
		if err := er.rt.CleanupTransitionBeforeDelete(ctx, goi, opts); err != nil {
			return objInfo, err
		}
	}
	metadata := make(map[string]string)
	if err := xlmeta.SetTransitionedObject(metadata, opts.TransitionedObject); err != nil {
		return objInfo, err
	}

	storageDisks := er.getDisks()
	writeQuorum := len(storageDisks)/2 + 1
	if opts.TransitionStatus != "" {
		// Commit the destination at the source object's real quorum before
		// removing any shard. Per-disk cleanup may fail after this commit;
		// the quorum metadata will still route reads to the remote object.
		metaArr, metaErrs := ReadAllFileInfo(ctx, storageDisks, bucket, object, opts.VersionID, false)
		var readQuorum int
		readQuorum, _, err = er.rt.ObjectQuorumFromMeta(ctx, metaArr, metaErrs, er.defaultParityCount)
		if err != nil {
			return objInfo, types.ToObjectErr(err, bucket, object)
		}
		_, sourceTime, sourceDir := ListOnlineDisks(storageDisks, metaArr, metaErrs)
		source, pickErr := PickValidFileInfo(ctx, metaArr, sourceTime, sourceDir, readQuorum)
		if pickErr != nil {
			return objInfo, types.ToObjectErr(pickErr, bucket, object)
		}
		writeQuorum = objectMetadataWriteQuorum(source, len(storageDisks))
		if opts.TransitionStatus == lifecycle.TransitionComplete {
			_, err = er.PutObjectMetadata(ctx, bucket, object, types.ObjectOptions{
				VersionID: opts.VersionID, NoLock: true, MTime: goi.ModTime,
				TransitionStatus: opts.TransitionStatus, TransitionedObject: opts.TransitionedObject,
				TransitionExpected: opts.TransitionExpected,
			})
			if err != nil {
				return objInfo, err
			}
		}
	}
	var markDelete bool
	// Determine whether to mark object deleted for replication
	if goi.VersionID != "" {
		markDelete = true
	}

	// Default deleteMarker to true if object is under versioning
	deleteMarker := opts.Versioned || opts.VersionSuspended

	if opts.VersionID != "" {
		// case where replica version needs to be deleted on target cluster
		if versionFound && opts.DeleteMarkerReplicationStatus == replication.Replica.String() {
			markDelete = false
		}
		if opts.VersionPurgeStatus.Empty() && opts.DeleteMarkerReplicationStatus == "" {
			markDelete = false
		}
		if opts.VersionPurgeStatus == types.Complete {
			markDelete = false
		}
		// determine if the version represents an object delete
		// deleteMarker = true
		if versionFound && !goi.DeleteMarker { // implies a versioned delete of object
			deleteMarker = false
		}
	}

	modTime := opts.MTime
	if opts.MTime.IsZero() {
		modTime = types.UTCNow()
	}
	if markDelete {
		if opts.Versioned || opts.VersionSuspended {
			fi := types.FileInfo{
				Name:                          object,
				Deleted:                       deleteMarker,
				MarkDeleted:                   markDelete,
				ModTime:                       modTime,
				DeleteMarkerReplicationStatus: opts.DeleteMarkerReplicationStatus,
				VersionPurgeStatus:            opts.VersionPurgeStatus,
			}
			if opts.Versioned {
				fi.VersionID = types.MustGetUUID()
				if opts.VersionID != "" {
					fi.VersionID = opts.VersionID
				}
			}
			fi.TransitionStatus = opts.TransitionStatus
			fi.Metadata = metadata

			// versioning suspended means we add `null`
			// version as delete marker
			// Add delete marker, since we don't have any version specified explicitly.
			// Or if a particular version id needs to be replicated.
			if err = er.deleteObjectVersion(ctx, bucket, object, writeQuorum, fi, opts.DeleteMarker); err != nil {
				return objInfo, types.ToObjectErr(err, bucket, object)
			}
			return er.rt.objectInfo(fi, bucket, object), nil
		}
	}

	// Delete the object version on all disks.
	if err = er.deleteObjectVersion(ctx, bucket, object, writeQuorum, types.FileInfo{
		Name:                          object,
		VersionID:                     opts.VersionID,
		MarkDeleted:                   markDelete,
		Deleted:                       deleteMarker,
		ModTime:                       modTime,
		DeleteMarkerReplicationStatus: opts.DeleteMarkerReplicationStatus,
		VersionPurgeStatus:            opts.VersionPurgeStatus,
		TransitionStatus:              opts.TransitionStatus,
		Metadata:                      metadata,
	}, opts.DeleteMarker); err != nil {
		return objInfo, types.ToObjectErr(err, bucket, object)
	}

	for _, disk := range storageDisks {
		if disk != nil && disk.IsOnline() {
			continue
		}
		er.addPartial(bucket, object, opts.VersionID)
		break
	}

	return types.ObjectInfo{
		Bucket:             bucket,
		Name:               object,
		VersionID:          opts.VersionID,
		VersionPurgeStatus: opts.VersionPurgeStatus,
		ReplicationStatus:  replication.StatusType(opts.DeleteMarkerReplicationStatus),
		TransitionStatus:   opts.TransitionStatus,
		TransitionedObject: opts.TransitionedObject,
	}, nil
}

// Send the successful but partial upload/delete, however ignore
// if the channel is blocked by other items.
func (er ErasureObjects) addPartial(bucket, object, versionID string) {
	select {
	case er.MRFOpCh <- partialOperation{bucket: bucket, object: object, versionID: versionID}:
	default:
	}
}

func (er ErasureObjects) PutObjectMetadata(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	var err error
	// Lock the object before updating tags.
	if !opts.NoLock {
		lk := er.NewNSLock(bucket, object)
		ctx, err = lk.GetLock(ctx, er.rt.operationTimeout())
		if err != nil {
			return types.ObjectInfo{}, err
		}
		defer lk.Unlock()
	}

	disks := er.getDisks()

	// Read metadata associated with the object from all disks.
	metaArr, errs := ReadAllFileInfo(ctx, disks, bucket, object, opts.VersionID, false)
	if opts.TransitionExpected != nil && types.IsAllNotFound(errs) {
		return types.ObjectInfo{}, types.PreConditionFailed{}
	}

	readQuorum, _, err := er.rt.ObjectQuorumFromMeta(ctx, metaArr, errs, er.defaultParityCount)
	if err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}

	// List all online disks.
	_, modTime, dataDir := ListOnlineDisks(disks, metaArr, errs)

	// Pick latest valid metadata.
	fi, err := PickValidFileInfo(ctx, metaArr, modTime, dataDir, readQuorum)
	if err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}
	if fi.Deleted {
		if opts.VersionID == "" {
			return types.ObjectInfo{}, types.ToObjectErr(types.ErrFileNotFound, bucket, object)
		}
		return types.ObjectInfo{}, types.ToObjectErr(types.ErrMethodNotAllowed, bucket, object)
	}
	currentInfo := er.rt.objectInfo(fi, bucket, object)
	if !types.SameTransitionSource(currentInfo, opts.TransitionExpected) {
		return types.ObjectInfo{}, types.PreConditionFailed{}
	}
	if opts.MutationPrecondition != nil {
		if err := opts.MutationPrecondition(ctx, bucket, object,
			types.ObjectOptions{NoLock: true, VersionID: opts.VersionID, Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended},
			func(context.Context, string, string, types.ObjectOptions) (types.ObjectInfo, error) {
				return currentInfo, nil
			}); err != nil {
			return types.ObjectInfo{}, err
		}
	}

	// The adapter consumes a patch, not the merged snapshot returned to the
	// caller. Only explicitly supplied empty user values become tombstones.
	metadataUpdate := types.CloneMSS(opts.UserDefined)
	if err := xlmeta.SetTransitionedObject(metadataUpdate, opts.TransitionedObject); err != nil {
		return types.ObjectInfo{}, err
	}
	for k, v := range metadataUpdate {
		if v == "" && !strings.HasPrefix(strings.ToLower(k), types.ReservedMetadataPrefixLower) {
			delete(fi.Metadata, k)
			continue
		}
		fi.Metadata[k] = v
	}
	for _, key := range opts.DeleteMetadataKeys {
		delete(fi.Metadata, key)
	}
	if opts.TransitionStatus != "" {
		fi.TransitionStatus = opts.TransitionStatus
		fi.Metadata[types.ReservedMetadataPrefixLower+"transition-status"] = opts.TransitionStatus
		metadataUpdate[types.ReservedMetadataPrefixLower+"transition-status"] = opts.TransitionStatus
		if opts.TransitionStatus == lifecycle.TransitionComplete {
			xlmeta.RemoveRestoreHeader(fi.Metadata)
		}
	}
	if !opts.MTime.IsZero() {
		fi.ModTime = opts.MTime
	}

	writeFI := fi
	writeFI.Metadata = metadataUpdate
	if err = er.updateObjectMeta(ctx, bucket, object, writeFI, opts.DeleteMetadataKeys); err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}

	objInfo := er.rt.objectInfo(fi, bucket, object)
	return objInfo, nil

}

// PutObjectTags - replace or add tags to an existing object
func (er ErasureObjects) PutObjectTags(ctx context.Context, bucket, object string, tags string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	var err error
	// Lock the object before updating tags.
	lk := er.NewNSLock(bucket, object)
	ctx, err = lk.GetLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return types.ObjectInfo{}, err
	}
	defer lk.Unlock()

	disks := er.getDisks()

	// Read metadata associated with the object from all disks.
	metaArr, errs := ReadAllFileInfo(ctx, disks, bucket, object, opts.VersionID, false)

	readQuorum, _, err := er.rt.ObjectQuorumFromMeta(ctx, metaArr, errs, er.defaultParityCount)
	if err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}

	// List all online disks.
	_, modTime, dataDir := ListOnlineDisks(disks, metaArr, errs)

	// Pick latest valid metadata.
	fi, err := PickValidFileInfo(ctx, metaArr, modTime, dataDir, readQuorum)
	if err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}
	if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(er.rt.objectInfo(fi, bucket, object)) {
		return types.ObjectInfo{}, types.PreConditionFailed{}
	}
	if fi.Deleted {
		if opts.VersionID == "" {
			return types.ObjectInfo{}, types.ToObjectErr(types.ErrFileNotFound, bucket, object)
		}
		return types.ObjectInfo{}, types.ToObjectErr(types.ErrMethodNotAllowed, bucket, object)
	}

	// Persist only the explicit tag and user-metadata patch. The merged
	// snapshot is returned to the caller, not reinterpreted as tombstones.
	metadataUpdate := make(map[string]string, len(opts.UserDefined)+1)
	metadataUpdate[xhttp.AmzObjectTagging] = tags
	for k, v := range opts.UserDefined {
		metadataUpdate[k] = v
	}
	for k, v := range metadataUpdate {
		if v == "" && !strings.HasPrefix(strings.ToLower(k), types.ReservedMetadataPrefixLower) {
			delete(fi.Metadata, k)
			continue
		}
		fi.Metadata[k] = v
	}

	writeFI := fi
	writeFI.Metadata = metadataUpdate
	if err = er.updateObjectMeta(ctx, bucket, object, writeFI, opts.DeleteMetadataKeys); err != nil {
		return types.ObjectInfo{}, types.ToObjectErr(err, bucket, object)
	}

	return er.rt.objectInfo(fi, bucket, object), nil
}

// updateObjectMeta will update the metadata of a file.
func (er ErasureObjects) updateObjectMeta(ctx context.Context, bucket, object string, fi types.FileInfo, deleteMetadataKeys []string) error {
	defer er.rt.depsObjectPathUpdated(types.PathJoin(bucket, object))
	if len(fi.Metadata) == 0 && len(deleteMetadataKeys) == 0 && fi.ModTime.IsZero() {
		return nil
	}

	disks := er.getDisks()

	g := errgroup.WithNErrs(len(disks))

	// Start writing `meta` to all disks in parallel.
	for index := range disks {
		index := index
		g.Go(func() error {
			if disks[index] == nil {
				return types.ErrDiskNotFound
			}
			return disks[index].UpdateMetadata(ctx, bucket, object, types.MetadataPatch{FileInfo: fi, DeleteMetadataKeys: deleteMetadataKeys})
		}, index)
	}

	// Wait for all the routines.
	mErrs := g.Wait()

	return types.ReduceWriteQuorumErrs(ctx, mErrs, objectOpIgnoredErrs(), objectMetadataWriteQuorum(fi, len(disks)))
}

func objectMetadataWriteQuorum(fi types.FileInfo, diskCount int) int {
	writeQuorum := fi.Erasure.DataBlocks
	if writeQuorum == fi.Erasure.ParityBlocks {
		writeQuorum++
	}
	if writeQuorum <= 0 {
		writeQuorum = types.GetWriteQuorum(diskCount)
	}
	return writeQuorum
}

// DeleteObjectTags - delete object tags from an existing object
func (er ErasureObjects) DeleteObjectTags(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	return er.PutObjectTags(ctx, bucket, object, "", opts)
}

// GetObjectTags - get object tags from an existing object
func (er ErasureObjects) GetObjectTags(ctx context.Context, bucket, object string, opts types.ObjectOptions) (*tags.Tags, error) {
	// GetObjectInfo will return tag value as well
	oi, err := er.GetObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		return nil, err
	}

	return tags.ParseObjectTags(oi.UserTags)
}

// ObjectOpIgnoredErrs returns ignored errors for object operations.
func ObjectOpIgnoredErrs() []error { return objectOpIgnoredErrs() }

// GetObjectFileInfo reads object metadata and online disks from storage.
func (er ErasureObjects) GetObjectFileInfo(ctx context.Context, bucket, object string, opts types.ObjectOptions, readData bool) (types.FileInfo, []types.FileInfo, []types.StorageAPI, error) {
	return er.getObjectFileInfo(ctx, bucket, object, opts, readData)
}
