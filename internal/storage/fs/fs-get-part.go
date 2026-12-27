// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// GetObjectPart streams one selected part for an in-progress or completed
// multipart upload. Part readers hold a per-part read lock rather than the
// upload lock so unrelated part writes remain independent.
func (fs *FSObjects) GetObjectPart(ctx context.Context, bucket, object, uploadID string, partNumber int, rs *types.HTTPRangeSpec, opts types.ObjectOptions) (*types.GetObjectReader, error) {
	if err := checkGetObjArgs(ctx, bucket, object); err != nil {
		return nil, err
	}
	if uploadID == "" || partNumber < 1 || partNumber > types.MaxPartID {
		return nil, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if _, err := fs.statBucketDir(ctx, bucket); err != nil {
		return nil, types.ToObjectErr(err, bucket)
	}
	opts.PartNumber = 0

	gr, inProgress, completedHint, err := fs.getObjectPartInProgress(ctx, bucket, object, uploadID, partNumber, rs, opts)
	if err != nil {
		return nil, err
	}
	if inProgress {
		return gr, nil
	}
	return fs.getObjectPartCompleted(ctx, bucket, object, uploadID, partNumber, rs, opts, completedHint)
}

func (fs *FSObjects) getObjectPartInProgress(ctx context.Context, bucket, object, uploadID string, partNumber int, rs *types.HTTPRangeSpec, opts types.ObjectOptions) (*types.GetObjectReader, bool, *types.ObjectInfo, error) {
	uploadLock := fs.newMultipartUploadLock(bucket, object, uploadID)
	ctx, err := uploadLock.GetRLock(ctx, fs.cfg.OperationTimeout)
	if err != nil {
		return nil, true, nil, types.ToObjectErr(err, bucket, object, uploadID)
	}
	uploadLocked := true
	defer func() {
		if uploadLocked {
			uploadLock.RUnlock()
		}
	}()

	uploadIDDir := fs.getUploadIDDir(bucket, object, uploadID)
	metadataPath := types.PathJoin(uploadIDDir, fs.metaJSONFile)
	if _, statErr := fs.fsStatFile(ctx, metadataPath); statErr != nil {
		if statErr == types.ErrFileNotFound || statErr == types.ErrFileAccessDenied {
			recordIdentity, recordFound, recordErr := fs.readCompletedUploadRecord(bucket, object, uploadID)
			if recordErr != nil {
				return nil, true, nil, types.ToObjectErr(recordErr, bucket, object, uploadID)
			}
			if recordFound {
				hint, hintErr := fs.completedUploadHint(fsMetaV1{}, recordIdentity, bucket, object)
				if hintErr != nil {
					return nil, true, nil, types.ToObjectErr(hintErr, bucket, object, uploadID)
				}
				uploadLock.RUnlock()
				uploadLocked = false
				return nil, false, hint, nil
			}
			uploadLock.RUnlock()
			uploadLocked = false
			return nil, false, nil, nil
		}
		return nil, true, nil, types.ToObjectErr(statErr, bucket, object, uploadID)
	}
	fsMeta, err := readFSMultipartMetadata(metadataPath)
	if err != nil {
		return nil, true, nil, types.ToObjectErr(err, bucket, object, uploadID)
	}
	if fsMeta.Meta == nil {
		fsMeta.Meta = make(map[string]string)
	}
	rawIdentity, identityFound, err := multipart.Identity(fsMeta.Meta, bucket, object, uploadID)
	if err != nil {
		return nil, true, nil, err
	}
	if !identityFound {
		return nil, true, nil, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	completionState, stateErr := fsMeta.completionState()
	recordIdentity, recordFound, recordErr := fs.readCompletedUploadRecord(bucket, object, uploadID)
	if recordErr != nil {
		return nil, true, nil, types.ToObjectErr(recordErr, bucket, object, uploadID)
	}
	if recordFound {
		// The durable completion ledger wins over residual upload metadata
		// reverted to active or publishing state. It never falls back to the
		// active part directory.
		hint, hintErr := fs.completedUploadHint(fsMeta, recordIdentity, bucket, object)
		if hintErr != nil {
			return nil, true, nil, types.ToObjectErr(hintErr, bucket, object, uploadID)
		}
		uploadLock.RUnlock()
		uploadLocked = false
		return nil, false, hint, nil
	}
	if stateErr != nil {
		return nil, true, nil, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if rawIdentity.Completed || completionState == fsCompletionStateCompleted {
		// A persisted completed identity or completion state means the upload
		// is no longer in progress; resolve the completed object and keep its
		// identity for authorization if resolution fails.
		hint, hintErr := fs.completedUploadHint(fsMeta, rawIdentity, bucket, object)
		if hintErr != nil {
			return nil, true, nil, types.ToObjectErr(hintErr, bucket, object, uploadID)
		}
		uploadLock.RUnlock()
		uploadLocked = false
		return nil, false, hint, nil
	}
	if completionState == fsCompletionStatePublishing {
		// Publication-in-progress must never fall back to the active part
		// directory. Resolve the published object only by its completed upload
		// identity; a crash before publication, or a later overwrite/delete,
		// fails explicitly with the completed authorization class.
		hint, hintErr := fs.completedUploadHint(fsMeta, rawIdentity, bucket, object)
		if hintErr != nil {
			return nil, true, nil, types.ToObjectErr(hintErr, bucket, object, uploadID)
		}
		uploadLock.RUnlock()
		uploadLocked = false
		return nil, false, hint, nil
	}
	if completionState != fsCompletionStateActive {
		return nil, true, nil, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	identity, err := multipart.ValidateReadIdentity(fsMeta.Meta, bucket, object, uploadID, opts.VersionID, false)
	if err != nil {
		return nil, true, nil, err
	}
	state, hasState, err := multipart.DecodePartStateForRead(fsMeta.Meta)
	if err != nil {
		return nil, true, nil, types.ToObjectErr(err, bucket, object, uploadID)
	}

	base := fsMeta.ToObjectInfo(bucket, object, nil, fs.cfg.DefaultStorageClass)
	base.VersionID = identity.VersionID
	if identity.StorageClass != "" {
		base.StorageClass = identity.StorageClass
	}
	base.ModTime = identity.Initiated
	if opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(base) {
		return nil, true, nil, types.PreConditionFailed{}
	}
	opts.AuthorizeReadFn = nil
	if fs.cfg.Runtime == nil {
		return nil, true, nil, types.NotImplemented{}
	}
	if err := fs.cfg.Runtime.ValidatePartReadEncryption(base.UserDefined, identity, bucket, object); err != nil {
		return nil, true, nil, err
	}

	partLock := fs.newMultipartPartLock(bucket, object, uploadID, partNumber)
	ctx, err = partLock.GetRLock(ctx, fs.cfg.OperationTimeout)
	if err != nil {
		return nil, true, nil, types.ToObjectErr(err, bucket, object, uploadID)
	}
	var partUnlockOnce sync.Once
	partUnlock := func() { partUnlockOnce.Do(partLock.RUnlock) }
	owned := false
	defer func() {
		if !owned {
			partUnlock()
		}
	}()
	uploadLock.RUnlock()
	uploadLocked = false

	part, found := selectPersistedMultipartPart(fsMeta.Parts, partNumber)
	if !found {
		return nil, true, nil, types.NoSuchPart{PartNumber: partNumber}
	}
	if part.ETag == "" || part.ActualSize < 0 {
		return nil, true, nil, types.InvalidPart{PartNumber: partNumber, ExpETag: part.ETag}
	}
	if hasState {
		if checksumPart, ok := multipart.SelectPartChecksum(state, partNumber); ok && checksumPart.Size != part.ActualSize {
			return nil, true, nil, types.InvalidPart{PartNumber: partNumber, ExpETag: part.ETag}
		}
	}
	name := fs.encodePartFile(partNumber, part.ETag, part.ActualSize)
	partFileInfo, err := fs.fsStatFile(ctx, types.PathJoin(uploadIDDir, name))
	if err != nil {
		if err == types.ErrFileNotFound || err == types.ErrFileAccessDenied {
			return nil, true, nil, types.NoSuchPart{PartNumber: partNumber}
		}
		return nil, true, nil, types.ToObjectErr(err, bucket, object)
	}
	part.Size = partFileInfo.Size()
	if fs.cfg.Runtime == nil {
		return nil, true, nil, types.NotImplemented{}
	}
	partInfo := fs.cfg.Runtime.PartObjectInfoForRead(base, identity, part, partFileInfo.ModTime())
	if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(partInfo) {
		return nil, true, nil, types.PreConditionFailed{}
	}
	opts.CheckPrecondFn = nil
	if fs.cfg.Runtime == nil {
		return nil, true, nil, types.NotImplemented{}
	}
	if part.ActualSize == 0 {
		if rs != nil {
			return nil, true, nil, types.ErrInvalidRange
		}
		reader := &types.GetObjectReader{
			ObjInfo:    partInfo,
			PReader:    bytes.NewReader(nil),
			CleanUpFns: []func(){partUnlock},
			Opts:       opts,
		}
		owned = true
		return reader, true, nil, nil
	}

	readerFn, off, length, err := fs.cfg.Runtime.NewGetObjectReader(rs, partInfo, opts, partUnlock)
	if err != nil {
		return nil, true, nil, err
	}
	partPath := types.PathJoin(uploadIDDir, name)
	readCloser, size, err := fs.fsOpenFile(ctx, partPath, off)
	if err != nil {
		partUnlock()
		return nil, true, nil, types.ToObjectErr(err, bucket, object)
	}
	closeFn := func() { _ = readCloser.Close() }
	if off > size || off+length > size {
		closeFn()
		partUnlock()
		return nil, true, nil, types.InvalidRange{OffsetBegin: off, OffsetEnd: length, ResourceSize: size}
	}
	reader, err := readerFn(io.LimitReader(readCloser, length), http.Header{}, nil, closeFn)
	if err != nil {
		return nil, true, nil, err
	}
	owned = true
	return reader, true, nil, nil
}

func selectPersistedMultipartPart(parts []types.ObjectPartInfo, partNumber int) (types.ObjectPartInfo, bool) {
	for _, part := range parts {
		if part.Number == partNumber {
			return part, true
		}
	}
	return types.ObjectPartInfo{}, false
}

func (fs *FSObjects) replicatedCompletedIdentity(objectMeta map[string]string, completedHint *types.ObjectInfo, bucket, object, uploadID, queryVersionID string) (checksum.UploadIdentity, bool) {
	raw := multipart.MetadataValue(objectMeta, checksum.UploadIdentityMetadataKey)
	if raw == "" {
		return checksum.UploadIdentity{}, false
	}
	baseIdentity, err := checksum.DecodeUploadIdentity(raw)
	if err != nil || !baseIdentity.Completed || baseIdentity.Bucket != bucket || baseIdentity.Object != object {
		return checksum.UploadIdentity{}, false
	}
	if queryVersionID != "" && queryVersionID != baseIdentity.VersionID {
		return checksum.UploadIdentity{}, false
	}
	ledgerIdentity, err := multipart.ValidateReadIdentity(completedHint.UserDefined, bucket, object, uploadID, queryVersionID, true)
	if err != nil {
		return checksum.UploadIdentity{}, false
	}
	if !sameCompletedUploadLogicalIdentity(baseIdentity, ledgerIdentity) {
		return checksum.UploadIdentity{}, false
	}
	return baseIdentity, true
}

func (fs *FSObjects) completedUploadHint(fsMeta fsMetaV1, rawIdentity checksum.UploadIdentity, bucket, object string) (*types.ObjectInfo, error) {
	rawIdentity.Completed = true
	encoded, err := checksum.EncodeUploadIdentity(rawIdentity)
	if err != nil {
		return nil, err
	}
	hint := fsMeta.ToObjectInfo(bucket, object, nil, fs.cfg.DefaultStorageClass)
	if hint.UserDefined == nil {
		hint.UserDefined = make(map[string]string)
	}
	hint.UserDefined[checksum.UploadIdentityMetadataKey] = encoded
	hint.VersionID = rawIdentity.VersionID
	if rawIdentity.StorageClass != "" {
		hint.StorageClass = rawIdentity.StorageClass
	}
	hint.ModTime = rawIdentity.Initiated
	return &hint, nil
}

func (fs *FSObjects) authorizeCompletedHint(opts types.ObjectOptions, hint *types.ObjectInfo, bucket, object, uploadID string) error {
	if hint == nil {
		return nil
	}
	identity, err := multipart.ValidateReadIdentity(hint.UserDefined, bucket, object, uploadID, opts.VersionID, true)
	if err != nil {
		return err
	}
	authorized := *hint
	authorized.VersionID = identity.VersionID
	if identity.StorageClass != "" {
		authorized.StorageClass = identity.StorageClass
	}
	authorized.ModTime = identity.Initiated
	if opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(authorized) {
		return types.PreConditionFailed{}
	}
	return nil
}

func (fs *FSObjects) getObjectPartCompleted(ctx context.Context, bucket, object, uploadID string, partNumber int, rs *types.HTTPRangeSpec, opts types.ObjectOptions, completedHint *types.ObjectInfo) (*types.GetObjectReader, error) {
	nsLock := fs.NewNSLock(bucket, object)
	ctx, err := nsLock.GetRLock(ctx, fs.cfg.OperationTimeout)
	if err != nil {
		return nil, err
	}
	var cleanupOnce sync.Once
	rwPoolUnlocker := func() {}
	unlockAll := func() {
		cleanupOnce.Do(func() {
			rwPoolUnlocker()
			nsLock.RUnlock()
		})
	}
	owned := false
	defer func() {
		if !owned {
			unlockAll()
		}
	}()

	base, err := fs.getObjectInfo(ctx, bucket, object)
	if err != nil {
		if errors.Is(err, errFSCompletionPending) {
			if authErr := fs.authorizeCompletedHint(opts, completedHint, bucket, object, uploadID); authErr != nil {
				return nil, authErr
			}
			return nil, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
		}
		if errors.Is(err, types.ErrFileNotFound) || types.IsErrObjectNotFound(types.ToObjectErr(err, bucket, object)) {
			if authErr := fs.authorizeCompletedHint(opts, completedHint, bucket, object, uploadID); authErr != nil {
				return nil, authErr
			}
			return nil, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
		}
		if authErr := fs.authorizeCompletedHint(opts, completedHint, bucket, object, uploadID); authErr != nil {
			return nil, authErr
		}
		return nil, types.ToObjectErr(err, bucket, object)
	}
	identity, err := multipart.ValidateReadIdentity(base.UserDefined, bucket, object, uploadID, opts.VersionID, true)
	if err != nil {
		var invalidUpload types.InvalidUploadID
		if errors.As(err, &invalidUpload) && completedHint != nil {
			if resolved, ok := fs.replicatedCompletedIdentity(base.UserDefined, completedHint, bucket, object, uploadID, opts.VersionID); ok {
				identity = resolved
				err = nil
			} else if authErr := fs.authorizeCompletedHint(opts, completedHint, bucket, object, uploadID); authErr != nil {
				return nil, authErr
			}
		}
		if err != nil {
			return nil, err
		}
	}
	base.VersionID = identity.VersionID
	if identity.StorageClass != "" {
		base.StorageClass = identity.StorageClass
	}
	if opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(base) {
		return nil, types.PreConditionFailed{}
	}
	opts.AuthorizeReadFn = nil
	if fs.cfg.Runtime == nil {
		return nil, types.NotImplemented{}
	}
	if err := fs.cfg.Runtime.ValidatePartReadEncryption(base.UserDefined, identity, bucket, object); err != nil {
		return nil, err
	}
	if base.TransitionStatus != "" {
		return nil, types.InvalidObjectState{Bucket: bucket, Object: object}
	}

	state, hasState, err := multipart.DecodePartStateForRead(base.UserDefined)
	if err != nil {
		return nil, types.ToObjectErr(err, bucket, object)
	}
	if !hasState {
		return nil, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if err := multipart.ValidateConsecutiveCompletedParts(state, bucket, object, uploadID); err != nil {
		return nil, err
	}

	var part types.ObjectPartInfo
	var checksumPart checksum.PartChecksum
	var logicalOffset int64
	var found bool
	rawState := multipart.MetadataValue(base.UserDefined, checksum.PartStateMetadataKey)
	marker := multipart.MetadataValue(base.UserDefined, checksum.LogicalPartStateMetadataKey)
	logicalMarker := marker != ""
	if logicalMarker {
		if marker != checksum.LogicalPartStateMarker(rawState) {
			return nil, types.InvalidPart{PartNumber: partNumber}
		}
		offset := int64(0)
		for _, item := range state.Parts {
			if item.Number == partNumber {
				checksumPart = item
				logicalOffset = offset
				found = true
				part = fs.cfg.Runtime.LogicalPartGeometry(base, item, base.ETag)
				break
			}
			offset += item.Size
		}
	} else {
		if err := multipart.ValidatePhysicalPartState(state, base.Parts, bucket, object); err != nil {
			return nil, err
		}
		var ok bool
		checksumPart, ok = multipart.SelectPartChecksum(state, partNumber)
		if !ok {
			return nil, types.NoSuchPart{Bucket: bucket, Object: object, UploadID: uploadID, PartNumber: partNumber}
		}
		logicalOffset, part, found = multipart.PartOffset(base.Parts, partNumber)
		if !found {
			return nil, types.NoSuchPart{Bucket: bucket, Object: object, UploadID: uploadID, PartNumber: partNumber}
		}
	}
	if !found {
		return nil, types.NoSuchPart{Bucket: bucket, Object: object, UploadID: uploadID, PartNumber: partNumber}
	}

	if fs.cfg.Runtime == nil {
		return nil, types.NotImplemented{}
	}
	partInfo := fs.cfg.Runtime.PartObjectInfoForRead(base, identity, part, base.ModTime)
	partInfo.Size = part.ActualSize
	// Keep the full part checksum state on the object metadata for response headers.
	if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(partInfo) {
		return nil, types.PreConditionFailed{}
	}
	opts.CheckPrecondFn = nil
	if fs.cfg.Runtime == nil {
		return nil, types.NotImplemented{}
	}

	if bucket != types.OpenStorMetaBucket {
		fsMetaPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile)
		_, openErr := fs.rwPool.Open(fsMetaPath)
		if openErr != nil && openErr != types.ErrFileNotFound {
			fs.logIf(ctx, openErr)
			return nil, types.ToObjectErr(openErr, bucket, object)
		}
		rwPoolUnlocker = func() { fs.rwPool.Close(fsMetaPath) }
	}

	partSize := part.ActualSize
	if checksumPart.Size != partSize {
		return nil, types.InvalidPart{PartNumber: partNumber}
	}
	if partSize == 0 {
		if rs != nil {
			return nil, types.ErrInvalidRange
		}
		reader := &types.GetObjectReader{
			ObjInfo:    partInfo,
			PReader:    bytes.NewReader(nil),
			CleanUpFns: []func(){unlockAll},
			Opts:       opts,
		}
		owned = true
		return reader, nil
	}
	absRange, err := multipart.AbsolutePartRange(rs, logicalOffset, partSize)
	if err != nil {
		return nil, err
	}
	readerFn, off, length, err := fs.cfg.Runtime.NewGetObjectReader(absRange, base, opts, unlockAll)
	if err != nil {
		return nil, err
	}
	fsObjPath := types.PathJoin(fs.fsPath, bucket, object)
	readCloser, size, err := fs.fsOpenFile(ctx, fsObjPath, off)
	if err != nil {
		unlockAll()
		return nil, types.ToObjectErr(err, bucket, object)
	}
	closeFn := func() { _ = readCloser.Close() }
	if off > size || off+length > size {
		err = types.InvalidRange{OffsetBegin: off, OffsetEnd: length, ResourceSize: size}
		fs.logIf(ctx, err, logger.Application)
		closeFn()
		unlockAll()
		return nil, err
	}
	reader, err := readerFn(io.LimitReader(readCloser, length), http.Header{}, nil, closeFn)
	if err != nil {
		return nil, err
	}
	owned = true
	reader.ObjInfo = partInfo
	return reader, nil
}
