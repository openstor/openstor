// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xl

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sort"
	"sync"

	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// GetObjectPart streams one selected part for an in-progress or completed
// multipart upload. The upload lock is only held while resolving metadata;
// active streams hold a per-part read lock (or the completed object read lock).
func (er ErasureObjects) GetObjectPart(ctx context.Context, bucket, object, uploadID string, partNumber int, rs *types.HTTPRangeSpec, opts types.ObjectOptions) (*types.GetObjectReader, error) {
	if uploadID == "" || partNumber < 1 || partNumber > types.MaxPartID {
		return nil, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	opts.PartNumber = 0
	gr, found, err := er.getObjectPartInProgress(ctx, bucket, object, uploadID, partNumber, rs, opts)
	if err != nil {
		return nil, err
	}
	if found {
		return gr, nil
	}
	gr, found, err = er.getObjectPartCompleted(ctx, bucket, object, uploadID, partNumber, rs, opts)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	return gr, nil
}

func (er ErasureObjects) getObjectPartInProgress(ctx context.Context, bucket, object, uploadID string, partNumber int, rs *types.HTTPRangeSpec, opts types.ObjectOptions) (*types.GetObjectReader, bool, error) {
	uploadLock := er.NewNSLock(bucket, multipartUploadLockPath(object, uploadID))
	ctx, err := uploadLock.GetRLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return nil, true, err
	}
	uploadLocked := true
	defer func() {
		if uploadLocked {
			uploadLock.RUnlock()
		}
	}()

	if err := er.checkUploadIDExists(ctx, bucket, object, uploadID); err != nil {
		mapped := types.ToObjectErr(err, bucket, object, uploadID)
		if _, ok := mapped.(types.InvalidUploadID); ok {
			uploadLock.RUnlock()
			uploadLocked = false
			return nil, false, nil
		}
		return nil, true, mapped
	}

	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)
	storageDisks := er.getDisks()
	partsMetadata, errs := ReadAllFileInfo(ctx, storageDisks, types.OpenStorMetaMultipartBucket, uploadIDPath, "", false)
	readQuorum, _, err := er.rt.ObjectQuorumFromMeta(ctx, partsMetadata, errs, er.defaultParityCount)
	if err != nil {
		return nil, true, types.ToObjectErr(err, types.OpenStorMetaMultipartBucket, uploadIDPath)
	}
	if reducedErr := types.ReduceReadQuorumErrs(ctx, errs, objectOpIgnoredErrs(), readQuorum); reducedErr != nil {
		return nil, true, types.ToObjectErr(reducedErr, types.OpenStorMetaMultipartBucket, uploadIDPath)
	}
	onlineDisks, modTime, dataDir := ListOnlineDisks(storageDisks, partsMetadata, errs)
	fi, err := PickValidFileInfo(ctx, partsMetadata, modTime, dataDir, readQuorum)
	if err != nil {
		return nil, true, err
	}
	if fi.Metadata == nil {
		fi.Metadata = make(map[string]string)
	}
	rawIdentity, identityFound, err := multipart.Identity(fi.Metadata, bucket, object, uploadID)
	if err != nil {
		return nil, true, err
	}
	if !identityFound {
		return nil, true, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if rawIdentity.Completed {
		completedIdentity, err := multipart.ValidateReadIdentity(fi.Metadata, bucket, object, uploadID, opts.VersionID, true)
		if err != nil {
			return nil, true, err
		}
		authBase := er.rt.objectInfo(fi, bucket, object)
		authBase.VersionID = completedIdentity.VersionID
		if completedIdentity.StorageClass != "" {
			authBase.StorageClass = completedIdentity.StorageClass
		}
		authBase.ModTime = completedIdentity.Initiated
		if opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(authBase) {
			return nil, true, types.PreConditionFailed{}
		}
		return nil, true, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	identity, err := multipart.ValidateReadIdentity(fi.Metadata, bucket, object, uploadID, opts.VersionID, false)
	if err != nil {
		return nil, true, err
	}
	state, hasState, err := multipart.DecodePartStateForRead(fi.Metadata)
	if err != nil {
		return nil, true, types.ToObjectErr(err, bucket, object, uploadID)
	}

	base := er.rt.objectInfo(fi, bucket, object)
	base.VersionID = identity.VersionID
	if identity.StorageClass != "" {
		base.StorageClass = identity.StorageClass
	}
	if opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(base) {
		return nil, true, types.PreConditionFailed{}
	}
	opts.AuthorizeReadFn = nil
	if err := crypto.ValidateReadEncryption(base.UserDefined, identity, bucket, object); err != nil {
		return nil, true, err
	}

	var (
		selected types.ObjectPartInfo
		found    bool
	)
	for _, part := range fi.Parts {
		if part.Number == partNumber {
			selected = part
			found = true
			break
		}
	}
	if !found {
		return nil, true, types.NoSuchPart{Bucket: bucket, Object: object, UploadID: uploadID, PartNumber: partNumber}
	}
	if hasState {
		if checksumPart, ok := multipart.SelectPartChecksum(state, partNumber); ok && checksumPart.Size != selected.ActualSize {
			return nil, true, types.InvalidPart{PartNumber: partNumber, ExpETag: selected.ETag}
		}
	}

	partLock := er.NewNSLock(bucket, multipartPartLockPath(object, uploadID, partNumber))
	ctx, err = partLock.GetRLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return nil, true, err
	}
	var unlockOnce sync.Once
	unlockPart := func() { unlockOnce.Do(partLock.RUnlock) }
	partOwned := false
	defer func() {
		if !partOwned {
			unlockPart()
		}
	}()
	uploadLock.RUnlock()
	uploadLocked = false

	partInfo := crypto.PartObjectInfoForRead(base, identity, selected, fi.ModTime)
	if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(partInfo) {
		return nil, true, types.PreConditionFailed{}
	}
	opts.CheckPrecondFn = nil
	if er.rt.NewGetObjectReader == nil {
		return nil, true, types.NotImplemented{}
	}
	if selected.ActualSize == 0 {
		if rs != nil {
			return nil, true, types.ErrInvalidRange
		}
		reader := &types.GetObjectReader{
			ObjInfo:    partInfo,
			PReader:    bytes.NewReader(nil),
			CleanUpFns: []func(){unlockPart},
			Opts:       opts,
		}
		partOwned = true
		return reader, true, nil
	}

	readerFn, off, length, err := er.rt.NewGetObjectReader(rs, partInfo, opts, unlockPart)
	if err != nil {
		return nil, true, err
	}
	syntheticFI := fi
	syntheticFI.Parts = []types.ObjectPartInfo{selected}
	syntheticFI.Size = selected.Size
	pr, pw := io.Pipe()
	producerDone := make(chan struct{})
	go func() {
		defer close(producerDone)
		readErr := er.getObjectWithFileInfo(ctx, types.OpenStorMetaMultipartBucket, uploadIDPath, off, length, pw, syntheticFI, partsMetadata, onlineDisks)
		pw.CloseWithError(readErr)
	}()
	var stopOnce sync.Once
	stopProducer := func() {
		stopOnce.Do(func() { _ = pr.Close() })
		<-producerDone
	}
	reader, err := readerFn(pr, http.Header{}, nil, stopProducer)
	if err != nil {
		stopProducer()
		return nil, true, err
	}
	partOwned = true
	return reader, true, nil
}

func (er ErasureObjects) getObjectPartCompleted(ctx context.Context, bucket, object, uploadID string, partNumber int, rs *types.HTTPRangeSpec, opts types.ObjectOptions) (*types.GetObjectReader, bool, error) {
	lk := er.NewNSLock(bucket, object)
	ctx, err := lk.GetRLock(ctx, er.rt.operationTimeout())
	if err != nil {
		return nil, true, err
	}
	var unlockOnce sync.Once
	unlocker := func() { unlockOnce.Do(lk.RUnlock) }
	owned := false
	defer func() {
		if !owned {
			unlocker()
		}
	}()

	candidates, err := er.findCompletedUploadVersions(ctx, bucket, object, uploadID)
	if err != nil {
		return nil, true, err
	}
	if len(candidates) == 0 {
		return nil, false, nil
	}
	selectedCandidate, found := er.selectCompletedUploadCandidate(ctx, bucket, object, candidates, opts.VersionID)
	if !found {
		if authErr := er.authorizeCompletedCandidates(opts, candidates, bucket, object, uploadID); authErr != nil {
			return nil, true, authErr
		}
		return nil, true, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if _, err := multipart.ValidateReadIdentity(selectedCandidate.fi.Metadata, bucket, object, uploadID, opts.VersionID, true); err != nil {
		return nil, true, err
	}
	readOpts := types.ObjectOptions{VersionID: selectedCandidate.key, Versioned: true, VersionSuspended: true}
	fi, metaArr, onlineDisks, err := er.getObjectFileInfo(ctx, bucket, object, readOpts, true)
	if err != nil {
		if types.IsErrVersionNotFound(err) || types.IsErrObjectNotFound(err) {
			if authErr := er.authorizeCompletedCandidate(opts, selectedCandidate, bucket, object, uploadID); authErr != nil {
				return nil, true, authErr
			}
			return nil, false, nil
		}
		mapped := types.ToObjectErr(err, bucket, object)
		if types.IsErrVersionNotFound(mapped) || types.IsErrObjectNotFound(mapped) {
			if authErr := er.authorizeCompletedCandidate(opts, selectedCandidate, bucket, object, uploadID); authErr != nil {
				return nil, true, authErr
			}
			return nil, false, nil
		}
		if authErr := er.authorizeCompletedCandidate(opts, selectedCandidate, bucket, object, uploadID); authErr != nil {
			return nil, true, authErr
		}
		return nil, true, mapped
	}
	if fi.Metadata == nil {
		fi.Metadata = make(map[string]string)
	}
	identity, err := multipart.ValidateReadIdentity(fi.Metadata, bucket, object, uploadID, opts.VersionID, true)
	if err != nil {
		var invalidVersion types.InvalidVersionID
		if !errors.As(err, &invalidVersion) {
			if authErr := er.authorizeCompletedCandidate(opts, selectedCandidate, bucket, object, uploadID); authErr != nil {
				return nil, true, authErr
			}
		}
		return nil, true, err
	}
	if !completedVersionMatchesIdentity(identity, fi) {
		authBase := er.rt.objectInfo(fi, bucket, object)
		authBase.VersionID = identity.VersionID
		if identity.StorageClass != "" {
			authBase.StorageClass = identity.StorageClass
		}
		authBase.ModTime = identity.Initiated
		if opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(authBase) {
			return nil, true, types.PreConditionFailed{}
		}
		return nil, true, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	base := er.rt.objectInfo(fi, bucket, object)
	base.VersionID = identity.VersionID
	if identity.StorageClass != "" {
		base.StorageClass = identity.StorageClass
	}
	if opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(base) {
		return nil, true, types.PreConditionFailed{}
	}
	opts.AuthorizeReadFn = nil
	if err := crypto.ValidateReadEncryption(fi.Metadata, identity, bucket, object); err != nil {
		return nil, true, err
	}
	if base.TransitionStatus != "" {
		return nil, true, types.InvalidObjectState{Bucket: bucket, Object: object}
	}

	state, hasState, err := multipart.DecodePartStateForRead(fi.Metadata)
	if err != nil {
		return nil, true, types.ToObjectErr(err, bucket, object)
	}
	if !hasState {
		return nil, true, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if err := multipart.ValidateConsecutiveCompletedParts(state, bucket, object, uploadID); err != nil {
		return nil, true, err
	}

	var (
		selected      types.ObjectPartInfo
		checksumPart  checksum.PartChecksum
		logicalOffset int64
		partFound     bool
	)
	rawState := multipart.MetadataValue(fi.Metadata, checksum.PartStateMetadataKey)
	marker := multipart.MetadataValue(fi.Metadata, checksum.LogicalPartStateMetadataKey)
	if marker != "" {
		if marker != checksum.LogicalPartStateMarker(rawState) {
			return nil, true, types.InvalidPart{PartNumber: partNumber}
		}
		offset := int64(0)
		for _, item := range state.Parts {
			if item.Number == partNumber {
				checksumPart = item
				logicalOffset = offset
				partFound = true
				selected = crypto.LogicalPartGeometry(base, item, base.ETag)
				break
			}
			offset += item.Size
		}
	} else {
		if err := multipart.ValidatePhysicalPartState(state, base.Parts, bucket, object); err != nil {
			return nil, true, err
		}
		var ok bool
		checksumPart, ok = multipart.SelectPartChecksum(state, partNumber)
		if !ok {
			return nil, true, types.NoSuchPart{Bucket: bucket, Object: object, UploadID: uploadID, PartNumber: partNumber}
		}
		logicalOffset, selected, partFound = multipart.PartOffset(base.Parts, partNumber)
	}
	if !partFound {
		return nil, true, types.NoSuchPart{Bucket: bucket, Object: object, UploadID: uploadID, PartNumber: partNumber}
	}
	if selected.ActualSize != checksumPart.Size {
		return nil, true, types.InvalidPart{PartNumber: partNumber}
	}

	partInfo := crypto.PartObjectInfoForRead(base, identity, selected, base.ModTime)
	partInfo.Size = selected.ActualSize
	if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(partInfo) {
		return nil, true, types.PreConditionFailed{}
	}
	opts.CheckPrecondFn = nil
	if er.rt.NewGetObjectReader == nil {
		return nil, true, types.NotImplemented{}
	}
	if selected.ActualSize == 0 {
		if rs != nil {
			return nil, true, types.ErrInvalidRange
		}
		reader := &types.GetObjectReader{
			ObjInfo:    partInfo,
			PReader:    bytes.NewReader(nil),
			CleanUpFns: []func(){unlocker},
			Opts:       opts,
		}
		owned = true
		return reader, true, nil
	}
	absRange, err := multipart.AbsolutePartRange(rs, logicalOffset, selected.ActualSize)
	if err != nil {
		return nil, true, err
	}
	readerFn, off, length, err := er.rt.NewGetObjectReader(absRange, base, opts, unlocker)
	if err != nil {
		return nil, true, err
	}
	pr, pw := io.Pipe()
	producerDone := make(chan struct{})
	go func() {
		defer close(producerDone)
		readErr := er.getObjectWithFileInfo(ctx, bucket, object, off, length, pw, fi, metaArr, onlineDisks)
		pw.CloseWithError(readErr)
	}()
	var stopOnce sync.Once
	stopProducer := func() {
		stopOnce.Do(func() { _ = pr.Close() })
		<-producerDone
	}
	reader, err := readerFn(pr, http.Header{}, nil, stopProducer)
	if err != nil {
		stopProducer()
		return nil, true, err
	}
	owned = true
	reader.ObjInfo = partInfo
	return reader, true, nil
}

func completedVersionMatchesIdentity(identity checksum.UploadIdentity, fi types.FileInfo) bool {
	if identity.NullVersion || identity.VersionID == "" || identity.VersionID == types.NullVersionID {
		return fi.VersionID == "" || fi.VersionID == types.NullVersionID
	}
	return fi.VersionID == identity.VersionID
}

func completedReadVersionKey(identity checksum.UploadIdentity) string {
	if identity.NullVersion || identity.VersionID == "" || identity.VersionID == types.NullVersionID {
		return types.NullVersionID
	}
	return identity.VersionID
}

type completedUploadCandidate struct {
	key      string
	fi       types.FileInfo
	identity checksum.UploadIdentity
}

func (er ErasureObjects) findCompletedUploadVersions(ctx context.Context, bucket, object, uploadID string) ([]completedUploadCandidate, error) {
	path := types.PathJoin(object, XLStorageFormatFile)
	candidatesByKey := make(map[string]completedUploadCandidate)
	for _, disk := range er.getDisks() {
		if disk == nil {
			continue
		}
		buf, err := disk.ReadAll(ctx, bucket, path)
		if err != nil || len(buf) == 0 {
			continue
		}
		versions, err := xlmeta.GetFileInfoVersions(buf, bucket, object)
		if err != nil {
			continue
		}
		for _, fi := range versions.Versions {
			encoded := multipart.MetadataValue(fi.Metadata, checksum.UploadIdentityMetadataKey)
			if encoded == "" {
				continue
			}
			identity, err := checksum.DecodeUploadIdentity(encoded)
			if err != nil {
				continue
			}
			if !identity.Completed || identity.UploadID != uploadID || identity.Bucket != bucket || identity.Object != object {
				continue
			}
			if !completedVersionMatchesIdentity(identity, fi) {
				continue
			}
			key := completedReadVersionKey(identity)
			if _, exists := candidatesByKey[key]; !exists {
				candidatesByKey[key] = completedUploadCandidate{key: key, fi: fi, identity: identity}
			}
		}
	}
	keys := make([]string, 0, len(candidatesByKey))
	for key := range candidatesByKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	candidates := make([]completedUploadCandidate, 0, len(keys))
	for _, key := range keys {
		candidates = append(candidates, candidatesByKey[key])
	}
	return candidates, nil
}

func (er ErasureObjects) selectCompletedUploadCandidate(ctx context.Context, bucket, object string, candidates []completedUploadCandidate, requestVersionID string) (completedUploadCandidate, bool) {
	if len(candidates) == 0 {
		return completedUploadCandidate{}, false
	}
	if requestVersionID != "" {
		requested := requestVersionID
		if requested == types.NullVersionID {
			requested = types.NullVersionID
		}
		for _, candidate := range candidates {
			if candidate.key == requested {
				return candidate, true
			}
		}
		// Keep a resolved candidate so ValidateReadIdentity reports the
		// authoritative upload/query version conflict.
		return candidates[0], true
	}
	if len(candidates) == 1 {
		return candidates[0], true
	}
	currentFI, _, _, currentErr := er.getObjectFileInfo(ctx, bucket, object, types.ObjectOptions{}, false)
	if currentErr == nil {
		currentKey := currentFI.VersionID
		if currentKey == "" || currentKey == types.NullVersionID {
			currentKey = types.NullVersionID
		}
		for _, candidate := range candidates {
			if candidate.key == currentKey {
				return candidate, true
			}
		}
	}
	return completedUploadCandidate{}, false
}

func (er ErasureObjects) authorizeCompletedCandidate(opts types.ObjectOptions, candidate completedUploadCandidate, bucket, object, uploadID string) error {
	identity, err := multipart.ValidateReadIdentity(candidate.fi.Metadata, bucket, object, uploadID, opts.VersionID, true)
	if err != nil {
		return err
	}
	oi := er.rt.objectInfo(candidate.fi, bucket, object)
	oi.VersionID = identity.VersionID
	if identity.StorageClass != "" {
		oi.StorageClass = identity.StorageClass
	}
	oi.ModTime = identity.Initiated
	if opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(oi) {
		return types.PreConditionFailed{}
	}
	return nil
}

func (er ErasureObjects) authorizeCompletedCandidates(opts types.ObjectOptions, candidates []completedUploadCandidate, bucket, object, uploadID string) error {
	for _, candidate := range candidates {
		if err := er.authorizeCompletedCandidate(opts, candidate, bucket, object, uploadID); err != nil {
			return err
		}
	}
	return nil
}

// GetObjectPart resolves in-progress uploads on the pool that owns the upload
// and otherwise searches persisted version metadata for a completed identity.
func (z *ErasureServerPools) GetObjectPart(ctx context.Context, bucket, object, uploadID string, partNumber int, rs *types.HTTPRangeSpec, opts types.ObjectOptions) (*types.GetObjectReader, error) {
	if err := z.rt.CheckGetObjArgs(ctx, bucket, object); err != nil {
		return nil, err
	}
	if z.SinglePool() {
		return z.ServerPools[0].GetObjectPart(ctx, bucket, object, uploadID, partNumber, rs, opts)
	}
	var lastErr error
	for _, pool := range z.ServerPools {
		gr, err := pool.GetObjectPart(ctx, bucket, object, uploadID, partNumber, rs, opts)
		if err == nil {
			return gr, nil
		}
		if _, ok := err.(types.InvalidUploadID); ok {
			lastErr = err
			continue
		}
		return nil, err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
}
