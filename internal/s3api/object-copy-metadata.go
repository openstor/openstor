// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	stdhash "hash"
	"net/http"
	"strings"

	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	hashpkg "github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type copyChecksumPlan struct {
	selfCopy            bool
	preserveSourceState bool
	fixedChecksum       string
	hasFixedChecksum    bool
	fixedPartState      string
	hasFixedPartState   bool
	recompute           bool
	algorithm           checksum.Algorithm
	expectedDigest      string
	writePartState      bool
	recomputePartSizes  []int64
	fullRewrite         bool
}

type copyChecksumSelection struct {
	selected  bool
	algorithm checksum.Algorithm
	digest    string
}

func parseCopyChecksumSelection(r *http.Request) (copyChecksumSelection, APIErrorCode) {
	var result copyChecksumSelection
	digests, code := checksumDigestHeaders(r.Header)
	if code != ErrNone {
		return result, code
	}
	if len(digests) > 1 {
		return result, ErrInvalidRequest
	}
	algorithm, selected, code := parseChecksumAlgorithmSelection(r.Header)
	if code != ErrNone {
		return result, code
	}
	result.algorithm = algorithm
	result.selected = selected
	for digestAlgorithm, values := range digests {
		if len(values) != 1 {
			return result, ErrInvalidRequest
		}
		if _, err := digestAlgorithm.Decode(values[0]); err != nil {
			return result, ErrInvalidDigest
		}
		if selected && digestAlgorithm != algorithm {
			return result, ErrInvalidRequest
		}
		result.algorithm = digestAlgorithm
		result.selected = true
		result.digest = values[0]
	}
	if checksumTypes := checksumHeaderValues(r.Header, amzChecksumType); len(checksumTypes) != 0 {
		if len(checksumTypes) != 1 {
			return result, ErrInvalidRequest
		}
		kind, err := checksum.ParseChecksumType(checksumTypes[0])
		if err != nil || kind != checksum.FULL_OBJECT {
			return result, ErrInvalidRequest
		}
	}
	if len(checksumHeaderValues(r.Header, awsTrailerHeader)) != 0 {
		return result, ErrInvalidRequest
	}
	if result.selected && result.algorithm == checksum.AlgorithmNone {
		return result, ErrInvalidDigest
	}
	return result, ErrNone
}

func planCopyChecksum(r *http.Request, sourceMetadata map[string]string, logicalSize int64, selfCopy bool) (*copyChecksumPlan, APIErrorCode) {
	selection, code := parseCopyChecksumSelection(r)
	if code != ErrNone {
		return nil, code
	}
	plan := &copyChecksumPlan{
		selfCopy:       selfCopy,
		algorithm:      selection.algorithm,
		expectedDigest: selection.digest,
		writePartState: true,
	}
	var sourceChecksum checksum.ChecksumMetadata
	var hasSourceChecksum bool
	if encoded := copyMetadataValue(sourceMetadata, checksum.ChecksumMetadataKey); encoded != "" {
		decoded, err := checksum.DecodeChecksumMetadata(encoded)
		if err != nil {
			return nil, ErrInternalError
		}
		sourceChecksum = decoded
		hasSourceChecksum = true
	}
	var sourceState checksum.PartState
	var hasSourceState bool
	if encoded := copyMetadataValue(sourceMetadata, checksum.PartStateMetadataKey); encoded != "" {
		decoded, err := checksum.DecodePartState(encoded)
		if err != nil {
			return nil, ErrInternalError
		}
		sourceState = decoded
		hasSourceState = true
	}

	if selfCopy {
		if !selection.selected || (hasSourceChecksum && selection.algorithm == sourceChecksum.Algorithm && selection.digest == "") {
			plan.preserveSourceState = true
			return plan, ErrNone
		}
		plan.recompute = true
		plan.recomputePartSizes = recomputeCopyPartSizes(sourceState, hasSourceState, logicalSize)
		plan.fullRewrite = !selection.algorithm.SupportsFullObject()
		return plan, ErrNone
	}

	// Cross-object CopyObject creates a single-part destination object. Source
	// upload identity is never copied; checksum state is preserved or converted
	// without rereading the payload when stored CRC part state is sufficient.
	if selection.selected {
		if hasSourceChecksum && selection.algorithm == sourceChecksum.Algorithm && selection.digest == "" {
			if planFromExistingChecksum(plan, sourceChecksum, sourceState, hasSourceState, logicalSize) {
				return plan, ErrNone
			}
		}
		plan.recompute = true
		return plan, ErrNone
	}
	if !hasSourceChecksum {
		return plan, ErrNone
	}
	if !planFromExistingChecksum(plan, sourceChecksum, sourceState, hasSourceState, logicalSize) {
		plan.recompute = true
		plan.algorithm = sourceChecksum.Algorithm
	}
	return plan, ErrNone
}

func planFromExistingChecksum(plan *copyChecksumPlan, sourceChecksum checksum.ChecksumMetadata, sourceState checksum.PartState, hasSourceState bool, logicalSize int64) bool {
	switch sourceChecksum.Type {
	case checksum.FULL_OBJECT:
		encodedChecksum, err := checksum.EncodeChecksumMetadata(sourceChecksum)
		if err != nil {
			return false
		}
		plan.hasFixedChecksum = true
		plan.algorithm = sourceChecksum.Algorithm
		plan.fixedChecksum = encodedChecksum
		if hasSourceState && stateMatchesSinglePart(sourceState, sourceChecksum.Algorithm, checksum.FULL_OBJECT, logicalSize) {
			encodedState, err := checksum.EncodePartState(sourceState)
			if err == nil {
				plan.fixedPartState = encodedState
				plan.hasFixedPartState = true
			}
			return true
		}
		if sourceChecksum.Algorithm.SupportsFullObject() {
			if raw, err := sourceChecksum.Algorithm.Decode(sourceChecksum.Digest); err == nil {
				state := checksum.PartState{
					Algorithm: sourceChecksum.Algorithm,
					Type:      checksum.FULL_OBJECT,
					Parts:     []checksum.PartChecksum{{Number: 1, Size: logicalSize, Digest: raw}},
				}
				if encodedState, encodeErr := checksum.EncodePartState(state); encodeErr == nil {
					plan.fixedPartState = encodedState
					plan.hasFixedPartState = true
				}
			}
		}
		return true
	case checksum.COMPOSITE:
		if !sourceChecksum.Algorithm.SupportsFullObject() || !hasSourceState || sourceState.Algorithm != sourceChecksum.Algorithm || !stateCoversCopyObject(sourceState, logicalSize) {
			return false
		}
		combined, err := sourceChecksum.Algorithm.FullObject(sourceState.Parts)
		if err != nil {
			return false
		}
		final := checksum.ChecksumMetadata{Algorithm: sourceChecksum.Algorithm, Type: checksum.FULL_OBJECT, Digest: combined}
		encoded, err := checksum.EncodeChecksumMetadata(final)
		if err != nil {
			return false
		}
		raw, err := sourceChecksum.Algorithm.Decode(combined)
		if err != nil {
			return false
		}
		state := checksum.PartState{
			Algorithm: sourceChecksum.Algorithm,
			Type:      checksum.FULL_OBJECT,
			Parts:     []checksum.PartChecksum{{Number: 1, Size: logicalSize, Digest: raw}},
		}
		encodedState, err := checksum.EncodePartState(state)
		if err != nil {
			return false
		}
		plan.algorithm = sourceChecksum.Algorithm
		plan.fixedChecksum = encoded
		plan.hasFixedChecksum = true
		plan.fixedPartState = encodedState
		plan.hasFixedPartState = true
		return true
	default:
		return false
	}
}

func stateMatchesSinglePart(state checksum.PartState, algorithm checksum.Algorithm, kind checksum.ChecksumType, logicalSize int64) bool {
	return state.Algorithm == algorithm && state.Type == kind && len(state.Parts) == 1 &&
		state.Parts[0].Number == 1 && state.Parts[0].Size == logicalSize
}

func stateCoversCopyObject(state checksum.PartState, logicalSize int64) bool {
	if len(state.Parts) == 0 {
		return false
	}
	var total int64
	for index, part := range state.Parts {
		if part.Number != index+1 || part.Size < 0 || part.Size > logicalSize-total {
			return false
		}
		total += part.Size
	}
	return total == logicalSize
}

func recomputeCopyPartSizes(sourceState checksum.PartState, hasSourceState bool, logicalSize int64) []int64 {
	if hasSourceState && logicalSize >= 0 && stateCoversCopyObject(sourceState, logicalSize) {
		sizes := make([]int64, len(sourceState.Parts))
		for index, part := range sourceState.Parts {
			sizes[index] = part.Size
		}
		return sizes
	}
	if logicalSize < 0 {
		return nil
	}
	return []int64{logicalSize}
}

func copyMetadataValue(metadata map[string]string, key string) string {
	if metadata == nil {
		return ""
	}
	if value, ok := metadata[key]; ok {
		return value
	}
	for existing, value := range metadata {
		if strings.EqualFold(existing, key) {
			return value
		}
	}
	return ""
}

func deleteMetadataFold(metadata map[string]string, key string) {
	for existing := range metadata {
		if strings.EqualFold(existing, key) {
			delete(metadata, existing)
		}
	}
}

type copyChecksumFinalizer struct {
	bucket         string
	object         string
	algorithm      checksum.Algorithm
	hasher         stdhash.Hash
	partHashers    []stdhash.Hash
	partSizes      []int64
	partIndex      int
	partOffset     int64
	written        int64
	expectedDigest string
	logicalSize    int64
	writePartState bool
}

func newCopyChecksumFinalizer(bucket, object string, algorithm checksum.Algorithm, expected string, logicalSize int64, writePartState bool, partSizes []int64) (*copyChecksumFinalizer, APIErrorCode) {
	hasher := algorithm.New()
	if hasher == nil {
		return nil, ErrInvalidDigest
	}
	if len(partSizes) == 0 && logicalSize >= 0 {
		partSizes = []int64{logicalSize}
	}
	partHashers := make([]stdhash.Hash, len(partSizes))
	for index := range partSizes {
		partHasher := algorithm.New()
		if partHasher == nil {
			return nil, ErrInvalidDigest
		}
		partHashers[index] = partHasher
	}
	return &copyChecksumFinalizer{
		bucket: bucket, object: object, algorithm: algorithm, hasher: hasher, partHashers: partHashers,
		partSizes: partSizes, expectedDigest: expected,
		logicalSize: logicalSize, writePartState: writePartState,
	}, ErrNone
}

func (f *copyChecksumFinalizer) Write(p []byte) (int, error) {
	original := len(p)
	for len(p) > 0 {
		if f.partIndex >= len(f.partSizes) {
			return original - len(p), errors.New("copy checksum stream exceeded logical size")
		}
		remaining := f.partSizes[f.partIndex] - f.partOffset
		if remaining == 0 {
			f.partIndex++
			f.partOffset = 0
			continue
		}
		chunk := p
		if int64(len(chunk)) > remaining {
			chunk = chunk[:remaining]
		}
		if _, err := f.hasher.Write(chunk); err != nil {
			return original - len(p), err
		}
		if _, err := f.partHashers[f.partIndex].Write(chunk); err != nil {
			return original - len(p), err
		}
		f.partOffset += int64(len(chunk))
		f.written += int64(len(chunk))
		p = p[len(chunk):]
		if f.partOffset == f.partSizes[f.partIndex] {
			f.partIndex++
			f.partOffset = 0
		}
	}
	return original, nil
}

func (f *copyChecksumFinalizer) finalize(metadata map[string]string) error {
	if f.written != f.logicalSize {
		return errors.New("copy checksum stream size mismatch")
	}
	raw := append([]byte(nil), f.hasher.Sum(nil)...)
	digest := base64.StdEncoding.EncodeToString(raw)
	if f.expectedDigest != "" {
		want, err := f.algorithm.Decode(f.expectedDigest)
		if err != nil || len(want) != len(raw) || subtle.ConstantTimeCompare(want, raw) != 1 {
			return hashpkg.BadDigest{ExpectedMD5: f.expectedDigest, CalculatedMD5: digest}
		}
	}
	if f.writePartState && f.algorithm.SupportsFullObject() && len(f.partSizes) > 1 {
		if err := multipart.ValidateLogicalPartStateIdentity(metadata, f.bucket, f.object); err != nil {
			return err
		}
	}
	encoded, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
		Algorithm: f.algorithm, Type: checksum.FULL_OBJECT, Digest: digest,
	})
	if err != nil {
		return err
	}
	deleteMetadataFold(metadata, checksum.ChecksumMetadataKey)
	deleteMetadataFold(metadata, checksum.PartStateMetadataKey)
	deleteMetadataFold(metadata, checksum.LogicalPartStateMetadataKey)
	metadata[checksum.ChecksumMetadataKey] = encoded
	if f.writePartState && f.algorithm.SupportsFullObject() {
		parts := make([]checksum.PartChecksum, len(f.partSizes))
		for index, size := range f.partSizes {
			parts[index] = checksum.PartChecksum{
				Number: index + 1,
				Size:   size,
				Digest: append([]byte(nil), f.partHashers[index].Sum(nil)...),
			}
		}
		state, err := checksum.EncodePartState(checksum.PartState{
			Algorithm: f.algorithm,
			Type:      checksum.FULL_OBJECT,
			Parts:     parts,
		})
		if err != nil {
			return err
		}
		metadata[checksum.PartStateMetadataKey] = state
		if len(parts) > 1 {
			metadata[checksum.LogicalPartStateMetadataKey] = checksum.LogicalPartStateMarker(state)
		}
	}
	return nil
}

func applyCopyChecksumMetadata(metadata, source map[string]string, plan *copyChecksumPlan) {
	if plan.selfCopy {
		if plan.preserveSourceState {
			copyOrDeleteMetadata(metadata, source, checksum.ChecksumMetadataKey)
			copyOrDeleteMetadata(metadata, source, checksum.PartStateMetadataKey)
			copyOrDeleteMetadata(metadata, source, checksum.UploadIdentityMetadataKey)
			copyOrDeleteMetadata(metadata, source, checksum.LogicalPartStateMetadataKey)
			return
		}
		deleteMetadataFold(metadata, checksum.ChecksumMetadataKey)
		deleteMetadataFold(metadata, checksum.PartStateMetadataKey)
		deleteMetadataFold(metadata, checksum.LogicalPartStateMetadataKey)
		copyOrDeleteMetadata(metadata, source, checksum.UploadIdentityMetadataKey)
		return
	}
	deleteMetadataFold(metadata, checksum.ChecksumMetadataKey)
	deleteMetadataFold(metadata, checksum.PartStateMetadataKey)
	deleteMetadataFold(metadata, checksum.UploadIdentityMetadataKey)
	deleteMetadataFold(metadata, checksum.LogicalPartStateMetadataKey)
	if plan.hasFixedChecksum {
		metadata[checksum.ChecksumMetadataKey] = plan.fixedChecksum
	}
	if plan.hasFixedPartState {
		metadata[checksum.PartStateMetadataKey] = plan.fixedPartState
	}
}

func copyOrDeleteMetadata(metadata, source map[string]string, key string) {
	deleteMetadataFold(metadata, key)
	for existing, value := range source {
		if strings.EqualFold(existing, key) {
			metadata[existing] = value
			return
		}
	}
}

func (s3 *Handler) applySelfCopyLockMetadata(ctx context.Context, r *http.Request, bucket, object string, metadata, source map[string]string, lockResult putObjectLockResult) error {
	now, err := objectlock.UTCNowNTP()
	if err != nil {
		return objectlock.ErrObjectLocked
	}
	retentionRequested := objectlock.IsObjectLockRetentionRequested(r.Header)
	legalHoldRequested := objectlock.IsObjectLockLegalHoldRequested(r.Header)
	if retentionRequested {
		transition, err := objectlock.TransitionRetention(source, &lockResult.Request, now)
		if err != nil {
			return err
		}
		if transition.GovernanceBypassRequired {
			if !objectlock.IsObjectLockGovernanceBypassSet(r.Header) ||
				s3.checkRequestAuthType(ctx, r, policy.BypassGovernanceRetentionAction, bucket, object) != ErrNone {
				return objectlock.ErrObjectLocked
			}
		}
		result := putObjectLockResult{
			Transition:      transition,
			Mode:            transition.StaticMode,
			RetainUntilDate: objectlock.RetentionDate{Time: transition.StaticRetainUntilDate},
			EventHoldState:  transition.EventHoldState,
			LegalHold:       objectlock.GetObjectLegalHoldMeta(source),
		}
		if legalHoldRequested {
			result.LegalHold = lockResult.LegalHold
		}
		result.Metadata, err = lockResultMetadata(result)
		if err != nil {
			return err
		}
		applyLockResultMetadata(metadata, result)
		return nil
	}

	sourceEffective, sourceHas, evalErr := objectlock.EvaluateRetention(source, now)
	if evalErr != nil {
		return evalErr
	}
	if static := objectlock.GetObjectRetentionMeta(source); static.Mode.Valid() && static.RetainUntilDate.IsZero() {
		return objectlock.ErrObjectLocked
	}
	if sourceHas && sourceEffective.Mode.Valid() {
		if eventKey, value := copyMetadataEntry(source, types.EventHoldMetadataKey); eventKey != "" {
			normalized, normalizeErr := types.NormalizeCopiedEventHoldMetadata(value)
			if normalizeErr != nil {
				return normalizeErr
			}
			state, decodeErr := objectlock.DecodeEventHoldState(normalized)
			if decodeErr != nil {
				return decodeErr
			}
			effective, effectiveErr := state.EffectiveRetainUntil(now)
			if effectiveErr != nil {
				return effectiveErr
			}
			metadata[strings.ToLower(xhttp.AmzObjectLockMode)] = string(state.Mode)
			metadata[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = effective.UTC().Format(iso8601TimeFormat)
			metadata[eventKey] = normalized
		} else {
			if static := objectlock.GetObjectRetentionMeta(source); static.Mode.Valid() && !static.RetainUntilDate.IsZero() {
				metadata[strings.ToLower(xhttp.AmzObjectLockMode)] = string(static.Mode)
				metadata[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = static.RetainUntilDate.UTC().Format(iso8601TimeFormat)
			}
		}
	} else if len(lockResult.Metadata) != 0 {
		for key, value := range lockResult.Metadata {
			if strings.EqualFold(key, xhttp.AmzObjectLockLegalHold) && !legalHoldRequested {
				continue
			}
			metadata[key] = value
		}
	}
	if legalHoldRequested {
		for existing := range metadata {
			if strings.EqualFold(existing, xhttp.AmzObjectLockLegalHold) {
				delete(metadata, existing)
			}
		}
		if lockResult.LegalHold.Status.Valid() {
			metadata[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = string(lockResult.LegalHold.Status)
		}
	} else if sourceLegal := objectlock.GetObjectLegalHoldMeta(source); sourceLegal.Status.Valid() {
		metadata[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = string(sourceLegal.Status)
	}
	return nil
}

func copyMetadataEntry(metadata map[string]string, key string) (string, string) {
	if value, ok := metadata[key]; ok {
		return key, value
	}
	for existing, value := range metadata {
		if strings.EqualFold(existing, key) {
			return existing, value
		}
	}
	return "", ""
}

func (s3 *Handler) addCrossCopyUploadIdentity(dstBucket, dstObject string, dstOpts *types.ObjectOptions, metadata map[string]string) error {
	versioned := s3.Bucket.Versioning.Enabled(dstBucket)
	suspended := s3.Bucket.Versioning.Suspended(dstBucket)
	versionID := dstOpts.VersionID
	switch {
	case versioned:
		// Storage allocates the destination version ID while holding its
		// destination lock; bind it into the fresh identity at commit.
	case suspended:
		if versionID == "" {
			versionID = types.NullVersionID
		}
	default:
		versionID = ""
	}
	initiated := dstOpts.MTime
	if initiated.IsZero() {
		initiated = types.UTCNow()
	}
	initiated = initiated.UTC()
	dstOpts.MTime = initiated
	identity := checksum.UploadIdentity{
		UploadID:     types.MustGetUUID(),
		Bucket:       dstBucket,
		Object:       dstObject,
		VersionID:    versionID,
		NullVersion:  versionID == types.NullVersionID,
		Initiated:    initiated,
		StorageClass: metadata[xhttp.AmzStorageClass],
		Completed:    true,
	}
	encoded, err := checksum.EncodeUploadIdentity(identity)
	if err != nil {
		return err
	}
	deleteMetadataFold(metadata, checksum.UploadIdentityMetadataKey)
	metadata[checksum.UploadIdentityMetadataKey] = encoded
	return nil
}

func setCopyChecksumResponseHeaders(w http.ResponseWriter, metadata map[string]string) {
	encoded := copyMetadataValue(metadata, checksum.ChecksumMetadataKey)
	if encoded == "" {
		return
	}
	final, err := checksum.DecodeChecksumMetadata(encoded)
	if err != nil {
		return
	}
	w.Header().Set(final.Algorithm.Header(), final.Digest)
	w.Header().Set(amzChecksumType, final.Type.String())
}
