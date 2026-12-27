// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

// Package multipart owns the versioned metadata shared by multipart storage engines.
package multipart

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	hashpkg "github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// Initiate freezes version, time, checksum and encryption state in one metadata map.
func Initiate(bucket, object, uploadID string, opts types.ObjectOptions) (types.MultipartInitiation, map[string]string, error) {
	metadata := types.CloneMSS(opts.UserDefined)
	initiated := opts.MTime
	if initiated.IsZero() {
		initiated = types.UTCNow()
	}
	initiated = initiated.UTC()
	initiation := types.MultipartInitiation{UploadID: uploadID, Initiated: initiated}
	switch {
	case opts.Versioned:
		initiation.VersionID = opts.VersionID
		if initiation.VersionID == "" {
			initiation.VersionID = types.MustGetUUID()
		}
	case opts.VersionSuspended:
		initiation.VersionID = types.NullVersionID
	}
	identity := checksum.UploadIdentity{
		UploadID: uploadID, Bucket: bucket, Object: object, VersionID: initiation.VersionID,
		NullVersion: initiation.VersionID == types.NullVersionID, Initiated: initiated,
		StorageClass: metadata[xhttp.AmzStorageClass], Encryption: encryptionState(metadata),
	}
	encodedIdentity, err := checksum.EncodeUploadIdentity(identity)
	if err != nil {
		return types.MultipartInitiation{}, nil, err
	}
	if encodedState := metadata[checksum.PartStateMetadataKey]; encodedState != "" {
		if _, err = checksum.DecodePartState(encodedState); err != nil {
			return types.MultipartInitiation{}, nil, err
		}
	} else {
		encodedState, err = checksum.EncodePartState(checksum.PartState{Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT})
		if err != nil {
			return types.MultipartInitiation{}, nil, err
		}
		metadata[checksum.PartStateMetadataKey] = encodedState
	}
	metadata[checksum.UploadIdentityMetadataKey] = encodedIdentity
	// A new upload never inherits an object-level digest from another object.
	delete(metadata, checksum.ChecksumMetadataKey)
	return initiation, metadata, nil
}

func encryptionState(metadata map[string]string) map[string]string {
	var state map[string]string
	for key, value := range metadata {
		lower := strings.ToLower(key)
		if strings.Contains(lower, "server-side-encryption") || strings.Contains(lower, "encrypted-multipart") {
			if state == nil {
				state = make(map[string]string)
			}
			state[key] = value
		}
	}
	return state
}

// Identity decodes and authoritatively matches an upload identity. A missing
// identity is reported separately for pre-identity uploads; malformed or
// mismatched state always fails closed.
func Identity(metadata map[string]string, bucket, object, uploadID string) (checksum.UploadIdentity, bool, error) {
	encoded := metadata[checksum.UploadIdentityMetadataKey]
	if encoded == "" {
		return checksum.UploadIdentity{}, false, nil
	}
	identity, err := checksum.DecodeUploadIdentity(encoded)
	if err != nil {
		return checksum.UploadIdentity{}, true, err
	}
	if identity.UploadID != uploadID || identity.Bucket != bucket || identity.Object != object {
		return checksum.UploadIdentity{}, true, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	return identity, true, nil
}

type decodedPartInfo struct {
	identityFound   bool
	versionID       string
	stateFound      bool
	algorithm       string
	checksumType    string
	digestsByNumber map[int][]byte
}

func decodePartInfo(metadata map[string]string, bucket, object, uploadID string) (decodedPartInfo, error) {
	var decoded decodedPartInfo
	identity, found, err := Identity(metadata, bucket, object, uploadID)
	if err != nil {
		return decoded, err
	}
	if found {
		decoded.identityFound = true
		decoded.versionID = identity.VersionID
	}
	encoded := metadata[checksum.PartStateMetadataKey]
	if encoded == "" {
		return decoded, nil
	}
	state, err := checksum.DecodePartState(encoded)
	if err != nil {
		return decoded, err
	}
	decoded.stateFound = true
	decoded.algorithm = state.Algorithm.String()
	decoded.checksumType = state.Type.String()
	decoded.digestsByNumber = make(map[int][]byte, len(state.Parts))
	for _, part := range state.Parts {
		decoded.digestsByNumber[part.Number] = part.Digest
	}
	return decoded, nil
}

func (decoded decodedPartInfo) apply(info *types.PartInfo) {
	if decoded.identityFound {
		info.VersionID = decoded.versionID
	}
	if !decoded.stateFound {
		return
	}
	info.ChecksumAlgorithm = decoded.algorithm
	info.ChecksumType = decoded.checksumType
	info.Checksum = checksumBase64(checksum.AlgorithmNone, decoded.digestsByNumber[info.PartNumber])
}

// ApplyPartInfo exposes persisted identity and selected-algorithm checksum state.
func ApplyPartInfo(info *types.PartInfo, metadata map[string]string, bucket, object, uploadID string) error {
	decoded, err := decodePartInfo(metadata, bucket, object, uploadID)
	if err != nil {
		return err
	}
	decoded.apply(info)
	return nil
}

// PopulateMultipartInfo applies immutable identity to an upload listing item.
func PopulateMultipartInfo(info *types.MultipartInfo, metadata map[string]string) error {
	identity, found, err := Identity(metadata, info.Bucket, info.Object, info.UploadID)
	if err != nil {
		return err
	}
	if found {
		info.Initiated = identity.Initiated
		info.VersionID = identity.VersionID
	}
	return nil
}

// PopulateListPartsInfo applies immutable identity and checksum selection to a part listing.
func PopulateListPartsInfo(info *types.ListPartsInfo, metadata map[string]string) error {
	decoded, err := decodePartInfo(metadata, info.Bucket, info.Object, info.UploadID)
	if err != nil {
		return err
	}
	if decoded.identityFound {
		info.VersionID = decoded.versionID
	}
	if decoded.stateFound {
		info.ChecksumAlgorithm = decoded.algorithm
		info.ChecksumType = decoded.checksumType
	}
	for i := range info.Parts {
		decoded.apply(&info.Parts[i])
	}
	return nil
}

// ErrLegacyChecksumUnverifiable rejects a pre-part-state upload carrying
// whole-object checksum metadata that cannot be derived from its parts.
type legacyChecksumUnverifiableError string

func (e legacyChecksumUnverifiableError) Error() string { return string(e) }

const ErrLegacyChecksumUnverifiable legacyChecksumUnverifiableError = "legacy multipart upload has an unverifiable whole-object checksum"

// Finalize validates all selected part digests and returns the metadata updates
// that must be committed before the object rename. Legacy uploads with neither
// identity nor part state return committed=false and retain legacy behavior.
func Finalize(metadata map[string]string, bucket, object, uploadID string, parts []types.CompletePart) (updates map[string]string, committed bool, err error) {
	identity, identityFound, err := Identity(metadata, bucket, object, uploadID)
	if err != nil {
		return nil, false, err
	}
	encodedState := metadata[checksum.PartStateMetadataKey]
	if !identityFound && encodedState == "" {
		if metadata[checksum.ChecksumMetadataKey] != "" {
			return nil, false, ErrLegacyChecksumUnverifiable
		}
		return nil, false, nil
	}
	if !identityFound || encodedState == "" {
		return nil, false, errors.New("multipart upload has incomplete identity/checksum state")
	}
	state, err := checksum.DecodePartState(encodedState)
	if err != nil {
		return nil, false, err
	}
	partNumbers := make([]int, len(parts))
	for i, part := range parts {
		partNumbers[i] = part.PartNumber
		if err := state.ValidatePartDigest(part.ChecksumDigests()); err != nil {
			return nil, false, err
		}
	}
	final, selected, err := state.Finalize(partNumbers)
	if err != nil {
		return nil, false, err
	}
	for i, part := range parts {
		supplied, decodeErr := state.Algorithm.Decode(part.ChecksumDigests()[state.Algorithm.Header()])
		if decodeErr != nil {
			return nil, false, decodeErr
		}
		if !bytes.Equal(supplied, selected.Parts[i].Digest) {
			return nil, false, hashpkg.BadDigest{
				ExpectedMD5: part.ChecksumDigests()[state.Algorithm.Header()], CalculatedMD5: checksumBase64(state.Algorithm, selected.Parts[i].Digest),
			}
		}
	}
	encodedFinal, err := checksum.EncodeChecksumMetadata(final)
	if err != nil {
		return nil, false, err
	}
	encodedParts, err := checksum.EncodePartState(selected)
	if err != nil {
		return nil, false, err
	}
	identity.Completed = true
	encodedIdentity, err := checksum.EncodeUploadIdentity(identity)
	if err != nil {
		return nil, false, err
	}
	return map[string]string{
		checksum.ChecksumMetadataKey: encodedFinal, checksum.PartStateMetadataKey: encodedParts, checksum.UploadIdentityMetadataKey: encodedIdentity,
	}, true, nil
}

// ValidateClientFinal checks an optional final request checksum before commit.
func ValidateClientFinal(metadata map[string]string, parts []types.CompletePart, supplied string) error {
	state, err := checksum.DecodePartState(metadata[checksum.PartStateMetadataKey])
	if err != nil {
		return err
	}
	partNumbers := make([]int, len(parts))
	for i, part := range parts {
		partNumbers[i] = part.PartNumber
	}
	final, _, err := state.Finalize(partNumbers)
	if err != nil {
		return err
	}
	if err := checksum.ValidateFinalDigest(final, supplied, len(parts)); err != nil {
		return hashpkg.BadDigest{ExpectedMD5: supplied, CalculatedMD5: final.Digest}
	}
	return nil
}

// CheckStaleNull rejects an older suspended-null upload without mutating it.
func CheckStaleNull(identity checksum.UploadIdentity, currentVersion string, currentModTime time.Time) error {
	if identity.NullVersion && currentVersion == types.NullVersionID && currentModTime.After(identity.Initiated) {
		return types.ErrConditionalRequestConflict
	}
	return nil
}

// AddLogicalPartSize accumulates a validated logical part size while rejecting
// negative sizes and overflow above the decimal multipart object ceiling.
func AddLogicalPartSize(total, partSize int64) (int64, error) {
	if partSize < 0 || partSize > types.MaxMultipartObjectSize-total {
		return total, types.ErrDataTooLarge
	}
	return total + partSize, nil
}

// MergeCompletionMetadata overlays validated completion-time metadata (for
// example preserved ETag, replication identity or Object Lock event-hold
// state) using case-insensitive key replacement.
func MergeCompletionMetadata(metadata, updates map[string]string) {
	if metadata == nil || len(updates) == 0 {
		return
	}
	for key, value := range updates {
		if value == "" || !completionMetadataKeyAllowed(key) {
			continue
		}
		for existing := range metadata {
			if strings.EqualFold(existing, key) {
				delete(metadata, existing)
			}
		}
		metadata[key] = value
	}
}

// ApplyCompletionMetadata overlays validated completion metadata, selects the
// authoritative ETag and records the logical actual size. All validation and
// publication ordering remain with the caller.
func ApplyCompletionMetadata(metadata, updates map[string]string, actualSize int64, calculatedETag string) map[string]string {
	if metadata == nil {
		metadata = make(map[string]string)
	}
	MergeCompletionMetadata(metadata, updates)
	if override := updates["etag"]; override != "" {
		metadata["etag"] = override
	} else if metadata["etag"] == "" {
		metadata["etag"] = calculatedETag
	}
	metadata[types.ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(actualSize, 10)
	return metadata
}

func completionMetadataKeyAllowed(key string) bool {
	lower := strings.ToLower(key)
	switch lower {
	case "etag",
		strings.ToLower(checksum.UploadIdentityMetadataKey),
		strings.ToLower(objectlock.EventHoldMetadataKey),
		strings.ToLower(xhttp.AmzObjectLockMode),
		strings.ToLower(xhttp.AmzObjectLockRetainUntilDate),
		strings.ToLower(xhttp.AmzObjectLockLegalHold),
		strings.ToLower(xhttp.AmzBucketReplicationStatus):
		return true
	}
	return false
}

func checksumBase64(_ checksum.Algorithm, digest []byte) string {
	return base64.StdEncoding.EncodeToString(digest)
}
