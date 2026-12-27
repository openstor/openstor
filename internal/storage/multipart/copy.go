// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package multipart

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// SelfCopyStorageRoute identifies how a same-key copy commits its result.
type SelfCopyStorageRoute uint8

const (
	// SelfCopyStorageRewrite commits through PutObject and owns the source
	// reader stream.
	SelfCopyStorageRewrite SelfCopyStorageRoute = iota
	// SelfCopyStorageInPlaceMetadata updates the selected existing version's
	// metadata without consuming the source reader stream.
	SelfCopyStorageInPlaceMetadata
	// SelfCopyStorageVersionReference creates a new version referencing the
	// existing data without consuming the source reader stream.
	SelfCopyStorageVersionReference
)

// ResolveSelfCopyStorageRoute returns the metadata-only route used by XL
// storage for a same-key copy. Every other combination falls through to a
// full PutObject rewrite. The request handler uses the same decision before
// pre-consuming a checksum recompute stream so exactly one consumer owns the
// source reader.
func ResolveSelfCopyStorageRoute(srcVersionID, dstVersionID string, dstVersioned bool, srcTransitionStatus string) SelfCopyStorageRoute {
	if dstVersionID != "" && srcVersionID == dstVersionID {
		return SelfCopyStorageInPlaceMetadata
	}
	if !dstVersioned && srcVersionID == "" {
		return SelfCopyStorageInPlaceMetadata
	}
	if dstVersioned && srcTransitionStatus == "" {
		return SelfCopyStorageVersionReference
	}
	return SelfCopyStorageRewrite
}

func findMetadataKey(metadata map[string]string, name string) (string, bool) {
	if _, ok := metadata[name]; ok {
		return name, true
	}
	for key := range metadata {
		if strings.EqualFold(key, name) {
			return key, true
		}
	}
	return "", false
}

func hasMetadataKeyFold(metadata map[string]string, name string) bool {
	for key := range metadata {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

// PreserveSelfCopyMetadata retains internal object state that belongs to the
// same logical object when a metadata replacement omits it. The metadata-only
// path also keeps the physical compression description attached to those bytes.
func PreserveSelfCopyMetadata(metadata, source map[string]string) error {
	return preserveSelfCopyMetadata(metadata, source, true)
}

// PreserveSelfCopyStateMetadata preserves logical object state for a full
// self-copy whose byte representation may be rewritten. Preserved logical
// part boundaries are rebound to the compacted destination representation.
func PreserveSelfCopyStateMetadata(metadata, source map[string]string, bucket, object string) error {
	if err := preserveSelfCopyMetadata(metadata, source, false); err != nil {
		return err
	}
	return MarkPreservedLogicalPartState(metadata, bucket, object)
}

var errLogicalPartStateIdentity = errors.New("logical part state requires a completed upload identity matching the destination")

// ValidateLogicalPartStateIdentity enforces the marker validator prerequisites:
// the destination metadata must carry a decodable completed upload identity for
// the same bucket and object.
func ValidateLogicalPartStateIdentity(metadata map[string]string, bucket, object string, expectedVersion ...string) error {
	key, ok := findMetadataKey(metadata, checksum.UploadIdentityMetadataKey)
	if !ok || metadata[key] == "" {
		return errLogicalPartStateIdentity
	}
	identity, err := checksum.DecodeUploadIdentity(metadata[key])
	if err != nil || !identity.Completed || identity.Bucket != bucket || identity.Object != object {
		return errLogicalPartStateIdentity
	}
	if identity.NullVersion != (identity.VersionID == types.NullVersionID) {
		return errLogicalPartStateIdentity
	}
	if len(expectedVersion) > 0 && identity.VersionID != expectedVersion[0] {
		return errLogicalPartStateIdentity
	}
	return nil
}

// MarkPreservedLogicalPartState records that the stored part state describes
// logical boundaries preserved by a full self-copy rewrite even when the
// destination storage compacts the physical object to one part or none.
func MarkPreservedLogicalPartState(metadata map[string]string, bucket, object string) error {
	if metadata == nil {
		return nil
	}
	clearPreservedLogicalPartState(metadata)
	partKey, ok := findMetadataKey(metadata, checksum.PartStateMetadataKey)
	if !ok || metadata[partKey] == "" {
		return nil
	}
	state, err := checksum.DecodePartState(metadata[partKey])
	if err != nil {
		return err
	}
	if len(state.Parts) <= 1 {
		// Single-part state needs no logical-boundary marker.
		return nil
	}
	if err = ValidateLogicalPartStateIdentity(metadata, bucket, object); err != nil {
		return err
	}
	metadata[checksum.LogicalPartStateMetadataKey] = checksum.LogicalPartStateMarker(metadata[partKey])
	return nil
}

func clearPreservedLogicalPartState(metadata map[string]string) {
	for key := range metadata {
		if strings.EqualFold(key, checksum.LogicalPartStateMetadataKey) {
			delete(metadata, key)
		}
	}
}

func preserveSelfCopyMetadata(metadata, source map[string]string, preserveRepresentation bool) error {
	if metadata == nil {
		return nil
	}
	checksumGroup := []string{
		checksum.ChecksumMetadataKey,
		checksum.PartStateMetadataKey,
		checksum.UploadIdentityMetadataKey,
		checksum.LogicalPartStateMetadataKey,
	}
	checksumGroupHandled := false
	for _, key := range checksumGroup {
		if hasMetadataKeyFold(metadata, key) {
			checksumGroupHandled = true
			break
		}
	}
	if !checksumGroupHandled {
		for _, key := range checksumGroup {
			for existing, value := range source {
				if strings.EqualFold(existing, key) {
					metadata[existing] = value
					break
				}
			}
		}
	}
	for key, value := range source {
		lower := strings.ToLower(key)
		preserved := lower == strings.ToLower("x-amz-object-lock-mode") ||
			lower == strings.ToLower("x-amz-object-lock-retain-until-date") ||
			lower == strings.ToLower("x-amz-object-lock-legal-hold") ||
			lower == strings.ToLower(types.EventHoldMetadataKey)
		if preserveRepresentation {
			preserved = preserved ||
				lower == strings.ToLower(types.ReservedMetadataPrefix+"compression") ||
				lower == strings.ToLower(types.ReservedMetadataPrefix+"actual-size")
		}
		if !preserved || hasMetadataKeyFold(metadata, key) {
			continue
		}
		metadata[key] = value
	}
	if key, ok := findMetadataKey(metadata, types.EventHoldMetadataKey); ok {
		sourceKey, sourceValue := findMetadataEntryFold(source, types.EventHoldMetadataKey)
		if sourceKey == "" || metadata[key] == sourceValue {
			normalized, err := types.NormalizeCopiedEventHoldMetadata(metadata[key])
			if err != nil {
				return err
			}
			metadata[key] = normalized
		}
	}
	return nil
}

func findMetadataEntryFold(metadata map[string]string, name string) (string, string) {
	for key, value := range metadata {
		if strings.EqualFold(key, name) {
			return key, value
		}
	}
	return "", ""
}

// SanitizeCrossCopyMetadata prevents source upload identity, stale event-hold
// state, object lock state, and invalid multipart checksum labels from leaking
// onto a new object. Only destination Object Lock metadata validated by the
// caller is applied after all source lock keys are removed. A legal CRC
// COMPOSITE multipart checksum is converted from stored part CRCs to a
// FULL_OBJECT checksum for the single-object destination.
func SanitizeCrossCopyMetadata(metadata map[string]string, dstBucket, dstObject string, logicalSize int64, destinationLockMetadata map[string]string) error {
	if metadata == nil {
		return nil
	}
	clearPreservedLogicalPartState(metadata)
	if key, ok := findMetadataKey(metadata, checksum.UploadIdentityMetadataKey); ok {
		identity, err := checksum.DecodeUploadIdentity(metadata[key])
		if err != nil || !identity.Completed || identity.Bucket != dstBucket || identity.Object != dstObject {
			delete(metadata, key)
		}
	}
	for _, lockKey := range []string{xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate, xhttp.AmzObjectLockLegalHold, types.EventHoldMetadataKey} {
		for key := range metadata {
			if strings.EqualFold(key, lockKey) {
				delete(metadata, key)
			}
		}
	}
	for key, value := range destinationLockMetadata {
		if value == "" {
			continue
		}
		switch {
		case strings.EqualFold(key, xhttp.AmzObjectLockMode):
			metadata[strings.ToLower(xhttp.AmzObjectLockMode)] = value
		case strings.EqualFold(key, xhttp.AmzObjectLockRetainUntilDate):
			metadata[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = value
		case strings.EqualFold(key, xhttp.AmzObjectLockLegalHold):
			metadata[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = value
		case strings.EqualFold(key, types.EventHoldMetadataKey):
			metadata[types.EventHoldMetadataKey] = value
		}
	}
	checksumKey, hasChecksum := findMetadataKey(metadata, checksum.ChecksumMetadataKey)
	partKey, hasPartState := findMetadataKey(metadata, checksum.PartStateMetadataKey)
	if !hasChecksum {
		if hasPartState {
			delete(metadata, partKey)
		}
		return nil
	}
	final, err := checksum.DecodeChecksumMetadata(metadata[checksumKey])
	if err != nil {
		delete(metadata, checksumKey)
		if hasPartState {
			delete(metadata, partKey)
		}
		return nil
	}
	var state checksum.PartState
	stateValid := false
	if hasPartState {
		if decoded, decodeErr := checksum.DecodePartState(metadata[partKey]); decodeErr == nil {
			state = decoded
			stateValid = true
		}
	}
	switch final.Type {
	case checksum.FULL_OBJECT:
		if stateValid && singlePartStateMatches(state, final.Algorithm, checksum.FULL_OBJECT, logicalSize) {
			return nil
		}
		if final.Algorithm.SupportsFullObject() && logicalSize >= 0 {
			if raw, decodeErr := final.Algorithm.Decode(final.Digest); decodeErr == nil {
				if encoded, encodeErr := encodeSinglePartState(final.Algorithm, logicalSize, raw); encodeErr == nil {
					metadata[checksum.PartStateMetadataKey] = encoded
					if hasPartState && partKey != checksum.PartStateMetadataKey {
						delete(metadata, partKey)
					}
					return nil
				}
			}
		}
		if hasPartState {
			delete(metadata, partKey)
		}
	case checksum.COMPOSITE:
		if final.Algorithm.SupportsFullObject() && stateValid && state.Algorithm == final.Algorithm && partStateCoversObject(state, logicalSize) {
			combined, combineErr := final.Algorithm.FullObject(state.Parts)
			if combineErr == nil {
				encodedChecksum, encodeErr := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
					Algorithm: final.Algorithm, Type: checksum.FULL_OBJECT, Digest: combined,
				})
				raw, decodeErr := final.Algorithm.Decode(combined)
				if encodeErr == nil && decodeErr == nil {
					if encodedState, stateErr := encodeSinglePartState(final.Algorithm, logicalSize, raw); stateErr == nil {
						if checksumKey != checksum.ChecksumMetadataKey {
							delete(metadata, checksumKey)
						}
						metadata[checksum.ChecksumMetadataKey] = encodedChecksum
						if hasPartState && partKey != checksum.PartStateMetadataKey {
							delete(metadata, partKey)
						}
						metadata[checksum.PartStateMetadataKey] = encodedState
						return nil
					}
				}
			}
		}
		// Never relabel a COMPOSITE value as FULL_OBJECT without recomputation.
		delete(metadata, checksumKey)
		if hasPartState {
			delete(metadata, partKey)
		}
	}
	return nil
}

func singlePartStateMatches(state checksum.PartState, algorithm checksum.Algorithm, kind checksum.ChecksumType, logicalSize int64) bool {
	return state.Algorithm == algorithm && state.Type == kind && len(state.Parts) == 1 &&
		state.Parts[0].Number == 1 && (logicalSize < 0 || state.Parts[0].Size == logicalSize)
}

func partStateCoversObject(state checksum.PartState, logicalSize int64) bool {
	if len(state.Parts) == 0 || logicalSize < 0 {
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

func encodeSinglePartState(algorithm checksum.Algorithm, logicalSize int64, rawDigest []byte) (string, error) {
	return checksum.EncodePartState(checksum.PartState{
		Algorithm: algorithm,
		Type:      checksum.FULL_OBJECT,
		Parts:     []checksum.PartChecksum{{Number: 1, Size: logicalSize, Digest: rawDigest}},
	})
}

// EnsureFreshUploadIdentity gives a cross-object copy its own upload identity
// when no authoritative destination identity is already present.
func EnsureFreshUploadIdentity(metadata map[string]string, bucket, object, versionID string, nullVersion bool, initiated time.Time, storageClass string) error {
	if metadata == nil {
		return nil
	}
	if key, ok := findMetadataKey(metadata, checksum.UploadIdentityMetadataKey); ok {
		if identity, err := checksum.DecodeUploadIdentity(metadata[key]); err == nil && identity.Completed && identity.Bucket == bucket && identity.Object == object {
			return nil
		}
		delete(metadata, key)
	}
	if initiated.IsZero() {
		initiated = types.UTCNow()
	}
	initiated = initiated.UTC()
	encoded, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
		UploadID:     types.MustGetUUID(),
		Bucket:       bucket,
		Object:       object,
		VersionID:    versionID,
		NullVersion:  nullVersion,
		Initiated:    initiated,
		StorageClass: storageClass,
		Completed:    true,
	})
	if err != nil {
		return err
	}
	metadata[checksum.UploadIdentityMetadataKey] = encoded
	return nil
}

// BindUploadIdentityVersion rebinds the selected destination version ID into
// a completed copy identity after storage allocates or selects the actual
// destination version under its write lock. A self-copy preserves the logical
// upload identity while replacing its version selection; a cross-copy also
// fills a freshly created identity.
func BindUploadIdentityVersion(metadata map[string]string, bucket, object, versionID string, nullVersion bool) error {
	if metadata == nil {
		return nil
	}
	key, ok := findMetadataKey(metadata, checksum.UploadIdentityMetadataKey)
	if !ok {
		return nil
	}
	identity, err := checksum.DecodeUploadIdentity(metadata[key])
	if err != nil {
		return err
	}
	if !identity.Completed || identity.Bucket != bucket || identity.Object != object {
		return nil
	}
	if nullVersion || versionID == types.NullVersionID {
		identity.VersionID = types.NullVersionID
		identity.NullVersion = true
	} else {
		identity.VersionID = versionID
		identity.NullVersion = false
	}
	encoded, err := checksum.EncodeUploadIdentity(identity)
	if err != nil {
		return err
	}
	metadata[key] = encoded
	return nil
}

// LogicalCopySize returns the logical plaintext size carried by the copy
// reader without re-deriving it from representation metadata that the handler
// may already have rewritten for the destination. Negative means metadata
// describes an encrypted representation whose physical size differs.
func LogicalCopySize(info types.ObjectInfo) int64 {
	readerSize := int64(-1)
	if info.PutObjReader != nil {
		readerSize = info.PutObjReader.ActualSize()
		if readerSize > 0 {
			return readerSize
		}
	}
	if raw := copyMetadataValueFold(info.UserDefined, types.ReservedMetadataPrefix+"actual-size"); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return parsed
		}
		return -1
	}
	encrypted := false
	for key := range info.UserDefined {
		lower := strings.ToLower(key)
		if strings.Contains(lower, "server-side-encryption") || strings.Contains(lower, "encrypted-multipart") {
			encrypted = true
			break
		}
	}
	if encrypted {
		if readerSize == 0 && info.Size == 0 {
			return 0
		}
		return -1
	}
	return info.Size
}

func copyMetadataValueFold(metadata map[string]string, name string) string {
	for key, value := range metadata {
		if strings.EqualFold(key, name) {
			return value
		}
	}
	return ""
}
