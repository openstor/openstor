// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package checksum

import (
	"strings"
)

// LogicalPartStateIdentityError reports that a preserved logical part-state
// marker lacks a completed destination upload identity.
type LogicalPartStateIdentityError string

// Error returns the logical part-state identity validation failure.
func (e LogicalPartStateIdentityError) Error() string { return string(e) }

// ErrLogicalPartStateIdentity is the canonical validation failure returned
// when a logical part-state marker cannot be bound to the destination object.
const ErrLogicalPartStateIdentity LogicalPartStateIdentityError = "logical part state requires a completed upload identity matching the destination"

// NullUploadIdentity reports whether the identity belongs to a suspended-null upload.
func NullUploadIdentity(encoded string) bool {
	identity, err := DecodeUploadIdentity(encoded)
	return err == nil && identity.NullVersion
}

// SameUploadIdentity reports whether two versioned records describe the same
// logical upload, allowing its in-progress-to-completed metadata transition.
func SameUploadIdentity(left, right string) bool {
	if left == "" || right == "" {
		return false
	}
	leftIdentity, leftErr := DecodeUploadIdentity(left)
	rightIdentity, rightErr := DecodeUploadIdentity(right)
	if leftErr != nil || rightErr != nil {
		return false
	}
	return leftIdentity.UploadID == rightIdentity.UploadID && leftIdentity.Bucket == rightIdentity.Bucket &&
		leftIdentity.Object == rightIdentity.Object && leftIdentity.VersionID == rightIdentity.VersionID &&
		leftIdentity.NullVersion == rightIdentity.NullVersion && leftIdentity.Initiated.Equal(rightIdentity.Initiated)
}

// ValidateLogicalPartStateIdentity enforces the marker validator prerequisites:
// the destination metadata must carry a decodable completed upload identity for
// the same bucket and object.
func ValidateLogicalPartStateIdentity(metadata map[string]string, bucket, object string, expectedVersion ...string) error {
	value := ""
	found := false
	if metadata != nil {
		if raw, ok := metadata[UploadIdentityMetadataKey]; ok {
			value, found = raw, true
		} else {
			for key, raw := range metadata {
				if strings.EqualFold(key, UploadIdentityMetadataKey) {
					value, found = raw, true
					break
				}
			}
		}
	}
	if !found || value == "" {
		return ErrLogicalPartStateIdentity
	}
	identity, err := DecodeUploadIdentity(value)
	if err != nil || !identity.Completed || identity.Bucket != bucket || identity.Object != object {
		return ErrLogicalPartStateIdentity
	}
	if identity.NullVersion != (identity.VersionID == "null") {
		return ErrLogicalPartStateIdentity
	}
	if len(expectedVersion) > 0 && identity.VersionID != expectedVersion[0] {
		return ErrLogicalPartStateIdentity
	}
	return nil
}

// StateMatchesSinglePart reports whether state is exactly one logical part
// covering the destination object.
func StateMatchesSinglePart(state PartState, algorithm Algorithm, kind ChecksumType, logicalSize int64) bool {
	return state.Algorithm == algorithm && state.Type == kind && len(state.Parts) == 1 &&
		state.Parts[0].Number == 1 && (logicalSize < 0 || state.Parts[0].Size == logicalSize)
}

// PartStateCoversObject reports whether state describes consecutive logical
// parts whose sizes exactly cover logicalSize.
func PartStateCoversObject(state PartState, logicalSize int64) bool {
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

// EncodeSinglePartState encodes one full-object part state whose digest covers
// logicalSize bytes.
func EncodeSinglePartState(algorithm Algorithm, logicalSize int64, rawDigest []byte) (string, error) {
	return EncodePartState(PartState{
		Algorithm: algorithm,
		Type:      FULL_OBJECT,
		Parts:     []PartChecksum{{Number: 1, Size: logicalSize, Digest: rawDigest}},
	})
}

// CrossCopyChecksumConversion is the canonical destination checksum metadata
// for a cross-object copy whose destination is one full object.
type CrossCopyChecksumConversion struct {
	Algorithm           Algorithm
	ChecksumMetadata    string
	HasChecksumMetadata bool
	PartState           string
	HasPartState        bool
}

// ConvertCrossCopyChecksum converts persisted source checksum state into the
// canonical single-object destination state. A COMPOSITE value is never
// relabeled without recomputation; it converts only when stored part state
// covers logicalSize.
func ConvertCrossCopyChecksum(sourceChecksum ChecksumMetadata, sourceState PartState, hasSourceState bool, logicalSize int64) (CrossCopyChecksumConversion, bool) {
	result := CrossCopyChecksumConversion{Algorithm: sourceChecksum.Algorithm}
	switch sourceChecksum.Type {
	case FULL_OBJECT:
		encoded, err := EncodeChecksumMetadata(sourceChecksum)
		if err != nil {
			return CrossCopyChecksumConversion{}, false
		}
		result.ChecksumMetadata = encoded
		result.HasChecksumMetadata = true
		if hasSourceState && StateMatchesSinglePart(sourceState, sourceChecksum.Algorithm, FULL_OBJECT, logicalSize) {
			if encodedState, encodeErr := EncodePartState(sourceState); encodeErr == nil {
				result.PartState = encodedState
				result.HasPartState = true
			}
			return result, true
		}
		if sourceChecksum.Algorithm.SupportsFullObject() && logicalSize >= 0 {
			if raw, decodeErr := sourceChecksum.Algorithm.Decode(sourceChecksum.Digest); decodeErr == nil {
				if encodedState, encodeErr := EncodeSinglePartState(sourceChecksum.Algorithm, logicalSize, raw); encodeErr == nil {
					result.PartState = encodedState
					result.HasPartState = true
				}
			}
		}
		return result, true
	case COMPOSITE:
		if !sourceChecksum.Algorithm.SupportsFullObject() || !hasSourceState ||
			sourceState.Algorithm != sourceChecksum.Algorithm || !PartStateCoversObject(sourceState, logicalSize) {
			return CrossCopyChecksumConversion{}, false
		}
		combined, err := sourceChecksum.Algorithm.FullObject(sourceState.Parts)
		if err != nil {
			return CrossCopyChecksumConversion{}, false
		}
		final := ChecksumMetadata{Algorithm: sourceChecksum.Algorithm, Type: FULL_OBJECT, Digest: combined}
		encoded, err := EncodeChecksumMetadata(final)
		if err != nil {
			return CrossCopyChecksumConversion{}, false
		}
		raw, err := sourceChecksum.Algorithm.Decode(combined)
		if err != nil {
			return CrossCopyChecksumConversion{}, false
		}
		encodedState, err := EncodeSinglePartState(sourceChecksum.Algorithm, logicalSize, raw)
		if err != nil {
			return CrossCopyChecksumConversion{}, false
		}
		result.ChecksumMetadata = encoded
		result.HasChecksumMetadata = true
		result.PartState = encodedState
		result.HasPartState = true
		return result, true
	default:
		return CrossCopyChecksumConversion{}, false
	}
}

// RecomputeCopyPartSizes returns the logical part sizes for a copy stream that
// recomputes checksums from source bytes.
func RecomputeCopyPartSizes(sourceState PartState, hasSourceState bool, logicalSize int64) []int64 {
	if hasSourceState && logicalSize >= 0 && PartStateCoversObject(sourceState, logicalSize) {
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
