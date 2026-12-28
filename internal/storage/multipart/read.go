// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package multipart

import (
	"errors"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// ValidateReadIdentity resolves the persisted upload identity for a GetPart
// request and enforces the completed state, query version consistency and the
// explicit SSE-C exclusion. Caller-supplied version IDs never select data.
func ValidateReadIdentity(metadata map[string]string, bucket, object, uploadID, queryVersionID string, completed bool) (checksum.UploadIdentity, error) {
	identity, found, err := Identity(metadata, bucket, object, uploadID)
	if err != nil {
		return checksum.UploadIdentity{}, err
	}
	if !found || identity.Completed != completed {
		return checksum.UploadIdentity{}, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	if queryVersionID != "" && queryVersionID != identity.VersionID {
		return checksum.UploadIdentity{}, types.InvalidVersionID{Bucket: bucket, Object: object, VersionID: queryVersionID}
	}
	return identity, nil
}

// LogicalPartGeometryFunc maps a logical checksum part to its physical object-part geometry.
type LogicalPartGeometryFunc func(checksum.PartChecksum) types.ObjectPartInfo

// ResolveCompletedPart selects one logical part from completed multipart state,
// using the supplied geometry callback for a preserved logical marker. Callers
// retain their engine-specific final-size checks and reader/precondition order.
func ResolveCompletedPart(state checksum.PartState, metadata map[string]string, physicalParts []types.ObjectPartInfo, bucket, object, uploadID string, partNumber int, logicalGeometry LogicalPartGeometryFunc) (types.ObjectPartInfo, checksum.PartChecksum, int64, error) {
	if err := ValidateConsecutiveCompletedParts(state, bucket, object, uploadID); err != nil {
		return types.ObjectPartInfo{}, checksum.PartChecksum{}, 0, err
	}
	rawState := MetadataValue(metadata, checksum.PartStateMetadataKey)
	marker := MetadataValue(metadata, checksum.LogicalPartStateMetadataKey)
	if marker != "" {
		if marker != checksum.LogicalPartStateMarker(rawState) {
			return types.ObjectPartInfo{}, checksum.PartChecksum{}, 0, types.InvalidPart{PartNumber: partNumber}
		}
		if logicalGeometry == nil {
			return types.ObjectPartInfo{}, checksum.PartChecksum{}, 0, types.InvalidArgument{Bucket: bucket, Object: object, Err: errors.New("logical part geometry is required")}
		}
		var offset int64
		for _, item := range state.Parts {
			if item.Number == partNumber {
				return logicalGeometry(item), item, offset, nil
			}
			offset += item.Size
		}
		return types.ObjectPartInfo{}, checksum.PartChecksum{}, 0, types.NoSuchPart{Bucket: bucket, Object: object, UploadID: uploadID, PartNumber: partNumber}
	}
	if err := ValidatePhysicalPartState(state, physicalParts, bucket, object); err != nil {
		return types.ObjectPartInfo{}, checksum.PartChecksum{}, 0, err
	}
	checksumPart, ok := SelectPartChecksum(state, partNumber)
	if !ok {
		return types.ObjectPartInfo{}, checksum.PartChecksum{}, 0, types.NoSuchPart{Bucket: bucket, Object: object, UploadID: uploadID, PartNumber: partNumber}
	}
	offset, selected, found := PartOffset(physicalParts, partNumber)
	if !found {
		return types.ObjectPartInfo{}, checksum.PartChecksum{}, 0, types.NoSuchPart{Bucket: bucket, Object: object, UploadID: uploadID, PartNumber: partNumber}
	}
	return selected, checksumPart, offset, nil
}

// DecodePartStateForRead decodes the persisted multipart checksum state when present.
func DecodePartStateForRead(metadata map[string]string) (checksum.PartState, bool, error) {
	encoded := metadata[checksum.PartStateMetadataKey]
	if encoded == "" {
		return checksum.PartState{}, false, nil
	}
	state, err := checksum.DecodePartState(encoded)
	if err != nil {
		return checksum.PartState{}, false, err
	}
	return state, true, nil
}

// SelectPartChecksum returns the checksum entry for one part when present.
func SelectPartChecksum(state checksum.PartState, partNumber int) (checksum.PartChecksum, bool) {
	for _, part := range state.Parts {
		if part.Number == partNumber {
			return part, true
		}
	}
	return checksum.PartChecksum{}, false
}

// ValidateConsecutiveCompletedParts rejects a completed part list whose part
// numbers are not strictly ascending adjacent values.
func ValidateConsecutiveCompletedParts(state checksum.PartState, bucket, object, uploadID string) error {
	if len(state.Parts) == 0 {
		return types.InvalidArgument{Bucket: bucket, Object: object, Err: errors.New("completed multipart upload has no parts")}
	}
	for i, part := range state.Parts {
		if part.Number < 1 || part.Number > types.MaxPartID || (i > 0 && part.Number != state.Parts[i-1].Number+1) {
			return types.InvalidPart{PartNumber: part.Number, ExpETag: uploadID}
		}
	}
	return nil
}

// ValidatePhysicalPartState verifies persisted logical part checksums match
// the physical compacted-or-expanded part list before any bytes are removed.
func ValidatePhysicalPartState(state checksum.PartState, parts []types.ObjectPartInfo, bucket, object string) error {
	if len(parts) == 0 || len(parts) != len(state.Parts) {
		return types.InvalidArgument{Bucket: bucket, Object: object, Err: errors.New("completed multipart part state does not match stored parts")}
	}
	for i, checksumPart := range state.Parts {
		part := parts[i]
		if part.Number != checksumPart.Number || part.Size < 0 || part.ActualSize != checksumPart.Size {
			return types.InvalidPart{PartNumber: checksumPart.Number}
		}
	}
	return nil
}

// PartOffset returns the logical byte offset of a selected part and its
// physical description from an ordered part list.
func PartOffset(parts []types.ObjectPartInfo, partNumber int) (int64, types.ObjectPartInfo, bool) {
	var offset int64
	for _, part := range parts {
		if part.Number == partNumber {
			return offset, part, true
		}
		if part.ActualSize < 0 || part.ActualSize > int64(^uint64(0)>>1)-offset {
			return 0, types.ObjectPartInfo{}, false
		}
		offset += part.ActualSize
	}
	return 0, types.ObjectPartInfo{}, false
}

// RemovePartChecksum drops a stale persisted digest when a part writer does
// not provide a new finalizer, so bytes and checksum can never differ.
func RemovePartChecksum(metadata map[string]string, partNumber int) error {
	if metadata == nil || metadata[checksum.PartStateMetadataKey] == "" {
		return nil
	}
	state, err := checksum.DecodePartState(metadata[checksum.PartStateMetadataKey])
	if err != nil {
		return err
	}
	kept := state.Parts[:0]
	for _, part := range state.Parts {
		if part.Number != partNumber {
			kept = append(kept, part)
		}
	}
	state.Parts = kept
	encoded, err := checksum.EncodePartState(state)
	if err != nil {
		return err
	}
	metadata[checksum.PartStateMetadataKey] = encoded
	return nil
}

// MetadataValue returns a metadata value case-insensitively.
func MetadataValue(metadata map[string]string, name string) string {
	return types.MetadataValueFold(metadata, name)
}

// AbsolutePartRange maps a range within a logical part to the matching range
// over the full completed object. A nil range selects the entire part.
func AbsolutePartRange(rs *types.HTTPRangeSpec, offset, partSize int64) (*types.HTTPRangeSpec, error) {
	if offset < 0 || partSize <= 0 {
		return nil, types.ErrInvalidRange
	}
	if rs == nil {
		return &types.HTTPRangeSpec{Start: offset, End: offset + partSize - 1}, nil
	}
	start, length, err := rs.GetOffsetLength(partSize)
	if err != nil {
		return nil, err
	}
	if length <= 0 {
		return nil, types.ErrInvalidRange
	}
	return &types.HTTPRangeSpec{Start: offset + start, End: offset + start + length - 1}, nil
}
