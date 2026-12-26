// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package multipart

import (
	"errors"
	"strconv"
	"time"

	"github.com/openstor/openstor/internal/crypto"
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

// ValidateReadEncryption rejects stored SSE-C uploads after the caller has
// been authorized for the resolved upload identity.
func ValidateReadEncryption(metadata map[string]string, identity checksum.UploadIdentity, bucket, object string) error {
	if crypto.SSEC.IsEncrypted(metadata) || crypto.SSEC.IsEncrypted(identity.Encryption) {
		return types.InvalidArgument{
			Bucket: bucket, Object: object, Err: errors.New("SSE-C is not supported for GetPart"),
		}
	}
	return nil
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

// LogicalPartGeometry describes one logical part preserved across a compacted
// self-copy rewrite. Encrypted objects use the standalone encrypted size of the
// logical part so size calculation never interprets logical plaintext as an
// encrypted physical length.
func LogicalPartGeometry(base types.ObjectInfo, item checksum.PartChecksum, etag string) types.ObjectPartInfo {
	part := types.ObjectPartInfo{
		ETag:       etag,
		Number:     item.Number,
		Size:       item.Size,
		ActualSize: item.Size,
	}
	if _, encrypted := crypto.IsEncrypted(base.UserDefined); encrypted {
		part.Size = crypto.EncryptedSize(types.ObjectInfo{Size: item.Size})
	}
	return part
}

// PartObjectInfoForRead builds the selected part's logical ObjectInfo and
// retains encryption/compression and internal identity metadata for the HTTP
// reader while exposing only the selected part's header identity.
func PartObjectInfoForRead(base types.ObjectInfo, identity checksum.UploadIdentity, part types.ObjectPartInfo, modTime time.Time) types.ObjectInfo {
	info := base
	info.UserDefined = types.CloneMSS(base.UserDefined)
	if info.UserDefined == nil {
		info.UserDefined = make(map[string]string)
	}
	info.UserDefined[types.ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(part.ActualSize, 10)
	if _, encrypted := crypto.IsEncrypted(info.UserDefined); encrypted {
		// The selected part is described as its own encrypted multipart part so
		// decryption size validation uses the part geometry, never the whole
		// compacted object representation.
		info.UserDefined[crypto.MetaMultipart] = ""
	}
	info.Parts = []types.ObjectPartInfo{part}
	info.ETag = part.ETag
	info.VersionID = identity.VersionID
	info.Size = part.Size
	if identity.StorageClass != "" {
		info.StorageClass = identity.StorageClass
	}
	if !modTime.IsZero() {
		info.ModTime = modTime
	}
	return info
}

// MetadataValue returns a metadata value case-insensitively.
func MetadataValue(metadata map[string]string, name string) string {
	if key, ok := findMetadataKey(metadata, name); ok {
		return metadata[key]
	}
	return ""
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
