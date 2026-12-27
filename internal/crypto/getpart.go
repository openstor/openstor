// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package crypto

import (
	"errors"
	"strconv"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// ValidateReadEncryption rejects stored SSE-C uploads after the caller has
// been authorized for the resolved upload identity.
func ValidateReadEncryption(metadata map[string]string, identity checksum.UploadIdentity, bucket, object string) error {
	if SSEC.IsEncrypted(metadata) || SSEC.IsEncrypted(identity.Encryption) {
		return types.InvalidArgument{
			Bucket: bucket, Object: object, Err: errors.New("SSE-C is not supported for GetPart"),
		}
	}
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
	if _, encrypted := IsEncrypted(base.UserDefined); encrypted {
		part.Size = EncryptedSize(types.ObjectInfo{Size: item.Size})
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
	if _, encrypted := IsEncrypted(info.UserDefined); encrypted {
		// The selected part is described as its own encrypted multipart part so
		// decryption size validation uses the part geometry, never the whole
		// compacted object representation.
		info.UserDefined[MetaMultipart] = ""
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
