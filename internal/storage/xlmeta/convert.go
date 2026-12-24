/*
 * MinIO Cloud Storage, (C) 2016-2019 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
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

package xlmeta

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/bucket/replication"
)

// ToObjectInfoOptions supplies caller-owned versioning and storage-class
// configuration to the FileInfo-to-ObjectInfo converter.
type ToObjectInfoOptions struct {
	Versioned           bool
	VersionSuspended    bool
	DefaultStorageClass string
}

// ToObjectInfo converts FileInfo metadata into an ObjectInfo snapshot.
func ToObjectInfo(fi types.FileInfo, bucket, object string, opts ToObjectInfoOptions) types.ObjectInfo {
	object = types.DecodeDirObject(object)
	versionID := fi.VersionID
	if (opts.Versioned || opts.VersionSuspended) && versionID == "" {
		versionID = types.NullVersionID
	}

	objInfo := types.ObjectInfo{
		IsDir:            types.HasSuffix(object, types.SlashSeparator),
		Bucket:           bucket,
		Name:             object,
		VersionID:        versionID,
		IsLatest:         fi.IsLatest,
		DeleteMarker:     fi.Deleted,
		Size:             fi.Size,
		ModTime:          fi.ModTime,
		ContentType:      fi.Metadata["content-type"],
		ContentEncoding:  fi.Metadata["content-encoding"],
		NumVersions:      fi.NumVersions,
		SuccessorModTime: fi.SuccessorModTime,
	}

	var (
		t time.Time
		e error
	)
	if exp, ok := fi.Metadata["expires"]; ok {
		if t, e = time.Parse(http.TimeFormat, exp); e == nil {
			objInfo.Expires = t.UTC()
		}
	}
	objInfo.BackendType = types.BackendErasure
	objInfo.ETag = ExtractETag(fi.Metadata)
	if tags := fi.Metadata[xhttp.AmzObjectTagging]; len(tags) != 0 {
		objInfo.UserTags = tags
	}
	objInfo.ReplicationStatus = replication.StatusType(fi.Metadata[xhttp.AmzBucketReplicationStatus])
	if fi.Deleted {
		objInfo.ReplicationStatus = replication.StatusType(fi.DeleteMarkerReplicationStatus)
	}
	objInfo.TransitionStatus = fi.TransitionStatus
	objInfo.TransitionedObject = ParseTransitionedObject(fi.Metadata)
	objInfo.UserDefined = CleanMetadata(fi.Metadata)
	objInfo.Parts = fi.Parts
	if fi.TransitionStatus == lifecycle.TransitionComplete {
		if parts := ParseTransitionRestoreParts(fi.Metadata); parts != nil {
			objInfo.Parts = parts
		}
	}
	if sc, ok := fi.Metadata[xhttp.AmzStorageClass]; ok {
		objInfo.StorageClass = sc
	} else {
		objInfo.StorageClass = opts.DefaultStorageClass
	}
	if !fi.Deleted && fi.TransitionStatus == lifecycle.TransitionComplete && objInfo.TransitionedObject != nil && objInfo.TransitionedObject.StorageClass != "" {
		objInfo.StorageClass = objInfo.TransitionedObject.StorageClass
	}
	objInfo.VersionPurgeStatus = fi.VersionPurgeStatus
	if ongoing, exp, err := ParseRestoreHeaderFromMeta(fi.Metadata); err == nil {
		objInfo.RestoreOngoing = ongoing
		objInfo.RestoreExpires = exp
	}
	return objInfo
}

// CleanMetadata removes internal metadata fields from a copy.
func CleanMetadata(metadata map[string]string) map[string]string {
	metadata = RemoveStandardStorageClass(metadata)
	return CleanMetadataKeys(metadata, "md5Sum", "etag", "expires", xhttp.AmzObjectTagging, "last-modified")
}

// RemoveStandardStorageClass filters the STANDARD storage class field.
func RemoveStandardStorageClass(metadata map[string]string) map[string]string {
	if metadata[xhttp.AmzStorageClass] == "STANDARD" {
		delete(metadata, xhttp.AmzStorageClass)
	}
	return metadata
}

// CleanMetadataKeys returns a copy with the named keys removed.
func CleanMetadataKeys(metadata map[string]string, keyNames ...string) map[string]string {
	var newMeta = make(map[string]string, len(metadata))
	for k, v := range metadata {
		skip := false
		for _, key := range keyNames {
			if k == key {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		newMeta[k] = v
	}
	return newMeta
}

// ExtractETag extracts the persisted ETag from metadata.
func ExtractETag(metadata map[string]string) string {
	etag, ok := metadata["md5Sum"]
	if !ok {
		etag = metadata["etag"]
	}
	return etag
}

// ParseTransitionedObject parses and validates a persisted transition reference.
func ParseTransitionedObject(meta map[string]string) *types.TransitionedObject {
	var ref types.TransitionedObject
	if json.Unmarshal([]byte(meta[types.TransitionReferenceKey]), &ref) != nil || !ref.Validate() {
		return nil
	}
	return &ref
}

// SetTransitionedObject stores a validated transition reference.
func SetTransitionedObject(meta map[string]string, ref *types.TransitionedObject) error {
	if ref == nil {
		return nil
	}
	if !ref.Validate() || meta == nil {
		return fmt.Errorf("invalid transition reference")
	}
	data, err := json.Marshal(ref)
	if err == nil {
		meta[types.TransitionReferenceKey] = string(data)
	}
	return err
}

// SetTransitionRestoreParts stores logical restore part boundaries.
func SetTransitionRestoreParts(meta map[string]string, source *types.ObjectInfo) error {
	if source == nil || len(source.Parts) == 0 {
		return nil
	}
	if !ValidTransitionRestoreParts(source.Parts, source.Size) {
		return types.ErrInvalidArgument
	}
	data, err := json.Marshal(source.Parts)
	if err != nil {
		return err
	}
	meta[types.TransitionRestorePartsKey] = string(data)
	return nil
}

// ParseTransitionRestoreParts parses and validates logical restore parts.
func ParseTransitionRestoreParts(meta map[string]string) []types.ObjectPartInfo {
	data := meta[types.TransitionRestorePartsKey]
	if data == "" {
		return nil
	}
	var parts []types.ObjectPartInfo
	if json.Unmarshal([]byte(data), &parts) != nil {
		return nil
	}
	if !ValidTransitionRestoreParts(parts, -1) {
		return nil
	}
	return parts
}

// ValidTransitionRestoreParts validates ordered logical restore parts.
func ValidTransitionRestoreParts(parts []types.ObjectPartInfo, expectedSize int64) bool {
	if len(parts) == 0 || len(parts) > types.MaxPartID {
		return false
	}
	var size int64
	previous := 0
	for _, part := range parts {
		if part.Number <= previous || part.Number > types.MaxPartID || part.Size < 0 || part.ActualSize < 0 || part.Size > int64(^uint64(0)>>1)-size {
			return false
		}
		size += part.Size
		previous = part.Number
	}
	return expectedSize < 0 || size == expectedSize
}

// SameTransitionSource compares source identity for transition operations.
func SameTransitionSource(current types.ObjectInfo, expected *types.ObjectInfo) bool {
	if expected == nil {
		return true
	}
	version := func(v string) string {
		if v == types.NullVersionID {
			return ""
		}
		return v
	}
	return !current.DeleteMarker && version(current.VersionID) == version(expected.VersionID) &&
		current.ModTime.Equal(expected.ModTime) && current.ETag == expected.ETag && current.Size == expected.Size
}

// RemoveRestoreHeader removes any x-amz-restore key case-insensitively.
func RemoveRestoreHeader(meta map[string]string) {
	for key := range meta {
		if strings.EqualFold(key, "x-amz-restore") {
			delete(meta, key)
		}
	}
}

// ClearTransitionMetadata removes transition/restore metadata entries.
func ClearTransitionMetadata(meta map[string]string) {
	for key := range meta {
		lower := strings.ToLower(key)
		if strings.HasPrefix(lower, types.ReservedMetadataPrefixLower+"transition-") || strings.HasPrefix(lower, types.ReservedMetadataPrefixLower+"restore-") {
			delete(meta, key)
		}
	}
	RemoveRestoreHeader(meta)
}

// TransitionHasLocalData reports whether a transitioned version has local data.
func TransitionHasLocalData(fi types.FileInfo) bool {
	if fi.TransitionStatus != lifecycle.TransitionComplete {
		return true
	}
	ongoing, expiry, err := ParseRestoreHeaderFromMeta(fi.Metadata)
	return err == nil && !ongoing && !expiry.IsZero() && time.Now().UTC().Before(expiry)
}

// ParseRestoreHeaderFromMeta parses the x-amz-restore metadata header.
func ParseRestoreHeaderFromMeta(meta map[string]string) (ongoing bool, expiry time.Time, err error) {
	restoreHdr, ok := meta[xhttp.AmzRestore]
	if !ok {
		return ongoing, expiry, fmt.Errorf("x-amz-restore header not found")
	}
	rslc := strings.SplitN(restoreHdr, ",", 2)
	if len(rslc) == 1 && strings.TrimSpace(rslc[0]) == "ongoing-request=true" {
		return true, time.Time{}, nil
	}
	if len(rslc) != 2 {
		return ongoing, expiry, fmt.Errorf("x-amz-restore header malformed")
	}
	rstatusSlc := strings.SplitN(rslc[0], "=", 2)
	if len(rstatusSlc) != 2 {
		return ongoing, expiry, fmt.Errorf("x-amz-restore header malformed")
	}
	rExpSlc := strings.SplitN(rslc[1], "=", 2)
	if len(rExpSlc) != 2 {
		return ongoing, expiry, fmt.Errorf("x-amz-restore header malformed")
	}
	expiry, err = time.Parse(http.TimeFormat, rExpSlc[1])
	if err != nil {
		return
	}
	return rstatusSlc[1] == "true", expiry, nil
}
