/*
 * MinIO Cloud Storage, (C) 2016-2020 MinIO, Inc.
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

package types

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
)

// CleanMetadata removes internal metadata fields from a copy.
func CleanMetadata(metadata map[string]string) map[string]string {
	metadata = RemoveStandardStorageClass(metadata)
	return CleanMetadataKeys(metadata, "md5Sum", "etag", "expires", "x-amz-tagging", "last-modified")
}

// RemoveStandardStorageClass filters the STANDARD storage class field.
func RemoveStandardStorageClass(metadata map[string]string) map[string]string {
	if metadata["x-amz-storage-class"] == "STANDARD" {
		delete(metadata, "x-amz-storage-class")
	}
	return metadata
}

// CleanMetadataKeys returns a copy with the named keys removed.
func CleanMetadataKeys(metadata map[string]string, keyNames ...string) map[string]string {
	newMeta := make(map[string]string, len(metadata))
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

// SameTransitionSource compares source identity for transition operations.
func SameTransitionSource(current ObjectInfo, expected *ObjectInfo) bool {
	if expected == nil {
		return true
	}
	version := func(v string) string {
		if v == NullVersionID {
			return ""
		}
		return v
	}
	return !current.DeleteMarker && version(current.VersionID) == version(expected.VersionID) &&
		current.ModTime.Equal(expected.ModTime) && current.ETag == expected.ETag && current.Size == expected.Size
}

// SameCopySource compares a self-copy source snapshot including metadata.
func SameCopySource(current ObjectInfo, expected *ObjectInfo, identityOnly bool) bool {
	if !SameTransitionSource(current, expected) {
		return false
	}
	if expected == nil || identityOnly {
		return true
	}
	if current.IsDir != expected.IsDir || current.UserTags != expected.UserTags ||
		!current.Expires.Equal(expected.Expires) ||
		current.TransitionStatus != expected.TransitionStatus || current.VersionPurgeStatus != expected.VersionPurgeStatus ||
		!maps.Equal(current.UserDefined, expected.UserDefined) || !slices.Equal(current.Parts, expected.Parts) {
		return false
	}
	if current.TransitionedObject == nil || expected.TransitionedObject == nil {
		return current.TransitionedObject == nil && expected.TransitionedObject == nil
	}
	return *current.TransitionedObject == *expected.TransitionedObject
}

// RequireNewObject verifies that no current object exists for a create-only write.
func RequireNewObject(ctx context.Context, bucket, object string, get func(context.Context, string, string) (ObjectInfo, error)) error {
	_, err := get(ctx, bucket, object)
	if err == nil {
		return PreConditionFailed{}
	}
	if IsErrObjectNotFound(ToObjectErr(err, bucket, object)) {
		return nil
	}
	return err
}

// NormalizeCopiedEventHoldMetadata preserves event-hold configuration state
// but recomputes destination dynamic timestamps instead of leaking stale
// high-water or release timestamps from a source object.
func NormalizeCopiedEventHoldMetadata(value string, now time.Time) (string, error) {
	if value == "" {
		return "", nil
	}
	state, err := objectlock.DecodeEventHoldState(value)
	if err != nil {
		return "", fmt.Errorf("decode event-hold metadata: %w", err)
	}
	now = now.UTC()
	effective := now
	if days, err := state.Duration.TotalDays(); err == nil {
		effective = now.Add(time.Duration(days) * 24 * time.Hour)
	}
	if state.ExplicitMin.After(effective) {
		effective = state.ExplicitMin.UTC()
	}
	switch state.State {
	case objectlock.EventHoldOn:
		state.ReleasedAt = time.Time{}
		state.HighWater = effective
	case objectlock.EventHoldOff:
		state.HighWater = effective
		state.ReleasedAt = now
	default:
		return "", fmt.Errorf("invalid event-hold state %q", state.State)
	}
	encoded, err := state.Encode()
	if err != nil {
		return "", fmt.Errorf("encode event-hold metadata: %w", err)
	}
	return encoded, nil
}
