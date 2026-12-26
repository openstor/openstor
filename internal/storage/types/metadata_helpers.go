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
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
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
	decoder := json.NewDecoder(strings.NewReader(value))
	decoder.UseNumber()
	var state map[string]any
	if err := decoder.Decode(&state); err != nil {
		return "", fmt.Errorf("decode event-hold metadata: %w", err)
	}
	if state == nil {
		return "", fmt.Errorf("event-hold metadata is not an object")
	}
	keyFor := func(root map[string]any, desired string) (string, bool) {
		target := normalizeEventHoldKey(desired)
		for key := range root {
			if normalizeEventHoldKey(key) == target {
				return key, true
			}
		}
		return "", false
	}
	valueString := func(key string) string {
		v, ok := state[key].(string)
		if !ok {
			return ""
		}
		return v
	}
	stateKey, _ := keyFor(state, "state")
	holdState := ""
	if stateKey != "" {
		holdState = strings.ToUpper(strings.TrimSpace(valueString(stateKey)))
	}
	durationDays := int64(0)
	if durationKey, ok := keyFor(state, "duration"); ok {
		if duration, ok := state[durationKey].(map[string]any); ok {
			if key, found := keyFor(duration, "days"); found {
				durationDays += jsonInt64(duration[key])
			}
			if key, found := keyFor(duration, "years"); found {
				durationDays += jsonInt64(duration[key]) * 365
			}
		}
	}
	if key, found := keyFor(state, "durationDays"); found {
		durationDays += jsonInt64(state[key])
	}
	if key, found := keyFor(state, "durationYears"); found {
		durationDays += jsonInt64(state[key]) * 365
	}
	explicitMin := time.Time{}
	if key, found := keyFor(state, "explicitMin"); found {
		if raw := strings.TrimSpace(valueString(key)); raw != "" {
			parsed, err := time.Parse(time.RFC3339Nano, raw)
			if err != nil {
				return "", fmt.Errorf("decode event-hold explicit minimum: %w", err)
			}
			explicitMin = parsed.UTC()
		}
	}
	now = now.UTC()
	effective := now
	if durationDays > 0 {
		effective = now.Add(time.Duration(durationDays) * 24 * time.Hour)
	}
	if explicitMin.After(effective) {
		effective = explicitMin
	}
	highWaterKey, hasHighWater := keyFor(state, "highWater")
	if !hasHighWater {
		highWaterKey = "HighWater"
	}
	releasedKey, hasReleased := keyFor(state, "releasedAt")
	if !hasReleased {
		releasedKey = "ReleasedAt"
	}
	switch holdState {
	case "ON":
		state[highWaterKey] = effective.Format(time.RFC3339Nano)
		if hasReleased {
			state[releasedKey] = time.Time{}.UTC().Format(time.RFC3339Nano)
		}
	case "OFF":
		state[highWaterKey] = effective.Format(time.RFC3339Nano)
		state[releasedKey] = now.Format(time.RFC3339Nano)
	default:
		return "", fmt.Errorf("invalid event-hold state %q", holdState)
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return "", fmt.Errorf("encode event-hold metadata: %w", err)
	}
	return string(encoded), nil
}

func normalizeEventHoldKey(key string) string {
	key = strings.ToLower(key)
	key = strings.ReplaceAll(key, "_", "")
	key = strings.ReplaceAll(key, "-", "")
	return key
}

func jsonInt64(value any) int64 {
	switch typed := value.(type) {
	case json.Number:
		if parsed, err := typed.Int64(); err == nil {
			return parsed
		}
		if parsed, err := typed.Float64(); err == nil {
			return int64(parsed)
		}
	case string:
		if parsed, err := strconv.ParseInt(typed, 10, 64); err == nil {
			return parsed
		}
	case int64:
		return typed
	case int:
		return int64(typed)
	case float64:
		return int64(typed)
	}
	return 0
}
