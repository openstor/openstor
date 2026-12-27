package bucket

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	openstorgo "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

const maxReplicationSinglePutSize = int64(5) * 1024 * 1024 * 1024 * 1024

type replicationPlan struct {
	info             types.ObjectInfo
	actualSize       int64
	checksumMetadata *checksum.ChecksumMetadata
	partState        *checksum.PartState
	eventHold        *objectlock.EventHoldState
	eventHoldEncoded string
	uploadIdentity   *checksum.UploadIdentity
	identityEncoded  string
	logicalPartSizes []int64
	useMultipart     bool
}

func buildReplicationPlan(info types.ObjectInfo) (*replicationPlan, error) {
	if crypto.SSEC.IsEncrypted(info.UserDefined) {
		return nil, errors.New("SSE-C objects are excluded from background replication")
	}
	actualSize, err := crypto.GetActualSize(info)
	if err != nil {
		return nil, err
	}
	if actualSize < 0 {
		return nil, errors.New("invalid replication source size")
	}
	plan := &replicationPlan{info: info, actualSize: actualSize}
	if encoded := lookupMetadataValue(info.UserDefined, checksum.ChecksumMetadataKey); encoded != "" {
		decoded, err := checksum.DecodeChecksumMetadata(encoded)
		if err != nil {
			return nil, fmt.Errorf("invalid source checksum state: %w", err)
		}
		plan.checksumMetadata = &decoded
	}
	rawPartState := lookupMetadataValue(info.UserDefined, checksum.PartStateMetadataKey)
	if rawPartState != "" {
		decoded, err := checksum.DecodePartState(rawPartState)
		if err != nil {
			return nil, fmt.Errorf("invalid source part state: %w", err)
		}
		plan.partState = &decoded
	}
	marker := lookupMetadataValue(info.UserDefined, checksum.LogicalPartStateMetadataKey)
	if marker != "" {
		if rawPartState == "" || marker != checksum.LogicalPartStateMarker(rawPartState) {
			return nil, errors.New("source logical part state marker does not match part state")
		}
		if err := checksum.ValidateLogicalPartStateIdentity(info.UserDefined, info.Bucket, info.Name, info.VersionID); err != nil {
			return nil, err
		}
	}
	if plan.partState != nil {
		numbers := make([]int, len(plan.partState.Parts))
		var total int64
		for i, part := range plan.partState.Parts {
			if part.Number != i+1 {
				return nil, errors.New("source part state is not consecutive")
			}
			if part.Size < 0 || part.Size > actualSize-total {
				return nil, errors.New("source part state sizes exceed logical object size")
			}
			total += part.Size
			numbers[i] = part.Number
			plan.logicalPartSizes = append(plan.logicalPartSizes, part.Size)
		}
		if total != actualSize {
			return nil, errors.New("source part state sizes do not match logical object size")
		}
		final, _, err := plan.partState.Finalize(numbers)
		if err != nil {
			return nil, err
		}
		if plan.checksumMetadata != nil {
			if plan.checksumMetadata.Algorithm != final.Algorithm || plan.checksumMetadata.Type != final.Type || plan.checksumMetadata.Digest != final.Digest {
				return nil, errors.New("source checksum metadata does not match part state")
			}
		} else {
			plan.checksumMetadata = &final
		}
	}
	if encoded := lookupMetadataValue(info.UserDefined, checksum.UploadIdentityMetadataKey); encoded != "" {
		decoded, err := checksum.DecodeUploadIdentity(encoded)
		if err != nil || !decoded.Completed || decoded.Bucket != info.Bucket || decoded.Object != info.Name ||
			decoded.VersionID != info.VersionID || decoded.NullVersion != (decoded.VersionID == types.NullVersionID) ||
			decoded.NullVersion != (info.VersionID == types.NullVersionID) {
			return nil, errors.New("invalid source upload identity")
		}
		plan.uploadIdentity = &decoded
		plan.identityEncoded = encoded
	}
	if state, present, err := objectlock.GetEventHoldStateMeta(info.UserDefined); present {
		if err != nil {
			return nil, fmt.Errorf("invalid source event hold state: %w", err)
		}
		encoded, err := state.Encode()
		if err != nil {
			return nil, err
		}
		plan.eventHold = &state
		plan.eventHoldEncoded = encoded
	}
	if plan.checksumMetadata != nil && plan.checksumMetadata.Type == checksum.COMPOSITE && plan.partState == nil {
		return nil, errors.New("composite source checksum requires logical part state")
	}
	switch {
	case plan.partState != nil:
		plan.useMultipart = true
	case actualSize > maxReplicationSinglePutSize:
		plan.useMultipart = true
		plan.logicalPartSizes, err = splitReplicationPartSizes(info, actualSize)
		if err != nil {
			return nil, err
		}
	}
	return plan, nil
}

func lookupMetadataValue(metadata map[string]string, key string) string {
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

func splitReplicationPartSizes(info types.ObjectInfo, actualSize int64) ([]int64, error) {
	if len(info.Parts) > 0 && len(info.Parts) <= types.MaxPartID {
		var total int64
		sizes := make([]int64, len(info.Parts))
		valid := true
		for i, part := range info.Parts {
			if part.Number != i+1 || part.ActualSize < 0 || part.ActualSize > actualSize-total {
				valid = false
				break
			}
			sizes[i] = part.ActualSize
			total += part.ActualSize
		}
		if valid && total == actualSize && sizes[len(sizes)-1] > 0 {
			return sizes, nil
		}
	}
	if actualSize == 0 {
		return nil, errors.New("empty multipart replication object")
	}
	const maxPartSize = int64(5) * 1024 * 1024 * 1024
	partSize := actualSize / types.MaxPartID
	if actualSize%types.MaxPartID != 0 {
		partSize++
	}
	if minPart := int64(5 * 1024 * 1024); partSize < minPart {
		partSize = minPart
	}
	if partSize > maxPartSize {
		return nil, errors.New("replication part size exceeds protocol maximum")
	}
	count := int((actualSize + partSize - 1) / partSize)
	if count > types.MaxPartID {
		return nil, errors.New("replication part count exceeds protocol maximum")
	}
	sizes := make([]int64, 0, count)
	for remaining := actualSize; remaining > 0; {
		size := partSize
		if remaining < size {
			size = remaining
		}
		sizes = append(sizes, size)
		remaining -= size
	}
	return sizes, nil
}

func checksumAlgorithmHeaderValue(algorithm checksum.Algorithm) string { return algorithm.String() }

func destinationChecksumMatches(source checksum.ChecksumMetadata, dest openstorgo.ObjectInfo) bool {
	if dest.ChecksumAlgorithm == "" {
		return false
	}
	if !strings.EqualFold(dest.ChecksumAlgorithm, source.Algorithm.String()) {
		return false
	}
	destType := ""
	if dest.Headers != nil {
		destType = dest.Headers.Get("X-Amz-Checksum-Type")
	}
	if destType == "" {
		destType = dest.ChecksumMode
	}
	if !strings.EqualFold(destType, source.Type.String()) {
		return false
	}
	var digest string
	switch source.Algorithm {
	case checksum.CRC32:
		digest = dest.ChecksumCRC32
	case checksum.CRC32C:
		digest = dest.ChecksumCRC32C
	case checksum.CRC64NVME:
		digest = dest.ChecksumCRC64NVME
	case checksum.SHA1:
		digest = dest.ChecksumSHA1
	case checksum.SHA256:
		digest = dest.ChecksumSHA256
	case checksum.SHA512:
		digest = dest.ChecksumSHA512
	case checksum.MD5:
		digest = dest.ChecksumMD5
	case checksum.XXHASH3:
		digest = dest.ChecksumXXHash3
	case checksum.XXHASH64:
		digest = dest.ChecksumXXHash64
	case checksum.XXHASH128:
		digest = dest.ChecksumXXHash128
	default:
		return false
	}
	return digest != "" && digest == source.Digest
}

func parseObjectLockResponseTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, errors.New("missing retain-until date")
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000Z", time.RFC3339} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, errors.New("invalid retain-until date")
}

// destinationEventHoldMatches compares the explicit event-hold state fields
// that can affect retention semantics. Destination release dates and source
// stamp differences are intentionally not compared for equality, but a source
// explicit minimum floor must not be skipped or shortened.
func destinationEventHoldMatches(source *objectlock.EventHoldState, dest openstorgo.ObjectInfo) bool {
	headers := dest.Headers
	if source == nil {
		if headers == nil {
			return true
		}
		return strings.TrimSpace(headers.Get(objectlock.AmzObjectLockEventHold)) == ""
	}
	if headers == nil {
		return false
	}
	mode := strings.TrimSpace(headers.Get(xhttp.AmzObjectLockMode))
	state := strings.TrimSpace(headers.Get(objectlock.AmzObjectLockEventHold))
	if !strings.EqualFold(mode, string(source.Mode)) || !strings.EqualFold(state, string(source.State)) {
		return false
	}
	days := strings.TrimSpace(headers.Get(objectlock.AmzObjectLockEventHoldDurationDays))
	years := strings.TrimSpace(headers.Get(objectlock.AmzObjectLockEventHoldDurationYears))
	if source.Duration.Days != nil {
		if days != fmt.Sprintf("%d", *source.Duration.Days) || years != "" {
			return false
		}
	} else if source.Duration.Years != nil {
		if years != fmt.Sprintf("%d", *source.Duration.Years) || days != "" {
			return false
		}
	} else if days != "" || years != "" {
		return false
	}
	if !source.ExplicitMin.IsZero() {
		retainRaw := strings.TrimSpace(headers.Get(xhttp.AmzObjectLockRetainUntilDate))
		destEffective, err := parseObjectLockResponseTime(retainRaw)
		if err != nil || destEffective.Before(source.ExplicitMin.UTC()) {
			return false
		}
	}
	return true
}

func partChecksumDigest(part openstorgo.ObjectPart, algorithm checksum.Algorithm) string {
	switch algorithm {
	case checksum.CRC32:
		return part.ChecksumCRC32
	case checksum.CRC32C:
		return part.ChecksumCRC32C
	case checksum.CRC64NVME:
		return part.ChecksumCRC64NVME
	case checksum.SHA1:
		return part.ChecksumSHA1
	case checksum.SHA256:
		return part.ChecksumSHA256
	case checksum.SHA512:
		return part.ChecksumSHA512
	case checksum.MD5:
		return part.ChecksumMD5
	case checksum.XXHASH3:
		return part.ChecksumXXHash3
	case checksum.XXHASH64:
		return part.ChecksumXXHash64
	case checksum.XXHASH128:
		return part.ChecksumXXHash128
	default:
		return ""
	}
}

func destinationRawMetadataValue(dest openstorgo.ObjectInfo, key string) (string, bool) {
	if dest.Headers != nil {
		for existing, values := range dest.Headers {
			if strings.EqualFold(existing, key) && len(values) > 0 {
				return strings.TrimSpace(values[0]), true
			}
		}
	}
	if dest.Metadata != nil {
		for existing, values := range dest.Metadata {
			if strings.EqualFold(existing, key) && len(values) > 0 {
				return strings.TrimSpace(values[0]), true
			}
		}
	}
	return "", false
}

func destinationPartStateMatches(expected *checksum.PartState, dest openstorgo.ObjectInfo) bool {
	if expected == nil {
		return true
	}
	expectedFingerprint, err := checksum.PartStateFingerprint(expected)
	if err != nil {
		return false
	}
	if value, ok := destinationRawMetadataValue(dest, xhttp.OpenStorReplicationPartStateFingerprint); ok {
		return value == expectedFingerprint && value != checksum.ReplicationFingerprintNone
	}
	if raw, ok := destinationRawMetadataValue(dest, checksum.PartStateMetadataKey); ok && raw != "" {
		state, err := checksum.DecodePartState(raw)
		if err != nil {
			return false
		}
		actual, err := checksum.PartStateFingerprint(&state)
		return err == nil && actual == expectedFingerprint
	}
	return false
}

func destinationPartStatePresent(dest openstorgo.ObjectInfo) bool {
	if value, ok := destinationRawMetadataValue(dest, xhttp.OpenStorReplicationPartStateFingerprint); ok {
		return value != checksum.ReplicationFingerprintNone
	}
	if raw, ok := destinationRawMetadataValue(dest, checksum.PartStateMetadataKey); ok && raw != "" {
		return true
	}
	return false
}

func destinationChecksumStatePresent(dest openstorgo.ObjectInfo) bool {
	if strings.TrimSpace(dest.ChecksumAlgorithm) != "" {
		return true
	}
	if raw, ok := destinationRawMetadataValue(dest, checksum.ChecksumMetadataKey); ok && strings.TrimSpace(raw) != "" {
		return true
	}
	if _, ok := destinationRawMetadataValue(dest, xhttp.OpenStorReplicationPartStateFingerprint); ok {
		return destinationPartStatePresent(dest)
	}
	return false
}

func destinationIdentityPresent(dest openstorgo.ObjectInfo) bool {
	if value, ok := destinationRawMetadataValue(dest, xhttp.OpenStorReplicationUploadIdentityFingerprint); ok {
		if strings.TrimSpace(value) == "" || value == checksum.ReplicationFingerprintNone {
			// An explicit "none" fingerprint is authoritative when the peer
			// exposes replication metadata responses.
			for _, candidate := range []string{checksum.UploadIdentityMetadataKey, xhttp.OpenStorSourceUploadIdentity} {
				if raw, ok := destinationRawMetadataValue(dest, candidate); ok && strings.TrimSpace(raw) != "" {
					return true
				}
			}
			return false
		}
		return true
	}
	for _, candidate := range []string{checksum.UploadIdentityMetadataKey, xhttp.OpenStorSourceUploadIdentity} {
		if raw, ok := destinationRawMetadataValue(dest, candidate); ok && strings.TrimSpace(raw) != "" {
			return true
		}
	}
	return false
}

func destinationIdentityMatches(expected *checksum.UploadIdentity, dest openstorgo.ObjectInfo) bool {
	if expected == nil {
		return true
	}
	expectedFingerprint, err := checksum.UploadIdentityFingerprint(expected)
	if err != nil {
		return false
	}
	if value, ok := destinationRawMetadataValue(dest, xhttp.OpenStorReplicationUploadIdentityFingerprint); ok {
		return value == expectedFingerprint && value != checksum.ReplicationFingerprintNone
	}
	for _, candidate := range []string{checksum.UploadIdentityMetadataKey, xhttp.OpenStorSourceUploadIdentity} {
		if raw, ok := destinationRawMetadataValue(dest, candidate); ok && raw != "" {
			identity, decodeErr := checksum.DecodeUploadIdentity(raw)
			if decodeErr != nil {
				return false
			}
			actual, fingerprintErr := checksum.UploadIdentityFingerprint(&identity)
			return fingerprintErr == nil && actual == expectedFingerprint
		}
	}
	return false
}

func canMetadataRebuildPartState(plan *replicationPlan) bool {
	if plan == nil || plan.partState == nil || plan.checksumMetadata == nil ||
		plan.checksumMetadata.Type != checksum.FULL_OBJECT || !plan.checksumMetadata.Algorithm.SupportsFullObject() ||
		len(plan.partState.Parts) != 1 {
		return false
	}
	part := plan.partState.Parts[0]
	if part.Number != 1 || part.Size != plan.actualSize {
		return false
	}
	raw, err := plan.checksumMetadata.Algorithm.Decode(plan.checksumMetadata.Digest)
	if err != nil {
		return false
	}
	return bytes.Equal(part.Digest, raw)
}

func replicationStateMetadataDiffers(plan *replicationPlan, dest openstorgo.ObjectInfo) bool {
	if plan.checksumMetadata == nil && destinationChecksumStatePresent(dest) {
		return true
	}
	if plan.partState != nil && !destinationPartStateMatches(plan.partState, dest) {
		return true
	}
	if plan.partState == nil && destinationPartStatePresent(dest) {
		return true
	}
	if plan.uploadIdentity != nil && !destinationIdentityMatches(plan.uploadIdentity, dest) {
		return true
	}
	if plan.uploadIdentity == nil && destinationIdentityPresent(dest) {
		return true
	}
	return false
}

func uploadInfoChecksumDigest(info openstorgo.UploadInfo, algorithm checksum.Algorithm) string {
	switch algorithm {
	case checksum.CRC32:
		return info.ChecksumCRC32
	case checksum.CRC32C:
		return info.ChecksumCRC32C
	case checksum.CRC64NVME:
		return info.ChecksumCRC64NVME
	case checksum.SHA1:
		return info.ChecksumSHA1
	case checksum.SHA256:
		return info.ChecksumSHA256
	case checksum.SHA512:
		return info.ChecksumSHA512
	case checksum.MD5:
		return info.ChecksumMD5
	case checksum.XXHASH3:
		return info.ChecksumXXHash3
	case checksum.XXHASH64:
		return info.ChecksumXXHash64
	case checksum.XXHASH128:
		return info.ChecksumXXHash128
	default:
		return ""
	}
}

func uploadInfoChecksumMatches(info openstorgo.UploadInfo, source checksum.ChecksumMetadata) bool {
	digest := uploadInfoChecksumDigest(info, source.Algorithm)
	if digest == "" || digest != source.Digest {
		return false
	}
	return info.ChecksumMode == "" || strings.EqualFold(info.ChecksumMode, source.Type.String())
}

func destinationModTime(dest openstorgo.ObjectInfo) (time.Time, bool) {
	if raw, ok := destinationRawMetadataValue(dest, xhttp.OpenStorReplicationMTime); ok {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return time.Time{}, false
		}
		return parsed.UTC(), true
	}
	if dest.LastModified.IsZero() {
		return time.Time{}, false
	}
	return dest.LastModified.UTC(), true
}

func destinationModTimeEqual(dest openstorgo.ObjectInfo, source time.Time) bool {
	destTime, ok := destinationModTime(dest)
	if !ok {
		return source.IsZero()
	}
	return destTime.Equal(source)
}

func verifyReplicatedDestination(ctx context.Context, tgt *TargetClient, dest replication.Destination, object string, sourceInfo types.ObjectInfo, plan *replicationPlan, metadataOnly bool) error {
	if tgt == nil || tgt.Client == nil {
		return errors.New("replication target client is unavailable")
	}
	destInfo, err := tgt.StatObject(ctx, dest.Bucket, object, openstorgo.StatObjectOptions{
		VersionID: sourceInfo.VersionID,
		Checksum:  true,
		Internal: openstorgo.AdvancedGetOptions{
			ReplicationProxyRequest:    "false",
			ReplicationMetadataRequest: true,
		},
	})
	if err != nil {
		return fmt.Errorf("verify destination stat: %w", err)
	}
	if strings.Trim(destInfo.ETag, "\"") != strings.Trim(sourceInfo.ETag, "\"") {
		return fmt.Errorf("destination etag %q does not match source %q", destInfo.ETag, sourceInfo.ETag)
	}
	if destInfo.VersionID != sourceInfo.VersionID {
		return fmt.Errorf("destination version %q does not match source %q", destInfo.VersionID, sourceInfo.VersionID)
	}
	if !sourceInfo.ModTime.IsZero() && !destinationModTimeEqual(destInfo, sourceInfo.ModTime) {
		return fmt.Errorf("destination mtime %s does not match source %s", destInfo.LastModified, sourceInfo.ModTime)
	}
	if _, encrypted := crypto.IsEncrypted(sourceInfo.UserDefined); !encrypted && plan.actualSize >= 0 && destInfo.Size != plan.actualSize {
		return fmt.Errorf("destination size %d does not match source logical size %d", destInfo.Size, plan.actualSize)
	}
	if metadataComparableDiffers(sourceInfo, destInfo, plan.eventHold != nil) {
		return errors.New("destination metadata does not match source")
	}
	if plan.checksumMetadata != nil && !destinationChecksumMatches(*plan.checksumMetadata, destInfo) {
		return errors.New("destination final checksum metadata does not match source")
	}
	if metadataOnly && plan.checksumMetadata == nil && destinationChecksumStatePresent(destInfo) {
		return errors.New("destination retains checksum state absent from source")
	}
	if plan.eventHold != nil && !destinationEventHoldMatches(plan.eventHold, destInfo) {
		return errors.New("destination event hold metadata does not match source")
	}
	if plan.partState != nil && !destinationPartStateMatches(plan.partState, destInfo) {
		return errors.New("destination part state does not match source")
	}
	if metadataOnly && plan.partState == nil && destinationPartStatePresent(destInfo) {
		return errors.New("destination retains part state absent from source")
	}
	if plan.uploadIdentity != nil && !destinationIdentityMatches(plan.uploadIdentity, destInfo) {
		return errors.New("destination upload identity does not match source")
	}
	if metadataOnly && plan.uploadIdentity == nil && destinationIdentityPresent(destInfo) {
		return errors.New("destination retains upload identity absent from source")
	}
	return nil
}

func canonicalReplicationTags(raw string) string {
	if raw == "" {
		return "{}"
	}
	parsed, err := tags.ParseObjectTags(raw)
	if err != nil {
		return "raw:" + raw
	}
	encoded, err := json.Marshal(parsed.ToMap())
	if err != nil {
		return "raw:" + raw
	}
	return string(encoded)
}

func canonicalReplicationMetadata(info types.ObjectInfo) (map[string]string, error) {
	canonical := make(map[string]string, len(info.UserDefined))
	for key, value := range info.UserDefined {
		lower := strings.ToLower(key)
		switch lower {
		case strings.ToLower(xhttp.AmzBucketReplicationStatus), strings.ToLower(xhttp.AmzObjectTagging):
			continue
		case strings.ToLower(objectlock.EventHoldMetadataKey):
			state, err := objectlock.DecodeEventHoldState(value)
			if err != nil {
				return nil, fmt.Errorf("invalid event-hold metadata: %w", err)
			}
			encoded, err := state.Encode()
			if err != nil {
				return nil, err
			}
			value = encoded
		case strings.ToLower(checksum.ChecksumMetadataKey):
			decoded, err := checksum.DecodeChecksumMetadata(value)
			if err != nil {
				return nil, fmt.Errorf("invalid checksum metadata: %w", err)
			}
			encoded, err := checksum.EncodeChecksumMetadata(decoded)
			if err != nil {
				return nil, err
			}
			value = encoded
		case strings.ToLower(checksum.PartStateMetadataKey):
			decoded, err := checksum.DecodePartState(value)
			if err != nil {
				return nil, fmt.Errorf("invalid part state metadata: %w", err)
			}
			encoded, err := checksum.EncodePartState(decoded)
			if err != nil {
				return nil, err
			}
			value = encoded
		case strings.ToLower(checksum.UploadIdentityMetadataKey):
			decoded, err := checksum.DecodeUploadIdentity(value)
			if err != nil {
				return nil, fmt.Errorf("invalid upload identity metadata: %w", err)
			}
			encoded, err := checksum.EncodeUploadIdentity(decoded)
			if err != nil {
				return nil, err
			}
			value = encoded
		}
		canonical[lower] = value
	}
	return canonical, nil
}

func replicationSnapshotMatches(current, snapshot types.ObjectInfo) error {
	if current.ETag != snapshot.ETag {
		return fmt.Errorf("source etag changed from %q to %q", snapshot.ETag, current.ETag)
	}
	if !current.ModTime.Equal(snapshot.ModTime) {
		return fmt.Errorf("source mtime changed from %s to %s", snapshot.ModTime, current.ModTime)
	}
	if current.VersionID != snapshot.VersionID {
		return fmt.Errorf("source version changed from %q to %q", snapshot.VersionID, current.VersionID)
	}
	if current.Size != snapshot.Size || current.DeleteMarker != snapshot.DeleteMarker {
		return errors.New("source object identity changed during replication")
	}
	if current.ContentType != snapshot.ContentType || current.ContentEncoding != snapshot.ContentEncoding {
		return errors.New("source content headers changed during replication")
	}
	if !current.Expires.Equal(snapshot.Expires) || current.StorageClass != snapshot.StorageClass ||
		current.TransitionStatus != snapshot.TransitionStatus || current.IsDir != snapshot.IsDir {
		return errors.New("source object metadata changed during replication")
	}
	if canonicalReplicationTags(current.UserTags) != canonicalReplicationTags(snapshot.UserTags) {
		return errors.New("source tags changed during replication")
	}
	if !slices.Equal(current.Parts, snapshot.Parts) {
		return errors.New("source part list changed during replication")
	}
	currentMetadata, err := canonicalReplicationMetadata(current)
	if err != nil {
		return fmt.Errorf("invalid current source replication metadata: %w", err)
	}
	snapshotMetadata, err := canonicalReplicationMetadata(snapshot)
	if err != nil {
		return fmt.Errorf("invalid snapshot source replication metadata: %w", err)
	}
	if !maps.Equal(currentMetadata, snapshotMetadata) {
		keys := map[string]struct{}{}
		for key := range currentMetadata {
			keys[key] = struct{}{}
		}
		for key := range snapshotMetadata {
			keys[key] = struct{}{}
		}
		ordered := make([]string, 0, len(keys))
		for key := range keys {
			ordered = append(ordered, key)
		}
		sort.Strings(ordered)
		for _, key := range ordered {
			if currentMetadata[key] != snapshotMetadata[key] {
				return fmt.Errorf("source replication metadata key %q changed during replication", key)
			}
		}
		return errors.New("source replication metadata changed during replication")
	}
	return nil
}
