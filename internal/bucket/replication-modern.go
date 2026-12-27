package bucket

import (
	"errors"
	"fmt"
	"strings"

	openstorgo "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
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
		if err := multipart.ValidateLogicalPartStateIdentity(info.UserDefined, info.Bucket, info.Name); err != nil {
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
		if err != nil || !decoded.Completed || decoded.Bucket != info.Bucket || decoded.Object != info.Name {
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

// destinationEventHoldMatches compares the explicit event-hold state fields
// that can affect retention semantics. Destination release dates and source
// stamp differences are intentionally not compared for equality.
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
