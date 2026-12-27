package checksum

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	// ChecksumMetadataKey stores the selected algorithm, type and object digest.
	ChecksumMetadataKey = "X-OpenStor-Internal-S3-Checksum-V1"
	// PartStateMetadataKey stores multipart logical sizes and raw part digests.
	PartStateMetadataKey = "X-OpenStor-Internal-S3-Part-Checksums-V1"
	// UploadIdentityMetadataKey stores the stable identity of a multipart upload.
	UploadIdentityMetadataKey = "X-OpenStor-Internal-S3-Upload-Identity-V1"
	// LogicalPartStateMetadataKey binds logical multipart boundaries preserved
	// across a full self-copy rewrite whose physical parts were compacted.
	LogicalPartStateMetadataKey = "X-OpenStor-Internal-S3-Logical-Parts-V1"

	metadataVersion = 1
)

// LogicalPartStateMarker binds a preserved logical part state to its exact
// encoded metadata value so a compacted self-copy can project the original
// boundaries while still rejecting stale or modified state.
func LogicalPartStateMarker(encodedPartState string) string {
	digest := sha256.Sum256([]byte(encodedPartState))
	return base64.StdEncoding.EncodeToString(digest[:])
}

// ChecksumMetadata is the persisted checksum state of an object.
type ChecksumMetadata struct {
	Algorithm Algorithm
	Type      ChecksumType
	Digest    string
}

// PartState is the persisted checksum state of an in-progress or completed upload.
type PartState struct {
	Algorithm Algorithm
	Type      ChecksumType
	Parts     []PartChecksum
}

// UploadIdentity identifies an upload independently of its current storage location.
// Empty VersionID with NullVersion false denotes an unversioned object; the null
// version is represented explicitly by VersionID "null" and NullVersion true.
type UploadIdentity struct {
	UploadID     string
	Bucket       string
	Object       string
	VersionID    string
	NullVersion  bool
	Initiated    time.Time
	Encryption   map[string]string
	StorageClass string
	Completed    bool
}

type checksumMetadataV1 struct {
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Type      string `json:"type"`
	Digest    string `json:"digest"`
}

type partChecksumV1 struct {
	Number int    `json:"number"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

type partStateV1 struct {
	Version   int              `json:"version"`
	Algorithm string           `json:"algorithm"`
	Type      string           `json:"type"`
	Parts     []partChecksumV1 `json:"parts"`
}

type uploadIdentityV1 struct {
	Version      int               `json:"version"`
	UploadID     string            `json:"uploadId"`
	Bucket       string            `json:"bucket"`
	Object       string            `json:"object"`
	VersionID    string            `json:"versionId,omitempty"`
	NullVersion  bool              `json:"nullVersion,omitempty"`
	Initiated    time.Time         `json:"initiated"`
	Encryption   map[string]string `json:"encryption,omitempty"`
	StorageClass string            `json:"storageClass,omitempty"`
	Completed    bool              `json:"completed"`
}

// EncodeChecksumMetadata encodes validated version-1 checksum metadata.
func EncodeChecksumMetadata(metadata ChecksumMetadata) (string, error) {
	if err := validateChecksumMetadata(metadata); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(checksumMetadataV1{
		Version: metadataVersion, Algorithm: metadata.Algorithm.String(), Type: metadata.Type.String(), Digest: metadata.Digest,
	})
	return string(encoded), err
}

// DecodeChecksumMetadata decodes and validates version-1 checksum metadata.
func DecodeChecksumMetadata(value string) (ChecksumMetadata, error) {
	var encoded checksumMetadataV1
	if err := decodeMetadataJSON(value, &encoded); err != nil {
		return ChecksumMetadata{}, err
	}
	if encoded.Version != metadataVersion {
		return ChecksumMetadata{}, fmt.Errorf("unsupported checksum metadata version %d", encoded.Version)
	}
	algorithm, err := ParseAlgorithm(encoded.Algorithm)
	if err != nil {
		return ChecksumMetadata{}, err
	}
	checksumType, err := ParseChecksumType(encoded.Type)
	if err != nil {
		return ChecksumMetadata{}, err
	}
	metadata := ChecksumMetadata{Algorithm: algorithm, Type: checksumType, Digest: encoded.Digest}
	if err := validateChecksumMetadata(metadata); err != nil {
		return ChecksumMetadata{}, err
	}
	return metadata, nil
}

func validateChecksumMetadata(metadata ChecksumMetadata) error {
	if metadata.Algorithm.RawSize() == 0 {
		return fmt.Errorf("invalid checksum metadata algorithm %v", metadata.Algorithm)
	}
	switch metadata.Type {
	case COMPOSITE:
		if !metadata.Algorithm.canComposite() {
			return fmt.Errorf("algorithm %s does not support composite checksums", metadata.Algorithm)
		}
		separator := strings.LastIndexByte(metadata.Digest, '-')
		if separator <= 0 || separator == len(metadata.Digest)-1 {
			return errors.New("composite checksum metadata is missing its part count")
		}
		count, err := strconv.Atoi(metadata.Digest[separator+1:])
		if err != nil || count <= 0 {
			return fmt.Errorf("invalid composite checksum part count %q", metadata.Digest[separator+1:])
		}
		_, err = metadata.Algorithm.Decode(metadata.Digest[:separator])
		return err
	case FULL_OBJECT:
		_, err := metadata.Algorithm.Decode(metadata.Digest)
		return err
	default:
		return fmt.Errorf("invalid checksum metadata type %v", metadata.Type)
	}
}

// EncodePartState encodes validated version-1 multipart checksum state.
func EncodePartState(state PartState) (string, error) {
	if err := validatePartState(state); err != nil {
		return "", err
	}
	encoded := partStateV1{Version: metadataVersion, Algorithm: state.Algorithm.String(), Type: state.Type.String()}
	encoded.Parts = make([]partChecksumV1, len(state.Parts))
	for i, part := range state.Parts {
		encoded.Parts[i] = partChecksumV1{Number: part.Number, Size: part.Size, Digest: base64.StdEncoding.EncodeToString(part.Digest)}
	}
	value, err := json.Marshal(encoded)
	return string(value), err
}

// DecodePartState decodes and validates version-1 multipart checksum state.
func DecodePartState(value string) (PartState, error) {
	var encoded partStateV1
	if err := decodeMetadataJSON(value, &encoded); err != nil {
		return PartState{}, err
	}
	if encoded.Version != metadataVersion {
		return PartState{}, fmt.Errorf("unsupported part state metadata version %d", encoded.Version)
	}
	algorithm, err := ParseAlgorithm(encoded.Algorithm)
	if err != nil {
		return PartState{}, err
	}
	checksumType, err := ParseChecksumType(encoded.Type)
	if err != nil {
		return PartState{}, err
	}
	state := PartState{Algorithm: algorithm, Type: checksumType, Parts: make([]PartChecksum, len(encoded.Parts))}
	for i, part := range encoded.Parts {
		digest, err := algorithm.Decode(part.Digest)
		if err != nil {
			return PartState{}, fmt.Errorf("decode part %d checksum: %w", part.Number, err)
		}
		state.Parts[i] = PartChecksum{Number: part.Number, Size: part.Size, Digest: digest}
	}
	if err := validatePartState(state); err != nil {
		return PartState{}, err
	}
	return state, nil
}

func validatePartState(state PartState) error {
	if state.Algorithm.RawSize() == 0 {
		return fmt.Errorf("invalid part state algorithm %v", state.Algorithm)
	}
	switch state.Type {
	case COMPOSITE:
		if !state.Algorithm.canComposite() {
			return fmt.Errorf("algorithm %s does not support composite checksums", state.Algorithm)
		}
	case FULL_OBJECT:
		if !state.Algorithm.canFullObject() {
			return fmt.Errorf("algorithm %s does not support full-object multipart checksums", state.Algorithm)
		}
	default:
		return fmt.Errorf("invalid part state checksum type %v", state.Type)
	}
	seen := make(map[int]struct{}, len(state.Parts))
	for _, part := range state.Parts {
		if part.Number <= 0 {
			return fmt.Errorf("invalid part number %d", part.Number)
		}
		if _, ok := seen[part.Number]; ok {
			return fmt.Errorf("duplicate part number %d", part.Number)
		}
		if part.Size < 0 {
			return fmt.Errorf("invalid negative size for part %d", part.Number)
		}
		if len(part.Digest) != state.Algorithm.RawSize() {
			return fmt.Errorf("invalid %s digest length for part %d", state.Algorithm, part.Number)
		}
		seen[part.Number] = struct{}{}
	}
	return nil
}

// EncodeUploadIdentity encodes validated version-1 upload identity metadata.
func EncodeUploadIdentity(identity UploadIdentity) (string, error) {
	if err := validateUploadIdentity(identity); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(uploadIdentityV1{
		Version: metadataVersion, UploadID: identity.UploadID, Bucket: identity.Bucket, Object: identity.Object,
		VersionID: identity.VersionID, NullVersion: identity.NullVersion, Initiated: identity.Initiated,
		Encryption: identity.Encryption, StorageClass: identity.StorageClass, Completed: identity.Completed,
	})
	return string(encoded), err
}

// DecodeUploadIdentity decodes and validates version-1 upload identity metadata.
func DecodeUploadIdentity(value string) (UploadIdentity, error) {
	var encoded uploadIdentityV1
	if err := decodeMetadataJSON(value, &encoded); err != nil {
		return UploadIdentity{}, err
	}
	if encoded.Version != metadataVersion {
		return UploadIdentity{}, fmt.Errorf("unsupported upload identity metadata version %d", encoded.Version)
	}
	identity := UploadIdentity{
		UploadID: encoded.UploadID, Bucket: encoded.Bucket, Object: encoded.Object, VersionID: encoded.VersionID,
		NullVersion: encoded.NullVersion, Initiated: encoded.Initiated, Encryption: encoded.Encryption,
		StorageClass: encoded.StorageClass, Completed: encoded.Completed,
	}
	if err := validateUploadIdentity(identity); err != nil {
		return UploadIdentity{}, err
	}
	return identity, nil
}

func validateUploadIdentity(identity UploadIdentity) error {
	if identity.UploadID == "" {
		return errors.New("upload identity is missing its upload ID")
	}
	if identity.Bucket == "" || identity.Object == "" {
		return errors.New("upload identity is missing its bucket or object")
	}
	if identity.Initiated.IsZero() {
		return errors.New("upload identity is missing its initiation time")
	}
	if identity.NullVersion != (identity.VersionID == "null") {
		return errors.New("upload identity has inconsistent null-version state")
	}
	return nil
}

func decodeMetadataJSON(value string, destination any) error {
	decoder := json.NewDecoder(strings.NewReader(value))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("decode checksum metadata: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("decode checksum metadata: multiple JSON values")
		}
		return fmt.Errorf("decode checksum metadata trailing data: %w", err)
	}
	return nil
}

// ReplicationFingerprintNone marks the absence of authoritative checksum or
// upload identity state in replication metadata replies.
const ReplicationFingerprintNone = "none"

// PartStateFingerprint returns a bounded identifier for canonical logical part
// boundaries and digests. Relocation or representation changes do not alter it.
func PartStateFingerprint(state *PartState) (string, error) {
	if state == nil {
		return ReplicationFingerprintNone, nil
	}
	encoded, err := EncodePartState(*state)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(encoded))
	return hex.EncodeToString(digest[:]), nil
}

type uploadIdentityFingerprintV1 struct {
	UploadID    string    `json:"uploadId"`
	VersionID   string    `json:"versionId"`
	NullVersion bool      `json:"nullVersion"`
	Initiated   time.Time `json:"initiated"`
	Completed   bool      `json:"completed"`
}

// UploadIdentityFingerprint returns a bounded identifier for the cross-cluster
// semantic fields of an upload identity. Destination bucket/object relocation,
// storage class and encryption representation are intentionally excluded.
func UploadIdentityFingerprint(identity *UploadIdentity) (string, error) {
	if identity == nil {
		return ReplicationFingerprintNone, nil
	}
	value, err := json.Marshal(uploadIdentityFingerprintV1{
		UploadID: identity.UploadID, VersionID: identity.VersionID,
		NullVersion: identity.NullVersion, Initiated: identity.Initiated.UTC(),
		Completed: identity.Completed,
	})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(value)
	return hex.EncodeToString(digest[:]), nil
}
