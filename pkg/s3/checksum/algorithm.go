// Package checksum implements S3 object checksum primitives without depending
// on the S3 protocol handlers or storage engines.
package checksum

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"

	"github.com/cespare/xxhash/v2"
	"github.com/klauspost/crc32"
	"github.com/openstor/openstor-kits/crc64nvme"
	"github.com/zeebo/xxh3"
)

// Algorithm identifies an S3 additional-checksum algorithm.
type Algorithm uint16

const (
	// AlgorithmNone indicates that no additional checksum was selected.
	AlgorithmNone Algorithm = iota
	CRC32
	CRC32C
	CRC64NVME
	SHA1
	SHA256
	SHA512
	MD5
	XXHASH3
	XXHASH64
	XXHASH128
)

// SupportedAlgorithms returns the supported protocol checksum algorithms in
// deterministic order. Each call constructs a fresh slice so callers can never
// observe or mutate shared package state.
func SupportedAlgorithms() []Algorithm {
	return []Algorithm{CRC32, CRC32C, CRC64NVME, SHA1, SHA256, SHA512, MD5, XXHASH3, XXHASH64, XXHASH128}
}

// New returns a new hash for a, or nil when a is not a supported algorithm.
func (a Algorithm) New() hash.Hash {
	switch a {
	case CRC32:
		return crc32.NewIEEE()
	case CRC32C:
		return crc32.New(crc32.MakeTable(crc32.Castagnoli))
	case CRC64NVME:
		return crc64nvme.New()
	case SHA1:
		return sha1.New()
	case SHA256:
		return sha256.New()
	case SHA512:
		return sha512.New()
	case MD5:
		return md5.New()
	case XXHASH3:
		return xxh3.New()
	case XXHASH64:
		return xxhash.New()
	case XXHASH128:
		return xxh3.New128()
	default:
		return nil
	}
}

// RawSize returns the size of a raw digest in bytes, or zero for an unknown algorithm.
func (a Algorithm) RawSize() int {
	switch a {
	case CRC32, CRC32C:
		return 4
	case CRC64NVME, XXHASH3, XXHASH64:
		return 8
	case SHA1:
		return sha1.Size
	case SHA256:
		return sha256.Size
	case SHA512:
		return sha512.Size
	case MD5, XXHASH128:
		return md5.Size
	default:
		return 0
	}
}

// Header returns the S3 checksum header associated with a.
func (a Algorithm) Header() string {
	switch a {
	case CRC32:
		return "x-amz-checksum-crc32"
	case CRC32C:
		return "x-amz-checksum-crc32c"
	case CRC64NVME:
		return "x-amz-checksum-crc64nvme"
	case SHA1:
		return "x-amz-checksum-sha1"
	case SHA256:
		return "x-amz-checksum-sha256"
	case SHA512:
		return "x-amz-checksum-sha512"
	case MD5:
		return "x-amz-checksum-md5"
	case XXHASH3:
		return "x-amz-checksum-xxhash3"
	case XXHASH64:
		return "x-amz-checksum-xxhash64"
	case XXHASH128:
		return "x-amz-checksum-xxhash128"
	default:
		return ""
	}
}

// String returns the S3 protocol name of a.
func (a Algorithm) String() string {
	switch a {
	case AlgorithmNone:
		return ""
	case CRC32:
		return "CRC32"
	case CRC32C:
		return "CRC32C"
	case CRC64NVME:
		return "CRC64NVME"
	case SHA1:
		return "SHA1"
	case SHA256:
		return "SHA256"
	case SHA512:
		return "SHA512"
	case MD5:
		return "MD5"
	case XXHASH3:
		return "XXHASH3"
	case XXHASH64:
		return "XXHASH64"
	case XXHASH128:
		return "XXHASH128"
	default:
		return "<invalid>"
	}
}

// ParseAlgorithm parses an S3 algorithm name.
func ParseAlgorithm(value string) (Algorithm, error) {
	switch value {
	case "CRC32":
		return CRC32, nil
	case "CRC32C":
		return CRC32C, nil
	case "CRC64NVME":
		return CRC64NVME, nil
	case "SHA1":
		return SHA1, nil
	case "SHA256":
		return SHA256, nil
	case "SHA512":
		return SHA512, nil
	case "MD5":
		return MD5, nil
	case "XXHASH3":
		return XXHASH3, nil
	case "XXHASH64":
		return XXHASH64, nil
	case "XXHASH128":
		return XXHASH128, nil
	default:
		return AlgorithmNone, fmt.Errorf("unknown checksum algorithm %q", value)
	}
}

func (a Algorithm) canComposite() bool {
	return a.New() != nil && a != CRC64NVME
}

func (a Algorithm) canFullObject() bool {
	switch a {
	case CRC32, CRC32C, CRC64NVME:
		return true
	default:
		return false
	}
}

// SupportsFullObject reports whether a can represent a FULL_OBJECT multipart
// checksum using CRC linearization.
func (a Algorithm) SupportsFullObject() bool { return a.canFullObject() }

// SupportsComposite reports whether a can represent a COMPOSITE checksum.
func (a Algorithm) SupportsComposite() bool { return a.canComposite() }

// ChecksumType identifies how multipart part checksums form the object checksum.
type ChecksumType uint8

const (
	// ChecksumTypeNone indicates no multipart checksum type.
	ChecksumTypeNone ChecksumType = iota
	COMPOSITE
	FULL_OBJECT
)

// String returns the S3 protocol name of t.
func (t ChecksumType) String() string {
	switch t {
	case ChecksumTypeNone:
		return ""
	case COMPOSITE:
		return "COMPOSITE"
	case FULL_OBJECT:
		return "FULL_OBJECT"
	default:
		return "<invalid>"
	}
}

// ParseChecksumType parses an S3 multipart checksum type.
func ParseChecksumType(value string) (ChecksumType, error) {
	switch value {
	case "COMPOSITE":
		return COMPOSITE, nil
	case "FULL_OBJECT":
		return FULL_OBJECT, nil
	default:
		return ChecksumTypeNone, fmt.Errorf("unknown checksum type %q", value)
	}
}
