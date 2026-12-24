package types

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
)

// MD5Hash returns the hex-encoded MD5 digest of data.
func MD5Hash(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

// SHA256Hash returns the hex-encoded SHA-256 digest of data.
func SHA256Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ToS3ETag appends the single-part suffix to a hex digest.
func ToS3ETag(etag string) string {
	return etag + "-1"
}
