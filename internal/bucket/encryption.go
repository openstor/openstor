package bucket

import (
	"errors"
	"io"

	bucketsse "github.com/openstor/openstor/pkg/bucket/encryption"
)

// moved from cmd/bucket-encryption.go

// BucketSSEConfigSys - in-memory cache of bucket encryption config
type BucketSSEConfigSys struct{ owner *Sys }

// Get - gets bucket encryption config for the given bucket.
func (sys *BucketSSEConfigSys) Get(bucket string) (*bucketsse.BucketSSEConfig, error) {

	return sys.owner.Metadata.GetSSEConfig(bucket)
}

// validateBucketSSEConfig parses bucket encryption configuration and validates if it is supported by OpenStor.
func ValidateBucketSSEConfig(r io.Reader) (*bucketsse.BucketSSEConfig, error) {
	encConfig, err := bucketsse.ParseBucketSSEConfig(r)
	if err != nil {
		return nil, err
	}

	if len(encConfig.Rules) == 1 && encConfig.Rules[0].DefaultEncryptionAction.Algorithm == bucketsse.AES256 {
		return encConfig, nil
	}

	return nil, errors.New("Unsupported bucket encryption configuration")
}
