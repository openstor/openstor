/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package bucket

const (
	// BucketConfigPrefix is the metadata path prefix for bucket configuration.
	BucketConfigPrefix       = "buckets"
	BucketNotificationConfig = "notification.xml"
	BucketPolicyConfig       = "policy.json"
	BucketLifecycleConfig    = "lifecycle.xml"
	BucketSSEConfig          = "bucket-encryption.xml"
	BucketTaggingConfig      = "tagging.xml"
	BucketReplicationConfig  = "replication.xml"
	BucketQuotaConfigFile    = "quota.json"
	BucketTargetsFile        = "bucket-targets.json"
	BucketVersioningConfig   = "versioning.xml"
	ObjectLockConfig         = "object-lock.xml"

	// MaxDeleteList bounds batches passed to DeleteObjects.
	MaxDeleteList         = 1000
	bucketMetadataFile    = ".metadata.bin"
	bucketMetadataFormat  = 1
	bucketMetadataVersion = 1
)
