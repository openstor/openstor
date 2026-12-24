/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package bucket

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
)

type ConfigCommit struct {
	Revision string
	Exists   bool
}

var ErrBucketConfigInvalidState = errors.New("versioning cannot be suspended while object lock or replication is configured")

func MetadataTransactionKey(bucket string) string {
	return path.Join(BucketConfigPrefix, bucket, ".transaction.lock")
}

func configKind(file string) string {
	switch file {
	case BucketPolicyConfig:
		return "policy"
	case BucketLifecycleConfig:
		return "lifecycle"
	case BucketVersioningConfig:
		return "versioning"
	default:
		return file
	}
}

func ConfigBytes(meta BucketMetadata, file string) []byte {
	switch file {
	case BucketPolicyConfig:
		return meta.PolicyConfigJSON
	case BucketLifecycleConfig:
		return meta.LifecycleConfigXML
	case BucketVersioningConfig:
		return meta.VersioningConfigXML
	default:
		return nil
	}
}

func ConfigRevision(file string, data []byte) string {
	h := sha256.New()
	h.Write([]byte(configKind(file)))
	h.Write([]byte{0})
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func (sys *BucketMetadataSys) ReadConfigWithRevision(ctx context.Context, bucket, file string) ([]byte, string, error) {
	if !sys.owner.deps.BucketConfigSupported(file) {
		return nil, "", types.NotImplemented{}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	obj := sys.owner.deps.objectLayer()
	lock := obj.NewNSLock(types.OpenStorMetaBucket, MetadataTransactionKey(bucket))
	ctx, err := lock.GetLock(ctx, newMetadataLockTimeout())
	if err != nil {
		return nil, "", err
	}
	defer lock.Unlock()
	if _, err := obj.GetBucketInfo(ctx, bucket); err != nil {
		return nil, "", err
	}
	meta, err := sys.owner.loadBucketMetadataUnlocked(ctx, obj, bucket)
	if err != nil {
		return nil, "", err
	}
	sys.Set(bucket, meta)
	data := append([]byte(nil), ConfigBytes(meta, file)...)
	return data, ConfigRevision(file, data), nil
}
