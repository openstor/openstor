/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package cmd

import (
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xlmeta"
)

func fileInfoToObjectInfo(fi types.FileInfo, bucket, object string) types.ObjectInfo {
	return xlmeta.ToObjectInfo(fi, bucket, object, xlmeta.ToObjectInfoOptions{
		Versioned:           globalBucketVersioningSys.Enabled(bucket),
		VersionSuspended:    globalBucketVersioningSys.Suspended(bucket),
		DefaultStorageClass: globalOpenStorDefaultStorageClass,
	})
}
