/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xlmeta"
)

func (rt *App) fileInfoToObjectInfo(fi types.FileInfo, bucket, object string) types.ObjectInfo {
	versioned, versionSuspended := false, false
	if rt.bucketVersioningSys != nil {
		versioned = rt.bucketVersioningSys.Enabled(bucket)
		versionSuspended = rt.bucketVersioningSys.Suspended(bucket)
	}
	return xlmeta.ToObjectInfo(fi, bucket, object, xlmeta.ToObjectInfoOptions{
		Versioned:           versioned,
		VersionSuspended:    versionSuspended,
		DefaultStorageClass: globalOpenStorDefaultStorageClass,
	})
}
