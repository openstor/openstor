/*
 * OpenStor Cloud Storage, (C) 2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package types

import (
	"path/filepath"
	"strings"
)

// ValidStoragePath checks untrusted components BEFORE path.Join can erase them.
func ValidStoragePath(name string) bool {
	if strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "." || part == ".." {
			return false
		}
		if len(part) >= 2 && part[1] == ':' && ((part[0] >= 'a' && part[0] <= 'z') || (part[0] >= 'A' && part[0] <= 'Z')) {
			return false
		}
	}
	return true
}

// StoragePathWithin uses path segments, not string prefixes.
func StoragePathWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	return err == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// ValidStorageFileInfoPaths validates stored path components.
func ValidStorageFileInfoPaths(fi FileInfo) bool {
	return ValidStoragePath(fi.Name) && ValidStoragePath(fi.Volume) && ValidStoragePath(fi.DataDir)
}

// ValidStorageErasureInfo validates scalar erasure parameters.
func ValidStorageErasureInfo(e ErasureInfo) bool {
	return isXLMetaErasureInfoValid(e.DataBlocks, e.ParityBlocks) && e.BlockSize > 0 && e.BlockSize <= BlockSizeV1
}

// ValidStorageFileInfoData validates file size and part data constraints.
func ValidStorageFileInfoData(fi FileInfo) bool {
	if fi.Deleted {
		return true
	}
	if fi.Size < 0 || !ValidStorageErasureInfo(fi.Erasure) || len(fi.Parts) > MaxPartID {
		return false
	}
	for _, part := range fi.Parts {
		if part.Number <= 0 || part.Number > MaxPartID || part.Size < 0 {
			return false
		}
	}
	return true
}

// ValidateStorageFileInfo validates path and optionally data metadata.
func ValidateStorageFileInfo(fi FileInfo, requireData bool) error {
	if !ValidStorageFileInfoPaths(fi) {
		return ErrFileAccessDenied
	}
	if requireData && !ValidStorageFileInfoData(fi) {
		return ErrFileCorrupt
	}
	return nil
}

// ValidateStorageVerifyInfo validates verification request metadata.
func ValidateStorageVerifyInfo(fi FileInfo) error {
	if err := ValidateStorageFileInfo(fi, true); err != nil {
		return err
	}
	if fi.Deleted {
		return ErrFileCorrupt
	}
	for _, part := range fi.Parts {
		if !fi.Erasure.GetChecksumInfo(part.Number).Algorithm.Available() {
			return ErrFileCorrupt
		}
	}
	return nil
}

// ValidateStorageVersions validates a list of versions.
func ValidateStorageVersions(versions []FileInfo) error {
	for _, fi := range versions {
		if err := ValidateStorageFileInfo(fi, false); err != nil {
			return err
		}
	}
	return nil
}

// ValidStorageScannerCache validates path-bearing scanner cache entries.
func ValidStorageScannerCache(cache DataUsageCache) bool {
	if cache.Info.Name == "" || !ValidStoragePath(cache.Info.Name) {
		return false
	}
	for name, entry := range cache.Cache {
		if !ValidStoragePath(name) {
			return false
		}
		for child := range entry.Children {
			if !ValidStoragePath(child) {
				return false
			}
		}
	}
	return true
}
