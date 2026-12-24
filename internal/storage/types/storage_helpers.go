/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package types

import (
	"context"
	"errors"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
)

// UTCNow returns the current UTC time.
func UTCNow() time.Time {
	return time.Now().UTC()
}

// MustGetUUID returns a new random UUID string.
func MustGetUUID() string {
	return uuid.New().String()
}

// CloneMSS clones a string map; nil input yields an empty map.
func CloneMSS(v map[string]string) map[string]string {
	r := make(map[string]string, len(v))
	for k, val := range v {
		r[k] = val
	}
	return r
}

// Path2BucketObjectWithBasePath splits a path relative to basePath into bucket and prefix.
func Path2BucketObjectWithBasePath(basePath, p string) (bucket, prefix string) {
	p = strings.TrimPrefix(p, basePath)
	p = strings.TrimPrefix(p, SlashSeparator)
	m := strings.Index(p, SlashSeparator)
	if m < 0 {
		return p, ""
	}
	return p[:m], p[m+len(SlashSeparator):]
}

// Path2BucketObject splits a slash-separated object path into bucket and prefix.
func Path2BucketObject(s string) (bucket, prefix string) {
	return Path2BucketObjectWithBasePath("", s)
}

// GetDefaultParityBlocks returns the default parity for a drive count.
func GetDefaultParityBlocks(drive int) int {
	switch drive {
	case 3, 2:
		return 1
	case 4, 5:
		return 2
	case 6, 7:
		return 3
	default:
		return 4
	}
}

// GetReadQuorum returns the default read quorum for a drive count.
func GetReadQuorum(drive int) int {
	return drive - GetDefaultParityBlocks(drive)
}

// GetWriteQuorum returns the default write quorum for a drive count.
func GetWriteQuorum(drive int) int {
	parity := GetDefaultParityBlocks(drive)
	quorum := drive - parity
	if quorum == parity {
		quorum++
	}
	return quorum
}

// ReduceErrs returns the most frequent error and its count, ignoring listed errors.
func ReduceErrs(errs []error, ignoredErrs []error) (maxCount int, maxErr error) {
	errorCounts := make(map[error]int)
	for _, err := range errs {
		if IsErrIgnored(err, ignoredErrs...) {
			continue
		}
		errorCounts[err]++
	}

	mx := 0
	for err, count := range errorCounts {
		switch {
		case mx < count:
			mx = count
			maxErr = err
		case mx == count && err == nil:
			maxErr = err
		}
	}
	return mx, maxErr
}

// ReduceQuorumErrs reduces errors against a quorum, returning quorumErr when unmet.
func ReduceQuorumErrs(_ context.Context, errs []error, ignoredErrs []error, quorum int, quorumErr error) error {
	maxCount, maxErr := ReduceErrs(errs, ignoredErrs)
	if maxCount >= quorum {
		return maxErr
	}
	return quorumErr
}

// ReduceReadQuorumErrs reduces errors against a read quorum.
func ReduceReadQuorumErrs(ctx context.Context, errs []error, ignoredErrs []error, readQuorum int) (maxErr error) {
	return ReduceQuorumErrs(ctx, errs, ignoredErrs, readQuorum, ErrErasureReadQuorum)
}

// ReduceWriteQuorumErrs reduces errors against a write quorum.
func ReduceWriteQuorumErrs(ctx context.Context, errs []error, ignoredErrs []error, writeQuorum int) (maxErr error) {
	return ReduceQuorumErrs(ctx, errs, ignoredErrs, writeQuorum, ErrErasureWriteQuorum)
}

// IsAllNotFound reports whether all errors are not-found variants.
func IsAllNotFound(errs []error) bool {
	for _, err := range errs {
		if errors.Is(err, ErrFileNotFound) || errors.Is(err, ErrVolumeNotFound) || errors.Is(err, ErrFileVersionNotFound) {
			continue
		}
		return false
	}
	return len(errs) > 0
}

// DiskCount returns the number of non-nil storage disks.
func DiskCount(disks []StorageAPI) int {
	count := 0
	for _, disk := range disks {
		if disk != nil {
			count++
		}
	}
	return count
}

// PathClean is like path.Clean but returns "" for ".".
func PathClean(p string) string {
	cp := path.Clean(p)
	if cp == "." {
		return ""
	}
	return cp
}

// ContextCanceled reports whether ctx is already canceled.
func ContextCanceled(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	default:
		return false
	}
}

// RetainSlash preserves a trailing slash.
func RetainSlash(s string) string {
	if s == "" {
		return s
	}
	return strings.TrimSuffix(s, SlashSeparator) + SlashSeparator
}

// NormalizeTransitionVersion maps the null version sentinel to the empty version.
func NormalizeTransitionVersion(version string) string {
	if version == NullVersionID {
		return ""
	}
	return version
}
