/*
 * MinIO Cloud Storage, (C) 2016-2020 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package types

import (
	"errors"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/openstor/openstor-sdk/v8/pkg/s3utils"
)

// OpenStorReservedBucket is the reserved OpenStor bucket name.
const OpenStorReservedBucket = "openstor"

// IsErr returns whether err matches any of the exact errors.
func IsErr(err error, errs ...error) bool {
	for _, exactErr := range errs {
		if errors.Is(err, exactErr) {
			return true
		}
	}
	return false
}

// IsErrIgnored returns whether err matches any of the ignored errors.
func IsErrIgnored(err error, ignoredErrs ...error) bool {
	return IsErr(err, ignoredErrs...)
}

// HasBadPathComponent reports whether a path contains "." or ".." components.
func HasBadPathComponent(path string) bool {
	path = strings.TrimSpace(path)
	for _, p := range strings.Split(path, SlashSeparator) {
		switch strings.TrimSpace(p) {
		case "..", ".":
			return true
		}
	}
	return false
}

// IsValidObjectName reports whether object is a valid non-directory object name.
func IsValidObjectName(object string) bool {
	if len(object) == 0 {
		return false
	}
	if HasSuffix(object, SlashSeparator) {
		return false
	}
	return IsValidObjectPrefix(object)
}

// IsValidObjectPrefix reports whether object is a valid object prefix.
func IsValidObjectPrefix(object string) bool {
	if HasBadPathComponent(object) {
		return false
	}
	if !utf8.ValidString(object) {
		return false
	}
	if strings.Contains(object, `//`) {
		return false
	}
	return true
}

// IsReservedOrInvalidBucket reports whether bucket is reserved or invalid.
func IsReservedOrInvalidBucket(bucketEntry string, strict bool) bool {
	if bucketEntry == "" {
		return true
	}
	bucketEntry = strings.TrimSuffix(bucketEntry, SlashSeparator)
	if strict {
		if err := s3utils.CheckValidBucketNameStrict(bucketEntry); err != nil {
			return true
		}
	} else {
		if err := s3utils.CheckValidBucketName(bucketEntry); err != nil {
			return true
		}
	}
	return IsOpenStorMetaBucket(bucketEntry) || IsOpenStorReservedBucket(bucketEntry)
}

// IsOpenStorMetaBucket reports whether bucket is the OpenStor metadata bucket.
func IsOpenStorMetaBucket(bucketName string) bool {
	return bucketName == OpenStorMetaBucket
}

// IsOpenStorReservedBucket reports whether bucket is the reserved OpenStor bucket.
func IsOpenStorReservedBucket(bucketName string) bool {
	return bucketName == OpenStorReservedBucket
}

// IsOpenStorMetaBucketName reports whether bucket is an internal OpenStor bucket.
func IsOpenStorMetaBucketName(bucket string) bool {
	return bucket == OpenStorMetaBucket ||
		bucket == OpenStorMetaMultipartBucket ||
		bucket == OpenStorMetaTmpBucket ||
		bucket == DataUsageBucket
}

// ValidBucketName reports whether bucket is a valid S3 bucket name or an
// internal OpenStor bucket.
func ValidBucketName(bucket string) bool {
	if IsOpenStorMetaBucketName(bucket) {
		return true
	}
	return s3utils.CheckValidBucketName(bucket) == nil
}

// CheckObjectNameForLengthAndSlash validates object name length and slash prefix.
func CheckObjectNameForLengthAndSlash(bucket, object string) error {
	if len(object) > 1024 {
		return ObjectNameTooLong{Bucket: bucket, Object: object}
	}
	if HasPrefix(object, SlashSeparator) {
		return ObjectNamePrefixAsSlash{Bucket: bucket, Object: object}
	}
	if runtime.GOOS == "windows" {
		if strings.ContainsAny(object, `:*?"|<>`) {
			return ObjectNameInvalid{Bucket: bucket, Object: object}
		}
	}
	return nil
}

// CeilFrac returns ceiling(numerator/denominator) for non-negative fractions.
func CeilFrac(numerator, denominator int64) (ceil int64) {
	if denominator == 0 {
		return 0
	}
	if denominator < 0 {
		numerator = -numerator
		denominator = -denominator
	}
	ceil = numerator / denominator
	if numerator > 0 && numerator%denominator != 0 {
		ceil++
	}
	return
}
