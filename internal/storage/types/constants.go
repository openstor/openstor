/*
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
	"path"

	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
)

// Shared storage and metadata constants.
const (
	SlashSeparator     = "/"
	DirSuffix          = "__XLDIR__"
	DirSuffixWithSlash = DirSuffix + SlashSeparator
	NullVersionID      = "null"
	MaxPartID          = 10000

	// MaxMultipartObjectSize is the logical plaintext ceiling for a completed
	// multipart object: 50 TB (50 × 10^12 bytes), not 50 TiB.
	MaxMultipartObjectSize int64 = 50_000_000_000_000

	// BlockSizeV1 is the legacy erasure coding block size.
	BlockSizeV1 = 10 * 1024 * 1024
	// BlockSizeV2 is the current erasure coding block size.
	BlockSizeV2 = 1 * 1024 * 1024

	ErasureAlgorithm = "rs-vandermonde"

	ReservedMetadataPrefix      = "X-OpenStor-Internal-"
	ReservedMetadataPrefixLower = "x-openstor-internal-"
	// EventHoldMetadataKey stores internal Object Lock event-hold state.
	EventHoldMetadataKey = objectlock.EventHoldMetadataKey

	CompressionAlgorithmV1 = "golang/snappy/LZ77"
	CompressionAlgorithmV2 = "klauspost/compress/s2"

	DataUsageRoot   = SlashSeparator
	DataUsageBucket = ".openstor.sys/buckets"

	OpenStorMetaBucket           = ".openstor.sys"
	OpenStorMetaMultipartBucket  = ".openstor.sys/multipart"
	OpenStorMetaTmpBucket        = ".openstor.sys/tmp"
	OpenStorMetaTmpDeletedBucket = ".openstor.sys/tmp/.trash"
	BucketMetaPrefix             = "buckets"
)

// EncodeDirObject encodes a directory object name using the storage dir suffix.
func EncodeDirObject(object string) string {
	if len(object) >= len(SlashSeparator) && object[len(object)-len(SlashSeparator):] == SlashSeparator {
		return object[:len(object)-len(SlashSeparator)] + DirSuffix
	}
	return object
}

// DecodeDirObject reverses EncodeDirObject.
func DecodeDirObject(object string) string {
	if len(object) >= len(DirSuffix) && object[len(object)-len(DirSuffix):] == DirSuffix {
		return object[:len(object)-len(DirSuffix)] + SlashSeparator
	}
	return object
}

// PathJoin is like path.Join but retains a trailing slash of the last element.
func PathJoin(elem ...string) string {
	trailingSlash := ""
	if len(elem) > 0 && elem[len(elem)-1] != "" && elem[len(elem)-1][len(elem[len(elem)-1])-1:] == SlashSeparator {
		trailingSlash = SlashSeparator
	}
	return path.Join(elem...) + trailingSlash
}

// PathsJoinPrefix joins prefix with each element retaining trailing slashes.
func PathsJoinPrefix(prefix string, elem ...string) (paths []string) {
	paths = make([]string, len(elem))
	for i, e := range elem {
		paths[i] = PathJoin(prefix, e)
	}
	return paths
}

// MetaCacheBlockSize is the number of entries in a metacache listing block.
const MetaCacheBlockSize = 5000

// MaxObjectList is the maximum number of objects returned in one list response.
const MaxObjectList = MetaCacheBlockSize - (MetaCacheBlockSize / 10)

// DataUsageCacheName is the data usage cache object name.
const DataUsageCacheName = ".usage-cache.bin"

// FSDefaultETag is the placeholder ETag used for FS directory markers and
// pre-existing files without metadata.
const FSDefaultETag = "00000000000000000000000000000000-1"

// OpenStorReservedBucketPath returns the canonical reserved bucket path prefix.
func OpenStorReservedBucketPath() string {
	return SlashSeparator + OpenStorReservedBucket
}

// Storage engine buffer and inline-data thresholds.
const (
	SmallFileThreshold = 128 * 1024
	BlockSizeLarge     = 2 * 1024 * 1024
	BlockSizeSmall     = 128 * 1024
	ReadAheadSize      = 16 << 20
	ReadAheadBuffers   = 4
	ReadAheadBufSize   = 1 << 20
)

// MaxPartsList limits list-parts responses.
const MaxPartsList = 10000

// MaxUploadsList limits list-multipart-uploads responses.
const MaxUploadsList = 10000
