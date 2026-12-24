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
	"encoding/hex"
	"fmt"
	"regexp"

	"github.com/openstor/openstor/pkg/trie"
)

var etagRegex = regexp.MustCompile("\"*?([^\"]*?)\"*?$")

// CanonicalizeETag removes leading and trailing double quotes from an ETag.
func CanonicalizeETag(etag string) string {
	return etagRegex.ReplaceAllString(etag, "$1")
}

// IsETagEqual reports whether canonical ETag forms are equal.
func IsETagEqual(left, right string) bool {
	return CanonicalizeETag(left) == CanonicalizeETag(right)
}

// CompleteMultipartMD5 computes the S3 multipart ETag for complete parts.
func CompleteMultipartMD5(parts []CompletePart) string {
	var finalMD5Bytes []byte
	for _, part := range parts {
		md5Bytes, err := hex.DecodeString(CanonicalizeETag(part.ETag))
		if err != nil {
			finalMD5Bytes = append(finalMD5Bytes, []byte(part.ETag)...)
		} else {
			finalMD5Bytes = append(finalMD5Bytes, md5Bytes...)
		}
	}
	return fmt.Sprintf("%s-%d", MD5Hash(finalMD5Bytes), len(parts))
}

// PartFile finds the staged part file matching part number and ETag.
func PartFile(entriesTrie *trie.Trie, partNumber int, etag string) (partFile string) {
	for _, match := range entriesTrie.PrefixMatch(fmt.Sprintf("%.5d.%s.", partNumber, etag)) {
		partFile = match
		break
	}
	return partFile
}

// IsMinAllowedPartSize reports whether a multipart part meets minimum size.
func IsMinAllowedPartSize(size int64) bool {
	return size >= 5*1024*1024
}
