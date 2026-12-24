/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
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
	"bytes"
	"path"
	"strings"

	"github.com/bits-and-blooms/bloom/v3"
)

// BloomFilter wraps the scanner change-detection bloom filter.
type BloomFilter struct {
	*bloom.BloomFilter
}

// EmptyBloomFilter returns an empty bloom filter.
func EmptyBloomFilter() BloomFilter {
	return BloomFilter{BloomFilter: &bloom.BloomFilter{}}
}

// ContainsDir returns whether the bloom filter contains a directory.
func (b BloomFilter) ContainsDir(in string) bool {
	split := SplitPathDeterministic(path.Clean(in))
	if len(split) == 0 {
		return false
	}
	return b.TestString(HashPath(path.Join(split...)).String())
}

// Bytes returns the bloom filter serialized as a byte slice.
func (b *BloomFilter) Bytes() []byte {
	if b == nil || b.BloomFilter == nil {
		return nil
	}
	var buf bytes.Buffer
	if _, err := b.WriteTo(&buf); err != nil {
		return nil
	}
	return buf.Bytes()
}

// SplitPathDeterministic splits a relative path deterministically into up to
// the first three elements of the path.
func SplitPathDeterministic(in string) []string {
	split := strings.Split(DecodeDirObject(in), SlashSeparator)
	for len(split) > 0 {
		if len(split[0]) > 0 && split[0] != "." {
			break
		}
		split = split[1:]
	}
	for len(split) > 0 {
		if len(split[len(split)-1]) > 0 {
			break
		}
		split = split[:len(split)-1]
	}
	return split
}

// BloomFilterRequest requests bloom filters.
type BloomFilterRequest struct {
	Oldest      uint64
	Current     uint64
	OldestClean string
}

// BloomFilterResponse is a merged bloom filter response.
type BloomFilterResponse struct {
	CurrentIdx uint64
	OldestIdx  uint64
	NewestIdx  uint64
	Complete   bool
	Filter     []byte
}
