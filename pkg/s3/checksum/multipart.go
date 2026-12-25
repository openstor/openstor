/*
 * MinIO Go Library for Amazon S3 Compatible Cloud Storage
 * Copyright 2015-2017 MinIO, Inc.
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

package checksum

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strconv"

	"github.com/klauspost/crc32"
)

// PartChecksum contains the logical size and raw digest of one uploaded part.
type PartChecksum struct {
	Number int
	Size   int64
	Digest []byte
}

// Composite hashes the concatenated raw part digests in ascending part order
// and returns base64(H(concat(rawPartDigests))) + "-N".
func (a Algorithm) Composite(parts []PartChecksum) (string, error) {
	if !a.canComposite() {
		return "", fmt.Errorf("algorithm %s does not support composite checksums", a)
	}
	ordered, err := a.validateParts(parts)
	if err != nil {
		return "", err
	}
	h := a.New()
	for _, part := range ordered {
		if _, err := h.Write(part.Digest); err != nil {
			return "", fmt.Errorf("compute composite checksum: %w", err)
		}
	}
	return base64.StdEncoding.EncodeToString(h.Sum(nil)) + "-" + strconv.Itoa(len(ordered)), nil
}

// FullObject combines CRC part checksums using logical part sizes. It does not
// read object data and therefore also works for encrypted or remote objects.
func (a Algorithm) FullObject(parts []PartChecksum) (string, error) {
	if !a.canFullObject() {
		return "", fmt.Errorf("algorithm %s does not support full-object checksums", a)
	}
	ordered, err := a.validateParts(parts)
	if err != nil {
		return "", err
	}
	if len(ordered) == 1 {
		return base64.StdEncoding.EncodeToString(ordered[0].Digest), nil
	}

	var encoded [8]byte
	switch a {
	case CRC32, CRC32C:
		poly := uint32(crc32.IEEE)
		if a == CRC32C {
			poly = crc32.Castagnoli
		}
		merged := binary.BigEndian.Uint32(ordered[0].Digest)
		for _, part := range ordered[1:] {
			if part.Size == 0 {
				continue
			}
			merged = crc32Combine(poly, merged, binary.BigEndian.Uint32(part.Digest), part.Size)
		}
		binary.BigEndian.PutUint32(encoded[:4], merged)
		return base64.StdEncoding.EncodeToString(encoded[:4]), nil
	case CRC64NVME:
		merged := binary.BigEndian.Uint64(ordered[0].Digest)
		for _, part := range ordered[1:] {
			if part.Size == 0 {
				continue
			}
			merged = crc64Combine(bits.Reverse64(crc64NVMEPolynomial), merged, binary.BigEndian.Uint64(part.Digest), part.Size)
		}
		binary.BigEndian.PutUint64(encoded[:], merged)
		return base64.StdEncoding.EncodeToString(encoded[:]), nil
	default:
		return "", fmt.Errorf("algorithm %s does not support full-object checksums", a)
	}
}

func (a Algorithm) validateParts(parts []PartChecksum) ([]PartChecksum, error) {
	if len(parts) == 0 {
		return nil, errors.New("no parts given")
	}
	if a.RawSize() == 0 {
		return nil, fmt.Errorf("unknown checksum algorithm %v", a)
	}
	ordered := append([]PartChecksum(nil), parts...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Number < ordered[j].Number })
	previous := 0
	for _, part := range ordered {
		if part.Number <= 0 {
			return nil, fmt.Errorf("invalid part number %d", part.Number)
		}
		if part.Number == previous {
			return nil, fmt.Errorf("duplicate part number %d", part.Number)
		}
		if part.Size < 0 {
			return nil, fmt.Errorf("invalid negative size for part %d", part.Number)
		}
		if len(part.Digest) != a.RawSize() {
			return nil, fmt.Errorf("invalid %s digest length for part %d: got %d, want %d", a, part.Number, len(part.Digest), a.RawSize())
		}
		previous = part.Number
	}
	return ordered, nil
}

const crc64NVMEPolynomial = 0xad93d23594c93659

// The CRC combination routines below are ported from the existing OpenStor SDK.
// They were originally ported from C to Go in 2016 by Justin Ruggles, using
// zlib's CRC32 combine algorithm, and modified for CRC64 by Klaus Post in 2024.
func gf2MatrixTimes(mat []uint64, vec uint64) uint64 {
	var sum uint64
	for vec != 0 {
		if vec&1 != 0 {
			sum ^= mat[0]
		}
		vec >>= 1
		mat = mat[1:]
	}
	return sum
}

func gf2MatrixSquare(square, mat []uint64) {
	if len(square) != len(mat) {
		panic("square matrix size mismatch")
	}
	for n := range mat {
		square[n] = gf2MatrixTimes(mat, mat[n])
	}
}

func crc32Combine(poly uint32, crc1, crc2 uint32, len2 int64) uint32 {
	if len2 <= 0 {
		return crc1
	}

	even := make([]uint64, 32)
	odd := make([]uint64, 32)
	odd[0] = uint64(poly)
	row := uint64(1)
	for n := 1; n < 32; n++ {
		odd[n] = row
		row <<= 1
	}
	gf2MatrixSquare(even, odd)
	gf2MatrixSquare(odd, even)

	crc1n := uint64(crc1)
	for {
		gf2MatrixSquare(even, odd)
		if len2&1 != 0 {
			crc1n = gf2MatrixTimes(even, crc1n)
		}
		len2 >>= 1
		if len2 == 0 {
			break
		}
		gf2MatrixSquare(odd, even)
		if len2&1 != 0 {
			crc1n = gf2MatrixTimes(odd, crc1n)
		}
		len2 >>= 1
		if len2 == 0 {
			break
		}
	}
	return uint32(crc1n ^ uint64(crc2))
}

func crc64Combine(poly uint64, crc1, crc2 uint64, len2 int64) uint64 {
	if len2 <= 0 {
		return crc1
	}

	even := make([]uint64, 64)
	odd := make([]uint64, 64)
	odd[0] = poly
	row := uint64(1)
	for n := 1; n < 64; n++ {
		odd[n] = row
		row <<= 1
	}
	gf2MatrixSquare(even, odd)
	gf2MatrixSquare(odd, even)

	crc1n := crc1
	for {
		gf2MatrixSquare(even, odd)
		if len2&1 != 0 {
			crc1n = gf2MatrixTimes(even, crc1n)
		}
		len2 >>= 1
		if len2 == 0 {
			break
		}
		gf2MatrixSquare(odd, even)
		if len2&1 != 0 {
			crc1n = gf2MatrixTimes(odd, crc1n)
		}
		len2 >>= 1
		if len2 == 0 {
			break
		}
	}
	return crc1n ^ crc2
}
