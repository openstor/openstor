/*
 * MinIO Cloud Storage, (C) 2015-2020 MinIO, Inc.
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

//go:generate msgp -file=$GOFILE

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"hash/crc32"
	"sort"
	"time"

	jsoniter "github.com/json-iterator/go"
	"github.com/openstor/openstor-kits/highwayhash"
	"golang.org/x/crypto/blake2b"
)

// Verifies if the backend format metadata is sane by validating
// the ErasureInfo, i.e. data and parity blocks.
func isXLMetaErasureInfoValid(data, parity int) bool {
	return data > 0 && parity > 0 && data >= parity && data <= 256 && parity <= 256-data
}

// StatInfo - carries stat information of the object.
type StatInfo struct {
	Size    int64     `json:"size"`
	ModTime time.Time `json:"modTime"`
}

// ErasureInfo holds erasure coding and bitrot related information.
type ErasureInfo struct {
	Algorithm    string         `json:"algorithm"`
	DataBlocks   int            `json:"data"`
	ParityBlocks int            `json:"parity"`
	BlockSize    int64          `json:"blockSize"`
	Index        int            `json:"index"`
	Distribution []int          `json:"distribution"`
	Checksums    []ChecksumInfo `json:"checksum,omitempty"`
}

// BitrotAlgorithm specifies an algorithm used for bitrot protection.
type BitrotAlgorithm uint

const (
	SHA256 BitrotAlgorithm = 1 + iota
	HighwayHash256
	HighwayHash256S
	BLAKE2b512
)

// DefaultBitrotAlgorithm is the default algorithm used for bitrot protection.
const DefaultBitrotAlgorithm = HighwayHash256S

// ObjectPartInfo Info of each part kept in the multipart metadata file.
type ObjectPartInfo struct {
	ETag       string `json:"etag,omitempty"`
	Number     int    `json:"number"`
	Size       int64  `json:"size"`
	ActualSize int64  `json:"actualSize"`
}

// ChecksumInfo - carries checksums of individual scattered parts per disk.
type ChecksumInfo struct {
	PartNumber int
	Algorithm  BitrotAlgorithm
	Hash       []byte
}

type checksumInfoJSON struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
	Hash      string `json:"hash,omitempty"`
}

// MarshalJSON marshals the ChecksumInfo struct.
func (c ChecksumInfo) MarshalJSON() ([]byte, error) {
	info := checksumInfoJSON{
		Name:      fmt.Sprintf("part.%d", c.PartNumber),
		Algorithm: c.Algorithm.String(),
		Hash:      hex.EncodeToString(c.Hash),
	}
	return json.Marshal(info)
}

// UnmarshalJSON - custom checksum info unmarshaller.
func (c *ChecksumInfo) UnmarshalJSON(data []byte) error {
	var info checksumInfoJSON
	var json = jsoniter.ConfigCompatibleWithStandardLibrary
	if err := json.Unmarshal(data, &info); err != nil {
		return err
	}
	sum, err := hex.DecodeString(info.Hash)
	if err != nil {
		return err
	}
	c.Algorithm = BitrotAlgorithmFromString(info.Algorithm)
	c.Hash = sum
	if _, err = fmt.Sscanf(info.Name, "part.%d", &c.PartNumber); err != nil {
		return err
	}
	if !c.Algorithm.Available() {
		return ErrBitrotHashAlgoInvalid
	}
	return nil
}

const magicHighwayHash256Key = "\x4b\xe7\x34\xfa\x8e\x23\x8a\xcd\x26\x3e\x83\xe6\xbb\x96\x85\x52\x04\x0f\x93\x5d\xa3\x9f\x44\x14\x97\xe0\x9d\x13\x22\xde\x36\xa0"

func bitrotAlgorithmName(a BitrotAlgorithm) (string, bool) {
	switch a {
	case SHA256:
		return "sha256", true
	case BLAKE2b512:
		return "blake2b", true
	case HighwayHash256:
		return "highwayhash256", true
	case HighwayHash256S:
		return "highwayhash256S", true
	default:
		return "", false
	}
}

// New returns a new hash.Hash calculating the given bitrot algorithm.
func (a BitrotAlgorithm) New() hash.Hash {
	switch a {
	case SHA256:
		return sha256.New()
	case BLAKE2b512:
		b2, _ := blake2b.New512(nil)
		return b2
	case HighwayHash256:
		hh, _ := highwayhash.New([]byte(magicHighwayHash256Key))
		return hh
	case HighwayHash256S:
		hh, _ := highwayhash.New([]byte(magicHighwayHash256Key))
		return hh
	default:
		panic("Unsupported bitrot algorithm")
	}
}

// Available reports whether the given algorithm is available.
func (a BitrotAlgorithm) Available() bool {
	_, ok := bitrotAlgorithmName(a)
	return ok
}

// String returns the string identifier for a given bitrot algorithm.
func (a BitrotAlgorithm) String() string {
	name, ok := bitrotAlgorithmName(a)
	if !ok {
		panic("Unsupported bitrot algorithm")
	}
	return name
}

// NewBitrotVerifier returns a new BitrotVerifier implementing the given algorithm.
func NewBitrotVerifier(algorithm BitrotAlgorithm, checksum []byte) *BitrotVerifier {
	return &BitrotVerifier{algorithm, checksum}
}

// BitrotVerifier can be used to verify protected data.
type BitrotVerifier struct {
	algorithm BitrotAlgorithm
	sum       []byte
}

// BitrotAlgorithmFromString returns a bitrot algorithm from the given string representation.
func BitrotAlgorithmFromString(s string) (a BitrotAlgorithm) {
	switch s {
	case "sha256":
		return SHA256
	case "blake2b":
		return BLAKE2b512
	case "highwayhash256":
		return HighwayHash256
	case "highwayhash256S":
		return HighwayHash256S
	default:
		return 0
	}
}

// AddChecksumInfo adds a checksum of a part.
func (e *ErasureInfo) AddChecksumInfo(ckSumInfo ChecksumInfo) {
	for i, sum := range e.Checksums {
		if sum.PartNumber == ckSumInfo.PartNumber {
			e.Checksums[i] = ckSumInfo
			return
		}
	}
	e.Checksums = append(e.Checksums, ckSumInfo)
}

// GetChecksumInfo - get checksum of a part.
func (e ErasureInfo) GetChecksumInfo(partNumber int) (ckSum ChecksumInfo) {
	for _, sum := range e.Checksums {
		if sum.PartNumber == partNumber {
			return sum
		}
	}
	return ChecksumInfo{}
}

// ShardFileSize - returns final erasure size from original size.
func (e ErasureInfo) ShardFileSize(totalLength int64) int64 {
	if totalLength < 0 || e.BlockSize <= 0 || e.DataBlocks <= 0 {
		return -1
	}
	shardSize := e.ShardSize()
	if shardSize < 0 {
		return -1
	}
	numShards := totalLength / e.BlockSize
	lastBlockSize := totalLength % e.BlockSize
	lastShardSize := lastBlockSize / int64(e.DataBlocks)
	if lastBlockSize%int64(e.DataBlocks) != 0 {
		lastShardSize++
	}
	const maxInt64 = int64(^uint64(0) >> 1)
	if numShards > (maxInt64-lastShardSize)/shardSize {
		return -1
	}
	return numShards*shardSize + lastShardSize
}

// ShardSize returns -1 for invalid parameters rather than dividing by zero.
func (e ErasureInfo) ShardSize() int64 {
	if e.BlockSize <= 0 || e.DataBlocks <= 0 {
		return -1
	}
	n := e.BlockSize / int64(e.DataBlocks)
	if e.BlockSize%int64(e.DataBlocks) != 0 {
		n++
	}
	return n
}

// IsValid - tells if erasure info fields are valid.
func (fi FileInfo) IsValid() bool {
	if !ValidStorageFileInfoPaths(fi) || !ValidStorageFileInfoData(fi) {
		return false
	}
	if fi.Deleted {
		return true
	}
	dataBlocks := fi.Erasure.DataBlocks
	parityBlocks := fi.Erasure.ParityBlocks
	correctIndexes := (fi.Erasure.Index > 0 &&
		fi.Erasure.Index <= dataBlocks+parityBlocks &&
		len(fi.Erasure.Distribution) == (dataBlocks+parityBlocks))
	return ((dataBlocks >= parityBlocks) &&
		(dataBlocks != 0) && (parityBlocks != 0) &&
		correctIndexes)
}

type byObjectPartNumber []ObjectPartInfo

func (t byObjectPartNumber) Len() int           { return len(t) }
func (t byObjectPartNumber) Swap(i, j int)      { t[i], t[j] = t[j], t[i] }
func (t byObjectPartNumber) Less(i, j int) bool { return t[i].Number < t[j].Number }

func objectPartIndex(parts []ObjectPartInfo, partNumber int) int {
	for i, part := range parts {
		if partNumber == part.Number {
			return i
		}
	}
	return -1
}

// AddObjectPart - add a new object part in order.
func (fi *FileInfo) AddObjectPart(partNumber int, partETag string, partSize int64, actualSize int64) {
	partInfo := ObjectPartInfo{
		Number:     partNumber,
		ETag:       partETag,
		Size:       partSize,
		ActualSize: actualSize,
	}
	for i, part := range fi.Parts {
		if partNumber == part.Number {
			fi.Parts[i] = partInfo
			return
		}
	}
	fi.Parts = append(fi.Parts, partInfo)
	sort.Sort(byObjectPartNumber(fi.Parts))
}

// ObjectToPartOffset - translate offset of an object to offset of its individual part.
func (fi FileInfo) ObjectToPartOffset(ctx context.Context, offset int64) (partIndex int, partOffset int64, err error) {
	if offset == 0 {
		return 0, 0, nil
	}
	partOffset = offset
	for i, part := range fi.Parts {
		partIndex = i
		if partOffset < part.Size {
			return partIndex, partOffset, nil
		}
		partOffset -= part.Size
	}
	return 0, 0, InvalidRange{}
}

// FindFileInfoInQuorum selects the quorum-consistent FileInfo.
func FindFileInfoInQuorum(_ context.Context, metaArr []FileInfo, modTime time.Time, dataDir string, quorum int, hasLocalData func(FileInfo) bool) (xmv FileInfo, e error) {
	metaHashes := make([]string, len(metaArr))
	h := sha256.New()
	for i, meta := range metaArr {
		if meta.IsValid() && meta.ModTime.Equal(modTime) && meta.DataDir == dataDir {
			for _, part := range meta.Parts {
				h.Write([]byte(fmt.Sprintf("part.%d", part.Number)))
			}
			h.Write([]byte(fmt.Sprintf("%v", meta.Erasure.Distribution)))
			if hasLocalData == nil || hasLocalData(meta) {
				h.Write([]byte(fmt.Sprintf("%v", len(meta.Data))))
			}
			h.Write([]byte(meta.TransitionStatus))
			h.Write([]byte{0})
			metadata, err := json.Marshal(meta.Metadata)
			if err != nil {
				h.Reset()
				continue
			}
			h.Write(metadata)
			metaHashes[i] = hex.EncodeToString(h.Sum(nil))
			h.Reset()
		}
	}

	metaHashCountMap := make(map[string]int)
	for _, hash := range metaHashes {
		if hash == "" {
			continue
		}
		metaHashCountMap[hash]++
	}

	maxHash := ""
	maxCount := 0
	for hash, count := range metaHashCountMap {
		if count > maxCount {
			maxCount = count
			maxHash = hash
		}
	}
	if maxCount < quorum {
		return FileInfo{}, ErrErasureReadQuorum
	}
	for i, hash := range metaHashes {
		if hash == maxHash {
			return metaArr[i], nil
		}
	}
	return FileInfo{}, ErrErasureReadQuorum
}

// HashOrder hashes input key to return a consistent hashed integer slice.
func HashOrder(key string, cardinality int) []int {
	if cardinality <= 0 {
		return nil
	}
	nums := make([]int, cardinality)
	keyCrc := crc32.Checksum([]byte(key), crc32.IEEETable)
	start := int(keyCrc % uint32(cardinality))
	for i := 1; i <= cardinality; i++ {
		nums[i-1] = 1 + ((start + i) % cardinality)
	}
	return nums
}

// Algorithm returns the verifier's bitrot algorithm.
func (v *BitrotVerifier) Algorithm() BitrotAlgorithm { return v.algorithm }

// Sum returns the verifier's expected checksum.
func (v *BitrotVerifier) Sum() []byte { return v.sum }
