/*
 * MinIO Cloud Storage, (C) 2018 MinIO, Inc.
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

package xl

import (
	"bytes"
	"encoding/hex"
	"io"

	"github.com/openstor/openstor/internal/logger"

	"github.com/openstor/openstor/internal/storage/types"
)

// BitrotAlgorithms returns the supported algorithms and their persisted names.
func BitrotAlgorithms() map[types.BitrotAlgorithm]string {
	return map[types.BitrotAlgorithm]string{
		types.SHA256:          "sha256",
		types.BLAKE2b512:      "blake2b",
		types.HighwayHash256:  "highwayhash256",
		types.HighwayHash256S: "highwayhash256S",
	}
}

func NewBitrotWriter(disk types.StorageAPI, volume, filePath string, length int64, algo types.BitrotAlgorithm, shardSize int64, heal bool, log *logger.Runtime) io.Writer {
	if algo == types.HighwayHash256S {
		return NewStreamingBitrotWriter(disk, volume, filePath, length, algo, shardSize, heal, log)
	}
	return newWholeBitrotWriter(disk, volume, filePath, algo, shardSize, log)
}

func NewBitrotReader(disk types.StorageAPI, data []byte, bucket string, filePath string, tillOffset int64, algo types.BitrotAlgorithm, sum []byte, shardSize int64, log *logger.Runtime) io.ReaderAt {
	if algo == types.HighwayHash256S {
		return NewStreamingBitrotReader(disk, data, bucket, filePath, tillOffset, algo, shardSize, log)
	}
	return newWholeBitrotReader(disk, bucket, filePath, algo, tillOffset, sum, log)
}

// Close all the readers.
func CloseBitrotReaders(rs []io.ReaderAt) {
	for _, r := range rs {
		if br, ok := r.(io.Closer); ok {
			br.Close()
		}
	}
}

// Close all the writers.
func CloseBitrotWriters(ws []io.Writer) {
	for _, w := range ws {
		if bw, ok := w.(io.Closer); ok {
			bw.Close()
		}
	}
}

// Returns hash sum for whole-bitrot, nil for streaming-bitrot.
func BitrotWriterSum(w io.Writer) []byte {
	if bw, ok := w.(*wholeBitrotWriter); ok {
		return bw.Sum(nil)
	}
	return nil
}

// Returns the size of the file with bitrot protection
func BitrotShardFileSize(size int64, shardSize int64, algo types.BitrotAlgorithm) int64 {
	if size < 0 || !algo.Available() {
		return -1
	}
	if algo != types.HighwayHash256S {
		return size
	}
	if shardSize <= 0 || shardSize > types.BlockSizeV1 {
		return -1
	}
	n := size / shardSize
	if size%shardSize != 0 {
		n++
	}
	hashSize := int64(algo.New().Size())
	if n > (int64(^uint64(0)>>1)-size)/hashSize {
		return -1
	}
	return n*hashSize + size
}

// BitrotVerify a single stream of data.
func BitrotVerify(r io.Reader, wantSize, partSize int64, algo types.BitrotAlgorithm, want []byte, shardSize int64) error {
	if wantSize < 0 || partSize < 0 || !algo.Available() {
		return types.ErrFileCorrupt
	}
	if algo == types.HighwayHash256S && (shardSize <= 0 || shardSize > types.BlockSizeV1) {
		return types.ErrFileCorrupt
	}
	if algo != types.HighwayHash256S {
		h := algo.New()
		if n, err := io.Copy(h, r); err != nil || n != wantSize {
			// Premature failure in reading the object, file is corrupt.
			return types.ErrFileCorrupt
		}
		if !bytes.Equal(h.Sum(nil), want) {
			return types.ErrFileCorrupt
		}
		return nil
	}

	h := algo.New()
	hashBuf := make([]byte, h.Size())
	buf := make([]byte, 32<<10) // independent of peer-supplied shard size
	left := wantSize

	// Calculate the size of the bitrot file and compare
	// it with the actual file size.
	if left != BitrotShardFileSize(partSize, shardSize, algo) {
		return types.ErrFileCorrupt
	}

	for left > 0 {
		// Read expected hash...
		h.Reset()
		n, err := io.ReadFull(r, hashBuf)
		if err != nil {
			// Read's failed for object with right size, file is corrupt.
			return err
		}
		// Subtract hash length..
		left -= int64(n)
		if left < shardSize {
			shardSize = left
		}
		read, err := io.CopyBuffer(h, io.LimitReader(r, shardSize), buf)
		if err != nil {
			// Read's failed for object with right size, at different offsets.
			return err
		}
		if read != shardSize {
			return types.ErrFileCorrupt
		}
		left -= read
		if !bytes.Equal(h.Sum(nil), hashBuf) {
			return types.ErrFileCorrupt
		}
	}
	return nil
}

// BitrotSelfTest performs a self-test to ensure that bitrot
// algorithms compute correct checksums. If any algorithm
// produces an incorrect checksum it fails with a hard error.
//
// BitrotSelfTest tries to catch any issue in the bitrot implementation
// early instead of silently corrupting data.
func BitrotSelfTest(log *logger.Runtime) {
	var checksums = map[types.BitrotAlgorithm]string{
		types.SHA256:          "a7677ff19e0182e4d52e3a3db727804abc82a5818749336369552e54b838b004",
		types.BLAKE2b512:      "e519b7d84b1c3c917985f544773a35cf265dcab10948be3550320d156bab612124a5ae2ae5a8c73c0eea360f68b0e28136f26e858756dbfe7375a7389f26c669",
		types.HighwayHash256:  "39c0407ed3f01b18d22c85db4aeff11e060ca5f43131b0126731ca197cd42313",
		types.HighwayHash256S: "39c0407ed3f01b18d22c85db4aeff11e060ca5f43131b0126731ca197cd42313",
	}
	for algorithm := range BitrotAlgorithms() {
		if !algorithm.Available() {
			continue
		}

		checksum, err := hex.DecodeString(checksums[algorithm])
		if err != nil {
			log.Fatal(selfTestFailure(), "bitrot: failed to decode %v checksum %s for selftest: %v", algorithm, checksums[algorithm], err)
		}
		var (
			hash = algorithm.New()
			msg  = make([]byte, 0, hash.Size()*hash.BlockSize())
			sum  = make([]byte, 0, hash.Size())
		)
		for i := 0; i < hash.Size()*hash.BlockSize(); i += hash.Size() {
			hash.Write(msg)
			sum = hash.Sum(sum[:0])
			msg = append(msg, sum...)
			hash.Reset()
		}
		if !bytes.Equal(sum, checksum) {
			log.Fatal(selfTestFailure(), "bitrot: %v selftest checksum mismatch: got %x - want %x", algorithm, sum, checksum)
		}
	}
}
