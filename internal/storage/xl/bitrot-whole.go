/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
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
	"context"
	"fmt"
	"hash"
	"io"

	"github.com/openstor/openstor/internal/logger"

	"github.com/openstor/openstor/internal/storage/types"
)

// Implementation to calculate bitrot for the whole file.
type wholeBitrotWriter struct {
	disk      types.StorageAPI
	volume    string
	filePath  string
	shardSize int64 // This is the shard size of the erasure logic
	hash.Hash       // For bitrot hash
	log       *logger.Runtime
}

func (b *wholeBitrotWriter) Write(p []byte) (int, error) {
	err := b.disk.AppendFile(context.TODO(), b.volume, b.filePath, p)
	if err != nil {
		logIf(b.log, context.Background(), fmt.Errorf("Disk: %s returned %w", b.disk, err))
		return 0, err
	}
	_, err = b.Hash.Write(p)
	if err != nil {
		logIf(b.log, context.Background(), fmt.Errorf("Disk: %s returned %w", b.disk, err))
		return 0, err
	}
	return len(p), nil
}

func (b *wholeBitrotWriter) Close() error {
	return nil
}

// Returns whole-file bitrot writer.
func newWholeBitrotWriter(disk types.StorageAPI, volume, filePath string, algo types.BitrotAlgorithm, shardSize int64, log *logger.Runtime) io.WriteCloser {
	return &wholeBitrotWriter{
		disk: disk, volume: volume, filePath: filePath, shardSize: shardSize, Hash: algo.New(), log: log}
}

// Implementation to verify bitrot for the whole file.
type wholeBitrotReader struct {
	disk       types.StorageAPI
	volume     string
	filePath   string
	verifier   *types.BitrotVerifier // Holds the bit-rot info
	tillOffset int64                 // Affects the length of data requested in disk.ReadFile depending on Read()'s offset
	buf        []byte                // Holds bit-rot verified data
	log        *logger.Runtime
}

func (b *wholeBitrotReader) ReadAt(buf []byte, offset int64) (n int, err error) {
	if b.buf == nil {
		b.buf = make([]byte, b.tillOffset-offset)
		if _, err := b.disk.ReadFile(context.TODO(), b.volume, b.filePath, offset, b.buf, b.verifier); err != nil {
			logIf(b.log, context.Background(), fmt.Errorf("Disk: %s -> %s/%s returned %w", b.disk, b.volume, b.filePath, err))
			return 0, err
		}
	}
	if len(b.buf) < len(buf) {
		logIf(b.log, context.Background(), fmt.Errorf("Disk: %s -> %s/%s returned %w", b.disk, b.volume, b.filePath, types.ErrLessData))
		return 0, types.ErrLessData
	}
	n = copy(buf, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}

// Returns whole-file bitrot reader.
func newWholeBitrotReader(disk types.StorageAPI, volume, filePath string, algo types.BitrotAlgorithm, tillOffset int64, sum []byte, log *logger.Runtime) *wholeBitrotReader {
	return &wholeBitrotReader{
		log:        log,
		disk:       disk,
		volume:     volume,
		filePath:   filePath,
		verifier:   types.NewBitrotVerifier(algo, sum),
		tillOffset: tillOffset,
		buf:        nil,
	}
}
