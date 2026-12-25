// Copyright (c) 2026 OpenStor contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package migration

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"time"

	"github.com/google/uuid"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	"github.com/openstor/openstor/pkg/mimedb"
)

// SystemObjectRequest describes one target .openstor.sys object to generate.
type SystemObjectRequest struct {
	Bucket     string
	Object     string
	Data       []byte
	ModTime    time.Time
	DriveCount int
}

// SystemObjectFile is one file to stage on one drive. RelativePath is relative
// to the drive root and includes the bucket prefix.
type SystemObjectFile struct {
	DriveIndex   int
	RelativePath string
	Data         []byte
}

// SystemObjectResult contains all generated files for target system-object
// storage plus the selected target layout.
type SystemObjectResult struct {
	Files        []SystemObjectFile
	DataDir      string
	Inline       bool
	DataBlocks   int
	ParityBlocks int
}

// EncodeSystemObject produces per-drive OpenStor OSXL metadata and any data
// part files for a target system object using target erasure/bitrot rules.
func EncodeSystemObject(req SystemObjectRequest) (SystemObjectResult, error) {
	var result SystemObjectResult
	if req.Bucket != types.OpenStorMetaBucket {
		return result, fmt.Errorf("migration: system object bucket %q is not %s", req.Bucket, types.OpenStorMetaBucket)
	}
	if req.Object == "" || !types.ValidStoragePath(req.Object) {
		return result, fmt.Errorf("migration: invalid system object path %q", req.Object)
	}
	if req.ModTime.IsZero() {
		return result, errors.New("migration: system object ModTime is required")
	}
	if req.DriveCount < 2 {
		return result, fmt.Errorf("migration: system object requires at least 2 drives, got %d", req.DriveCount)
	}
	parity := req.DriveCount / 2
	dataBlocks := req.DriveCount - parity
	if dataBlocks <= 0 || parity <= 0 {
		return result, errors.New("migration: invalid target erasure geometry")
	}
	blockSize := int64(types.BlockSizeV2)
	erasure, err := xl.NewErasure(context.Background(), dataBlocks, parity, blockSize)
	if err != nil {
		return result, err
	}
	objectPath := types.PathJoin(req.Bucket, req.Object)
	base := types.NewFileInfo(objectPath, dataBlocks, parity)
	base.Volume = req.Bucket
	base.Name = req.Object
	base.ModTime = req.ModTime.UTC()
	base.Size = int64(len(req.Data))
	dataDir := uuid.NewString()
	base.DataDir = dataDir
	shardFileSize := erasure.ShardFileSize(base.Size)
	inline := shardFileSize >= 0 && shardFileSize < types.SmallFileThreshold

	// Encode into per-shard bitrot-wrapped buffers. Writers are indexed by
	// erasure shard index; drive assignment uses base.Erasure.Distribution.
	shardBuffers := make([]bytes.Buffer, req.DriveCount)
	writers := make([]io.Writer, req.DriveCount)
	for i := range writers {
		writers[i] = xl.NewStreamingBitrotWriterBuffer(&shardBuffers[i], types.DefaultBitrotAlgorithm, erasure.ShardSize())
	}
	bufSize := int64(1)
	if base.Size > 0 {
		bufSize = base.Size
		if bufSize > blockSize {
			bufSize = blockSize
		}
	}
	buf := make([]byte, int(bufSize))
	writeQuorum := dataBlocks
	if dataBlocks == parity {
		writeQuorum++
	}
	n, err := erasure.Encode(context.Background(), bytes.NewReader(req.Data), writers, buf, writeQuorum)
	xl.CloseBitrotWriters(writers)
	if err != nil {
		return result, err
	}
	if n != base.Size {
		return result, fmt.Errorf("migration: system object encoded %d of %d bytes", n, base.Size)
	}

	etagSum := md5.Sum(req.Data)
	metadata := map[string]string{
		"etag": hex.EncodeToString(etagSum[:]),
	}
	if contentType := mimedb.TypeByExtension(path.Ext(req.Object)); contentType != "" {
		metadata["content-type"] = contentType
	}
	metaPath := types.PathJoin(req.Bucket, req.Object, xl.XLStorageFormatFile)
	partPath := types.PathJoin(req.Bucket, req.Object, dataDir, "part.1")
	distribution := base.Erasure.Distribution
	shardByDrive := make([]int, req.DriveCount)
	for driveIdx, shardOneBased := range distribution {
		if shardOneBased < 1 || shardOneBased > req.DriveCount {
			return result, fmt.Errorf("migration: invalid erasure distribution value %d", shardOneBased)
		}
		shardByDrive[driveIdx] = shardOneBased - 1
	}

	for driveIdx := 0; driveIdx < req.DriveCount; driveIdx++ {
		shardIdx := shardByDrive[driveIdx]
		shardBytes := append([]byte(nil), shardBuffers[shardIdx].Bytes()...)
		fi := types.FileInfo{
			Volume:    req.Bucket,
			Name:      req.Object,
			VersionID: "",
			DataDir:   dataDir,
			ModTime:   req.ModTime.UTC(),
			Size:      base.Size,
			Metadata:  metadata,
			Erasure: types.ErasureInfo{
				Algorithm:    types.ErasureAlgorithm,
				DataBlocks:   dataBlocks,
				ParityBlocks: parity,
				BlockSize:    blockSize,
				Index:        shardIdx + 1,
				Distribution: append([]int(nil), distribution...),
				Checksums: []types.ChecksumInfo{{
					PartNumber: 1,
					Algorithm:  types.DefaultBitrotAlgorithm,
				}},
			},
		}
		fi.AddObjectPart(1, "", base.Size, base.Size)
		if inline {
			fi.Data = shardBytes
		}
		meta := xlmeta.XLMetaV2{}
		if err := meta.AddVersion(fi); err != nil {
			return result, err
		}
		encoded, err := meta.AppendTo(nil)
		if err != nil {
			return result, err
		}
		result.Files = append(result.Files, SystemObjectFile{
			DriveIndex:   driveIdx,
			RelativePath: metaPath,
			Data:         encoded,
		})
		if !inline {
			result.Files = append(result.Files, SystemObjectFile{
				DriveIndex:   driveIdx,
				RelativePath: partPath,
				Data:         shardBytes,
			})
		}
	}
	result.DataDir = dataDir
	result.Inline = inline
	result.DataBlocks = dataBlocks
	result.ParityBlocks = parity
	return result, nil
}
