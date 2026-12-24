/*
 * MinIO Cloud Storage, (C) 2016-2019 MinIO, Inc.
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
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/sync/errgroup"
)

// byObjectPartNumber is a collection satisfying sort.Interface.
type byObjectPartNumber []types.ObjectPartInfo

func (t byObjectPartNumber) Len() int           { return len(t) }
func (t byObjectPartNumber) Swap(i, j int)      { t[i], t[j] = t[j], t[i] }
func (t byObjectPartNumber) Less(i, j int) bool { return t[i].Number < t[j].Number }

// AddChecksumInfo adds a checksum of a part.

// GetChecksumInfo - get checksum of a part.

// Return the checksum

// ShardFileSize - returns final erasure size from original size.

// -1 remains the unknown-stream sentinel; persisted part sizes are checked
// separately. Invalid arithmetic must never panic or wrap into a small size.

// ShardSize returns -1 for invalid parameters rather than dividing by zero.

// IsValid - tells if erasure info fields are valid.

// Delete marker has no data, no need to check
// for erasure coding information

// ToObjectInfo - Converts metadata to object info.

// Update expires

// Extract etag from metadata.

// Add user tags to the object info

// Add replication status to the object info

// etag/md5Sum has already been extracted. We need to
// remove to avoid it from appearing as part of
// response headers. e.g, X-OpenStor-* or X-Amz-*.
// Tags have also been extracted, we remove that as well.

// All the parts per object.

// Update storage class

// GET readers and metadata-only callers must both use the class bound to
// this completed transition, even after its lifecycle rule is removed.

// set restore status for transitioned object

// Success.

// ObjectPartIndex - returns the index of matching object part number.
func ObjectPartIndex(parts []types.ObjectPartInfo, partNumber int) int {
	for i, part := range parts {
		if partNumber == part.Number {
			return i
		}
	}
	return -1
}

// AddObjectPart - add a new object part in order.

// Update part info if it already exists.

// Proceed to include new part info.

// Parts in FileInfo should be in sorted order by part number.

// ObjectToPartOffset - translate offset of an object to offset of its individual part.

// Special case - if offset is 0, then partIndex and partOffset are always 0.

// Seek until object offset maps to a particular part offset.

// Offset is smaller than size we have reached the proper part offset.

// Continue to towards the next part.

// Offset beyond the size of the object return InvalidRange.

func FindFileInfoInQuorum(ctx context.Context, metaArr []types.FileInfo, modTime time.Time, dataDir string, quorum int) (xmv types.FileInfo, e error) {
	return types.FindFileInfoInQuorum(ctx, metaArr, modTime, dataDir, quorum, xlmeta.TransitionHasLocalData)
}

// PickValidFileInfo - picks one valid FileInfo content and returns from a
// slice of FileInfo.
func PickValidFileInfo(ctx context.Context, metaArr []types.FileInfo, modTime time.Time, dataDir string, quorum int) (xmv types.FileInfo, e error) {
	return FindFileInfoInQuorum(ctx, metaArr, modTime, dataDir, quorum)
}

// WriteUniqueFileInfo - writes unique `meta` content for each disk concurrently.
func WriteUniqueFileInfo(ctx context.Context, disks []types.StorageAPI, bucket, prefix string, files []types.FileInfo, quorum int) ([]types.StorageAPI, error) {
	g := errgroup.WithNErrs(len(disks))

	// Start writing `meta` to all disks in parallel.
	for index := range disks {
		index := index
		g.Go(func() error {
			if disks[index] == nil {
				return types.ErrDiskNotFound
			}
			// Pick one FileInfo for a disk at index.
			fi := files[index]
			fi.Erasure.Index = index + 1
			if fi.IsValid() {
				return disks[index].WriteMetadata(ctx, bucket, prefix, fi)
			}
			return types.ErrCorruptedFormat
		}, index)
	}

	// Wait for all the routines.
	mErrs := g.Wait()

	err := types.ReduceWriteQuorumErrs(ctx, mErrs, objectOpIgnoredErrs(), quorum)
	return evalDisks(disks, mErrs), err
}

// Returns per object readQuorum and writeQuorum
// readQuorum is the min required disks to read data.
// writeQuorum is the min required disks to write data.
func (rt *Runtime) ObjectQuorumFromMeta(ctx context.Context, partsMetaData []types.FileInfo, errs []error, defaultParityCount int) (objectReadQuorum, objectWriteQuorum int, err error) {
	// get the latest updated Metadata and a count of all the latest updated FileInfo(s)
	latestFileInfo, err := GetLatestFileInfo(ctx, partsMetaData, errs)
	if err != nil {
		return 0, 0, err
	}

	DataBlocks := latestFileInfo.Erasure.DataBlocks
	ParityBlocks := rt.storageClass().GetParityForSC(latestFileInfo.Metadata[xhttp.AmzStorageClass])
	if ParityBlocks <= 0 {
		ParityBlocks = defaultParityCount
	}

	writeQuorum := DataBlocks
	if DataBlocks == ParityBlocks {
		writeQuorum++
	}

	// Since all the valid erasure code meta updated at the same time are equivalent, pass DataBlocks
	// from latestFileInfo to get the quorum
	return DataBlocks, writeQuorum, nil
}
