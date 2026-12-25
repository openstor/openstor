/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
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

package metacache

import (
	"context"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	jsoniter "github.com/json-iterator/go"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/console"
)

type ListPathOptions struct {
	// ID of the listing.
	// This will be used to persist the list.
	ID string

	// Bucket of the listing.
	Bucket string

	// Directory inside the bucket.
	BaseDir string

	// Scan/return only content with prefix.
	Prefix string

	// FilterPrefix will return only results with this prefix when scanning.
	// Should never contain a slash.
	// Prefix should still be set.
	FilterPrefix string

	// Marker to resume listing.
	// The response will be the first entry >= this object name.
	Marker string

	// Limit the number of results.
	Limit int

	// The number of disks to ask. Special values:
	// 0 uses default number of disks.
	// -1 use at least 50% of disks or at least the default number.
	AskDisks int

	// InclDeleted will keep all entries where latest version is a delete marker.
	InclDeleted bool

	// Scan recursively.
	// If false only main directory will be scanned.
	// Should always be true if Separator is n SlashSeparator.
	Recursive bool

	// Separator to use.
	Separator string

	// Create indicates that the lister should not attempt to load an existing cache.
	Create bool

	// CurrentCycle indicates the current bloom cycle.
	// Will be used if a new scan is started.
	CurrentCycle uint64

	// OldestCycle indicates the oldest cycle acceptable.
	OldestCycle uint64

	// Include pure directories.
	IncludeDirectories bool

	// Transient is set if the cache is transient due to an error or being a reserved bucket.
	// This means the cache metadata will not be persisted on disk.
	// A transient result will never be returned from the cache so knowing the list id is required.
	Transient bool

	// discardResult will not persist the cache to storage.
	// When the initial results are returned listing will be canceled.
	discardResult bool

	// Runtime-only dependencies, excluded from gob serialization.
	log   *logger.Runtime
	debug bool
}

func init() {
	gob.Register(ListPathOptions{})
}

// newMetacache constructs a new Cache from the options.
func (o ListPathOptions) NewCache() Cache {
	return Cache{
		ID:           o.ID,
		Bucket:       o.Bucket,
		Root:         o.BaseDir,
		Recursive:    o.Recursive,
		Status:       ScanStateStarted,
		Error:        "",
		Started:      now(),
		LastHandout:  now(),
		LastUpdate:   now(),
		Ended:        time.Time{},
		StartedCycle: o.CurrentCycle,
		EndedCycle:   0,
		DataVersion:  streamVersion,
		Filter:       o.FilterPrefix,
	}
}

// SetLogger attaches runtime logging configuration to the options.
func (o *ListPathOptions) SetLogger(log *logger.Runtime, debug bool) {
	o.log = log
	o.debug = debug
}

// SetDiscardResult controls whether the listing result is persisted.
func (o *ListPathOptions) SetDiscardResult(v bool) {
	o.discardResult = v
}

// DiscardResult reports whether the listing result is persisted.
func (o ListPathOptions) DiscardResult() bool {
	return o.discardResult
}

func (o *ListPathOptions) Debugf(format string, data ...interface{}) {
	if o.debug {
		console.Debugf(format+"\n", data...)
	}
}

func (o *ListPathOptions) Debugln(data ...interface{}) {
	if o.debug {
		console.Debugln(data...)
	}
}

// gatherResults will collect all results on the input channel and filter results according to the options.
// Caller should close the channel when done.
// The returned function will return the results once there is enough or input is closed.
func (o *ListPathOptions) GatherResults(in <-chan Entry) func() (EntriesSorted, error) {
	var resultsDone = make(chan EntriesSorted)
	// Copy so we can mutate
	resCh := resultsDone
	resErr := io.EOF

	go func() {
		var results EntriesSorted
		for entry := range in {
			if resCh == nil {
				// past limit
				continue
			}
			if !o.IncludeDirectories && entry.IsDir() {
				continue
			}
			o.Debugln("gather got:", entry.Name)
			if o.Marker != "" && entry.Name < o.Marker {
				o.Debugln("pre marker")
				continue
			}
			if !strings.HasPrefix(entry.Name, o.Prefix) {
				o.Debugln("not in prefix")
				continue
			}
			if !o.Recursive && !entry.IsInDir(o.Prefix, o.Separator) {
				o.Debugln("not in dir", o.Prefix, o.Separator)
				continue
			}
			if !o.InclDeleted && entry.IsObject() && entry.IsLatestDeletemarker() {
				o.Debugln("latest is delete marker")
				continue
			}
			if o.Limit > 0 && results.Len() >= o.Limit {
				// We have enough and we have more.
				// Do not return io.EOF
				if resCh != nil {
					resErr = nil
					resCh <- results
					resCh = nil
				}
				continue
			}
			o.Debugln("adding...")
			results.Entries = append(results.Entries, entry)
		}
		if resCh != nil {
			resErr = io.EOF
			resCh <- results
		}
	}()
	return func() (EntriesSorted, error) {
		return <-resultsDone, resErr
	}
}

// findFirstPart will find the part with 0 being the first that corresponds to the marker in the options.
// io.ErrUnexpectedEOF is returned if the place containing the marker hasn't been scanned yet.
// io.EOF indicates the marker is beyond the end of the stream and does not exist.
func (o *ListPathOptions) FindFirstPart(fi types.FileInfo) (int, error) {
	search := o.Marker
	if search == "" {
		search = o.Prefix
	}
	if search == "" {
		return 0, nil
	}
	o.Debugln("searching for ", search)
	var tmp Block
	var json = jsoniter.ConfigCompatibleWithStandardLibrary
	i := 0
	for {
		partKey := fmt.Sprintf("%s-metacache-part-%d", types.ReservedMetadataPrefixLower, i)
		v, ok := fi.Metadata[partKey]
		if !ok {
			o.Debugln("no match in metadata, waiting")
			return -1, io.ErrUnexpectedEOF
		}
		err := json.Unmarshal([]byte(v), &tmp)
		if !ok {
			if o.log != nil {
				o.log.LogIf(context.Background(), err)
			}
			return -1, err
		}
		if tmp.First == "" && tmp.Last == "" && tmp.EOS {
			return 0, types.ErrFileNotFound
		}
		if tmp.First >= search {
			o.Debugln("First >= search", v)
			return i, nil
		}
		if tmp.Last >= search {
			o.Debugln("Last >= search", v)
			return i, nil
		}
		if tmp.EOS {
			o.Debugln("no match, at EOS", v)
			return -3, io.EOF
		}
		o.Debugln("First ", tmp.First, "<", search, " search", i)
		i++
	}
}

// UpdateMetacacheListing updates the Cache listing on the owning manager or peer.
func (o *ListPathOptions) UpdateMetacacheListing(ctx context.Context, m Cache, mgr *Manager, rpc ListingRPC) (Cache, error) {
	if o.Transient {
		return mgr.GetTransient().UpdateCacheEntry(m)
	}
	if rpc == nil {
		return mgr.UpdateCacheEntry(m)
	}
	return rpc.UpdateMetacacheListing(ctx, m)
}

func GetBlockInfo(fi types.FileInfo, block int) (*Block, error) {
	var tmp Block
	partKey := fmt.Sprintf("%s-metacache-part-%d", types.ReservedMetadataPrefixLower, block)
	v, ok := fi.Metadata[partKey]
	if !ok {
		return nil, io.ErrUnexpectedEOF
	}
	return &tmp, json.Unmarshal([]byte(v), &tmp)
}

const metacachePrefix = ".metacache"

func PrefixForID(bucket, id string) string {
	return types.PathJoin(types.BucketMetaPrefix, bucket, metacachePrefix, id)
}

// objectPath returns the object path of the cache.
func (o *ListPathOptions) ObjectPath(block int) string {
	return types.PathJoin(PrefixForID(o.Bucket, o.ID), "block-"+strconv.Itoa(block)+".s2")
}

func (o *ListPathOptions) SetFilter() {
	switch {
	case sharePrefix:
		return
	case o.CurrentCycle != o.OldestCycle:
		// We have a clean bloom filter
		return
	case o.Prefix == o.BaseDir:
		// No additional prefix
		return
	}
	// Remove basedir.
	o.FilterPrefix = strings.TrimPrefix(o.Prefix, o.BaseDir)
	// Remove leading and trailing slashes.
	o.FilterPrefix = strings.Trim(o.FilterPrefix, slashSeparator)

	if strings.Contains(o.FilterPrefix, slashSeparator) {
		// Sanity check, should not happen.
		o.FilterPrefix = ""
	}
}

// filter will apply the options and return the number of objects requested by the limit.
// Will return io.EOF if there are no more entries with the same filter.
// The last entry can be used as a marker to resume the listing.
func (r *Reader) Filter(o ListPathOptions) (entries EntriesSorted, err error) {
	// Forward to prefix, if any
	err = r.ForwardTo(o.Prefix)
	if err != nil {
		return entries, err
	}
	if o.Marker != "" {
		err = r.ForwardTo(o.Marker)
		if err != nil {
			return entries, err
		}
	}
	o.Debugln("forwarded to ", o.Prefix, "marker:", o.Marker, "sep:", o.Separator)

	// Filter
	if !o.Recursive {
		capHint := o.Limit
		if capHint < 0 {
			capHint = 0
		}
		if capHint > 1024 {
			capHint = 1024
		}
		entries.Entries = make(Entries, 0, capHint)
		pastPrefix := false
		err := r.ReadFn(func(entry Entry) bool {
			if o.Prefix != "" && !strings.HasPrefix(entry.Name, o.Prefix) {
				// We are past the prefix, don't continue.
				pastPrefix = true
				return false
			}
			if !o.IncludeDirectories && entry.IsDir() {
				return true
			}
			if !entry.IsInDir(o.Prefix, o.Separator) {
				return true
			}
			if !o.InclDeleted && entry.IsObject() && entry.IsLatestDeletemarker() {
				return entries.Len() < o.Limit
			}
			entries.Entries = append(entries.Entries, entry)
			return entries.Len() < o.Limit
		})
		if (err != nil && err.Error() == io.EOF.Error()) || pastPrefix || r.NextEOF() {
			return entries, io.EOF
		}
		return entries, err
	}

	// We should not need to filter more.
	return r.ReadN(o.Limit, o.InclDeleted, o.IncludeDirectories, o.Prefix)
}
