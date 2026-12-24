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

package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	pathutil "path"
	"strings"
	"sync"
	"time"

	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
)

func renameAllBucketMetacache(epPath string) error {
	// Rename all previous `.openstor.sys/buckets/<bucketname>/.metacache` to
	// to `.openstor.sys/tmp/` for deletion.
	return types.ReadDirFn(types.PathJoin(epPath, types.OpenStorMetaBucket, types.BucketMetaPrefix), func(name string, typ os.FileMode) error {
		if typ == os.ModeDir {
			tmpMetacacheOld := pathutil.Join(epPath, types.OpenStorMetaTmpDeletedBucket, types.MustGetUUID())
			if err := types.RenameAll(types.PathJoin(epPath, types.OpenStorMetaBucket, metacache.PrefixForID(name, slashSeparator)), tmpMetacacheOld); err != nil && err != types.ErrFileNotFound {
				return fmt.Errorf("unable to rename (%s -> %s) %w", types.PathJoin(epPath, types.OpenStorMetaBucket+metacache.PrefixForID(types.OpenStorMetaBucket, slashSeparator)), tmpMetacacheOld,
					types.ToFileErr(err))
			}
		}
		return nil
	})
}

// listPath will return the requested entries.
// If no more entries are in the listing io.EOF is returned,
// otherwise nil or an unexpected error is returned.
// The metacache.ListPathOptions given will be checked and modified internally.
// Required important fields are Bucket, Prefix, Separator.
// Other important fields are Limit, Marker.
// List ID always derived from the Marker.
func (z *erasureServerPools) listPath(ctx context.Context, o metacache.ListPathOptions) (entries metacache.EntriesSorted, err error) {
	o.SetLogger(globalLogger, serverDebugLog)
	if err := checkListObjsArgs(ctx, o.Bucket, o.Prefix, o.Marker, z); err != nil {
		return entries, err
	}

	// Marker is set validate pre-condition.
	if o.Marker != "" && o.Prefix != "" {
		// Marker not common with prefix is not implemented. Send an empty response
		if !types.HasPrefix(o.Marker, o.Prefix) {
			return entries, io.EOF
		}
	}

	// With max keys of zero we have reached eof, return right here.
	if o.Limit == 0 {
		return entries, io.EOF
	}

	// For delimiter and prefix as '/' we do not list anything at all
	// along // with the prefix. On a flat namespace with 'prefix'
	// as '/' we don't have any entries, since all the keys are
	// of form 'keyName/...'
	if strings.HasPrefix(o.Prefix, types.SlashSeparator) {
		return entries, io.EOF
	}

	// If delimiter is slashSeparator we must return directories of
	// the non-recursive scan unless explicitly requested.
	o.IncludeDirectories = o.Separator == slashSeparator
	if (o.Separator == slashSeparator || o.Separator == "") && !o.Recursive {
		o.Recursive = o.Separator != slashSeparator
		o.Separator = slashSeparator
	} else {
		// Default is recursive, if delimiter is set then list non recursive.
		o.Recursive = true
	}

	// Decode and get the optional list id from the marker.
	o.Marker, o.ID = metacache.ParseMarker(o.Marker)
	o.Create = o.ID == ""
	if o.ID == "" {
		o.ID = types.MustGetUUID()
	}
	o.BaseDir = metacache.BaseDirFromPrefix(o.Prefix)
	if o.DiscardResult() {
		// Override for single object.
		o.BaseDir = o.Prefix
	}

	// For very small recursive listings, don't same cache.
	// Attempts to avoid expensive listings to run for a long
	// while when clients aren't interested in results.
	// If the client DOES resume the listing a full cache
	// will be generated due to the marker without ID and this check failing.
	if o.Limit < 10 && o.Marker == "" && o.Create && o.Recursive {
		o.SetDiscardResult(true)
		o.Transient = true
	}

	var cache metacache.Cache
	// If we don't have a list id we must ask the server if it has a cache or create a new.
	if o.Create {
		o.CurrentCycle = intDataUpdateTracker.CurrentIndex()
		o.OldestCycle = globalNotificationSys.findEarliestCleanBloomFilter(ctx, path.Join(o.Bucket, o.BaseDir))
		var cache metacache.Cache
		rpc := globalNotificationSys.restClientFromHash(o.Bucket)
		if types.IsReservedOrInvalidBucket(o.Bucket, false) {
			rpc = nil
			o.Transient = true
		}
		// Apply prefix filter if enabled.
		o.SetFilter()
		if rpc == nil || o.Transient {
			// Local
			cache = localMetacacheMgr.FindCache(ctx, o)
		} else {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			c, err := rpc.GetMetacacheListing(ctx, o)
			if err != nil {
				if errors.Is(err, context.Canceled) {
					// Context is canceled, return at once.
					// request canceled, no entries to return
					return entries, io.EOF
				}
				if !errors.Is(err, context.DeadlineExceeded) {
					globalLogger.LogIf(ctx, err)
				}
				o.Transient = true
				cache = localMetacacheMgr.FindCache(ctx, o)
			} else {
				cache = *c
			}
		}
		if cache.FileNotFound {
			// No cache found, no entries found.
			return entries, io.EOF
		}
		// Only create if we created a new.
		o.Create = o.ID == cache.ID
		o.ID = cache.ID
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	var errs []error
	allAtEOF := true
	mu.Lock()
	// Ask all sets and merge entries.
	for _, pool := range z.serverPools {
		for _, set := range pool.sets {
			wg.Add(1)
			go func(i int, set *erasureObjects) {
				defer wg.Done()
				e, err := set.listPath(ctx, o)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					allAtEOF = false
				}
				errs[i] = err
				entries.Merge(e, -1)

				// Resolve non-trivial conflicts
				entries.Deduplicate(func(existing, _ *metacache.Entry) (replace bool) {
					if existing.IsDir() {
						return false
					}
					eFIV, err := existing.FileInfo(o.Bucket)
					if err != nil {
						return true
					}
					oFIV, err := existing.FileInfo(o.Bucket)
					if err != nil {
						return false
					}
					return oFIV.ModTime.After(eFIV.ModTime)
				})
				if entries.Len() > o.Limit {
					allAtEOF = false
					entries.Truncate(o.Limit)
				}
			}(len(errs), set)
			errs = append(errs, nil)
		}
	}
	mu.Unlock()
	wg.Wait()

	if types.IsAllNotFound(errs) {
		// All sets returned not found.
		go func() {
			// Update master cache with that information.
			cache.Status = metacache.ScanStateSuccess
			cache.FileNotFound = true
			o.UpdateMetacacheListing(context.Background(), cache, localMetacacheMgr, metacacheRPC(globalNotificationSys.restClientFromHash(o.Bucket)))
		}()
		// cache returned not found, entries truncated.
		return entries, io.EOF
	}

	for _, err := range errs {
		if err == nil {
			allAtEOF = false
			continue
		}
		if err.Error() == io.EOF.Error() {
			continue
		}
		globalLogger.LogIf(ctx, err)
		return entries, err
	}
	truncated := entries.Len() > o.Limit || !allAtEOF
	entries.Truncate(o.Limit)
	if !o.DiscardResult() {
		entries.ListID = o.ID
	}
	if !truncated {
		return entries, io.EOF
	}
	return entries, nil
}
