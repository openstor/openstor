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
	"bytes"
	"context"
	"errors"
	"path"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/s2"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/console"
	"github.com/tinylib/msgp/msgp"
)

//go:generate msgp -file $GOFILE -unexported

// a BucketCache keeps track of all caches generated
// for a bucket.
type BucketCache struct {
	// Name of bucket
	Bucket string `msg:"bucket"`

	// caches indexed by id.
	Caches map[string]Cache `msg:"caches"`
	// cache ids indexed by root paths
	CachesRoot map[string][]string `msg:"-"`

	// Internal state
	mu        sync.RWMutex `msg:"-"`
	Updated   bool         `msg:"-"`
	Transient bool         `msg:"-"` // bucket used for non-persisted caches.

	cfg   Config `msg:"-"`
	store Store  `msg:"-"`
}

func (b *BucketCache) Debugf(format string, data ...interface{}) {
	if b.cfg.debugEnabled() {
		console.Debugf(format+"\n", data...)
	}
}

// save the bucket cache to the object storage.
func (b *BucketCache) save(ctx context.Context) error {
	if b.Transient {
		return nil
	}
	if b.store == nil {
		return types.ErrServerNotInitialized
	}

	// Keep lock while we marshal.
	// We need a write lock since we update 'updated'
	b.mu.Lock()
	if !b.Updated {
		b.mu.Unlock()
		return nil
	}
	// Save as s2 compressed msgpack
	tmp := bytes.NewBuffer(make([]byte, 0, b.Msgsize()))
	enc := s2.NewWriter(tmp)
	err := msgp.Encode(enc, b)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	err = enc.Close()
	if err != nil {
		b.mu.Unlock()
		return err
	}
	b.Updated = false
	b.mu.Unlock()

	err = b.store.SaveIndex(ctx, b.Bucket, tmp.Bytes())
	b.cfg.logIf(ctx, err)
	return err
}

// findCache will attempt to find a matching cache for the provided options.
// If a cache with the same ID exists already it will be returned.
// If none can be found a new is created with the provided ID.
func (b *BucketCache) FindCache(o ListPathOptions) Cache {
	if b == nil {
		b.cfg.info("BucketCache.findCache: nil cache for bucket %s", o.Bucket)
		return Cache{}
	}

	if o.Bucket != b.Bucket && !b.Transient {
		b.cfg.info("BucketCache.findCache: bucket %s does not match this bucket %s", o.Bucket, b.Bucket)
		debug.PrintStack()
		return Cache{}
	}

	extend := b.cfg.extendListLife()

	// Grab a write lock, since we create one if we cannot find one.
	if o.Create {
		b.mu.Lock()
		defer b.mu.Unlock()
	} else {
		b.mu.RLock()
		defer b.mu.RUnlock()
	}

	// Check if exists already.
	if c, ok := b.Caches[o.ID]; ok {
		b.Debugf("returning existing %v", o.ID)
		return c
	}
	// No need to do expensive checks on transients.
	if b.Transient {
		if !o.Create {
			return Cache{
				ID:     o.ID,
				Bucket: o.Bucket,
				Status: ScanStateNone,
			}
		}

		// Create new
		best := o.NewCache()
		b.Caches[o.ID] = best
		b.Updated = true
		b.Debugf("returning new cache %s, bucket: %v", best.ID, best.Bucket)
		return best
	}

	var best Cache
	rootSplit := strings.Split(o.BaseDir, slashSeparator)
	for i := range rootSplit {
		interesting := b.CachesRoot[path.Join(rootSplit[:i+1]...)]

		for _, id := range interesting {
			cached, ok := b.Caches[id]
			if !ok {
				continue
			}
			if !cached.Matches(&o, extend) {
				continue
			}
			if cached.Started.Before(best.Started) {
				b.Debugf("cache %s disregarded - we have a better", cached.ID)
				// If we already have a newer, keep that.
				continue
			}
			best = cached
		}
	}
	if !best.Started.IsZero() {
		if o.Create {
			best.LastHandout = now()
			b.Caches[best.ID] = best
			b.Updated = true
		}
		b.Debugf("returning cached %s, status: %v, ended: %v", best.ID, best.Status, best.Ended)
		return best
	}
	if !o.Create {
		return Cache{
			ID:     o.ID,
			Bucket: o.Bucket,
			Status: ScanStateNone,
		}
	}

	// Create new and add.
	best = o.NewCache()
	b.Caches[o.ID] = best
	b.CachesRoot[best.Root] = append(b.CachesRoot[best.Root], best.ID)
	b.Updated = true
	b.Debugf("returning new cache %s, bucket: %v", best.ID, best.Bucket)
	return best
}

// cleanup removes redundant and outdated entries.
func (b *BucketCache) Cleanup() {
	// Entries to remove.
	remove := make(map[string]struct{})
	currentCycle := b.cfg.currentCycle()

	// Test on a copy
	// cleanup is the only one deleting caches.
	caches, rootIdx := b.cloneCaches()

	for id, cache := range caches {
		if b.Transient && time.Since(cache.LastUpdate) > 10*time.Minute && time.Since(cache.LastHandout) > 10*time.Minute {
			// Keep transient caches only for 15 minutes.
			remove[id] = struct{}{}
			continue
		}
		if !cache.WorthKeeping(currentCycle) {
			b.Debugf("cache %s not worth keeping", id)
			remove[id] = struct{}{}
			continue
		}
		if cache.ID != id {
			b.cfg.info("cache ID mismatch %s != %s", id, cache.ID)
			remove[id] = struct{}{}
			continue
		}
		if cache.Bucket != b.Bucket && !b.Transient {
			b.cfg.info("cache bucket mismatch %s != %s", b.Bucket, cache.Bucket)
			remove[id] = struct{}{}
			continue
		}
	}

	// Check all non-deleted against eachother.
	// O(n*n), but should still be rather quick.
	for id, cache := range caches {
		if b.Transient {
			break
		}
		if _, ok := remove[id]; ok {
			continue
		}

		interesting := interestingCaches(cache.Root, rootIdx)
		for _, id2 := range interesting {
			if _, ok := remove[id2]; ok || id2 == id {
				// Don't check against one we are already removing
				continue
			}
			cache2, ok := caches[id2]
			if !ok {
				continue
			}

			if cache.CanBeReplacedBy(&cache2) {
				b.Debugf("cache %s can be replaced by %s", id, cache2.ID)
				remove[id] = struct{}{}
				break
			}
			b.Debugf("cache %s can be NOT replaced by %s", id, cache2.ID)
		}
	}

	// If above limit, remove the caches with the oldest handout time.
	if len(caches)-len(remove) > maxEntries {
		remainCaches := make([]Cache, 0, len(caches)-len(remove))
		for id, cache := range caches {
			if _, ok := remove[id]; ok {
				continue
			}
			remainCaches = append(remainCaches, cache)
		}
		if len(remainCaches) > maxEntries {
			// Sort oldest last...
			sort.Slice(remainCaches, func(i, j int) bool {
				return remainCaches[i].LastHandout.Before(remainCaches[j].LastHandout)
			})
			// Keep first maxEntries...
			for _, cache := range remainCaches[maxEntries:] {
				if time.Since(cache.LastHandout) > 30*time.Minute {
					remove[cache.ID] = struct{}{}
				}
			}
		}
	}

	for id := range remove {
		b.DeleteCache(id)
	}
}

// Potentially interesting caches.
// Will only add root if request is for root.
func interestingCaches(root string, cachesRoot map[string][]string) []string {
	var interesting []string
	rootSplit := strings.Split(root, slashSeparator)
	for i := range rootSplit {
		want := path.Join(rootSplit[:i+1]...)
		interesting = append(interesting, cachesRoot[want]...)
	}
	return interesting
}

// updateCache will update a cache by id.
// If the cache cannot be found nil is returned.
// The bucket cache will be locked until the done .
//
//nolint:unused
func (b *BucketCache) updateCache(id string) (cache *Cache, done func()) {
	b.mu.Lock()
	c, ok := b.Caches[id]
	if !ok {
		b.mu.Unlock()
		return nil, func() {}
	}
	return &c, func() {
		c.LastUpdate = now()
		b.Caches[id] = c
		b.mu.Unlock()
	}
}

// updateCacheEntry will update a cache.
// Returns the updated status.
func (b *BucketCache) UpdateCacheEntry(update Cache) (Cache, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	existing, ok := b.Caches[update.ID]
	if !ok {
		return update, types.ErrFileNotFound
	}
	existing.Update(update)
	b.Caches[update.ID] = existing
	b.Updated = true
	return existing, nil
}

// cloneCaches will return a clone of all current caches.
func (b *BucketCache) cloneCaches() (map[string]Cache, map[string][]string) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	dst := make(map[string]Cache, len(b.Caches))
	for k, v := range b.Caches {
		dst[k] = v
	}
	// Copy indexes
	dst2 := make(map[string][]string, len(b.CachesRoot))
	for k, v := range b.CachesRoot {
		tmp := make([]string, len(v))
		copy(tmp, v)
		dst2[k] = tmp
	}

	return dst, dst2
}

// getCache will return a clone of a specific Cache.
// Will return nil if the cache doesn't exist.
//
//nolint:unused
func (b *BucketCache) getCache(id string) *Cache {
	b.mu.RLock()
	c, ok := b.Caches[id]
	b.mu.RUnlock()
	if !ok {
		return nil
	}
	return &c
}

// deleteAll will delete all on disk data for ALL caches.
// Deletes are performed concurrently.
func (b *BucketCache) deleteAll() {
	ctx := context.Background()
	if b.store == nil {
		b.cfg.logIf(ctx, errors.New("bucketMetacache: no cache store"))
		return
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	b.Updated = true
	if !b.Transient {
		// Delete all.
		b.cfg.logIf(ctx, b.store.ResetBucket(ctx, b.Bucket))
		b.Caches = make(map[string]Cache, 10)
		b.CachesRoot = make(map[string][]string, 10)
		return
	}

	// Transient are in different buckets.
	var wg sync.WaitGroup
	for id := range b.Caches {
		wg.Add(1)
		go func(cache Cache) {
			defer wg.Done()
			b.cfg.logIf(ctx, b.store.DeleteCache(ctx, cache.Bucket, cache.ID))
		}(b.Caches[id])
	}
	wg.Wait()
	b.Caches = make(map[string]Cache, 10)
}

// deleteCache will delete a specific cache and all files related to it across the cluster.
func (b *BucketCache) DeleteCache(id string) {
	b.mu.Lock()
	c, ok := b.Caches[id]
	if ok {
		// Delete from root map.
		list := b.CachesRoot[c.Root]
		for i, lid := range list {
			if id == lid {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		b.CachesRoot[c.Root] = list
		delete(b.Caches, id)
		b.Updated = true
	}
	b.mu.Unlock()
	if ok {
		c.Delete(context.Background(), b.store, b.cfg.Logger)
	}
}
