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

package metacache

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"time"

	"github.com/klauspost/compress/s2"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/tinylib/msgp/msgp"
)

// Manager is the local cache manager for one peer. Buckets are distributed
// deterministically, so no cluster locks are required.
type Manager struct {
	mu      sync.RWMutex
	init    sync.Once
	cfg     Config
	store   Store
	buckets map[string]*BucketCache
	trash   map[string]Cache // Recently deleted lists.
}

const managerTransientBucket = "**transient**"
const maxEntries = 5000

// NewManager creates a metacache manager with explicit configuration.
func NewManager(cfg Config, store Store) *Manager {
	return &Manager{
		cfg:     cfg,
		store:   store,
		buckets: make(map[string]*BucketCache),
		trash:   make(map[string]Cache),
	}
}

// initManager will start async saving the cache.
func (m *Manager) initManager() {
	// Add a transient bucket.
	tb := m.newBucketCache(managerTransientBucket, false)
	tb.Transient = true
	m.buckets[managerTransientBucket] = tb

	// Start saver when object layer is ready.
	go func() {
		if m.store != nil {
			if err := m.store.Ready(context.Background()); err != nil {
				m.cfg.logIf(context.Background(), err)
				return
			}
		}
		if !m.cfg.erasure() {
			m.cfg.info("metacacheManager was initialized in non-erasure mode, skipping save")
			return
		}

		t := time.NewTicker(time.Minute)
		defer t.Stop()

		var exit bool
		bg := context.Background()
		ctx := m.cfg.background()
		for !exit {
			select {
			case <-t.C:
			case <-ctx.Done():
				exit = true
			}
			m.mu.RLock()
			for _, v := range m.buckets {
				if !exit {
					v.Cleanup()
				}
				m.cfg.logIf(bg, v.save(bg))
			}
			m.mu.RUnlock()
			m.mu.Lock()
			for k, v := range m.trash {
				if time.Since(v.LastUpdate) > maxRunningAge {
					v.Delete(context.Background(), m.store, m.cfg.Logger)
					delete(m.trash, k)
				}
			}
			m.mu.Unlock()
		}
	}()
}

// FindCache will get a Cache.
func (m *Manager) FindCache(ctx context.Context, o ListPathOptions) Cache {
	if o.Transient || m.cfg.reservedOrInvalid(o.Bucket, false) {
		return m.GetTransient().FindCache(o)
	}
	m.mu.RLock()
	b, ok := m.buckets[o.Bucket]
	if ok {
		m.mu.RUnlock()
		return b.FindCache(o)
	}
	if meta, ok := m.trash[o.ID]; ok {
		m.mu.RUnlock()
		return meta
	}
	m.mu.RUnlock()
	return m.GetBucket(ctx, o.Bucket).FindCache(o)
}

// UpdateCacheEntry will update non-transient state.
func (m *Manager) UpdateCacheEntry(update Cache) (Cache, error) {
	m.mu.RLock()
	if meta, ok := m.trash[update.ID]; ok {
		m.mu.RUnlock()
		return meta, nil
	}

	b, ok := m.buckets[update.Bucket]
	m.mu.RUnlock()
	if ok {
		return b.UpdateCacheEntry(update)
	}

	// We should have either a trashed bucket or this
	return Cache{}, types.ErrVolumeNotFound
}

// GetBucket will get a bucket Cache or load it from disk if needed.
func (m *Manager) GetBucket(ctx context.Context, bucket string) *BucketCache {
	m.init.Do(m.initManager)

	// Return a transient bucket for invalid or system buckets.
	if m.cfg.reservedOrInvalid(bucket, false) {
		return m.GetTransient()
	}
	m.mu.RLock()
	b, ok := m.buckets[bucket]
	m.mu.RUnlock()
	if ok {
		if b.Bucket != bucket {
			m.cfg.info("getBucket: cached bucket %s does not match this bucket %s", b.Bucket, bucket)
			debug.PrintStack()
		}
		return b
	}

	m.mu.Lock()
	// See if someone else fetched it while we waited for the lock.
	b, ok = m.buckets[bucket]
	if ok {
		m.mu.Unlock()
		if b.Bucket != bucket {
			m.cfg.info("getBucket: newly cached bucket %s does not match this bucket %s", b.Bucket, bucket)
			debug.PrintStack()
		}
		return b
	}

	// Load bucket. If we fail return the transient bucket.
	b, err := m.loadBucketCache(ctx, bucket)
	if err != nil {
		m.mu.Unlock()
		m.cfg.logIf(ctx, err)
		return m.GetTransient()
	}
	if b.Bucket != bucket {
		m.cfg.logIf(ctx, fmt.Errorf("getBucket: loaded bucket %s does not match this bucket %s", b.Bucket, bucket))
	}
	m.buckets[bucket] = b
	m.mu.Unlock()
	return b
}

// DeleteBucketCache will delete the bucket cache if it exists.
func (m *Manager) DeleteBucketCache(bucket string) {
	m.init.Do(m.initManager)
	m.mu.Lock()
	b, ok := m.buckets[bucket]
	if !ok {
		m.mu.Unlock()
		return
	}
	delete(m.buckets, bucket)
	m.mu.Unlock()

	// Since deletes may take some time we try to do it without
	// holding lock to m all the time.
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, v := range b.Caches {
		if time.Since(v.LastUpdate) > maxRunningAge {
			v.Delete(context.Background(), m.store, m.cfg.Logger)
			continue
		}
		v.Error = "Bucket deleted"
		v.Status = ScanStateError
		m.mu.Lock()
		m.trash[k] = v
		m.mu.Unlock()
	}
}

// DeleteAll will delete all caches.
func (m *Manager) DeleteAll() {
	m.init.Do(m.initManager)
	m.mu.Lock()
	defer m.mu.Unlock()
	for bucket, b := range m.buckets {
		b.deleteAll()
		if !b.Transient {
			delete(m.buckets, bucket)
		}
	}
}

// GetTransient will return a transient bucket.
func (m *Manager) GetTransient() *BucketCache {
	m.init.Do(m.initManager)
	m.mu.RLock()
	bmc := m.buckets[managerTransientBucket]
	m.mu.RUnlock()
	return bmc
}

func (m *Manager) newBucketCache(bucket string, cleanup bool) *BucketCache {
	b := &BucketCache{
		cfg:        m.cfg,
		store:      m.store,
		Bucket:     bucket,
		Caches:     make(map[string]Cache, 10),
		CachesRoot: make(map[string][]string, 10),
	}
	if cleanup && m.store != nil {
		if err := m.store.ResetBucket(context.Background(), bucket); err != nil {
			m.cfg.logIf(context.Background(), err)
		}
	}
	return b
}

// loadBucketCache will load the cache from the object layer.
// If the cache cannot be found a new one is created.
func (m *Manager) loadBucketCache(ctx context.Context, bucket string) (*BucketCache, error) {
	if m.store == nil {
		return m.newBucketCache(bucket, false), types.ErrServerNotInitialized
	}
	if err := m.store.Ready(ctx); err != nil {
		return m.newBucketCache(bucket, false), err
	}

	var meta BucketCache
	var decErr error
	r, err := m.store.OpenIndex(ctx, bucket)
	if err == nil {
		dec := s2.NewReader(r)
		decErr = meta.DecodeMsg(msgp.NewReader(dec))
		r.Close()
	}
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return m.newBucketCache(bucket, false), err
		}
		var notFound types.ObjectNotFound
		if errors.As(err, &notFound) {
			err = nil
		} else {
			var quorum types.InsufficientReadQuorum
			if errors.As(err, &quorum) {
				// Cache is likely lost. Clean up and return new.
				return m.newBucketCache(bucket, true), nil
			}
			m.cfg.logIf(ctx, err)
		}
		return m.newBucketCache(bucket, false), err
	}
	if decErr != nil {
		if errors.Is(decErr, context.Canceled) {
			return m.newBucketCache(bucket, false), decErr
		}
		// Log the error, but assume the data is lost and return a fresh bucket.
		// Otherwise a broken cache will never recover.
		m.cfg.logIf(ctx, decErr)
		return m.newBucketCache(bucket, true), nil
	}
	// Sanity check...
	if meta.Bucket != bucket {
		m.cfg.info("loadBucketMetaCache: loaded cache name mismatch, want %s, got %s. Discarding.", bucket, meta.Bucket)
		return m.newBucketCache(bucket, true), nil
	}
	meta.cfg = m.cfg
	meta.store = m.store
	meta.CachesRoot = make(map[string][]string, len(meta.Caches)/10)
	// Index roots
	for id, cache := range meta.Caches {
		meta.CachesRoot[cache.Root] = append(meta.CachesRoot[cache.Root], id)
	}
	return &meta, nil
}

// CheckMetacacheState should be used if data is not updating.
// Should only be called if a failure occurred.
func (o ListPathOptions) CheckMetacacheState(ctx context.Context, mgr *Manager, rpc ListingRPC) error {
	// We operate on a copy...
	o.Create = false
	var cache Cache
	if rpc == nil || o.Transient {
		cache = mgr.FindCache(ctx, o)
	} else {
		c, err := rpc.GetMetacacheListing(ctx, o)
		if err != nil {
			return err
		}
		cache = *c
	}

	if cache.Status == ScanStateNone || cache.FileNotFound {
		return types.ErrFileNotFound
	}
	if cache.Status == ScanStateSuccess || cache.Status == ScanStateStarted {
		if time.Since(cache.LastUpdate) > maxRunningAge {
			// We got a stale entry, mark error on handling server.
			err := fmt.Errorf("timeout: list %s not updated", cache.ID)
			cache.Error = err.Error()
			cache.Status = ScanStateError
			if rpc == nil || o.Transient {
				mgr.UpdateCacheEntry(cache)
			} else {
				rpc.UpdateMetacacheListing(ctx, cache)
			}
			return err
		}
		return nil
	}
	if cache.Error != "" {
		return fmt.Errorf("async cache listing failed with: %s", cache.Error)
	}
	return nil
}
