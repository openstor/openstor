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
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
)

const slashSeparator = "/"

// dataUsageUpdateDirCycles is the number of scan cycles before a folder is revisited.
const dataUsageUpdateDirCycles = 16

type ScanStatus uint8

const (
	ScanStateNone ScanStatus = iota
	ScanStateStarted
	ScanStateSuccess
	ScanStateError

	// Time in which the initiator of a scan must have reported back.
	maxRunningAge = time.Minute

	// BlockSize is the number of file/directory entries to have in each block.
	BlockSize = types.MetaCacheBlockSize

	// sharePrefix controls whether prefixes on dirty paths are always shared.
	// This will make `test/a` and `test/b` share listings if they are concurrent.
	// Enabling this will make cache sharing more likely and cause less IO,
	// but may cause additional latency to some calls.
	sharePrefix = false
)

//go:generate msgp -file $GOFILE -unexported

// Cache contains a tracked cache entry.
type Cache struct {
	ID           string     `msg:"id"`
	Bucket       string     `msg:"b"`
	Root         string     `msg:"root"`
	Recursive    bool       `msg:"rec"`
	Filter       string     `msg:"flt"`
	Status       ScanStatus `msg:"stat"`
	FileNotFound bool       `msg:"fnf"`
	Error        string     `msg:"err"`
	Started      time.Time  `msg:"st"`
	Ended        time.Time  `msg:"end"`
	LastUpdate   time.Time  `msg:"u"`
	LastHandout  time.Time  `msg:"lh"`
	StartedCycle uint64     `msg:"stc"`
	EndedCycle   uint64     `msg:"endc"`
	DataVersion  uint8      `msg:"v"`
}

func now() time.Time {
	return time.Now().UTC()
}

func (m *Cache) Finished() bool {
	return !m.Ended.IsZero()
}

// matches returns whether the Cache matches the options given.
func (m *Cache) Matches(o *ListPathOptions, extend time.Duration) bool {
	if o == nil {
		return false
	}

	// Never return transient caches if there is no id.
	if m.Status == ScanStateError || m.Status == ScanStateNone || m.DataVersion != streamVersion {
		o.Debugf("cache %s state or stream version mismatch", m.ID)
		return false
	}
	if m.StartedCycle < o.OldestCycle {
		o.Debugf("cache %s cycle too old", m.ID)
		return false
	}

	// Root of what we are looking for must at least have the same
	if !strings.HasPrefix(o.BaseDir, m.Root) {
		o.Debugf("cache %s prefix mismatch, cached:%v, want:%v", m.ID, m.Root, o.BaseDir)
		return false
	}
	if m.Filter != "" && strings.HasPrefix(m.Filter, o.FilterPrefix) {
		o.Debugf("cache %s cannot be used because of filter %s", m.ID, m.Filter)
		return false
	}

	if o.Recursive && !m.Recursive {
		o.Debugf("cache %s not recursive", m.ID)
		// If this is recursive the cached listing must be as well.
		return false
	}
	if o.Separator != slashSeparator && !m.Recursive {
		o.Debugf("cache %s not slashsep and not recursive", m.ID)
		// Non slash separator requires recursive.
		return false
	}
	if !m.Finished() && time.Since(m.LastUpdate) > maxRunningAge {
		o.Debugf("cache %s not running, time: %v", m.ID, time.Since(m.LastUpdate))
		// Abandoned
		return false
	}

	if m.Finished() && m.EndedCycle <= o.OldestCycle {
		if extend <= 0 {
			// If scan has ended the oldest requested must be less.
			o.Debugf("cache %s ended and cycle (%v) <= oldest allowed (%v)", m.ID, m.EndedCycle, o.OldestCycle)
			return false
		}
		if time.Since(m.LastUpdate) > maxRunningAge+extend {
			// Cache ended within bloom cycle, but we can extend the life.
			o.Debugf("cache %s ended (%v) and beyond extended life (%v)", m.ID, m.LastUpdate, maxRunningAge+extend)
			return false
		}
	}

	return true
}

// worthKeeping indicates if the cache by itself is worth keeping.
func (m *Cache) WorthKeeping(currentCycle uint64) bool {
	if m == nil {
		return false
	}
	cache := m
	switch {
	case !cache.Finished() && time.Since(cache.LastUpdate) > maxRunningAge:
		// Not finished and update for maxRunningAge, discard it.
		return false
	case cache.Finished() && cache.StartedCycle > currentCycle:
		// Cycle is somehow bigger.
		return false
	case cache.Finished() && time.Since(cache.LastHandout) > 48*time.Hour:
		// Keep only for 2 days. Fallback if scanner is clogged.
		return false
	case cache.Finished() && currentCycle >= dataUsageUpdateDirCycles && cache.StartedCycle < currentCycle-dataUsageUpdateDirCycles:
		// Cycle is too old to be valuable.
		return false
	case cache.Status == ScanStateError || cache.Status == ScanStateNone:
		// Remove failed listings after 5 minutes.
		return time.Since(cache.LastUpdate) < 5*time.Minute
	}
	return true
}

// canBeReplacedBy.
// Both must pass the worthKeeping check.
func (m *Cache) CanBeReplacedBy(other *Cache) bool {
	// If the other is older it can never replace.
	if other.Started.Before(m.Started) || m.ID == other.ID {
		return false
	}
	if other.Status == ScanStateNone || other.Status == ScanStateError {
		return false
	}
	if m.Status == ScanStateStarted && time.Since(m.LastUpdate) < maxRunningAge {
		return false
	}

	// Keep it around a bit longer.
	if time.Since(m.LastHandout) < 30*time.Minute || time.Since(m.LastUpdate) < maxRunningAge {
		return false
	}

	// Go through recursive combinations.
	switch {
	case !m.Recursive && !other.Recursive:
		// If both not recursive root must match.
		return m.Root == other.Root && strings.HasPrefix(m.Filter, other.Filter)
	case m.Recursive && !other.Recursive:
		// A recursive can never be replaced by a non-recursive
		return false
	case !m.Recursive && other.Recursive:
		// If other is recursive it must contain this root
		return strings.HasPrefix(m.Root, other.Root) && other.Filter == ""
	case m.Recursive && other.Recursive:
		// Similar if both are recursive
		return strings.HasPrefix(m.Root, other.Root) && other.Filter == ""
	}
	panic("should be unreachable")
}

// BaseDirFromPrefix will return the base directory given an object path.
// For example an object with name prefix/folder/object.ext will return `prefix/folder/`.
func BaseDirFromPrefix(prefix string) string {
	b := path.Dir(prefix)
	if b == "." || b == "./" || b == "/" {
		b = ""
	}
	if !strings.Contains(prefix, slashSeparator) {
		b = ""
	}
	if len(b) > 0 && !strings.HasSuffix(b, slashSeparator) {
		b += slashSeparator
	}
	return b
}

// update cache with new status.
// The updates are conditional so multiple callers can update with different states.
func (m *Cache) Update(update Cache) {
	m.LastUpdate = now()

	if m.Status == ScanStateStarted && update.Status == ScanStateSuccess {
		m.Ended = now()
		m.EndedCycle = update.EndedCycle
	}

	if m.Status == ScanStateStarted && update.Status != ScanStateStarted {
		m.Status = update.Status
	}

	if m.Error == "" && update.Error != "" {
		m.Error = update.Error
		m.Status = ScanStateError
		m.Ended = now()
	}
	m.FileNotFound = m.FileNotFound || update.FileNotFound
}

// Delete removes all persisted cache data for the entry.
func (m *Cache) Delete(ctx context.Context, store Store, log *logger.Runtime) {
	if m.Bucket == "" || m.ID == "" {
		if log != nil {
			log.LogIf(ctx, fmt.Errorf("metacache.delete: bucket (%s) or id (%s) empty", m.Bucket, m.ID))
		}
		return
	}
	if store == nil {
		if log != nil {
			log.LogIf(ctx, errors.New("metacache.delete: no cache store"))
		}
		return
	}
	if err := store.DeleteCache(ctx, m.Bucket, m.ID); err != nil && log != nil {
		log.LogIf(ctx, err)
	}
}
