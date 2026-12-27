// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package bucket

import (
	"context"
	"sync"
)

type replicationSerializationEntry struct {
	token chan struct{}
	refs  int
}

type replicationSerializationState struct {
	mu    sync.Mutex
	locks map[string]*replicationSerializationEntry
}

// acquireReplicationSerialization serializes replication work for one object
// version without holding source storage locks across remote I/O. Waiters are
// context-aware and the map entry is removed when the last holder/waiter leaves.
func (s *replicationSerializationState) acquire(ctx context.Context, key string) (func(), error) {
	s.mu.Lock()
	if s.locks == nil {
		s.locks = make(map[string]*replicationSerializationEntry)
	}
	entry := s.locks[key]
	if entry == nil {
		entry = &replicationSerializationEntry{token: make(chan struct{}, 1)}
		entry.token <- struct{}{}
		s.locks[key] = entry
	}
	entry.refs++
	s.mu.Unlock()

	releaseEntry := func() {
		s.mu.Lock()
		entry.refs--
		if entry.refs == 0 && s.locks[key] == entry {
			delete(s.locks, key)
		}
		s.mu.Unlock()
	}

	select {
	case <-ctx.Done():
		releaseEntry()
		return nil, ctx.Err()
	case <-entry.token:
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			entry.token <- struct{}{}
			releaseEntry()
		})
	}, nil
}

func (s *Sys) acquireReplicationSerialization(ctx context.Context, bucket, object, versionID string) (func(), error) {
	return s.replicationLocks.acquire(ctx, bucket+"\x00"+object+"\x00"+versionID)
}
