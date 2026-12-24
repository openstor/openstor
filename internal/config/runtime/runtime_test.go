// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package runtimeconfig

import (
	"sync"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/config/heal"
	"github.com/openstor/openstor/internal/config/scanner"
	"github.com/openstor/openstor/internal/config/storageclass"
)

func validSnapshot() Snapshot {
	return Snapshot{
		StorageClass: storageclass.Config{Standard: storageclass.StorageClass{Parity: 2}, DMA: storageclass.DMAReadWrite},
		Scanner:      scanner.Config{Delay: 10, MaxWait: 15 * time.Second, Cycle: time.Minute},
		Heal:         heal.Config{Sleep: time.Second, IOCount: 10},
	}
}

func TestOwnerRejectsInvalidSnapshotWithoutMutation(t *testing.T) {
	initial := validSnapshot()
	owner, err := NewOwner(initial)
	if err != nil {
		t.Fatal(err)
	}
	invalid := initial
	invalid.Scanner.Cycle = 0
	if _, err := owner.Update(invalid); err == nil {
		t.Fatal("invalid zero scanner cycle accepted")
	}
	if got := owner.Snapshot(); got != initial {
		t.Fatalf("invalid update changed snapshot: %+v", got)
	}
	invalid = initial
	invalid.Heal.IOCount = -1
	if _, err := owner.Update(invalid); err == nil {
		t.Fatal("invalid negative heal IO count accepted")
	}
	if got := owner.Snapshot(); got != initial {
		t.Fatalf("invalid heal update changed snapshot: %+v", got)
	}
}

func TestOwnerPropagatesTypedSnapshotsConcurrently(t *testing.T) {
	initial := validSnapshot()
	owner, err := NewOwner(initial)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var gotSC storageclass.Config
	var gotScanner scanner.Config
	var gotHeal heal.Config
	owner.OnStorageClass(func(cfg storageclass.Config) { mu.Lock(); gotSC = cfg; mu.Unlock() })
	owner.OnScanner(func(cfg scanner.Config) { mu.Lock(); gotScanner = cfg; mu.Unlock() })
	owner.OnHeal(func(cfg heal.Config) { mu.Lock(); gotHeal = cfg; mu.Unlock() })
	next := initial
	next.Scanner.Delay = 4
	next.Heal.Bitrot = true
	next.StorageClass.DMA = storageclass.DMAWrite
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = owner.Snapshot()
			}
		}()
	}
	for i := 0; i < 20; i++ {
		if _, err := owner.Update(next); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if gotSC.DMA != storageclass.DMAWrite || gotScanner.Delay != 4 || !gotHeal.Bitrot {
		t.Fatalf("typed propagation missing: %+v %+v %+v", gotSC, gotScanner, gotHeal)
	}
}
