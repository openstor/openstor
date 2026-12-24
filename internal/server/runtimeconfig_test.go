// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package server

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/config/heal"
	"github.com/openstor/openstor/internal/config/scanner"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/iam"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/storage/types"
)

func TestRuntimeConfigReloadPropagationAndInvalidRejection(t *testing.T) {
	initial := defaultRuntimeSnapshot()
	initial.StorageClass = storageclass.Config{Standard: storageclass.StorageClass{Parity: 2}, DMA: storageclass.DMAReadWrite}
	ctrl, err := newRuntimeConfigController(initial)
	if err != nil {
		t.Fatal(err)
	}
	if got := ctrl.scannerCycle.Get(); got != initial.Scanner.Cycle {
		t.Fatalf("initial scanner cycle=%v", got)
	}
	next := initial
	next.Scanner = scanner.Config{Delay: 3, MaxWait: 2 * time.Second, Cycle: 30 * time.Second}
	next.Heal = heal.Config{Bitrot: true, Sleep: 250 * time.Millisecond, IOCount: 4}
	next.StorageClass = storageclass.Config{Standard: storageclass.StorageClass{Parity: 4}, DMA: storageclass.DMAWrite}
	if _, err := ctrl.Apply(next); err != nil {
		t.Fatal(err)
	}
	if got := ctrl.scannerCycle.Get(); got != next.Scanner.Cycle {
		t.Fatalf("reloaded scanner cycle=%v", got)
	}
	if ctrl.GetDMA() != storageclass.DMAWrite || ctrl.GetParityForSC(storageclass.STANDARD) != 4 {
		t.Fatal("storage class snapshot not propagated")
	}
	if ctrl.Heal() != next.Heal {
		t.Fatalf("heal snapshot=%+v", ctrl.Heal())
	}
	// Invalid snapshot is rejected atomically; previous consumers stay unchanged.
	invalid := next
	invalid.Scanner.Cycle = -time.Second
	if _, err := ctrl.Apply(invalid); err == nil {
		t.Fatal("invalid scanner cycle accepted")
	}
	if ctrl.Snapshot() != next || ctrl.scannerCycle.Get() != next.Scanner.Cycle || ctrl.Heal() != next.Heal {
		t.Fatal("invalid snapshot mutated live state")
	}
	// Restart starts a new owner from the last valid snapshot.
	restarted, err := newRuntimeConfigController(ctrl.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if restarted.Snapshot() != next || restarted.scannerCycle.Get() != next.Scanner.Cycle {
		t.Fatal("restart lost last valid snapshot")
	}
}

func TestRuntimeConfigConcurrentReadsDuringReload(t *testing.T) {
	initial := defaultRuntimeSnapshot()
	ctrl, err := newRuntimeConfigController(initial)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				_ = ctrl.Snapshot()
				_ = ctrl.GetParityForSC(storageclass.STANDARD)
				_ = ctrl.scannerCycle.Get()
				_ = ctrl.Heal()
			}
		}()
	}
	for i := 0; i < 20; i++ {
		next := initial
		next.Scanner.Delay = float64(i + 1)
		next.Heal.IOCount = i + 1
		next.StorageClass.Standard.Parity = i%4 + 1
		if _, err := ctrl.Apply(next); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
}

func TestBootstrapHooksBindOnceAndPartialRollback(t *testing.T) {
	boot := &runtimeBootstrap{}
	var order []string
	boot.Add("first", func(context.Context) error {
		order = append(order, "first")
		return nil
	})
	boot.Add("second", func(context.Context) error {
		order = append(order, "second")
		return errors.New("second failed")
	})
	if err := boot.BindHooks(func() error {
		return bindTestHookShell(nil)
	}); err == nil {
		t.Fatal("incomplete graph bound hooks")
	}
	// Successful binding works exactly once.
	var shell runtimeHookShell
	obj := &struct{ types.ObjectLayer }{}
	if err := shell.Bind(obj, &iam.Sys{}, &bucketpkg.Sys{}, &notifypkg.Sys{}); err != nil {
		t.Fatal(err)
	}
	if err := shell.Bind(obj, &iam.Sys{}, &bucketpkg.Sys{}, &notifypkg.Sys{}); err == nil {
		t.Fatal("hook shell rebound")
	}
	if err := boot.BindHooks(func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := boot.BindHooks(func() error { return nil }); err == nil {
		t.Fatal("bootstrap rebound hooks")
	}
	err := boot.Rollback(context.Background())
	if err == nil || !reflect.DeepEqual(order, []string{"second", "first"}) {
		t.Fatalf("rollback order=%v err=%v", order, err)
	}
}

func bindTestHookShell(_ any) error {
	var shell runtimeHookShell
	return shell.Bind(nil, nil, nil, nil)
}
