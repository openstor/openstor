/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

// Package runtimeconfig owns validated immutable runtime configuration snapshots.
package runtimeconfig

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/openstor/openstor/internal/config/heal"
	"github.com/openstor/openstor/internal/config/scanner"
	"github.com/openstor/openstor/internal/config/storageclass"
)

// Snapshot is one immutable, validated runtime configuration view.
type Snapshot struct {
	StorageClass storageclass.Config
	Scanner      scanner.Config
	Heal         heal.Config
}

// Validate rejects snapshots that would silently corrupt live consumers.
func (s Snapshot) Validate() error {
	if s.StorageClass.Standard.Parity < 0 || s.StorageClass.RRS.Parity < 0 {
		return errors.New("runtimeconfig: storage class parity must not be negative")
	}
	switch s.StorageClass.DMA {
	case "", storageclass.DMAWrite, storageclass.DMAReadWrite:
	default:
		return fmt.Errorf("runtimeconfig: invalid storage class dma %q", s.StorageClass.DMA)
	}
	if s.Scanner.Cycle <= 0 {
		return errors.New("runtimeconfig: scanner cycle must be positive")
	}
	if s.Scanner.Delay < 0 || s.Scanner.MaxWait < 0 {
		return errors.New("runtimeconfig: scanner delay and max wait must not be negative")
	}
	if s.Heal.Sleep < 0 || s.Heal.IOCount < 0 {
		return errors.New("runtimeconfig: heal sleep and IO count must not be negative")
	}
	return nil
}

// Owner atomically publishes immutable snapshots and propagates them to typed
// synchronized consumers.
type Owner struct {
	mu      sync.Mutex
	current atomic.Pointer[Snapshot]

	storageConsumers []func(storageclass.Config)
	scannerConsumers []func(scanner.Config)
	healConsumers    []func(heal.Config)
}

// NewOwner constructs an owner with a validated initial snapshot.
func NewOwner(initial Snapshot) (*Owner, error) {
	if err := initial.Validate(); err != nil {
		return nil, err
	}
	o := &Owner{}
	copy := initial
	o.current.Store(&copy)
	return o, nil
}

// Snapshot returns a value copy of the current immutable snapshot.
func (o *Owner) Snapshot() Snapshot {
	if o == nil {
		return Snapshot{}
	}
	p := o.current.Load()
	if p == nil {
		return Snapshot{}
	}
	return *p
}

// OnStorageClass registers a typed storage-class consumer and applies the
// current snapshot immediately.
func (o *Owner) OnStorageClass(fn func(storageclass.Config)) {
	if o == nil || fn == nil {
		return
	}
	o.mu.Lock()
	o.storageConsumers = append(o.storageConsumers, fn)
	cfg := o.Snapshot().StorageClass
	o.mu.Unlock()
	fn(cfg)
}

// OnScanner registers a typed scanner consumer and applies the current snapshot.
func (o *Owner) OnScanner(fn func(scanner.Config)) {
	if o == nil || fn == nil {
		return
	}
	o.mu.Lock()
	o.scannerConsumers = append(o.scannerConsumers, fn)
	cfg := o.Snapshot().Scanner
	o.mu.Unlock()
	fn(cfg)
}

// OnHeal registers a typed heal consumer and applies the current snapshot.
func (o *Owner) OnHeal(fn func(heal.Config)) {
	if o == nil || fn == nil {
		return
	}
	o.mu.Lock()
	o.healConsumers = append(o.healConsumers, fn)
	cfg := o.Snapshot().Heal
	o.mu.Unlock()
	fn(cfg)
}

// Update validates and atomically publishes the next snapshot, then propagates
// it to registered typed consumers. An invalid snapshot leaves all state
// unchanged.
func (o *Owner) Update(next Snapshot) (Snapshot, error) {
	if o == nil {
		return Snapshot{}, errors.New("runtimeconfig: nil owner")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	previous := o.Snapshot()
	if err := next.Validate(); err != nil {
		return previous, err
	}
	copy := next
	o.current.Store(&copy)
	for _, fn := range o.storageConsumers {
		fn(next.StorageClass)
	}
	for _, fn := range o.scannerConsumers {
		fn(next.Scanner)
	}
	for _, fn := range o.healConsumers {
		fn(next.Heal)
	}
	return previous, nil
}
