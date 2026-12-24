/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package cmd

import (
	"time"

	"github.com/openstor/openstor/internal/config/heal"
	runtimeconfig "github.com/openstor/openstor/internal/config/runtime"
	"github.com/openstor/openstor/internal/config/scanner"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/storage/xl"
)

// runtimeConfigController is the named runtime configuration owner. It
// validates immutable snapshots and propagates them to typed synchronized
// scanner/heal consumers.
type runtimeConfigController struct {
	owner          *runtimeconfig.Owner
	scannerCycle   *xl.SafeDuration
	scannerSleeper *xl.DynamicSleeper
}

func defaultRuntimeSnapshot() runtimeconfig.Snapshot {
	return runtimeconfig.Snapshot{
		Scanner: scanner.Config{Delay: 10, MaxWait: 15 * time.Second, Cycle: time.Minute},
		Heal:    heal.Config{Sleep: time.Second, IOCount: 10},
	}
}

func newRuntimeConfigController(initial runtimeconfig.Snapshot) (*runtimeConfigController, error) {
	owner, err := runtimeconfig.NewOwner(initial)
	if err != nil {
		return nil, err
	}
	c := &runtimeConfigController{
		owner:          owner,
		scannerCycle:   &xl.SafeDuration{},
		scannerSleeper: xl.NewDynamicSleeper(initial.Scanner.Delay, initial.Scanner.MaxWait),
	}
	owner.OnScanner(func(cfg scanner.Config) {
		c.scannerCycle.Update(cfg.Cycle)
		_ = c.scannerSleeper.Update(cfg.Delay, cfg.MaxWait)
	})
	return c, nil
}

func mustNewRuntimeConfigController(initial runtimeconfig.Snapshot) *runtimeConfigController {
	c, err := newRuntimeConfigController(initial)
	if err != nil {
		panic(err)
	}
	return c
}

var defaultRuntimeConfig = mustNewRuntimeConfigController(defaultRuntimeSnapshot())

func currentRuntimeConfig() *runtimeConfigController {
	if serverState.config == nil {
		serverState.config = defaultRuntimeConfig
	}
	return serverState.config
}

func (c *runtimeConfigController) Snapshot() runtimeconfig.Snapshot {
	return c.owner.Snapshot()
}

func (c *runtimeConfigController) Apply(next runtimeconfig.Snapshot) (runtimeconfig.Snapshot, error) {
	return c.owner.Update(next)
}

func (c *runtimeConfigController) GetDMA() string {
	return c.Snapshot().StorageClass.GetDMA()
}

func (c *runtimeConfigController) GetParityForSC(sc string) int {
	return c.Snapshot().StorageClass.GetParityForSC(sc)
}

func (c *runtimeConfigController) Heal() heal.Config {
	return c.Snapshot().Heal
}

func (c *runtimeConfigController) StorageClass() storageclass.Config {
	return c.Snapshot().StorageClass
}
