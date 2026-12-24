/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"errors"
	"math/rand"
	"sync"
	"time"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/iam"
	notifypkg "github.com/openstor/openstor/internal/notify"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
)

func (rt *App) acquireIAMInitLock(ctx context.Context, objAPI types.ObjectLayer) error {
	txnLk := objAPI.NewNSLock(types.OpenStorMetaBucket, "config/iam.lock")
	timeout := storagelock.NewDynamicTimeout(5*time.Second, 3*time.Second)
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	for {
		if _, err := txnLk.GetLock(ctx, timeout); err != nil {
			rt.logger.Info("Waiting for all OpenStor IAM sub-system to be initialized.. trying to acquire lock")
			time.Sleep(time.Duration(r.Float64() * float64(5*time.Second)))
			continue
		}
		if rt.isDistErasure {
			rt.logger.Info("Waiting for all OpenStor IAM sub-system to be initialized.. lock acquired")
		}
		txnLk.Unlock()
		return nil
	}
}

// runtimeHookShell holds the bound control-plane collaborators. Bind may be
// called only once; it is an immutable hook shell, not a mutable service locator.
type runtimeHookShell struct {
	mu          sync.RWMutex
	bound       bool
	objectLayer types.ObjectLayer
	iam         *iam.Sys
	bucket      *bucketpkg.Sys
	notify      *notifypkg.Sys
}

func (h *runtimeHookShell) Bind(obj types.ObjectLayer, iamSys *iam.Sys, bucketSys *bucketpkg.Sys, notifySys *notifypkg.Sys) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.bound {
		return errors.New("runtime hooks already bound")
	}
	if obj == nil || iamSys == nil || bucketSys == nil || notifySys == nil {
		return errors.New("runtime hooks require complete graph")
	}
	h.objectLayer, h.iam, h.bucket, h.notify = obj, iamSys, bucketSys, notifySys
	h.bound = true
	return nil
}

func (h *runtimeHookShell) Bound() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.bound
}

func (h *runtimeHookShell) ObjectLayer() types.ObjectLayer {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.objectLayer
}

func (rt *App) bindRuntimeHooks(obj types.ObjectLayer) error {
	var notifySys *notifypkg.Sys
	if rt.notify != nil {
		notifySys = rt.notify.Sys
	}
	return rt.hooks.Bind(obj, rt.iam, rt.bucket, notifySys)
}
