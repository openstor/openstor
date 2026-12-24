/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package cmd

import (
	"context"
	"math/rand"
	"time"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/iam"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/auth"
)

// serverState holds the process runtime's control-plane services. It is
// initialized explicitly during server bootstrap and replaced between test
// server instances.
type serverRuntimeState struct {
	iam             *iam.Sys
	bucket          *bucketpkg.Sys
	notify          *NotificationSys
	activeCred      auth.Credentials
	configEncrypted bool
}

var serverState = serverRuntimeState{}

func acquireIAMInitLock(ctx context.Context, objAPI types.ObjectLayer) error {
	txnLk := objAPI.NewNSLock(types.OpenStorMetaBucket, "config/iam.lock")
	timeout := storagelock.NewDynamicTimeout(5*time.Second, 3*time.Second)
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	for {
		if _, err := txnLk.GetLock(ctx, timeout); err != nil {
			globalLogger.Info("Waiting for all OpenStor IAM sub-system to be initialized.. trying to acquire lock")
			time.Sleep(time.Duration(r.Float64() * float64(5*time.Second)))
			continue
		}
		if globalIsDistErasure {
			globalLogger.Info("Waiting for all OpenStor IAM sub-system to be initialized.. lock acquired")
		}
		txnLk.Unlock()
		return nil
	}
}
