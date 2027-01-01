// Copyright 2026 OpenStor contributors. Licensed under the Apache License, Version 2.0.

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	hash "github.com/openstor/openstor/pkg/hash"
)

// TestNewBucketSysWithExistingUsageCacheBeforeSubsystemsAssigned reproduces the
// startup order in newAllSubsystems: the object layer already exists and holds a
// persisted data usage object, while bucket subsystem fields on App (such as
// bucketVersioningSys, bucketMetadataSys and bucket) and s3 are still nil because
// newBucketSys() has not returned yet and s3api.NewHandler runs later. Loading
// replication usage from the backend during newBucketSys() must not panic on
// those nil fields and must decode the persisted usage document.
func TestNewBucketSysWithExistingUsageCacheBeforeSubsystemsAssigned(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Fresh App instance so other tests never observe temporarily nil fields.
	// All bucket subsystem fields and s3 are intentionally left nil, matching
	// their state inside newAllSubsystems before newBucketSys() returns.
	rt := &App{
		ctx:                    ctx,
		logger:                 testApp.logger,
		apiConfig:              testApp.apiConfig,
		caps:                   testApp.caps,
		isErasure:              true,
		isDistErasure:          false,
		operationTimeout:       testApp.operationTimeout,
		deleteOperationTimeout: testApp.deleteOperationTimeout,
		serverRegion:           testApp.serverRegion,
		openStorPort:           testApp.openStorPort,
		trace:                  testApp.trace,
		httpListen:             testApp.httpListen,
		lockServer:             testApp.lockServer,
		restMetrics:            testApp.restMetrics,
		metacacheMgr:           testApp.metacacheMgr,
		dataUpdateTracker:      testApp.dataUpdateTracker,
		notify:                 testApp.notify,
		internodeTransport:     testApp.internodeTransport,
		rootCAs:                testApp.rootCAs,
		activeCred:             testApp.activeCred,
	}

	// Build pool closures from rt so they capture rt fields dynamically, just
	// like the production object layer constructed before newAllSubsystems.
	// Relax only the S3 arg validation hook for seeding the internal metadata
	// bucket name (".openstor.sys/buckets"), which fails S3 bucket name checks.
	deps := rt.cmdXLDeps()
	deps.CheckPutObjectArgs = func(context.Context, string, string, interface {
		GetBucketInfo(context.Context, string) (types.BucketInfo, error)
	}) error {
		return nil
	}

	disks, err := getRandomDisks(4)
	if err != nil {
		t.Fatal(err)
	}
	poolsLayer, err := xl.NewServerPools(ctx, mustGetPoolEndpoints(disks...), rt.cmdXLConfig(), deps)
	if err != nil {
		removeRoots(disks)
		t.Fatal(err)
	}
	pools := poolsLayer.(*xl.ErasureServerPools)
	t.Cleanup(func() {
		_ = pools.Shutdown(context.Background())
		removeRoots(disks)
	})

	// Seed .openstor.sys/buckets/.usage.json (xl dataUsageObjName). Build a
	// minimal standalone bucket Sys with LoadDataUsage=nil so it does not read
	// backend usage during seeding, and use it only while writing the file.
	seedSys, err := bucketpkg.NewSys(ctx, bucketpkg.Deps{
		Logger:      testApp.logger,
		Context:     ctx,
		ObjectLayer: pools,
		IsErasure:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rt.bucketVersioningSys = seedSys.Versioning
	rt.bucketMetadataSys = seedSys.Metadata
	rt.s3 = testApp.s3

	// Storage-level MakeVol path via MakeBucket on parent metadata volume is
	// rejected by S3 bucket name checks; write directly through ErasureSets
	// after creating the volume directory structure on all four drives.
	for i := 0; i < 4; i++ {
		volDir := disks[i] + "/" + types.DataUsageBucket
		if err := os.MkdirAll(volDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", volDir, err)
		}
	}
	wantDoc := admin.DataUsageInfo{
		LastUpdate: time.Now().UTC(),
		BucketsUsage: map[string]admin.BucketUsageInfo{
			"seeded-bucket": {
				Size:                   4096,
				ReplicationPendingSize: 77,
			},
		},
	}
	raw, err := json.Marshal(wantDoc)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := hash.NewReader(bytes.NewReader(raw), int64(len(raw)), "", "", int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	// xl.dataUsageObjName is ".usage.json" (unexported in package xl).
	const usageObjName = ".usage.json"
	if _, err := pools.ServerPools[0].PutObject(ctx, types.DataUsageBucket, usageObjName, types.NewPutObjReader(reader), types.ObjectOptions{}); err != nil {
		t.Fatalf("seed usage object: %v", err)
	}

	// Restore exact pre-newBucketSys subsystem state on rt: closures stored in
	// pools read rt fields dynamically, just like the production object layer.
	rt.bucketVersioningSys = nil
	rt.bucketMetadataSys = nil
	rt.bucket = nil
	rt.lifecycleSys = nil
	rt.bucketObjectLockSys = nil
	rt.bucketQuotaSys = nil
	rt.bucketSSEConfigSys = nil
	rt.bucketTargetSys = nil
	rt.policySys = nil
	rt.transitionState = nil
	rt.expiryState = nil
	rt.replicationPool = nil
	rt.replicationStats = nil
	rt.s3 = nil
	rt.setObjectLayer(pools)

	// Directly exercise the exact storage read callback chain first.
	usage, err := rt.cmdXLRuntime().LoadDataUsageFromBackend(ctx, pools)
	if err != nil {
		t.Fatalf("LoadDataUsageFromBackend before subsystem wiring returned error: %v", err)
	}
	if got := usage.BucketsUsage["seeded-bucket"].ReplicationPendingSize; got != 77 {
		t.Fatalf("LoadDataUsageFromBackend did not read seeded usage: got pending size %d, want 77", got)
	}

	// Now run the real constructor that panicked in CI (SIGSEGV in
	// BucketVersioningSys.Enabled via newReplicationStats).
	sys, err := rt.newBucketSys()
	if err != nil {
		t.Fatalf("newBucketSys returned error: %v", err)
	}
	if sys == nil || sys.Versioning == nil || sys.ReplicationStats == nil {
		t.Fatal("newBucketSys returned incomplete bucket subsystems")
	}
	sys.ReplicationStats.RLock()
	cached, ok := sys.ReplicationStats.UsageCache["seeded-bucket"]
	sys.ReplicationStats.RUnlock()
	if !ok || cached.PendingSize != 77 {
		t.Fatalf("newBucketSys replication stats did not load persisted usage: present=%v stats=%+v", ok, cached)
	}
}

// TestStorageCallbacksSafeBeforeSubsystemsAssigned checks each storage callback
// closure that can run while App subsystem fields are still being wired.
func TestStorageCallbacksSafeBeforeSubsystemsAssigned(t *testing.T) {
	rt := &App{ctx: context.Background(), logger: testApp.logger}
	cfg := rt.cmdXLConfig()
	if cfg.BucketVersioned("any") || cfg.BucketVersionSuspended("any") {
		t.Fatal("versioning callbacks must report false before versioning subsystem is assigned")
	}
	oi := rt.fileInfoToObjectInfo(types.FileInfo{}, "any", "obj")
	if oi.VersionID != "" {
		t.Fatalf("unexpected version ID on unversioned conversion: %q", oi.VersionID)
	}

	d := rt.cmdXLDeps()
	if d.ApplyTransition(context.Background(), nil, types.ObjectInfo{}) {
		t.Fatal("ApplyTransition must return false before bucket subsystem is assigned")
	}
	d.QueueExpiryTask(types.ObjectInfo{}, false)
	d.QueueTransitionTask(types.ObjectInfo{})
	d.QueueReplicaTask(context.Background(), types.ReplicateObjectInfo{})
	d.QueueReplicaDeleteTask(context.Background(), types.DeletedObjectVersionInfo{})

	if r, err := d.TransitionedObjectReader(context.Background(), "b", "o", nil, nil, types.ObjectInfo{}, types.ObjectOptions{}); r != nil || err != types.ErrServerNotInitialized {
		t.Fatalf("TransitionedObjectReader before init = (%v, %v), want (nil, ErrServerNotInitialized)", r, err)
	}
	if err := d.DeleteBucketMetadata(context.Background(), nil, "b"); err != types.ErrServerNotInitialized {
		t.Fatalf("DeleteBucketMetadata before init err = %v, want ErrServerNotInitialized", err)
	}
	if ts, ok := d.BucketCreatedTime("b"); ok || !ts.IsZero() {
		t.Fatalf("BucketCreatedTime before init = (%v, %v), want zero/false", ts, ok)
	}

	plain := types.ObjectInfo{Bucket: "b", Name: "o", Size: 10}
	fn, _, _, err := d.NewGetObjectReader(nil, plain, types.ObjectOptions{})
	if err != nil || fn == nil {
		t.Fatalf("NewGetObjectReader before s3 init failed: fn=%v err=%v", fn == nil, err)
	}
	gr, err := d.NewGetObjectReaderFromReader(strings.NewReader("abc"), plain, types.ObjectOptions{})
	if err != nil || gr == nil {
		t.Fatalf("NewGetObjectReaderFromReader before s3 init failed: %v", err)
	}
	gr.Close()
}
