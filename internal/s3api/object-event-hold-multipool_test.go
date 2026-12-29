// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
)

type retentionProbeLayer struct {
	types.ObjectLayer
	reached chan struct{}
	once    sync.Once
}

func (l *retentionProbeLayer) GetObjectInfo(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	l.once.Do(func() { close(l.reached) })
	return l.ObjectLayer.GetObjectInfo(ctx, bucket, object, opts)
}

type barrierMetadataLayer struct {
	types.ObjectLayer
	mu          sync.Mutex
	arrived     int
	release     chan struct{}
	releaseOnce sync.Once
}

func (l *barrierMetadataLayer) PutObjectMetadata(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	l.mu.Lock()
	l.arrived++
	if l.arrived == 2 {
		l.releaseOnce.Do(func() { close(l.release) })
	}
	l.mu.Unlock()
	<-l.release
	return l.ObjectLayer.PutObjectMetadata(ctx, bucket, object, opts)
}

func setupMultiPoolEventHoldBucket(t *testing.T, obj types.ObjectLayer, bucket string) {
	t.Helper()
	ctx := context.Background()
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	lockConfig := `<?xml version="1.0" encoding="UTF-8"?>` + eventHoldEnabledConfig
	if err := globalBucketMetadataSys.Update(bucket, objectLockConfig, []byte(lockConfig)); err != nil {
		t.Fatal(err)
	}
}

func seedPoolEventHoldObject(t *testing.T, pools *xl.ErasureServerPools, poolIdx int, bucket, key string, durationDays uint64) types.ObjectInfo {
	t.Helper()
	now := time.Now().UTC()
	state, err := objectlock.NewEventHoldState(objectlock.RetGovernance, objectlock.EventHoldDuration{Days: &durationDays}, time.Time{}, now)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := state.Encode()
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]string{
		"x-amz-object-lock-mode":              string(objectlock.RetGovernance),
		"x-amz-object-lock-retain-until-date": state.HighWater.Format(iso8601TimeFormat),
		objectlock.EventHoldMetadataKey:       encoded,
		"x-amz-meta-base":                     "base",
	}
	info, err := pools.ServerPools[poolIdx].PutObject(context.Background(), bucket, key,
		mustGetPutObjReader(t, strings.NewReader("multipool payload"), int64(len("multipool payload")), "", ""),
		types.ObjectOptions{UserDefined: metadata})
	if err != nil {
		t.Fatalf("seed pool %d object: %v", poolIdx, err)
	}
	return info
}

func multipoolRetentionRequest(t *testing.T, method, bucket, key, versionID, body string, cred auth.Credentials, headers http.Header) *http.Request {
	t.Helper()
	target := "http://openstor.test/" + bucket + "/" + key + "?retention="
	if versionID != "" {
		target += "&versionId=" + url.QueryEscape(versionID)
	}
	request := objectLockSecurityRequest(t, method, target, body, cred, headers)
	return setURLVarsOnRequest(request, map[string]string{"bucket": bucket, "object": key})
}

func TestEventHoldRetentionLockUsesOwningPoolAndSerializesMetadata(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-pool erasure fixture")
	}
	obj, pools, _, _ := openMultiPoolDeleteFixture(t, nil)
	ctx := context.Background()
	bucket := "event-hold-multipool-lock"
	setupMultiPoolEventHoldBucket(t, obj, bucket)
	key := "pool1-object"
	seedPoolEventHoldObject(t, pools, 1, bucket, key, 3)

	body := `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>5</Days></EventHoldDuration></Retention>`

	t.Run("handler-waits-for-owning-pool-lock", func(t *testing.T) {
		poolLock := pools.ServerPools[1].NewNSLock(bucket, key)
		if _, err := poolLock.GetLock(ctx, globalOperationTimeout); err != nil {
			t.Fatalf("acquire pool1 lock: %v", err)
		}
		locked := true
		defer func() {
			if locked {
				poolLock.Unlock()
			}
		}()

		probe := &retentionProbeLayer{ObjectLayer: obj, reached: make(chan struct{})}
		api := testHandlerWithObjectAPI(func() types.ObjectLayer { return probe })
		response := httptest.NewRecorder()
		request := multipoolRetentionRequest(t, http.MethodPut, bucket, key, "", body, serverState.activeCred, nil)
		done := make(chan struct{})
		go func() {
			defer close(done)
			api.PutObjectRetentionHandler(response, request)
		}()

		select {
		case <-probe.reached:
			t.Fatal("retention handler bypassed pool1 lock and entered storage read")
		case <-done:
			t.Fatalf("retention handler completed while pool1 lock held: %d %s", response.Code, response.Body.String())
		case <-time.After(150 * time.Millisecond):
		}
		locked = false
		poolLock.Unlock()
		<-done
		if response.Code != http.StatusNoContent {
			t.Fatalf("retention update after pool1 unlock = %d: %s", response.Code, response.Body.String())
		}
	})

	t.Run("concurrent-on-high-water-and-metadata-patches-do-not-lose-updates", func(t *testing.T) {
		// Restore initial state for the concurrency run.
		seedPoolEventHoldObject(t, pools, 1, bucket, key, 1)
		api := testHandlerWithObjectAPI(func() types.ObjectLayer { return obj })
		const retentionUpdates = 10
		const metadataUpdates = 10
		type op struct {
			retention bool
			response  *httptest.ResponseRecorder
			request   *http.Request
			metaKey   string
		}
		ops := make([]op, 0, retentionUpdates+metadataUpdates)
		for i := 0; i < retentionUpdates; i++ {
			days := uint64(5 + i*3)
			retentionBody := fmt.Sprintf(`<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>%d</Days></EventHoldDuration></Retention>`, days)
			response := httptest.NewRecorder()
			request := multipoolRetentionRequest(t, http.MethodPut, bucket, key, "", retentionBody, serverState.activeCred, nil)
			ops = append(ops, op{retention: true, response: response, request: request})
		}
		for i := 0; i < metadataUpdates; i++ {
			ops = append(ops, op{metaKey: fmt.Sprintf("x-amz-meta-race-%d", i)})
		}
		start := make(chan struct{})
		errs := make(chan error, len(ops))
		var wg sync.WaitGroup
		var startTime atomic.Value
		for _, operation := range ops {
			operation := operation
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if operation.retention {
					api.PutObjectRetentionHandler(operation.response, operation.request)
					if operation.response.Code != http.StatusNoContent {
						errs <- fmt.Errorf("retention update = %d: %s", operation.response.Code, operation.response.Body.String())
					}
					return
				}
				if _, err := obj.PutObjectMetadata(ctx, bucket, key, types.ObjectOptions{
					UserDefined: map[string]string{operation.metaKey: "present"},
				}); err != nil {
					errs <- fmt.Errorf("metadata patch %s: %w", operation.metaKey, err)
				}
			}()
		}
		before := time.Now().UTC()
		startTime.Store(before)
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}

		info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		state, ok, raw := eventHoldMetadata(info)
		if !ok {
			t.Fatalf("concurrent updates lost event-hold state: %#v", info.UserDefined)
		}
		maxDuration := uint64(5 + (retentionUpdates-1)*3)
		wantHighWater := before.Add(time.Duration(maxDuration) * 24 * time.Hour)
		if state.HighWater.Before(wantHighWater.Add(-time.Minute)) {
			t.Fatalf("concurrent ON->ON lost high-water: got %s want >= %s raw=%s", state.HighWater, wantHighWater, raw)
		}
		for i := 0; i < metadataUpdates; i++ {
			metaKey := fmt.Sprintf("x-amz-meta-race-%d", i)
			found := false
			for key, value := range info.UserDefined {
				if strings.EqualFold(key, metaKey) && value == "present" {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("concurrent metadata patch %s lost: %#v", metaKey, info.UserDefined)
			}
		}
		if v := info.UserDefined["x-amz-meta-base"]; v != "base" {
			t.Fatalf("base metadata lost: %#v", info.UserDefined)
		}
	})

	t.Run("overlapped-retention-and-metadata-patch-both-survive", func(t *testing.T) {
		for round := 0; round < 5; round++ {
			key := fmt.Sprintf("pool1-overlap-%d", round)
			seedPoolEventHoldObject(t, pools, 1, bucket, key, 1)
			layer := &barrierMetadataLayer{ObjectLayer: obj, release: make(chan struct{})}
			api := testHandlerWithObjectAPI(func() types.ObjectLayer { return layer })
			retentionBody := `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>25</Days></EventHoldDuration></Retention>`
			request := multipoolRetentionRequest(t, http.MethodPut, bucket, key, "", retentionBody, serverState.activeCred, nil)
			response := httptest.NewRecorder()
			metaKey := fmt.Sprintf("x-amz-meta-overlap-%d", round)
			var wg sync.WaitGroup
			var retentionDone atomic.Bool
			wg.Add(2)
			go func() {
				defer wg.Done()
				api.PutObjectRetentionHandler(response, request)
				retentionDone.Store(true)
			}()
			go func() {
				defer wg.Done()
				if _, err := layer.PutObjectMetadata(ctx, bucket, key, types.ObjectOptions{
					UserDefined: map[string]string{metaKey: "present"},
				}); err != nil {
					t.Errorf("round %d metadata patch: %v", round, err)
				}
			}()
			wg.Wait()
			if !retentionDone.Load() || response.Code != http.StatusNoContent {
				t.Fatalf("round %d retention update = %d: %s", round, response.Code, response.Body.String())
			}
			info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			state, ok, raw := eventHoldMetadata(info)
			if !ok || state.HighWater.Before(time.Now().UTC().Add(24*time.Hour-time.Minute)) {
				t.Fatalf("round %d lost high-water: %+v raw=%s", round, state, raw)
			}
			found := false
			for name, value := range info.UserDefined {
				if strings.EqualFold(name, metaKey) && value == "present" {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("round %d lost metadata patch %s: %#v", round, metaKey, info.UserDefined)
			}
		}
	})
}

type migratePoolAfterSelectLayer struct {
	types.ObjectLayer
	once       sync.Once
	migrate    func() error
	migrateErr error
}

func (l *migratePoolAfterSelectLayer) NewObjectNSLock(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectNSLock, error) {
	lock, err := l.ObjectLayer.NewObjectNSLock(ctx, bucket, object, opts)
	if err != nil {
		return nil, err
	}
	l.once.Do(func() {
		l.migrateErr = l.migrate()
	})
	if l.migrateErr != nil {
		return nil, l.migrateErr
	}
	return lock, nil
}

func TestEventHoldRetentionRevalidatesPoolAfterMigration(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-pool erasure fixture")
	}
	obj, pools, _, _ := openMultiPoolDeleteFixture(t, nil)
	ctx := context.Background()
	bucket := "event-hold-multipool-migration"
	setupMultiPoolEventHoldBucket(t, obj, bucket)
	key := "migrated-object"
	seedPoolEventHoldObject(t, pools, 1, bucket, key, 3)

	// Hold pool0's lock across the migration retry so the handler must block
	// on the correct owning-pool lock instead of mutating NoLock.
	pool0Lock := pools.ServerPools[0].NewNSLock(bucket, key)
	if _, err := pool0Lock.GetLock(ctx, globalOperationTimeout); err != nil {
		t.Fatalf("acquire pool0 lock: %v", err)
	}
	pool0Locked := true
	defer func() {
		if pool0Locked {
			pool0Lock.Unlock()
		}
	}()

	migratedMetadata := func(days uint64) (map[string]string, error) {
		now := time.Now().UTC()
		state, err := objectlock.NewEventHoldState(objectlock.RetGovernance, objectlock.EventHoldDuration{Days: &days}, time.Time{}, now)
		if err != nil {
			return nil, err
		}
		encoded, err := state.Encode()
		if err != nil {
			return nil, err
		}
		return map[string]string{
			"x-amz-object-lock-mode":              string(objectlock.RetGovernance),
			"x-amz-object-lock-retain-until-date": state.HighWater.Format(iso8601TimeFormat),
			objectlock.EventHoldMetadataKey:       encoded,
			"x-amz-meta-base":                     "migrated",
		}, nil
	}

	layer := &migratePoolAfterSelectLayer{ObjectLayer: obj}
	layer.migrate = func() error {
		if _, err := pools.ServerPools[1].DeleteObject(ctx, bucket, key, types.ObjectOptions{}); err != nil {
			return fmt.Errorf("delete pool1 object: %w", err)
		}
		metadata, err := migratedMetadata(1)
		if err != nil {
			return err
		}
		if _, err := pools.ServerPools[0].PutObject(ctx, bucket, key,
			ifMatchBackendReader(t, "migrated pool payload"), types.ObjectOptions{UserDefined: metadata, NoLock: true}); err != nil {
			return fmt.Errorf("recreate pool0 object: %w", err)
		}
		return nil
	}

	api := testHandlerWithObjectAPI(func() types.ObjectLayer { return layer })
	body := `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>5</Days></EventHoldDuration></Retention>`
	request := multipoolRetentionRequest(t, http.MethodPut, bucket, key, "", body, serverState.activeCred, nil)
	response := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		api.PutObjectRetentionHandler(response, request)
	}()

	select {
	case <-done:
		t.Fatalf("retention handler bypassed migrated pool0 lock: %d %s", response.Code, response.Body.String())
	case <-time.After(150 * time.Millisecond):
	}
	pool0Locked = false
	pool0Lock.Unlock()
	<-done
	if response.Code != http.StatusNoContent {
		t.Fatalf("retention update after retry = %d: %s", response.Code, response.Body.String())
	}

	info, err := pools.ServerPools[0].GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
	if err != nil {
		t.Fatalf("read migrated pool0 object: %v", err)
	}
	state, ok, raw := eventHoldMetadata(info)
	if !ok || state.Duration.Days == nil || *state.Duration.Days != 5 {
		t.Fatalf("pool0 event state after retry = %+v present=%v raw=%s", state, ok, raw)
	}
	if info.UserDefined["x-amz-meta-base"] != "migrated" {
		t.Fatalf("pool0 unrelated metadata lost: %#v", info.UserDefined)
	}
	if _, err := pools.ServerPools[1].GetObjectInfo(ctx, bucket, key, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
		t.Fatalf("pool1 object unexpectedly present after migration: %v", err)
	}
}

type migratePoolFailureLayer struct {
	types.ObjectLayer
	migrate          func() error
	migrateErr       error
	once             sync.Once
	newLockCalls     atomic.Int32
	metadataWrites   atomic.Int32
	revalidateCalls  atomic.Int32
	forcePoolChanged bool
}

func (l *migratePoolFailureLayer) NewObjectNSLock(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectNSLock, error) {
	lock, err := l.ObjectLayer.NewObjectNSLock(ctx, bucket, object, opts)
	if err != nil {
		return nil, err
	}
	l.newLockCalls.Add(1)
	l.once.Do(func() {
		l.migrateErr = l.migrate()
	})
	if l.migrateErr != nil {
		return nil, l.migrateErr
	}
	if l.forcePoolChanged {
		return &alwaysPoolChangedLock{ObjectNSLock: lock, calls: &l.revalidateCalls}, nil
	}
	return lock, nil
}

func (l *migratePoolFailureLayer) PutObjectMetadata(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	l.metadataWrites.Add(1)
	return l.ObjectLayer.PutObjectMetadata(ctx, bucket, object, opts)
}

type alwaysPoolChangedLock struct {
	types.ObjectNSLock
	calls *atomic.Int32
}

func (l *alwaysPoolChangedLock) Revalidate(ctx context.Context) error {
	l.calls.Add(1)
	return types.ErrObjectLockPoolChanged
}

func TestEventHoldRetentionMigrationFailurePaths(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-pool erasure fixture")
	}
	body := `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>5</Days></EventHoldDuration></Retention>`
	run := func(t *testing.T, layer *migratePoolFailureLayer, obj types.ObjectLayer, bucket, key string) *httptest.ResponseRecorder {
		api := testHandlerWithObjectAPI(func() types.ObjectLayer { return layer })
		request := multipoolRetentionRequest(t, http.MethodPut, bucket, key, "", body, serverState.activeCred, nil)
		response := httptest.NewRecorder()
		api.PutObjectRetentionHandler(response, request)
		return response
	}

	t.Run("disappearance-no-recreate", func(t *testing.T) {
		obj, pools, _, _ := openMultiPoolDeleteFixture(t, nil)
		ctx := context.Background()
		bucket := "event-hold-multipool-disappear"
		setupMultiPoolEventHoldBucket(t, obj, bucket)
		key := "disappearing-object"
		seedPoolEventHoldObject(t, pools, 1, bucket, key, 3)
		layer := &migratePoolFailureLayer{ObjectLayer: obj}
		layer.migrate = func() error {
			_, err := pools.ServerPools[1].DeleteObject(ctx, bucket, key, types.ObjectOptions{})
			return err
		}
		response := run(t, layer, obj, bucket, key)
		if response.Code == http.StatusNoContent || response.Code < http.StatusBadRequest {
			t.Fatalf("disappeared object retention update unexpectedly succeeded: %d: %s", response.Code, response.Body.String())
		}
		if got := layer.metadataWrites.Load(); got != 0 {
			t.Fatalf("disappeared object retention attempted %d metadata writes", got)
		}
		for _, idx := range []int{0, 1} {
			if _, err := pools.ServerPools[idx].GetObjectInfo(ctx, bucket, key, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("pool %d object exists after disappearance: %v", idx, err)
			}
		}
	})

	t.Run("retry-exhaustion", func(t *testing.T) {
		obj, pools, _, _ := openMultiPoolDeleteFixture(t, nil)
		ctx := context.Background()
		bucket := "event-hold-multipool-retry-exhaustion"
		setupMultiPoolEventHoldBucket(t, obj, bucket)
		key := "retry-exhausted-object"
		seedPoolEventHoldObject(t, pools, 1, bucket, key, 3)
		layer := &migratePoolFailureLayer{ObjectLayer: obj, forcePoolChanged: true}
		layer.migrate = func() error { return nil }
		response := run(t, layer, obj, bucket, key)
		if response.Code == http.StatusNoContent || response.Code < http.StatusBadRequest {
			t.Fatalf("retry-exhausted retention update unexpectedly succeeded: %d: %s", response.Code, response.Body.String())
		}
		if got := layer.revalidateCalls.Load(); got != 9 {
			t.Fatalf("revalidate attempts = %d, want 9", got)
		}
		if got := layer.newLockCalls.Load(); got != 9 {
			t.Fatalf("lock attempts = %d, want 9", got)
		}
		if got := layer.metadataWrites.Load(); got != 0 {
			t.Fatalf("retry-exhausted retention attempted %d metadata writes", got)
		}
		info, err := pools.ServerPools[1].GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
		if err != nil {
			t.Fatalf("original object missing after retry exhaustion: %v", err)
		}
		state, ok, raw := eventHoldMetadata(info)
		if !ok || state.Duration.Days == nil || *state.Duration.Days != 3 {
			t.Fatalf("retry exhaustion changed original state: %+v present=%v raw=%s", state, ok, raw)
		}
		if info.UserDefined["x-amz-meta-base"] != "base" {
			t.Fatalf("retry exhaustion changed unrelated metadata: %#v", info.UserDefined)
		}
	})
}
