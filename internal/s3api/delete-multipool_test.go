// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/event"
)

func openMultiPoolDeleteFixture(t *testing.T, configureDeps func(*xl.Deps)) (types.ObjectLayer, *xl.ErasureServerPools, string, http.Handler) {
	t.Helper()
	skipIfWindowsErasureExec(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	resetTestGlobals()
	globalIsErasure = true
	var pools types.EndpointServerPools
	var roots []string
	for i := 0; i < 2; i++ {
		dirs, err := getRandomDisks(8)
		if err != nil {
			removeRoots(roots)
			t.Fatal(err)
		}
		roots = append(roots, dirs...)
		pools = append(pools, types.PoolEndpoints{
			SetCount:     1,
			DrivesPerSet: 8,
			Endpoints:    mustGetNewEndpoints(dirs...),
		})
	}
	deps := cmdXLDeps()
	if configureDeps != nil {
		configureDeps(&deps)
	}
	obj, err := xl.NewServerPools(ctx, pools, cmdXLConfig(), deps)
	if err != nil {
		removeRoots(roots)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = obj.Shutdown(context.Background())
		removeRoots(roots)
	})
	typed := obj.(*xl.ErasureServerPools)
	if len(typed.ServerPools) != 2 {
		t.Fatalf("fixture pool count = %d, want 2", len(typed.ServerPools))
	}
	setObjectLayer(obj)
	_, router, err := initAPIHandlerTest(obj, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := newTestConfig(globalOpenStorDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}
	return obj, typed, getRandomBucketName(), router
}

func multiPoolDeleteConditionHooks() func(*xl.Deps) {
	return func(deps *xl.Deps) {
		deps.CheckDeletePreconditions = func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			if opts.IfMatch != nil {
				current, err := get(ctx, bucket, object, types.ObjectOptions{
					NoLock: true, Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended,
				})
				missing := types.IsErrObjectNotFound(types.ToObjectErr(err, bucket, object))
				if err != nil && !missing {
					return err
				}
				if opts.IfMatch.Authorize != nil {
					authoritative := current
					if missing {
						authoritative = types.ObjectInfo{}
					}
					if authErr := opts.IfMatch.Authorize(authoritative); authErr != nil {
						return authErr
					}
				}
				if missing {
					return types.ObjectNotFound{Bucket: bucket, Object: object}
				}
				if !opts.IfMatch.Any && current.ETag != opts.IfMatch.ETag {
					return types.PreConditionFailed{}
				}
			}
			if opts.MutationPrecondition != nil {
				return opts.MutationPrecondition(ctx, bucket, object, opts, get)
			}
			return nil
		}
	}
}

func TestDeleteObjectsMultiPoolWholeBatchAbort(t *testing.T) {
	obj, pools, bucket, router := openMultiPoolDeleteFixture(t, multiPoolDeleteConditionHooks())
	ctx := context.Background()
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	putInPool := func(poolIdx int, key, body, tags string) types.ObjectInfo {
		t.Helper()
		info, err := pools.ServerPools[poolIdx].PutObject(ctx, bucket, key, ifMatchBackendReader(t, body), types.ObjectOptions{
			UserDefined: map[string]string{xhttp.AmzObjectTagging: tags},
		})
		if err != nil {
			t.Fatalf("put %s in pool %d: %v", key, poolIdx, err)
		}
		return info
	}
	authorizeTag := func() func(types.ObjectInfo) error {
		return func(current types.ObjectInfo) error {
			if current.UserTags != "environment=prod" {
				return types.ErrAuthentication
			}
			return nil
		}
	}
	deleteItem := func(key string, condition *types.ObjectIfMatchCondition) types.ObjectToDelete {
		return types.ObjectToDelete{ObjectName: key, ObjectIfMatchCondition: condition}
	}

	for _, deniedPool := range []int{0, 1} {
		t.Run(fmt.Sprintf("denial-in-pool-%d-aborts-all-pools", deniedPool), func(t *testing.T) {
			firstKey := fmt.Sprintf("mp-keep-pool0-%d", deniedPool)
			laterKey := fmt.Sprintf("mp-keep-pool1-%d", deniedPool)
			first := putInPool(0, firstKey, "keep first pool", "environment=prod")
			later := putInPool(1, laterKey, "keep later pool", "environment=prod")
			objects := []types.ObjectToDelete{
				deleteItem(laterKey, &types.ObjectIfMatchCondition{ETag: later.ETag, Authorize: authorizeTag()}),
				deleteItem(firstKey, &types.ObjectIfMatchCondition{ETag: first.ETag, Authorize: authorizeTag()}),
			}
			deniedIndex := 0
			targetKey := laterKey
			if deniedPool == 0 {
				deniedIndex = 1
				targetKey = firstKey
			}
			if _, err := obj.PutObjectTags(ctx, bucket, targetKey, "environment=dev", types.ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			deleted, errs := obj.DeleteObjects(ctx, bucket, objects, types.ObjectOptions{})
			if len(errs) != len(objects) || len(deleted) != len(objects) {
				t.Fatalf("multi-pool delete result lengths = %d/%d, want %d", len(deleted), len(errs), len(objects))
			}
			for index := range errs {
				if index == deniedIndex {
					if !errors.Is(errs[index], types.ErrAuthentication) {
						t.Fatalf("denied pool%d entry error = %v, want ErrAuthentication", deniedPool, errs[index])
					}
					continue
				}
				if !errors.Is(errs[index], types.ErrConditionalAuthorizationAborted) {
					t.Fatalf("multi-pool aborted entry %d error = %v, want ErrConditionalAuthorizationAborted", index, errs[index])
				}
				if deleted[index].ObjectName != "" {
					t.Fatalf("aborted entry %d reported deletion: %+v", index, deleted[index])
				}
			}
			ifMatchBackendContents(t, obj, bucket, firstKey, "keep first pool")
			ifMatchBackendContents(t, obj, bucket, laterKey, "keep later pool")
		})
	}

	t.Run("independent-item-conditions-preserve-indices-across-pools", func(t *testing.T) {
		pool0Key := "mp-condition-pool0"
		pool1Key := "mp-condition-pool1"
		putInPool(0, pool0Key, "keep stale pool0", "")
		pool1Info := putInPool(1, pool1Key, "delete matched pool1", "")
		objects := []types.ObjectToDelete{
			deleteItem(pool1Key, &types.ObjectIfMatchCondition{ETag: pool1Info.ETag}),
			deleteItem(pool0Key, &types.ObjectIfMatchCondition{ETag: "stale-pool0"}),
		}
		deleted, errs := obj.DeleteObjects(ctx, bucket, objects, types.ObjectOptions{})
		if len(errs) != 2 || errs[0] != nil || !types.IsErrPreconditionFailed(errs[1]) {
			t.Fatalf("multi-pool independent condition errors = %v, want nil then 412", errs)
		}
		if deleted[0].ObjectName != pool1Key {
			t.Fatalf("multi-pool original-index Deleted = %+v, want %s", deleted[0], pool1Key)
		}
		if deleted[1].ObjectName != "" {
			t.Fatalf("stale multi-pool entry reported deletion: %+v", deleted[1])
		}
		ifMatchBackendContents(t, obj, bucket, pool0Key, "keep stale pool0")
		if _, err := obj.GetObjectInfo(ctx, bucket, pool1Key, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("matched pool1 entry remains: %v", err)
		}
	})

	t.Run("unconditional-http-delete-across-pools-preserves-order-and-events", func(t *testing.T) {
		pool0Key := "mp-http-pool0"
		pool1Key := "mp-http-pool1"
		putInPool(0, pool0Key, "delete http pool0", "")
		putInPool(1, pool1Key, "delete http pool1", "")
		body := "<Delete>" + deleteItemXML(pool1Key, "", "") + deleteItemXML(pool0Key, "", "") + "</Delete>"
		events := subscribeModernDeleteEvents(t, bucket)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, conditionalDeleteBatchRequest(t, serverState.activeCred, bucket, body))
		result := decodeConditionalDeleteBatch(t, response)
		if len(result.Errors) != 0 || len(result.DeletedObjects) != 2 ||
			result.DeletedObjects[0].ObjectName != pool1Key || result.DeletedObjects[1].ObjectName != pool0Key {
			t.Fatalf("multi-pool HTTP DeleteResult = %+v, want request-order Deleted entries", result)
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, pool0Key, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("multi-pool HTTP delete left pool0 key: %v", err)
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, pool1Key, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("multi-pool HTTP delete left pool1 key: %v", err)
		}
		assertModernDeleteEvents(t, events, []string{pool1Key, pool0Key}, []event.Name{event.ObjectRemovedDelete, event.ObjectRemovedDelete})
	})
}
