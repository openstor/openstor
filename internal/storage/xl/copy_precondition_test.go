// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xl

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	hashpkg "github.com/openstor/openstor/pkg/hash"
)

func directCopyPutReader(t *testing.T, payload []byte) *types.PutObjReader {
	t.Helper()
	raw, err := hashpkg.NewReader(bytes.NewReader(payload), int64(len(payload)), types.MD5Hash(payload), "", int64(len(payload)))
	if err != nil {
		t.Fatal(err)
	}
	return types.NewPutObjReader(raw)
}

func TestErasureSetsCopyObjectMutationPreconditionUnderDestinationLock(t *testing.T) {
	ctx := context.Background()
	obj := openMultipartIdentityXL(t, newMultipartIdentityXLRoots(t))
	defer func() { _ = obj.Shutdown(ctx) }()
	pools, ok := obj.(*ErasureServerPools)
	if !ok || len(pools.ServerPools) != 1 {
		t.Fatalf("unexpected test topology %T", obj)
	}
	sets := pools.ServerPools[0]
	const bucket = "copy-precondition-set"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	original := []byte("original-protected-body")
	if _, err := obj.PutObject(ctx, bucket, "dest", directCopyPutReader(t, original), types.ObjectOptions{
		UserDefined: map[string]string{"x-amz-meta-origin": "dest"},
	}); err != nil {
		t.Fatal(err)
	}
	future := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)
	if _, err := obj.PutObjectMetadata(ctx, bucket, "dest", types.ObjectOptions{
		UserDefined: map[string]string{
			strings.ToLower(xhttp.AmzObjectLockMode):            string(objectlock.RetCompliance),
			strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): future.Format(time.RFC3339),
		},
	}); err != nil {
		t.Fatal(err)
	}
	sourcePayload := []byte("source-copy-body")
	sourceInfo, err := obj.PutObject(ctx, bucket, "source", directCopyPutReader(t, sourcePayload), types.ObjectOptions{
		UserDefined: map[string]string{"content-type": "text/plain", "x-amz-meta-origin": "source"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srcInfo := sourceInfo.Clone()
	srcInfo.PutObjReader = directCopyPutReader(t, sourcePayload)
	srcInfo.MetadataOnly = false

	var calls atomic.Int32
	preconditionErr := objectlock.ErrObjectLocked
	precondition := types.MutationPreconditionFn(func(ctx context.Context, callBucket, callObject string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
		calls.Add(1)
		if callBucket != bucket || callObject != "dest" {
			return errors.New("precondition evaluated for wrong destination")
		}
		// The destination write lock is held by putObject: a second write lock
		// acquisition must time out while the precondition executes.
		destLock := sets.NewNSLock(bucket, "dest")
		lockCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		if _, err := destLock.GetLock(lockCtx, storagelock.NewDynamicTimeout(120*time.Millisecond, 60*time.Millisecond)); err == nil {
			destLock.Unlock()
			return errors.New("copy precondition ran without destination object lock")
		}
		current, err := get(ctx, bucket, callObject, types.ObjectOptions{NoLock: true})
		if err != nil {
			return err
		}
		if objectlock.GetObjectRetentionMeta(current.UserDefined).Mode != objectlock.RetCompliance {
			return errors.New("copy precondition did not observe authoritative destination metadata")
		}
		return preconditionErr
	})
	_, err = sets.CopyObject(ctx, bucket, "source", bucket, "dest", srcInfo, types.ObjectOptions{}, types.ObjectOptions{
		MutationPrecondition: precondition,
	})
	if !errors.Is(err, preconditionErr) {
		t.Fatalf("direct-set CopyObject error = %v, want %v", err, preconditionErr)
	}
	if calls.Load() != 1 {
		t.Fatalf("copy mutation precondition calls = %d, want exactly 1", calls.Load())
	}

	gr, err := obj.GetObjectNInfo(ctx, bucket, "dest", nil, nil, types.NoLock, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(gr)
	_ = gr.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(body, original) {
		t.Fatalf("denied copy mutated destination body = %q, want %q", body, original)
	}
	current, err := obj.GetObjectInfo(ctx, bucket, "dest", types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if current.UserDefined["x-amz-meta-origin"] != "dest" {
		t.Fatalf("denied copy replaced destination metadata: %#v", current.UserDefined)
	}
	if retention := objectlock.GetObjectRetentionMeta(current.UserDefined); retention.Mode != objectlock.RetCompliance || retention.RetainUntilDate.IsZero() {
		t.Fatalf("denied copy lost destination retention: %#v", current.UserDefined)
	}
}
