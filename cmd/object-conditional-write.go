// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package cmd

import (
	"context"
	"net/http"

	"github.com/openstor/openstor/internal/storage/types"
)

const conditionalWritesHeader = "X-OpenStor-Conditional-Writes"

// V1 promises only atomic If-None-Match: * for PUT and multipart completion.
// Multi-pool placement needs a separate lock design.
func conditionalWritesSupported() bool {
	switch obj := newObjectLayerFn().(type) {
	case *FSObjects:
		return true
	case *erasureServerPools:
		return obj.SinglePool()
	default:
		return false
	}
}

// conditionalWriteOptions parses the original create-only contract. Object
// handlers dispatch the separate If-Match contract through setObjectWriteConditions.
func conditionalWriteOptions(r *http.Request) (bool, APIErrorCode) {
	if len(r.Header.Values("If-Match")) != 0 {
		return false, ErrNotImplemented
	}
	values := r.Header.Values("If-None-Match")
	if len(values) == 0 {
		return false, ErrNone
	}
	if len(values) != 1 || values[0] != "*" || !conditionalWritesSupported() {
		return false, ErrNotImplemented
	}
	return true, ErrNone
}

// Called only with the destination namespace write lock already held.
func requireNewObject(ctx context.Context, bucket, object string, get func(context.Context, string, string) (types.ObjectInfo, error)) error {
	_, err := get(ctx, bucket, object)
	if err == nil {
		return types.PreConditionFailed{}
	}
	if types.IsErrObjectNotFound(types.ToObjectErr(err, bucket, object)) {
		return nil
	}
	return err
}

func requireNewErasureObject(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	return requireNewObject(ctx, bucket, object, func(ctx context.Context, bucket, object string) (types.ObjectInfo, error) {
		return get(ctx, bucket, object, types.ObjectOptions{NoLock: true, Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended})
	})
}
