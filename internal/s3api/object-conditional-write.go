// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"

	"github.com/openstor/openstor/internal/storage/types"
)

const conditionalWritesHeader = "X-OpenStor-Conditional-Writes"

// V1 promises only atomic If-None-Match: * for PUT and multipart completion.
// Multi-pool placement needs a separate lock design.
func (s3 *Handler) conditionalWritesSupported() bool {
	return s3.Capabilities.ConditionalWrites()
}

// conditionalWriteOptions parses the original create-only contract. Object
// handlers dispatch the separate If-Match contract through setObjectWriteConditions.
func (s3 *Handler) conditionalWriteOptions(r *http.Request) (bool, APIErrorCode) {
	if len(r.Header.Values("If-Match")) != 0 {
		return false, ErrNotImplemented
	}
	values := r.Header.Values("If-None-Match")
	if len(values) == 0 {
		return false, ErrNone
	}
	if len(values) != 1 || values[0] != "*" || !s3.conditionalWritesSupported() {
		return false, ErrNotImplemented
	}
	return true, ErrNone
}

func (s3 *Handler) requireNewErasureObject(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	return types.RequireNewObject(ctx, bucket, object, func(ctx context.Context, bucket, object string) (types.ObjectInfo, error) {
		return get(ctx, bucket, object, types.ObjectOptions{NoLock: true, Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended})
	})
}
