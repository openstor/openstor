// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"errors"

	"github.com/openstor/openstor/internal/storage/types"
)

// lockObjectMetadataTransaction acquires the owning-pool object lock for a
// read-modify-write metadata transaction and returns a context that carries
// NoLock semantics into the backend patch write. Revalidation retries if the
// selected version migrated to another pool before lock acquisition.
func (api *Handler) lockObjectMetadataTransaction(ctx context.Context, objectAPI types.ObjectLayer, bucket, object string, opts *types.ObjectOptions) (context.Context, func(), error) {
	const maxObjectLockPoolRetries = 8
	var lock types.ObjectNSLock
	var err error
	for attempt := 0; ; attempt++ {
		lock, err = objectAPI.NewObjectNSLock(ctx, bucket, object, *opts)
		if err != nil {
			return ctx, nil, err
		}
		lockedCtx, lockErr := lock.GetLock(ctx, api.Config.OperationTimeout)
		if lockErr != nil {
			lock.Unlock()
			return ctx, nil, lockErr
		}
		revalidateErr := lock.Revalidate(lockedCtx)
		if revalidateErr == nil {
			opts.NoLock = true
			return lockedCtx, lock.Unlock, nil
		}
		lock.Unlock()
		if errors.Is(revalidateErr, types.ErrObjectLockPoolChanged) && attempt < maxObjectLockPoolRetries {
			continue
		}
		return ctx, nil, revalidateErr
	}
}
