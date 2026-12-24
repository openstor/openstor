/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/hash"
)

// localMetacacheMgr is the local manager for this peer. Buckets are
// distributed deterministically, so no cluster locks are required.
var localMetacacheMgr = metacache.NewManager(metacache.Config{
	Logger:                    globalLogger,
	DebugEnabled:              func() bool { return serverDebugLog },
	ExtendListLife:            func() time.Duration { return globalAPIConfig.getExtendListLife() },
	CurrentCycle:              func() uint64 { return intDataUpdateTracker.CurrentIndex() },
	IsReservedOrInvalidBucket: types.IsReservedOrInvalidBucket,
	IsErasure:                 func() bool { return globalIsErasure },
	ContextFunc:               func() context.Context { return GlobalContext },
}, metacacheStore{})

// metacacheStore persists metacache indexes through the active object layer.
type metacacheStore struct{}

func (metacacheStore) Ready(ctx context.Context) error {
	objAPI := newObjectLayerFn()
	for objAPI == nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			time.Sleep(250 * time.Millisecond)
		}
		objAPI = newObjectLayerFn()
		if objAPI == nil {
			globalLogger.LogIf(ctx, errors.New("metacache store: object layer not ready"))
		}
	}
	return nil
}

func (metacacheStore) OpenIndex(ctx context.Context, bucket string) (io.ReadCloser, error) {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return nil, types.ErrServerNotInitialized
	}
	return objAPI.GetObjectNInfo(GlobalContext, types.OpenStorMetaBucket, types.PathJoin("buckets", bucket, ".metacache", "index.s2"), nil, http.Header{}, types.ReadLock, types.ObjectOptions{})
}

func (metacacheStore) SaveIndex(ctx context.Context, bucket string, data []byte) error {
	objAPI := newObjectLayerFn()
	if objAPI == nil {
		return types.ErrServerNotInitialized
	}
	hr, err := hash.NewReader(bytes.NewReader(data), int64(len(data)), "", "", int64(len(data)))
	if err != nil {
		return err
	}
	_, err = objAPI.PutObject(ctx, types.OpenStorMetaBucket, types.PathJoin("buckets", bucket, ".metacache", "index.s2"), types.NewPutObjReader(hr), types.ObjectOptions{})
	return err
}

func (metacacheStore) DeleteCache(ctx context.Context, bucket, id string) error {
	ez, ok := newObjectLayerFn().(*xl.ErasureServerPools)
	if !ok {
		return errors.New("metacache store: expected object layer to be *xl.ErasureServerPools")
	}
	ez.DeleteAll(ctx, types.OpenStorMetaBucket, metacache.PrefixForID(bucket, id))
	return nil
}

func (metacacheStore) ResetBucket(ctx context.Context, bucket string) error {
	ez, ok := newObjectLayerFn().(*xl.ErasureServerPools)
	if !ok {
		return errors.New("metacache store: expected object layer to be *xl.ErasureServerPools")
	}
	ez.RenameAll(ctx, types.OpenStorMetaBucket, metacache.PrefixForID(bucket, slashSeparator))
	return nil
}

func metacacheRPC(client *peerRESTClient) metacache.ListingRPC {
	if client == nil {
		return nil
	}
	return client
}
