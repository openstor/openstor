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

package metacache

import (
	"context"
	"io"
	"time"

	"github.com/openstor/openstor/internal/logger"
)

// Config holds explicit runtime dependencies for the metacache subsystem.
type Config struct {
	Logger                    *logger.Runtime
	DebugEnabled              func() bool
	ExtendListLife            func() time.Duration
	CurrentCycle              func() uint64
	IsReservedOrInvalidBucket func(bucket string, strict bool) bool
	IsErasure                 func() bool
	ContextFunc               func() context.Context
}

func (c Config) debugEnabled() bool {
	return c.DebugEnabled != nil && c.DebugEnabled()
}

func (c Config) extendListLife() time.Duration {
	if c.ExtendListLife != nil {
		return c.ExtendListLife()
	}
	return 0
}

func (c Config) currentCycle() uint64 {
	if c.CurrentCycle != nil {
		return c.CurrentCycle()
	}
	return 0
}

func (c Config) reservedOrInvalid(bucket string, strict bool) bool {
	if c.IsReservedOrInvalidBucket != nil {
		return c.IsReservedOrInvalidBucket(bucket, strict)
	}
	return false
}

func (c Config) erasure() bool {
	if c.IsErasure != nil {
		return c.IsErasure()
	}
	return true
}

func (c Config) background() context.Context {
	if c.ContextFunc != nil {
		if ctx := c.ContextFunc(); ctx != nil {
			return ctx
		}
	}
	return context.Background()
}

func (c Config) logIf(ctx context.Context, err error) {
	if c.Logger != nil && err != nil {
		c.Logger.LogIf(ctx, err)
	}
}

func (c Config) info(format string, data ...interface{}) {
	if c.Logger != nil {
		c.Logger.Info(format, data...)
	}
}

// Store persists bucket cache indexes and cache objects.
type Store interface {
	Ready(ctx context.Context) error
	OpenIndex(ctx context.Context, bucket string) (io.ReadCloser, error)
	SaveIndex(ctx context.Context, bucket string, data []byte) error
	DeleteCache(ctx context.Context, bucket, id string) error
	ResetBucket(ctx context.Context, bucket string) error
}

// ListingRPC is the peer RPC dependency used to coordinate listings.
type ListingRPC interface {
	GetMetacacheListing(ctx context.Context, o ListPathOptions) (*Cache, error)
	UpdateMetacacheListing(ctx context.Context, m Cache) (Cache, error)
}
