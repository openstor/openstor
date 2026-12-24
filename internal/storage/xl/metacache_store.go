/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/hash"
)

// MetacacheStore persists metacache indexes through the active object layer.
type MetacacheStore struct {
	rt *Runtime
}

// NewMetacacheStore creates a metacache persistence store bound to rt.
func NewMetacacheStore(rt *Runtime) *MetacacheStore {
	return &MetacacheStore{rt: rt}
}

// NewLocalMetacacheManager creates the local metacache manager over an object layer store.
func NewLocalMetacacheManager(cfg metacache.Config, rt *Runtime) *metacache.Manager {
	return metacache.NewManager(cfg, NewMetacacheStore(rt))
}

func (s *MetacacheStore) objectLayer() types.ObjectLayer {
	if s == nil || s.rt == nil {
		return nil
	}
	return s.rt.objectLayer()
}

func (s *MetacacheStore) Ready(ctx context.Context) error {
	objAPI := s.objectLayer()
	for objAPI == nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			time.Sleep(250 * time.Millisecond)
		}
		objAPI = s.objectLayer()
		if objAPI == nil && s.rt != nil {
			s.rt.logIf(ctx, errors.New("metacache store: object layer not ready"))
		}
	}
	return nil
}

func (s *MetacacheStore) OpenIndex(ctx context.Context, bucket string) (io.ReadCloser, error) {
	objAPI := s.objectLayer()
	if objAPI == nil {
		return nil, types.ErrServerNotInitialized
	}
	return objAPI.GetObjectNInfo(s.rt.context(), types.OpenStorMetaBucket, types.PathJoin("buckets", bucket, ".metacache", "index.s2"), nil, http.Header{}, types.ReadLock, types.ObjectOptions{})
}

func (s *MetacacheStore) SaveIndex(ctx context.Context, bucket string, data []byte) error {
	objAPI := s.objectLayer()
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

func (s *MetacacheStore) DeleteCache(ctx context.Context, bucket, id string) error {
	ez, ok := s.objectLayer().(*ErasureServerPools)
	if !ok {
		return errors.New("metacache store: expected object layer to be *ErasureServerPools")
	}
	ez.DeleteAll(ctx, types.OpenStorMetaBucket, metacache.PrefixForID(bucket, id))
	return nil
}

func (s *MetacacheStore) ResetBucket(ctx context.Context, bucket string) error {
	ez, ok := s.objectLayer().(*ErasureServerPools)
	if !ok {
		return errors.New("metacache store: expected object layer to be *ErasureServerPools")
	}
	ez.RenameAll(ctx, types.OpenStorMetaBucket, metacache.PrefixForID(bucket, "/"))
	return nil
}
