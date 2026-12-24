/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package types

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/openstor/openstor/pkg/hash"
)

// ErrConfigNotFound reports that a configuration object is absent.
var ErrConfigNotFound = errors.New("config file not found")

// ObjectDeleter is the delete capability needed to remove a configuration object.
type ObjectDeleter interface {
	DeleteObject(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error)
}

// ReadConfig reads a configuration object from the metadata bucket.
func ReadConfig(ctx context.Context, objAPI ObjectLayer, configFile string) ([]byte, error) {
	r, err := objAPI.GetObjectNInfo(ctx, OpenStorMetaBucket, configFile, nil, http.Header{}, ReadLock, ObjectOptions{})
	if err != nil {
		if IsErrObjectNotFound(err) {
			return nil, ErrConfigNotFound
		}
		return nil, err
	}
	defer r.Close()

	buf, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if len(buf) == 0 {
		return nil, ErrConfigNotFound
	}
	return buf, nil
}

// DeleteConfig removes a configuration object from the metadata bucket.
func DeleteConfig(ctx context.Context, objAPI ObjectDeleter, configFile string) error {
	_, err := objAPI.DeleteObject(ctx, OpenStorMetaBucket, configFile, ObjectOptions{})
	if err != nil && IsErrObjectNotFound(err) {
		return ErrConfigNotFound
	}
	return err
}

// SaveConfig writes a configuration object to the metadata bucket.
func SaveConfig(ctx context.Context, objAPI ObjectLayer, configFile string, data []byte) error {
	hashReader, err := hash.NewReader(bytes.NewReader(data), int64(len(data)), "", SHA256Hex(data), int64(len(data)))
	if err != nil {
		return err
	}
	_, err = objAPI.PutObject(ctx, OpenStorMetaBucket, configFile, NewPutObjReader(hashReader), ObjectOptions{MaxParity: true})
	return err
}

// CheckConfig verifies that a configuration object exists.
func CheckConfig(ctx context.Context, objAPI ObjectLayer, configFile string) error {
	if _, err := objAPI.GetObjectInfo(ctx, OpenStorMetaBucket, configFile, ObjectOptions{}); err != nil {
		if IsErrObjectNotFound(err) {
			return ErrConfigNotFound
		}
		return err
	}
	return nil
}
