/*
 * MinIO Cloud Storage, (C) 2018 MinIO, Inc.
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

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/hash"
)

var errConfigNotFound = errors.New("config file not found")

func readConfig(ctx context.Context, objAPI types.ObjectLayer, configFile string) ([]byte, error) {
	// Read entire content by setting size to -1
	r, err := objAPI.GetObjectNInfo(ctx, types.OpenStorMetaBucket, configFile, nil, http.Header{}, types.ReadLock, types.ObjectOptions{})
	if err != nil {
		// Treat object not found as config not found.
		if types.IsErrObjectNotFound(err) {
			return nil, errConfigNotFound
		}

		return nil, err
	}
	defer r.Close()

	buf, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if len(buf) == 0 {
		return nil, errConfigNotFound
	}
	return buf, nil
}

type objectDeleter interface {
	DeleteObject(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error)
}

func deleteConfig(ctx context.Context, objAPI objectDeleter, configFile string) error {
	_, err := objAPI.DeleteObject(ctx, types.OpenStorMetaBucket, configFile, types.ObjectOptions{})
	if err != nil && types.IsErrObjectNotFound(err) {
		return errConfigNotFound
	}
	return err
}

func saveConfig(ctx context.Context, objAPI types.ObjectLayer, configFile string, data []byte) error {
	hashReader, err := hash.NewReader(bytes.NewReader(data), int64(len(data)), "", types.SHA256Hex(data), int64(len(data)))
	if err != nil {
		return err
	}

	_, err = objAPI.PutObject(ctx, types.OpenStorMetaBucket, configFile, types.NewPutObjReader(hashReader), types.ObjectOptions{MaxParity: true})
	return err
}

func checkConfig(ctx context.Context, objAPI types.ObjectLayer, configFile string) error {
	if _, err := objAPI.GetObjectInfo(ctx, types.OpenStorMetaBucket, configFile, types.ObjectOptions{}); err != nil {
		// Treat object not found as config not found.
		if types.IsErrObjectNotFound(err) {
			return errConfigNotFound
		}

		return err
	}
	return nil
}
