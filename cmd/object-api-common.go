/*
 * MinIO Cloud Storage, (C) 2016-2019 MinIO, Inc.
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
	"sync"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
)

const (
	// Block size used for all internal operations version 1.

	// TLDR..
	// Not used anymore xl.meta captures the right blockSize
	// so blockSizeV2 should be used for all future purposes.
	// this value is kept here to calculate the max API
	// requests based on RAM size for existing content.

	// Block size used in erasure coding version 2.

	// Buckets meta prefix.

	// ETag (hex encoded md5sum) of empty string.
	emptyETag = "d41d8cd98f00b204e9800998ecf8427e"
)

// Global object layer mutex, used for safely updating object layer.
var globalObjLayerMutex sync.RWMutex

// Global object layer, only accessed by globalObjectAPI.
var globalObjectAPI types.ObjectLayer

func newStorageAPIWithoutHealthCheck(endpoint types.Endpoint) (storage types.StorageAPI, err error) {
	if endpoint.IsLocal {
		storage, err := xl.NewXLStorage(endpoint, cmdXLRuntime())
		if err != nil {
			return nil, err
		}
		return xl.NewXLStorageDiskIDCheck(storage, cmdXLRuntime()), nil
	}

	return xl.NewStorageRESTClient(cmdXLRuntime(), endpoint, false), nil
}

// Depending on the disk type network or local, initialize storage API.
func newStorageAPI(endpoint types.Endpoint) (storage types.StorageAPI, err error) {
	if endpoint.IsLocal {
		storage, err := xl.NewXLStorage(endpoint, cmdXLRuntime())
		if err != nil {
			return nil, err
		}
		return xl.NewXLStorageDiskIDCheck(storage, cmdXLRuntime()), nil
	}

	return xl.NewStorageRESTClient(cmdXLRuntime(), endpoint, true), nil
}
