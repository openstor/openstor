/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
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

package xl

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"

	jsoniter "github.com/json-iterator/go"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/hash"
)

const (
	dataUsageObjName   = ".usage.json"
	dataUsageBloomName = ".bloomcycle.bin"
)

// storeDataUsageInBackend will store all objects sent on the gui channel until closed.
func (rt *Runtime) StoreDataUsageInBackend(ctx context.Context, objAPI types.ObjectLayer, dui <-chan admin.DataUsageInfo) {
	for dataUsageInfo := range dui {
		dataUsageJSON, err := json.Marshal(dataUsageInfo)
		if err != nil {
			rt.logIf(ctx, err)
			continue
		}
		size := int64(len(dataUsageJSON))
		r, err := hash.NewReader(bytes.NewReader(dataUsageJSON), size, "", "", size)
		if err != nil {
			rt.logIf(ctx, err)
			continue
		}
		_, err = objAPI.PutObject(ctx, types.DataUsageBucket, dataUsageObjName, types.NewPutObjReader(r), types.ObjectOptions{})
		if !types.IsErrBucketNotFound(err) {
			rt.logIf(ctx, err)
		}
	}
}

// LoadDataUsageFromBackend implements the exported API.
func (rt *Runtime) LoadDataUsageFromBackend(ctx context.Context, objAPI types.ObjectLayer) (admin.DataUsageInfo, error) {
	r, err := objAPI.GetObjectNInfo(ctx, types.DataUsageBucket, dataUsageObjName, nil, http.Header{}, types.ReadLock, types.ObjectOptions{})
	if err != nil {
		if types.IsErrObjectNotFound(err) || types.IsErrBucketNotFound(err) {
			return admin.DataUsageInfo{}, nil
		}
		return admin.DataUsageInfo{}, types.ToObjectErr(err, types.DataUsageBucket, dataUsageObjName)
	}
	defer r.Close()

	var dataUsageInfo admin.DataUsageInfo
	var json = jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.NewDecoder(r).Decode(&dataUsageInfo); err != nil {
		return admin.DataUsageInfo{}, err
	}

	// For forward compatibility reasons, we need to add this code.
	if len(dataUsageInfo.BucketsUsage) == 0 {
		dataUsageInfo.BucketsUsage = make(map[string]admin.BucketUsageInfo, len(dataUsageInfo.BucketSizes))
		for bucket, size := range dataUsageInfo.BucketSizes {
			dataUsageInfo.BucketsUsage[bucket] = admin.BucketUsageInfo{Size: size}
		}
	}

	// For backward compatibility reasons, we need to add this code.
	if len(dataUsageInfo.BucketSizes) == 0 {
		dataUsageInfo.BucketSizes = make(map[string]uint64, len(dataUsageInfo.BucketsUsage))
		for bucket, bui := range dataUsageInfo.BucketsUsage {
			dataUsageInfo.BucketSizes[bucket] = bui.Size
		}
	}

	return dataUsageInfo, nil
}
