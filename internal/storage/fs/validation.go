/*
 * MinIO Cloud Storage, (C) 2016-2020 MinIO, Inc.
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

package fs

import (
	"context"

	"github.com/google/uuid"
	"github.com/openstor/openstor/internal/storage/types"
)

func checkBucketExist(ctx context.Context, bucket string, obj interface {
	GetBucketInfo(ctx context.Context, bucket string) (types.BucketInfo, error)
}) error {
	_, err := obj.GetBucketInfo(ctx, bucket)
	return err
}

func checkGetObjArgs(ctx context.Context, bucket, object string) error {
	return checkBucketAndObjectNames(ctx, bucket, object)
}

func checkDelObjArgs(ctx context.Context, bucket, object string) error {
	return checkBucketAndObjectNames(ctx, bucket, object)
}

func checkBucketAndObjectNames(ctx context.Context, bucket, object string) error {
	if !types.ValidBucketName(bucket) {
		return types.BucketNameInvalid{Bucket: bucket}
	}
	if len(object) == 0 || !types.IsValidObjectPrefix(object) {
		return types.ObjectNameInvalid{Bucket: bucket, Object: object}
	}
	return nil
}

func checkObjectArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	if err := checkBucketExist(ctx, bucket, obj); err != nil {
		return err
	}
	if err := types.CheckObjectNameForLengthAndSlash(bucket, object); err != nil {
		return err
	}
	if !types.IsValidObjectName(object) {
		return types.ObjectNameInvalid{Bucket: bucket, Object: object}
	}
	return nil
}

func checkPutObjectArgs(ctx context.Context, bucket, object string, obj interface {
	GetBucketInfo(ctx context.Context, bucket string) (types.BucketInfo, error)
}) error {
	if err := checkBucketExist(ctx, bucket, obj); err != nil {
		return err
	}
	if err := types.CheckObjectNameForLengthAndSlash(bucket, object); err != nil {
		return err
	}
	if len(object) == 0 || !types.IsValidObjectPrefix(object) {
		return types.ObjectNameInvalid{Bucket: bucket, Object: object}
	}
	return nil
}

func checkNewMultipartArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	return checkObjectArgs(ctx, bucket, object, obj)
}

func checkPutObjectPartArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	return checkObjectArgs(ctx, bucket, object, obj)
}

func checkListMultipartArgs(ctx context.Context, bucket, prefix, keyMarker, uploadIDMarker, _ string, obj types.ObjectLayer) error {
	if err := checkListObjsArgs(ctx, bucket, prefix, keyMarker, obj); err != nil {
		return err
	}
	if uploadIDMarker != "" {
		if types.HasSuffix(keyMarker, types.SlashSeparator) {
			return types.InvalidUploadIDKeyCombination{UploadIDMarker: uploadIDMarker, KeyMarker: keyMarker}
		}
		if _, err := uuid.Parse(uploadIDMarker); err != nil {
			return types.MalformedUploadID{UploadID: uploadIDMarker}
		}
	}
	return nil
}

func genETag() string {
	return types.ToS3ETag(types.MD5Hash([]byte(newUUID())))
}

func checkListPartsArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	return checkObjectArgs(ctx, bucket, object, obj)
}

func checkCompleteMultipartArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	return checkObjectArgs(ctx, bucket, object, obj)
}

func checkAbortMultipartArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	return checkObjectArgs(ctx, bucket, object, obj)
}
