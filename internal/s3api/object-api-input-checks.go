/*
 * MinIO Cloud Storage, (C) 2016 MinIO, Inc.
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

package s3api

import (
	"context"
	"runtime"
	"strings"

	"github.com/google/uuid"
	"github.com/openstor/openstor-sdk/v8/pkg/s3utils"
	"github.com/openstor/openstor/internal/storage/types"
)

// Checks on GetObject arguments, bucket and object.
func (s3 *Handler) checkGetObjArgs(ctx context.Context, bucket, object string) error {
	return s3.checkBucketAndObjectNames(ctx, bucket, object)
}

// Checks on DeleteObject arguments, bucket and object.
func (s3 *Handler) checkDelObjArgs(ctx context.Context, bucket, object string) error {
	return s3.checkBucketAndObjectNames(ctx, bucket, object)
}

// Checks bucket and object name validity, returns nil if both are valid.
func (s3 *Handler) checkBucketAndObjectNames(ctx context.Context, bucket, object string) error {
	// Verify if bucket is valid.
	if !s3.isOpenStorMetaBucketName(bucket) && s3utils.CheckValidBucketName(bucket) != nil {
		s3.Logger.LogIf(ctx, types.BucketNameInvalid{Bucket: bucket})
		return types.BucketNameInvalid{Bucket: bucket}
	}
	// Verify if object is valid.
	if len(object) == 0 {
		s3.Logger.LogIf(ctx, types.ObjectNameInvalid{Bucket: bucket, Object: object})
		return types.ObjectNameInvalid{Bucket: bucket, Object: object}
	}
	if !types.IsValidObjectPrefix(object) {
		s3.Logger.LogIf(ctx, types.ObjectNameInvalid{Bucket: bucket, Object: object})
		return types.ObjectNameInvalid{Bucket: bucket, Object: object}
	}
	if runtime.GOOS == globalWindowsOSName && strings.Contains(object, "\\") {
		// Objects cannot be contain \ in Windows and is listed as `Characters to Avoid`.
		return types.ObjectNameInvalid{Bucket: bucket, Object: object}
	}
	return nil
}

// Checks for all ListObjects arguments validity.
func (s3 *Handler) checkListObjsArgs(ctx context.Context, bucket, prefix, marker string, obj getBucketInfoI) error {
	// Verify if bucket exists before validating object name.
	// This is done on purpose since the order of errors is
	// important here bucket does not exist error should
	// happen before we return an error for invalid object name.
	// FIXME: should be moved to handler layer.
	if err := s3.checkBucketExist(ctx, bucket, obj); err != nil {
		return err
	}
	// Validates object prefix validity after bucket exists.
	if !types.IsValidObjectPrefix(prefix) {
		s3.Logger.LogIf(ctx, types.ObjectNameInvalid{
			Bucket: bucket,
			Object: prefix,
		})
		return types.ObjectNameInvalid{
			Bucket: bucket,
			Object: prefix,
		}
	}
	// Verify if marker has prefix.
	if marker != "" && !types.HasPrefix(marker, prefix) {
		s3.Logger.LogIf(ctx, types.InvalidMarkerPrefixCombination{
			Marker: marker,
			Prefix: prefix,
		})
		return types.InvalidMarkerPrefixCombination{
			Marker: marker,
			Prefix: prefix,
		}
	}
	return nil
}

// Checks for all ListMultipartUploads arguments validity.
func (s3 *Handler) checkListMultipartArgs(ctx context.Context, bucket, prefix, keyMarker, uploadIDMarker, _ string, obj types.ObjectLayer) error {
	if err := s3.checkListObjsArgs(ctx, bucket, prefix, keyMarker, obj); err != nil {
		return err
	}
	if uploadIDMarker != "" {
		if types.HasSuffix(keyMarker, types.SlashSeparator) {

			s3.Logger.LogIf(ctx, types.InvalidUploadIDKeyCombination{
				UploadIDMarker: uploadIDMarker,
				KeyMarker:      keyMarker,
			})
			return types.InvalidUploadIDKeyCombination{
				UploadIDMarker: uploadIDMarker,
				KeyMarker:      keyMarker,
			}
		}
		if _, err := uuid.Parse(uploadIDMarker); err != nil {
			s3.Logger.LogIf(ctx, err)
			return types.MalformedUploadID{
				UploadID: uploadIDMarker,
			}
		}
	}
	return nil
}

// Checks for NewMultipartUpload arguments validity, also validates if bucket exists.
func (s3 *Handler) checkNewMultipartArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	return s3.checkObjectArgs(ctx, bucket, object, obj)
}

// Checks for PutObjectPart arguments validity, also validates if bucket exists.
func (s3 *Handler) checkPutObjectPartArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	return s3.checkObjectArgs(ctx, bucket, object, obj)
}

// Checks for ListParts arguments validity, also validates if bucket exists.
func (s3 *Handler) checkListPartsArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	return s3.checkObjectArgs(ctx, bucket, object, obj)
}

// Checks for CompleteMultipartUpload arguments validity, also validates if bucket exists.
func (s3 *Handler) checkCompleteMultipartArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	return s3.checkObjectArgs(ctx, bucket, object, obj)
}

// Checks for AbortMultipartUpload arguments validity, also validates if bucket exists.
func (s3 *Handler) checkAbortMultipartArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	return s3.checkObjectArgs(ctx, bucket, object, obj)
}

// Checks Object arguments validity, also validates if bucket exists.
func (s3 *Handler) checkObjectArgs(ctx context.Context, bucket, object string, obj types.ObjectLayer) error {
	// Verify if bucket exists before validating object name.
	// This is done on purpose since the order of errors is
	// important here bucket does not exist error should
	// happen before we return an error for invalid object name.
	// FIXME: should be moved to handler layer.
	if err := s3.checkBucketExist(ctx, bucket, obj); err != nil {
		return err
	}

	if err := types.CheckObjectNameForLengthAndSlash(bucket, object); err != nil {
		return err
	}

	// Validates object name validity after bucket exists.
	if !types.IsValidObjectName(object) {
		return types.ObjectNameInvalid{
			Bucket: bucket,
			Object: object,
		}
	}

	return nil
}

// Checks for PutObject arguments validity, also validates if bucket exists.
func (s3 *Handler) checkPutObjectArgs(ctx context.Context, bucket, object string, obj getBucketInfoI) error {
	// Verify if bucket exists before validating object name.
	// This is done on purpose since the order of errors is
	// important here bucket does not exist error should
	// happen before we return an error for invalid object name.
	// FIXME: should be moved to handler layer.
	if err := s3.checkBucketExist(ctx, bucket, obj); err != nil {
		return err
	}

	if err := types.CheckObjectNameForLengthAndSlash(bucket, object); err != nil {
		return err
	}
	if len(object) == 0 ||
		!types.IsValidObjectPrefix(object) {
		return types.ObjectNameInvalid{
			Bucket: bucket,
			Object: object,
		}
	}
	return nil
}

type getBucketInfoI interface {
	GetBucketInfo(ctx context.Context, bucket string) (bucketInfo types.BucketInfo, err error)
}

// Checks whether bucket exists and returns appropriate error if not.
func (s3 *Handler) checkBucketExist(ctx context.Context, bucket string, obj getBucketInfoI) error {
	_, err := obj.GetBucketInfo(ctx, bucket)
	if err != nil {
		return err
	}
	return nil
}
