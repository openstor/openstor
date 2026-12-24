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
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/hash"
)

var toAPIErrorTests = []struct {
	err     error
	errCode APIErrorCode
}{
	{err: hash.BadDigest{}, errCode: ErrBadDigest},
	{err: hash.SHA256Mismatch{}, errCode: ErrContentSHA256Mismatch},
	{err: types.IncompleteBody{}, errCode: ErrIncompleteBody},
	{err: types.ObjectExistsAsDirectory{}, errCode: ErrObjectExistsAsDirectory},
	{err: types.BucketNameInvalid{}, errCode: ErrInvalidBucketName},
	{err: types.BucketExists{}, errCode: ErrBucketAlreadyOwnedByYou},
	{err: types.ObjectNotFound{}, errCode: ErrNoSuchKey},
	{err: types.ObjectNameInvalid{}, errCode: ErrInvalidObjectName},
	{err: types.InvalidUploadID{}, errCode: ErrNoSuchUpload},
	{err: types.InvalidPart{}, errCode: ErrInvalidPart},
	{err: types.InsufficientReadQuorum{}, errCode: ErrSlowDown},
	{err: types.InsufficientWriteQuorum{}, errCode: ErrSlowDown},
	{err: types.InvalidMarkerPrefixCombination{}, errCode: ErrNotImplemented},
	{err: types.InvalidUploadIDKeyCombination{}, errCode: ErrNotImplemented},
	{err: types.MalformedUploadID{}, errCode: ErrNoSuchUpload},
	{err: types.PartTooSmall{}, errCode: ErrEntityTooSmall},
	{err: types.BucketNotEmpty{}, errCode: ErrBucketNotEmpty},
	{err: types.BucketNotFound{}, errCode: ErrNoSuchBucket},
	{err: types.StorageFull{}, errCode: ErrStorageFull},
	{err: types.NotImplemented{}, errCode: ErrNotImplemented},
	{err: types.ErrSignatureMismatch, errCode: ErrSignatureDoesNotMatch},

	// SSE-C errors
	{err: crypto.ErrInvalidCustomerAlgorithm, errCode: ErrInvalidSSECustomerAlgorithm},
	{err: crypto.ErrMissingCustomerKey, errCode: ErrMissingSSECustomerKey},
	{err: crypto.ErrInvalidCustomerKey, errCode: ErrAccessDenied},
	{err: crypto.ErrMissingCustomerKeyMD5, errCode: ErrMissingSSECustomerKeyMD5},
	{err: crypto.ErrCustomerKeyMD5Mismatch, errCode: ErrSSECustomerKeyMD5Mismatch},
	{err: crypto.ErrObjectTampered, errCode: ErrObjectTampered},

	{err: nil, errCode: ErrNone},
	{err: errors.New("Custom error"), errCode: ErrInternalError}, // Case where err type is unknown.
}

func TestAPIErrCode(t *testing.T) {
	disk := filepath.Join(globalTestTmpDir, "openstor-"+nextSuffix())
	defer os.RemoveAll(disk)

	initFSObjects(disk, t)

	ctx := context.Background()
	for i, testCase := range toAPIErrorTests {
		errCode := toAPIErrorCode(ctx, testCase.err)
		if errCode != testCase.errCode {
			t.Errorf("Test %d: Expected error code %d, got %d", i+1, testCase.errCode, errCode)
		}
	}
}
