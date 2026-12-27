/*
 * MinIO Cloud Storage, (C) 2015, 2016 MinIO, Inc.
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

package types

import (
	"errors"
)

// ErrInvalidArgument means that input argument is invalid.
var ErrInvalidArgument = errors.New("Invalid arguments specified")

// ErrMethodNotAllowed means that method is not allowed.
var ErrMethodNotAllowed = errors.New("Method not allowed")

// ErrSignatureMismatch means signature did not match.
var ErrSignatureMismatch = errors.New("Signature does not match")

// used when we deal with data larger than expected
var ErrSizeUnexpected = errors.New("Data size larger than expected")

// When upload object size is greater than 5G in a single PUT/POST operation.
var ErrDataTooLarge = errors.New("Object size larger than allowed limit")

// When upload object size is less than what was expected.
var ErrDataTooSmall = errors.New("Object size smaller than expected")

// ErrServerNotInitialized - server not initialized.
var ErrServerNotInitialized = errors.New("Server not initialized, please try again")

// ErrRPCAPIVersionUnsupported - unsupported rpc API version.
var ErrRPCAPIVersionUnsupported = errors.New("Unsupported rpc API version")

// ErrServerTimeMismatch - server times are too far apart.
var ErrServerTimeMismatch = errors.New("Server times are too far apart")

// ErrInvalidRange - returned when given range value is not valid.
var ErrInvalidRange = errors.New("Invalid range")

// ErrInvalidRangeSource - returned when given range value exceeds
// the source object size.
var ErrInvalidRangeSource = errors.New("Range specified exceeds source object size")

// error returned by disks which are to be initialized are waiting for the
// first server to initialize them in distributed set to initialize them.
var ErrNotFirstDisk = errors.New("Not first disk")

// error returned by first disk waiting to initialize other servers.
var ErrFirstDiskWait = errors.New("Waiting on other disks")

// error returned for a negative actual size.
var ErrInvalidDecompressedSize = errors.New("Invalid Decompressed Size")

// error returned in IAM subsystem when user doesn't exist.
var ErrNoSuchUser = errors.New("Specified user does not exist")

// error returned when service account is not found
var ErrNoSuchServiceAccount = errors.New("Specified service account does not exist")

// error returned in IAM subsystem when groups doesn't exist.
var ErrNoSuchGroup = errors.New("Specified group does not exist")

// error returned in IAM subsystem when a non-empty group needs to be
// deleted.
var ErrGroupNotEmpty = errors.New("Specified group is not empty - cannot remove it")

// error returned in IAM subsystem when policy doesn't exist.
var ErrNoSuchPolicy = errors.New("Specified canned policy does not exist")

// error returned in IAM subsystem when an external users systems is configured.
var ErrIAMActionNotAllowed = errors.New("Specified IAM action is not allowed")

// error returned in IAM subsystem when IAM sub-system is still being initialized.
var ErrIAMNotInitialized = errors.New("IAM sub-system is being initialized, please try again")

// error returned when upload id not found
var ErrUploadIDNotFound = errors.New("Specified Upload ID is not found")

// ConditionalRequestConflictError identifies a stale suspended-null multipart completion.
type ConditionalRequestConflictError string

// Error returns the storage conflict description.
func (e ConditionalRequestConflictError) Error() string { return string(e) }

// ErrConditionalRequestConflict rejects a stale suspended-null multipart completion.
const ErrConditionalRequestConflict ConditionalRequestConflictError = "conditional request conflict"

// ObjectLockPoolChangedError identifies an owning-pool lock revalidation failure.
type ObjectLockPoolChangedError string

// Error returns the pool changed description.
func (e ObjectLockPoolChangedError) Error() string { return string(e) }

// ErrObjectLockPoolChanged indicates an object version moved to another server pool
// before its metadata transaction lock could be revalidated.
const ErrObjectLockPoolChanged ObjectLockPoolChangedError = "object lock owning pool changed"
