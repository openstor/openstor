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
	"errors"

	"github.com/openstor/openstor/internal/storage/types"
)

const (
	LockRESTVersion       = "v6" // Add Refresh API
	LockRESTVersionPrefix = types.SlashSeparator + LockRESTVersion
	LockRESTPrefix        = types.SlashSeparator + types.OpenStorReservedBucket + "/lock"
)

const (
	LockRESTMethodHealth      = "/health"
	LockRESTMethodRefresh     = "/refresh"
	LockRESTMethodLock        = "/lock"
	LockRESTMethodRLock       = "/rlock"
	LockRESTMethodUnlock      = "/unlock"
	LockRESTMethodRUnlock     = "/runlock"
	LockRESTMethodForceUnlock = "/force-unlock"

	// LockRESTOwner represents owner UUID
	LockRESTOwner = "owner"

	// Unique ID of lock/unlock request.
	LockRESTUID = "uid"

	// Source contains the line number, function and file name of the code
	// on the client node that requested the lock.
	LockRESTSource = "source"

	// Quorum value to be saved along lock requester info, useful
	// in verifying stale locks
	LockRESTQuorum = "quorum"
)

var (
	errLockConflict       = errors.New("lock conflict")
	errLockNotInitialized = errors.New("lock not initialized")
	errLockNotFound       = errors.New("lock not found")
)
