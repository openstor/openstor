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

package types

import "github.com/openstor/openstor/pkg/disk"

// GetDiskInfo returns filesystem capacity information for diskPath.
func GetDiskInfo(diskPath string) (di disk.Info, err error) {
	if err = CheckPathLength(diskPath); err == nil {
		di, err = disk.GetInfo(diskPath)
	}
	switch {
	case IsNotExist(err):
		err = ErrDiskNotFound
	case IsSysErrTooLong(err):
		err = ErrFileNameTooLong
	case IsSysErrIO(err):
		err = ErrFaultyDisk
	}
	return di, err
}
