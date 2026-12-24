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

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"syscall"
)

// IsSysErrNoSys reports whether err is ENOSYS.
func IsSysErrNoSys(err error) bool { return errors.Is(err, syscall.ENOSYS) }

// IsSysErrOpNotSupported reports whether err is EOPNOTSUPP.
func IsSysErrOpNotSupported(err error) bool { return errors.Is(err, syscall.EOPNOTSUPP) }

// IsSysErrNoSpace reports whether err is ENOSPC.
func IsSysErrNoSpace(err error) bool { return errors.Is(err, syscall.ENOSPC) }

// IsSysErrInvalidArg reports whether err is EINVAL.
func IsSysErrInvalidArg(err error) bool { return errors.Is(err, syscall.EINVAL) }

// IsSysErrIO reports whether err is EIO.
func IsSysErrIO(err error) bool { return errors.Is(err, syscall.EIO) }

// IsSysErrIsDir reports whether err is EISDIR.
func IsSysErrIsDir(err error) bool { return errors.Is(err, syscall.EISDIR) }

// IsSysErrNotDir reports whether err is ENOTDIR.
func IsSysErrNotDir(err error) bool { return errors.Is(err, syscall.ENOTDIR) }

// IsSysErrTooLong reports whether err is ENAMETOOLONG.
func IsSysErrTooLong(err error) bool { return errors.Is(err, syscall.ENAMETOOLONG) }

// IsSysErrTooManySymlinks reports whether err is ELOOP.
func IsSysErrTooManySymlinks(err error) bool { return errors.Is(err, syscall.ELOOP) }

// IsSysErrNotEmpty reports whether err indicates a non-empty directory.
func IsSysErrNotEmpty(err error) bool {
	if errors.Is(err, syscall.ENOTEMPTY) {
		return true
	}
	if errors.Is(err, syscall.EEXIST) && runtime.GOOS == "solaris" {
		return true
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		if runtime.GOOS == "windows" {
			var errno syscall.Errno
			if errors.As(pathErr.Err, &errno) {
				return errno == 0x91
			}
		}
	}
	return false
}

// IsSysErrPathNotFound reports whether err is a platform-specific path-not-found error.
func IsSysErrPathNotFound(err error) bool {
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) {
		return false
	}
	if runtime.GOOS != "windows" {
		return pathErr.Err == syscall.ENOENT
	}
	var errno syscall.Errno
	if errors.As(pathErr.Err, &errno) {
		return errno == 0x03
	}
	return false
}

// IsSysErrHandleInvalid reports a Windows invalid-handle error.
func IsSysErrHandleInvalid(err error) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) {
		return false
	}
	var errno syscall.Errno
	if errors.As(pathErr.Err, &errno) {
		return errno == 0x6
	}
	return false
}

// IsSysErrCrossDevice reports whether err is EXDEV.
func IsSysErrCrossDevice(err error) bool { return errors.Is(err, syscall.EXDEV) }

// IsSysErrTooManyFiles reports whether the process hit its file descriptor limit.
func IsSysErrTooManyFiles(err error) bool {
	return errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.EMFILE)
}

// IsNotExist reports whether err indicates a missing path.
func IsNotExist(err error) bool { return errors.Is(err, os.ErrNotExist) }

// IsPermission reports whether err indicates a permission denial.
func IsPermission(err error) bool { return errors.Is(err, os.ErrPermission) }

// IsExist reports whether err indicates an existing path.
func IsExist(err error) bool { return errors.Is(err, os.ErrExist) }

// ToFileErr converts OS path errors into storage errors.
func ToFileErr(err error) error {
	if err == nil {
		return nil
	}
	if IsNotExist(err) {
		return ErrFileNotFound
	}
	if IsPermission(err) {
		return ErrFileAccessDenied
	}
	if IsSysErrNotDir(err) || IsSysErrIsDir(err) {
		return ErrFileNotFound
	}
	if IsSysErrPathNotFound(err) {
		return ErrFileNotFound
	}
	if IsSysErrTooManyFiles(err) {
		return ErrTooManyOpenFiles
	}
	if IsSysErrHandleInvalid(err) {
		return ErrFileNotFound
	}
	if IsSysErrIO(err) {
		return ErrFaultyDisk
	}
	if IsSysErrInvalidArg(err) {
		return ErrUnsupportedDisk
	}
	if IsSysErrNoSpace(err) {
		return ErrDiskFull
	}
	return err
}

// CheckPathLength validates a path for platform name limits and forbidden components.
func CheckPathLength(pathName string) error {
	if runtime.GOOS == "darwin" && len(pathName) > 1016 {
		return ErrFileNameTooLong
	}
	if runtime.GOOS == "windows" && len(pathName) > 1024 {
		return ErrFileNameTooLong
	}
	if pathName == "." || pathName == ".." || pathName == SlashSeparator {
		return ErrFileAccessDenied
	}
	var count int64
	for _, p := range pathName {
		switch p {
		case '/':
			count = 0
		case '\\':
			if runtime.GOOS == "windows" {
				count = 0
			}
		default:
			count++
			if count > 255 {
				return ErrFileNameTooLong
			}
		}
	}
	return nil
}

// IsObjectDir reports whether an object name is a directory marker.
func IsObjectDir(object string, size int64) bool {
	return HasSuffix(object, SlashSeparator) && size == 0
}

// GetValidPath resolves a configured backend path and ensures it is a directory.
func GetValidPath(path string) (string, error) {
	if path == "" {
		return path, ErrInvalidArgument
	}
	var err error
	path, err = filepath.Abs(path)
	if err != nil {
		return path, err
	}
	fi, err := os.Lstat(path)
	if err != nil && !IsNotExist(err) {
		return path, err
	}
	if IsNotExist(err) {
		if err = ReliableMkdirAll(path, 0777); err != nil {
			return path, err
		}
	}
	if fi != nil && !fi.IsDir() {
		return path, ErrDiskNotDir
	}
	return path, nil
}

// JSONLoad decodes JSON from the current position after seeking to start.
func JSONLoad(r io.ReadSeeker, data interface{}) error {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return json.NewDecoder(r).Decode(data)
}

// JSONSave writes data as JSON, truncating and seeking the target first.
func JSONSave(f interface {
	io.WriteSeeker
	Truncate(int64) error
}, data interface{}) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if err = f.Truncate(0); err != nil {
		return err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	_, err = f.Write(b)
	return err
}

// RemoveAll removes a directory tree with retry and error normalization.
func RemoveAll(dirPath string) (err error) {
	if dirPath == "" {
		return ErrInvalidArgument
	}
	if err = CheckPathLength(dirPath); err != nil {
		return err
	}
	if err = ReliableRemoveAll(dirPath); err != nil {
		switch {
		case IsSysErrNotDir(err):
			return ErrFileAccessDenied
		case IsSysErrPathNotFound(err):
			return ErrFileAccessDenied
		}
	}
	return err
}

// ReliableRemoveAll retries os.RemoveAll once on transient not-empty errors.
func ReliableRemoveAll(dirPath string) (err error) {
	i := 0
	for {
		if err = os.RemoveAll(dirPath); err != nil {
			if IsSysErrNotEmpty(err) && i == 0 {
				i++
				continue
			}
		}
		break
	}
	return err
}

// MkdirAll creates a directory tree with retry and error normalization.
func MkdirAll(dirPath string, mode os.FileMode) (err error) {
	if dirPath == "" {
		return ErrInvalidArgument
	}
	if err = CheckPathLength(dirPath); err != nil {
		return err
	}
	if err = ReliableMkdirAll(dirPath, mode); err != nil {
		if IsSysErrNotDir(err) {
			return ErrFileAccessDenied
		} else if IsSysErrPathNotFound(err) {
			return ErrFileAccessDenied
		}
	}
	return err
}

// ReliableMkdirAll retries os.MkdirAll once on a missing parent.
func ReliableMkdirAll(dirPath string, mode os.FileMode) (err error) {
	i := 0
	for {
		if err = os.MkdirAll(dirPath, mode); err != nil {
			if IsNotExist(err) && i == 0 {
				i++
				continue
			}
		}
		break
	}
	return err
}

// RenameAll renames a path with retry and error normalization.
func RenameAll(srcFilePath, dstFilePath string) (err error) {
	if srcFilePath == "" || dstFilePath == "" {
		return ErrInvalidArgument
	}
	if err = CheckPathLength(srcFilePath); err != nil {
		return err
	}
	if err = CheckPathLength(dstFilePath); err != nil {
		return err
	}
	if err = ReliableRename(srcFilePath, dstFilePath); err != nil {
		switch {
		case IsSysErrNotDir(err) && !IsNotExist(err):
			return ErrFileAccessDenied
		case IsSysErrPathNotFound(err):
			return ErrFileAccessDenied
		case IsSysErrCrossDevice(err):
			return fmt.Errorf("%w (%s)->(%s)", ErrCrossDeviceLink, srcFilePath, dstFilePath)
		case IsNotExist(err):
			return ErrFileNotFound
		case IsExist(err):
			return ErrIsNotRegular
		default:
			return err
		}
	}
	return nil
}

// ReliableRename creates the destination parent and retries rename once.
func ReliableRename(srcFilePath, dstFilePath string) (err error) {
	if err = ReliableMkdirAll(path.Dir(dstFilePath), 0777); err != nil {
		return err
	}
	i := 0
	for {
		if err = os.Rename(srcFilePath, dstFilePath); err != nil {
			if IsNotExist(err) && i == 0 {
				i++
				continue
			}
		}
		break
	}
	return err
}
