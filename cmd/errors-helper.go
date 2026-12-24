/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package cmd

import "github.com/openstor/openstor/internal/storage/types"

// osErrToFileErr converts os.PathError values into storage errors.
func osErrToFileErr(err error) error {
	if err == nil {
		return nil
	}
	if osIsNotExist(err) {
		return types.ErrFileNotFound
	}
	if osIsPermission(err) {
		return types.ErrFileAccessDenied
	}
	if isSysErrNotDir(err) || isSysErrIsDir(err) {
		return types.ErrFileNotFound
	}
	if isSysErrPathNotFound(err) {
		return types.ErrFileNotFound
	}
	if isSysErrTooManyFiles(err) {
		return types.ErrTooManyOpenFiles
	}
	if isSysErrHandleInvalid(err) {
		return types.ErrFileNotFound
	}
	if isSysErrIO(err) {
		return types.ErrFaultyDisk
	}
	if isSysErrInvalidArg(err) {
		return types.ErrUnsupportedDisk
	}
	if isSysErrNoSpace(err) {
		return types.ErrDiskFull
	}
	return err
}
