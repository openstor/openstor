/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"context"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	xioutil "github.com/openstor/openstor/pkg/ioutil"
)

func (s *XLStorage) WalkDir(ctx context.Context, opts types.WalkDirOptions, wr io.Writer) error {
	if !types.ValidStoragePath(opts.BaseDir) {
		return types.ErrFileAccessDenied
	}
	// Verify if volume is valid and it exists.
	volumeDir, err := s.GetVolDir(opts.Bucket)
	if err != nil {
		return err
	}

	// Stat a volume entry.
	_, err = os.Lstat(volumeDir)
	if err != nil {
		if types.IsNotExist(err) {
			return types.ErrVolumeNotFound
		} else if types.IsSysErrIO(err) {
			return types.ErrFaultyDisk
		}
		return err
	}

	// Use a small block size to start sending quickly
	w := metacache.NewWriter(wr, 16<<10)
	defer w.Close()
	out, err := w.Stream()
	if err != nil {
		return err
	}
	defer close(out)

	// Fast exit track to check if we are listing an object with
	// a trailing slash, this will avoid to list the object content.
	if types.HasSuffix(opts.BaseDir, types.SlashSeparator) {
		metadata, err := xioutil.ReadFile(types.PathJoin(volumeDir,
			opts.BaseDir[:len(opts.BaseDir)-1]+types.DirSuffix,
			XLStorageFormatFile))
		if err == nil {
			// if baseDir is already a directory object, consider it
			// as part of the list call, this is a AWS S3 specific
			// behavior.
			out <- metacache.Entry{
				Name:     opts.BaseDir,
				Metadata: xlmeta.TrimData(metadata),
			}
		} else {
			if st, err := os.Lstat(types.PathJoin(volumeDir, opts.BaseDir, XLStorageFormatFile)); err == nil && st.Mode().IsRegular() {
				return types.ErrFileNotFound
			}
		}
	}

	prefix := opts.FilterPrefix
	forward := opts.ForwardTo
	var scanDir func(path string) error
	scanDir = func(current string) error {
		if types.ContextCanceled(ctx) {
			return ctx.Err()
		}
		entries, err := s.ListDir(ctx, opts.Bucket, current, -1)
		if err != nil {
			// Folder could have gone away in-between
			if err != types.ErrVolumeNotFound && err != types.ErrFileNotFound {
				s.rt.logIf(ctx, err)
			}
			if opts.ReportNotFound && err == types.ErrFileNotFound && current == opts.BaseDir {
				return types.ErrFileNotFound
			}
			// Forward some errors?
			return nil
		}
		dirObjects := make(map[string]struct{})
		for i, entry := range entries {
			if len(prefix) > 0 && !strings.HasPrefix(entry, prefix) {
				continue
			}
			if len(forward) > 0 && entry < forward {
				continue
			}
			if strings.HasSuffix(entry, types.SlashSeparator) {
				if strings.HasSuffix(entry, types.DirSuffixWithSlash) {
					// Add without extension so it is sorted correctly.
					entry = strings.TrimSuffix(entry, types.DirSuffixWithSlash) + types.SlashSeparator
					dirObjects[entry] = struct{}{}
					entries[i] = entry
					continue
				}
				// Trim slash, maybe compiler is clever?
				entries[i] = entries[i][:len(entry)-1]
				continue
			}
			// Do do not retain the file.
			entries[i] = ""

			if types.ContextCanceled(ctx) {
				return ctx.Err()
			}
			// If root was an object return it as such.
			if types.HasSuffix(entry, XLStorageFormatFile) {
				var meta metacache.Entry
				meta.Metadata, err = xioutil.ReadFile(types.PathJoin(volumeDir, current, entry))
				if err != nil {
					s.rt.logIf(ctx, err)
					continue
				}
				meta.Metadata = xlmeta.TrimData(meta.Metadata)
				meta.Name = strings.TrimSuffix(entry, XLStorageFormatFile)
				meta.Name = strings.TrimSuffix(meta.Name, types.SlashSeparator)
				meta.Name = types.PathJoin(current, meta.Name)
				meta.Name = types.DecodeDirObject(meta.Name)
				out <- meta
				return nil
			}
			// Skip all other files.
		}

		// Process in sort order.
		sort.Strings(entries)
		dirStack := make([]string, 0, 5)
		prefix = "" // Remove prefix after first level.

		for _, entry := range entries {
			if entry == "" {
				continue
			}
			if types.ContextCanceled(ctx) {
				return ctx.Err()
			}
			meta := metacache.Entry{Name: types.PathJoin(current, entry)}

			// If directory entry on stack before this, pop it now.
			for len(dirStack) > 0 && dirStack[len(dirStack)-1] < meta.Name {
				pop := dirStack[len(dirStack)-1]
				out <- metacache.Entry{Name: pop}
				if opts.Recursive {
					// Scan folder we found. Should be in correct sort order where we are.
					forward = ""
					if len(opts.ForwardTo) > 0 && strings.HasPrefix(opts.ForwardTo, pop) {
						forward = strings.TrimPrefix(opts.ForwardTo, pop)
					}
					s.rt.logIf(ctx, scanDir(pop))
				}
				dirStack = dirStack[:len(dirStack)-1]
			}

			// All objects will be returned as directories, there has been no object check yet.
			// Check it by attempting to read metadata.
			_, isDirObj := dirObjects[entry]
			if isDirObj {
				meta.Name = meta.Name[:len(meta.Name)-1] + types.DirSuffixWithSlash
			}

			meta.Metadata, err = xioutil.ReadFile(types.PathJoin(volumeDir, meta.Name, XLStorageFormatFile))
			switch {
			case err == nil:
				// It was an object
				if isDirObj {
					meta.Name = strings.TrimSuffix(meta.Name, types.DirSuffixWithSlash) + types.SlashSeparator
				}
				out <- meta
			case types.IsNotExist(err):
				// NOT an object, append to stack (with slash)
				// If dirObject, but no metadata (which is unexpected) we skip it.
				if !isDirObj {
					if !s.isDirEmpty(types.PathJoin(volumeDir, meta.Name+types.SlashSeparator)) {
						dirStack = append(dirStack, meta.Name+types.SlashSeparator)
					}
				}
			case types.IsSysErrNotDir(err):
				// skip
			default:
				s.rt.logIf(ctx, err)
			}
		}
		// If directory entry left on stack, pop it now.
		for len(dirStack) > 0 {
			pop := dirStack[len(dirStack)-1]
			out <- metacache.Entry{Name: pop}
			if opts.Recursive {
				// Scan folder we found. Should be in correct sort order where we are.
				forward = ""
				if len(opts.ForwardTo) > 0 && strings.HasPrefix(opts.ForwardTo, pop) {
					forward = strings.TrimPrefix(opts.ForwardTo, pop)
				}
				s.rt.logIf(ctx, scanDir(pop))
			}
			dirStack = dirStack[:len(dirStack)-1]
		}
		return nil
	}

	// Stream output.
	return scanDir(opts.BaseDir)
}

func (p *XLStorageDiskIDCheck) WalkDir(ctx context.Context, opts types.WalkDirOptions, wr io.Writer) error {
	defer p.updateStorageMetrics(StorageMetricWalkDir)()
	if err := p.checkDiskStale(); err != nil {
		return err
	}
	return p.storage.WalkDir(ctx, opts, wr)
}
