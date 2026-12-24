/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
)

type ListPathRawOptions struct {
	Disks        []types.StorageAPI
	Bucket, Path string
	Recursive    bool

	// Only return results with this prefix.
	FilterPrefix string

	// Forward to this prefix before returning results.
	ForwardTo string

	// Minimum number of good Disks to continue.
	// An error will be returned if this many Disks returned an error.
	MinDisks       int
	ReportNotFound bool

	// Callbacks with results:
	// If set to nil, it will not be called.

	// Agreed is called if all Disks Agreed.
	Agreed func(entry metacache.Entry)

	// Partial will be returned when there is disagreement between Disks.
	// if disk did not return any result, but also haven't errored
	// the entry will be empty and errs will
	Partial func(entries metacache.Entries, nAgreed int, errs []error)

	// Finished will be called when all streams have Finished and
	// more than one disk returned an error.
	// Will not be called if everything operates as expected.
	Finished func(errs []error)
}

// listPathRaw will list a Path on the provided drives.
// See listPathRawOptions on how results are delivered.
// Directories are always returned.
// metacache.Cache will be bypassed.
// Context cancellation will be respected but may take a while to effectuate.
func (rt *Runtime) ListPathRaw(ctx context.Context, opts ListPathRawOptions) (err error) {
	Disks := opts.Disks
	if len(Disks) == 0 {
		return fmt.Errorf("listPathRaw: 0 drives provided")
	}
	// Cancel upstream if we finish before we expect.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	askDisks := len(Disks)
	readers := make([]*metacache.Reader, askDisks)
	for i := range Disks {
		r, w := io.Pipe()
		d := Disks[i]
		readers[i], err = metacache.NewReader(r)
		if err != nil {
			return err
		}
		// Make sure we close the pipe so blocked writes doesn't stay around.
		defer r.CloseWithError(context.Canceled)
		// Send request to each disk.
		go func() {
			werr := d.WalkDir(ctx, types.WalkDirOptions{
				Bucket:         opts.Bucket,
				BaseDir:        opts.Path,
				Recursive:      opts.Recursive,
				ReportNotFound: opts.ReportNotFound,
				FilterPrefix:   opts.FilterPrefix,
				ForwardTo:      opts.ForwardTo,
			}, w)
			w.CloseWithError(werr)
			if werr != io.EOF && werr != nil &&
				werr.Error() != types.ErrFileNotFound.Error() &&
				werr.Error() != types.ErrVolumeNotFound.Error() &&
				!errors.Is(werr, context.Canceled) {
				rt.logIf(ctx, werr)
			}
		}()
	}

	topEntries := make(metacache.Entries, len(readers))
	errs := make([]error, len(readers))
	for {
		// Get the top entry from each
		var current metacache.Entry
		var atEOF, fnf, hasErr, agree int
		for i := range topEntries {
			topEntries[i] = metacache.Entry{}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		for i, r := range readers {
			if errs[i] != nil {
				hasErr++
				continue
			}
			entry, err := r.Peek()
			switch err {
			case io.EOF:
				atEOF++
				continue
			case nil:
			default:
				if err.Error() == types.ErrFileNotFound.Error() {
					atEOF++
					fnf++
					continue
				}
				if err.Error() == types.ErrVolumeNotFound.Error() {
					atEOF++
					fnf++
					continue
				}
				hasErr++
				errs[i] = err
				continue
			}
			// If no current, add it.
			if current.Name == "" {
				topEntries[i] = entry
				current = entry
				agree++
				continue
			}
			// If exact match, we agree.
			if current.Matches(&entry, opts.Bucket) {
				topEntries[i] = entry
				agree++
				continue
			}
			// If only the name matches we didn't agree, but add it for resolution.
			if entry.Name == current.Name {
				topEntries[i] = entry
				continue
			}
			// We got different entries
			if entry.Name > current.Name {
				continue
			}
			// We got a new, better current.
			// Clear existing entries.
			for i := range topEntries[:i] {
				topEntries[i] = metacache.Entry{}
			}
			agree = 1
			current = entry
			topEntries[i] = entry
		}

		// Stop if we exceed number of bad Disks
		if hasErr > len(Disks)-opts.MinDisks && hasErr > 0 {
			if opts.Finished != nil {
				opts.Finished(errs)
			}
			var combinedErr []string
			for i, err := range errs {
				if err != nil {
					combinedErr = append(combinedErr, fmt.Sprintf("disk %d returned: %s", i, err))
				}
			}
			return errors.New(strings.Join(combinedErr, ", "))
		}

		// Break if all at EOF or error.
		if atEOF+hasErr == len(readers) {
			if hasErr > 0 && opts.Finished != nil {
				opts.Finished(errs)
			}
			break
		}
		if fnf == len(readers) {
			return types.ErrFileNotFound
		}
		if agree == len(readers) {
			// Everybody Agreed
			for _, r := range readers {
				r.Skip(1)
			}
			if opts.Agreed != nil {
				opts.Agreed(current)
			}
			continue
		}
		if opts.Partial != nil {
			opts.Partial(topEntries, agree, errs)
		}
		// Skip the inputs we used.
		for i, r := range readers {
			if topEntries[i].Name != "" {
				r.Skip(1)
			}
		}
	}
	return nil
}
