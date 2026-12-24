/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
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

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/color"
	"github.com/openstor/openstor/pkg/hash"
)

var metacacheBufferPool = sync.Pool{
	New: func() interface{} {
		return new(bytes.Buffer)
	},
}

func (er *erasureObjects) streamMetadataParts(ctx context.Context, o metacache.ListPathOptions) (entries metacache.EntriesSorted, err error) {
	o.SetLogger(globalLogger, serverDebugLog)
	retries := 0
	rpc := globalNotificationSys.restClientFromHash(o.Bucket)

	for {
		select {
		case <-ctx.Done():
			return entries, ctx.Err()
		default:
		}

		// If many failures, check the cache state.
		if retries > 10 {
			err := o.CheckMetacacheState(ctx, localMetacacheMgr, metacacheRPC(rpc))
			if err != nil {
				return entries, fmt.Errorf("remote listing canceled: %w", err)
			}
			retries = 1
		}

		const retryDelay = 500 * time.Millisecond
		// Load first part metadata...
		// All operations are performed without locks, so we must be careful and allow for failures.
		// Read metadata associated with the object from a disk.
		if retries > 0 {
			disks := er.getOnlineDisks()
			if len(disks) == 0 {
				time.Sleep(retryDelay)
				retries++
				continue
			}

			_, err := disks[0].ReadVersion(ctx, types.OpenStorMetaBucket, o.ObjectPath(0), "", false)
			if err != nil {
				time.Sleep(retryDelay)
				retries++
				continue
			}
		}

		// Read metadata associated with the object from all disks.
		fi, metaArr, onlineDisks, err := er.getObjectFileInfo(ctx, types.OpenStorMetaBucket, o.ObjectPath(0), types.ObjectOptions{}, true)
		if err != nil {
			switch types.ToObjectErr(err, types.OpenStorMetaBucket, o.ObjectPath(0)).(type) {
			case types.ObjectNotFound:
				retries++
				time.Sleep(retryDelay)
				continue
			case types.InsufficientReadQuorum:
				retries++
				time.Sleep(retryDelay)
				continue
			default:
				return entries, fmt.Errorf("reading first part metadata: %w", err)
			}
		}

		partN, err := o.FindFirstPart(fi)
		switch {
		case err == nil:
		case errors.Is(err, io.ErrUnexpectedEOF):
			if retries == 10 {
				err := o.CheckMetacacheState(ctx, localMetacacheMgr, metacacheRPC(rpc))
				if err != nil {
					return entries, fmt.Errorf("remote listing canceled: %w", err)
				}
				retries = -1
			}
			retries++
			time.Sleep(retryDelay)
			continue
		case errors.Is(err, io.EOF):
			return entries, io.EOF
		}

		// We got a stream to start at.
		loadedPart := 0
		buf := metacacheBufferPool.Get().(*bytes.Buffer)
		defer func() {
			buf.Reset()
			metacacheBufferPool.Put(buf)
		}()
		for {
			select {
			case <-ctx.Done():
				return entries, ctx.Err()
			default:
			}

			if partN != loadedPart {
				if retries > 10 {
					err := o.CheckMetacacheState(ctx, localMetacacheMgr, metacacheRPC(rpc))
					if err != nil {
						return entries, fmt.Errorf("waiting for next part %d: %w", partN, err)
					}
					retries = 1
				}

				if retries > 0 {
					// Load from one disk only
					disks := er.getOnlineDisks()
					if len(disks) == 0 {
						time.Sleep(retryDelay)
						retries++
						continue
					}

					_, err := disks[0].ReadVersion(ctx, types.OpenStorMetaBucket, o.ObjectPath(partN), "", false)
					if err != nil {
						time.Sleep(retryDelay)
						retries++
						continue
					}
				}
				// Load first part metadata...
				fi, metaArr, onlineDisks, err = er.getObjectFileInfo(ctx, types.OpenStorMetaBucket, o.ObjectPath(partN), types.ObjectOptions{}, true)
				if err != nil {
					time.Sleep(retryDelay)
					retries++
					continue
				}
				loadedPart = partN
				bi, err := metacache.GetBlockInfo(fi, partN)
				globalLogger.LogIf(ctx, err)
				if err == nil {
					if bi.PastPrefix(o.Prefix) {
						return entries, io.EOF
					}
				}
			}
			buf.Reset()
			err := er.getObjectWithFileInfo(ctx, types.OpenStorMetaBucket, o.ObjectPath(partN), 0, fi.Size, buf, fi, metaArr, onlineDisks)
			if err != nil {
				switch types.ToObjectErr(err, types.OpenStorMetaBucket, o.ObjectPath(partN)).(type) {
				case types.ObjectNotFound:
					retries++
					time.Sleep(retryDelay)
					continue
				case types.InsufficientReadQuorum:
					retries++
					time.Sleep(retryDelay)
					continue
				default:
					globalLogger.LogIf(ctx, err)
					return entries, err
				}
			}
			tmp, err := metacache.NewReader(buf)
			if err != nil {
				return entries, err
			}
			e, err := tmp.Filter(o)
			entries.Entries = append(entries.Entries, e.Entries...)
			if o.Limit > 0 && entries.Len() > o.Limit {
				entries.Truncate(o.Limit)
				return entries, nil
			}
			if err == nil {
				// We stopped within the listing, we are done for now...
				return entries, nil
			}
			if !errors.Is(err, io.EOF) {
				globalLogger.LogIf(ctx, err)
				return entries, err
			}

			// We finished at the end of the block.
			// And should not expect any more results.
			bi, err := metacache.GetBlockInfo(fi, partN)
			globalLogger.LogIf(ctx, err)
			if err != nil || bi.EOS {
				// We are done and there are no more parts.
				return entries, io.EOF
			}
			if bi.EndedPrefix(o.Prefix) {
				// Nothing more for prefix.
				return entries, io.EOF
			}
			partN++
			retries = 0
		}
	}
}

// Will return io.EOF if continuing would not yield more results.
func (er *erasureObjects) listPath(ctx context.Context, o metacache.ListPathOptions) (entries metacache.EntriesSorted, err error) {
	o.SetLogger(globalLogger, serverDebugLog)
	o.Debugf(color.Green("listPath:")+" with options: %#v", o)

	// See if we have the listing stored.
	if !o.Create && !o.DiscardResult() {
		entries, err := er.streamMetadataParts(ctx, o)
		if types.IsErr(err, []error{
			nil,
			context.Canceled,
			context.DeadlineExceeded,
		}...) {
			// Expected good errors we don't need to return error.
			return entries, nil
		}

		if !errors.Is(err, io.EOF) { // io.EOF is expected and should be returned but no need to log it.
			// Log an return errors on unexpected errors.
			globalLogger.LogIf(ctx, err)
		}

		return entries, err
	}

	meta := o.NewCache()
	rpc := globalNotificationSys.restClientFromHash(o.Bucket)
	var metaMu sync.Mutex

	o.Debugln(color.Green("listPath:")+" scanning bucket:", o.Bucket, "basedir:", o.BaseDir, "prefix:", o.Prefix, "marker:", o.Marker)

	// Disconnect from call above, but cancel on exit.
	ctx, cancel := context.WithCancel(GlobalContext)
	// We need to ask disks.
	disks := er.getOnlineDisks()

	defer func() {
		o.Debugln(color.Green("listPath:")+" returning:", entries.Len(), "err:", err)
		if err != nil && !errors.Is(err, io.EOF) {
			go func(err string) {
				metaMu.Lock()
				if meta.Status != metacache.ScanStateError {
					meta.Error = err
					meta.Status = metacache.ScanStateError
				}
				meta, _ = o.UpdateMetacacheListing(context.Background(), meta, localMetacacheMgr, metacacheRPC(rpc))
				metaMu.Unlock()
			}(err.Error())
			cancel()
		}
	}()

	askDisks := o.AskDisks
	listingQuorum := askDisks - 1
	// Special case: ask all disks if the drive count is 4
	if askDisks == -1 || er.setDriveCount == 4 {
		askDisks = len(disks) // with 'strict' quorum list on all online disks.
		listingQuorum = getReadQuorum(er.setDriveCount)
	}

	if len(disks) < askDisks {
		err = types.InsufficientReadQuorum{}
		globalLogger.LogIf(ctx, fmt.Errorf("listPath: Insufficient disks, %d of %d needed are available", len(disks), askDisks))
		cancel()
		return
	}

	// Select askDisks random disks.
	if len(disks) > askDisks {
		disks = disks[:askDisks]
	}

	// Create output for our results.
	var cacheCh chan metacache.Entry
	if !o.DiscardResult() {
		cacheCh = make(chan metacache.Entry, metacache.BlockSize)
	}

	// Create filter for results.
	filterCh := make(chan metacache.Entry, 100)
	filteredResults := o.GatherResults(filterCh)
	closeChannels := func() {
		if !o.DiscardResult() {
			close(cacheCh)
		}
		close(filterCh)
	}

	// Cancel listing on return if non-saved list.
	if o.DiscardResult() {
		defer cancel()
	}

	go func() {
		defer cancel()
		// Save continuous updates
		go func() {
			var err error
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			var exit bool
			for !exit {
				select {
				case <-ticker.C:
				case <-ctx.Done():
					exit = true
				}
				metaMu.Lock()
				meta.EndedCycle = intDataUpdateTracker.current()
				meta, err = o.UpdateMetacacheListing(context.Background(), meta, localMetacacheMgr, metacacheRPC(rpc))
				if meta.Status == metacache.ScanStateError {
					globalLogger.LogIf(ctx, err)
					cancel()
					exit = true
				}
				metaMu.Unlock()
			}
		}()

		const retryDelay = 200 * time.Millisecond
		const maxTries = 5

		var bw *metacache.BlockWriter
		// Don't save single object listings.
		if !o.DiscardResult() {
			// Write results to disk.
			bw = metacache.NewBlockWriter(cacheCh, func(b *metacache.Block) error {
				// if the block is 0 bytes and its a first block skip it.
				// skip only this for Transient caches.
				if len(b.Data) == 0 && b.N == 0 && o.Transient {
					return nil
				}
				o.Debugln(color.Green("listPath:")+" saving block", b.N, "to", o.ObjectPath(b.N))
				r, err := hash.NewReader(bytes.NewReader(b.Data), int64(len(b.Data)), "", "", int64(len(b.Data)))
				globalLogger.LogIf(ctx, err)
				custom := b.HeaderKV(globalLogger)
				_, err = er.putObject(ctx, types.OpenStorMetaBucket, o.ObjectPath(b.N), types.NewPutObjReader(r), types.ObjectOptions{
					UserDefined:    custom,
					NoLock:         true, // No need to hold namespace lock, each prefix caches uniquely.
					ParentIsObject: nil,
				})
				if err != nil {
					metaMu.Lock()
					if meta.Error != "" {
						meta.Status = metacache.ScanStateError
						meta.Error = err.Error()
					}
					metaMu.Unlock()
					cancel()
					return err
				}
				if b.N == 0 {
					return nil
				}
				// Update block 0 metadata.
				var retries int
				for {
					meta := b.HeaderKV(globalLogger)
					fi := types.FileInfo{
						Metadata: make(map[string]string, len(meta)),
					}
					for k, v := range meta {
						fi.Metadata[k] = v
					}
					err := er.updateObjectMeta(ctx, types.OpenStorMetaBucket, o.ObjectPath(0), fi)
					if err == nil {
						break
					}
					switch err.(type) {
					case types.ObjectNotFound:
						return err
					case types.InsufficientReadQuorum:
					default:
						globalLogger.LogIf(ctx, err)
					}
					if retries >= maxTries {
						return err
					}
					retries++
					time.Sleep(retryDelay)
				}
				return nil
			})
		}

		// How to resolve results.
		resolver := metacache.MetadataResolutionParams{
			DirQuorum: listingQuorum,
			ObjQuorum: listingQuorum,
			Bucket:    o.Bucket,
		}

		err := listPathRaw(ctx, listPathRawOptions{
			disks:        disks,
			bucket:       o.Bucket,
			path:         o.BaseDir,
			recursive:    o.Recursive,
			filterPrefix: o.FilterPrefix,
			minDisks:     listingQuorum,
			agreed: func(entry metacache.Entry) {
				if !o.DiscardResult() {
					cacheCh <- entry
				}
				filterCh <- entry
			},
			partial: func(entries metacache.Entries, _ int, _ []error) {
				// Results Disagree :-(
				entry, ok := entries.Resolve(&resolver)
				if ok {
					if !o.DiscardResult() {
						cacheCh <- *entry
					}
					filterCh <- *entry
				}
			},
		})

		metaMu.Lock()
		if err != nil {
			meta.Status = metacache.ScanStateError
			meta.Error = err.Error()
		}
		// Save success
		if meta.Error == "" {
			meta.Status = metacache.ScanStateSuccess
			meta.EndedCycle = intDataUpdateTracker.current()
		}

		meta, _ = o.UpdateMetacacheListing(context.Background(), meta, localMetacacheMgr, metacacheRPC(rpc))
		metaMu.Unlock()

		closeChannels()
		if !o.DiscardResult() {
			if err := bw.Close(); err != nil {
				metaMu.Lock()
				meta.Error = err.Error()
				meta.Status = metacache.ScanStateError
				meta, _ = o.UpdateMetacacheListing(context.Background(), meta, localMetacacheMgr, metacacheRPC(rpc))
				metaMu.Unlock()
			}
		}
	}()

	return filteredResults()
}

type listPathRawOptions struct {
	disks        []types.StorageAPI
	bucket, path string
	recursive    bool

	// Only return results with this prefix.
	filterPrefix string

	// Forward to this prefix before returning results.
	forwardTo string

	// Minimum number of good disks to continue.
	// An error will be returned if this many disks returned an error.
	minDisks       int
	reportNotFound bool

	// Callbacks with results:
	// If set to nil, it will not be called.

	// agreed is called if all disks agreed.
	agreed func(entry metacache.Entry)

	// partial will be returned when there is disagreement between disks.
	// if disk did not return any result, but also haven't errored
	// the entry will be empty and errs will
	partial func(entries metacache.Entries, nAgreed int, errs []error)

	// finished will be called when all streams have finished and
	// more than one disk returned an error.
	// Will not be called if everything operates as expected.
	finished func(errs []error)
}

// listPathRaw will list a path on the provided drives.
// See listPathRawOptions on how results are delivered.
// Directories are always returned.
// metacache.Cache will be bypassed.
// Context cancellation will be respected but may take a while to effectuate.
func listPathRaw(ctx context.Context, opts listPathRawOptions) (err error) {
	disks := opts.disks
	if len(disks) == 0 {
		return fmt.Errorf("listPathRaw: 0 drives provided")
	}
	// Cancel upstream if we finish before we expect.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	askDisks := len(disks)
	readers := make([]*metacache.Reader, askDisks)
	for i := range disks {
		r, w := io.Pipe()
		d := disks[i]
		readers[i], err = metacache.NewReader(r)
		if err != nil {
			return err
		}
		// Make sure we close the pipe so blocked writes doesn't stay around.
		defer r.CloseWithError(context.Canceled)
		// Send request to each disk.
		go func() {
			werr := d.WalkDir(ctx, types.WalkDirOptions{
				Bucket:         opts.bucket,
				BaseDir:        opts.path,
				Recursive:      opts.recursive,
				ReportNotFound: opts.reportNotFound,
				FilterPrefix:   opts.filterPrefix,
				ForwardTo:      opts.forwardTo,
			}, w)
			w.CloseWithError(werr)
			if werr != io.EOF && werr != nil &&
				werr.Error() != types.ErrFileNotFound.Error() &&
				werr.Error() != types.ErrVolumeNotFound.Error() &&
				!errors.Is(werr, context.Canceled) {
				globalLogger.LogIf(ctx, werr)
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
			if current.Matches(&entry, opts.bucket) {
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

		// Stop if we exceed number of bad disks
		if hasErr > len(disks)-opts.minDisks && hasErr > 0 {
			if opts.finished != nil {
				opts.finished(errs)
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
			if hasErr > 0 && opts.finished != nil {
				opts.finished(errs)
			}
			break
		}
		if fnf == len(readers) {
			return types.ErrFileNotFound
		}
		if agree == len(readers) {
			// Everybody agreed
			for _, r := range readers {
				r.Skip(1)
			}
			if opts.agreed != nil {
				opts.agreed(current)
			}
			continue
		}
		if opts.partial != nil {
			opts.partial(topEntries, agree, errs)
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
