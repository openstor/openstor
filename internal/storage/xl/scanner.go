/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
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

package xl

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math/rand"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"

	"github.com/bits-and-blooms/bloom/v3"
	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/color"
	"github.com/openstor/openstor/pkg/console"
	"github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/madmin"
)

const (
	BgHealingUUID = "0000-0000-0000-0000"
	NopHeal       = ""

	dataScannerSleepPerFolder = time.Millisecond // Time to wait between folders.
	DataUsageUpdateDirCycles  = 16               // Visit all folders every n cycles.

	healDeleteDangling    = true
	healFolderIncludeProb = 32  // Include a clean folder one in n cycles.
	healObjectSelectProb  = 512 // Overall probability of a file being scanned; one in n.
)

// initDataScanner will start the scanner in the background.
// InitDataScanner will start the scanner in the background.
func (rt *Runtime) InitDataScanner(ctx context.Context, objAPI types.ObjectLayer) {
	go rt.RunDataScanner(ctx, objAPI)
}

// runDataScanner will start a data scanner.
// The function will block until the context is canceled.
// There should only ever be one scanner running per cluster.
func (rt *Runtime) RunDataScanner(ctx context.Context, objAPI types.ObjectLayer) {
	lockTimeout := storagelock.NewDynamicTimeout(30*time.Second, 10*time.Second)
	var err error
	// Make sure only 1 scanner is running on the cluster.
	locker := objAPI.NewNSLock(types.OpenStorMetaBucket, "runDataScanner.lock")
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	for {
		ctx, err = locker.GetLock(ctx, lockTimeout)
		if err != nil {
			time.Sleep(time.Duration(r.Float64() * float64(rt.scannerCycle().Get())))
			continue
		}
		break
		// No unlock for "leader" lock.
	}

	// Load current bloom cycle
	nextBloomCycle := rt.dataUpdateTracker().CurrentIndex() + 1

	br, err := objAPI.GetObjectNInfo(ctx, types.DataUsageBucket, dataUsageBloomName, nil, http.Header{}, types.ReadLock, types.ObjectOptions{})
	if err != nil {
		if !types.IsErrObjectNotFound(err) && !types.IsErrBucketNotFound(err) {
			rt.logIf(ctx, err)
		}
	} else {
		if br.ObjInfo.Size == 8 {
			if err = binary.Read(br, binary.LittleEndian, &nextBloomCycle); err != nil {
				rt.logIf(ctx, err)
			}
		}
		br.Close()
	}

	scannerTimer := time.NewTimer(rt.scannerCycle().Get())
	defer scannerTimer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-scannerTimer.C:
			// Reset the timer for next cycle.
			scannerTimer.Reset(rt.scannerCycle().Get())

			if rt.debug() {
				console.Debugln("starting scanner cycle")
			}

			// Wait before starting next cycle and wait on startup.
			results := make(chan madmin.DataUsageInfo, 1)
			go rt.StoreDataUsageInBackend(ctx, objAPI, results)
			bf, err := rt.UpdateBloomFilter(ctx, nextBloomCycle)
			rt.logIf(ctx, err)
			err = objAPI.NSScanner(ctx, bf, results)
			close(results)
			rt.logIf(ctx, err)
			if err == nil {
				// Store new cycle...
				nextBloomCycle++
				var tmp [8]byte
				binary.LittleEndian.PutUint64(tmp[:], nextBloomCycle)
				r, err := hash.NewReader(bytes.NewReader(tmp[:]), int64(len(tmp)), "", "", int64(len(tmp)))
				if err != nil {
					rt.logIf(ctx, err)
					continue
				}

				_, err = objAPI.PutObject(ctx, types.DataUsageBucket, dataUsageBloomName, types.NewPutObjReader(r), types.ObjectOptions{})
				if !types.IsErrBucketNotFound(err) {
					rt.logIf(ctx, err)
				}
			}
		}
	}
}

type cachedFolder struct {
	name              string
	parent            *types.DataUsageHash
	objectHealProbDiv uint32
}

type folderScanner struct {
	rt         *Runtime
	root       string
	getSize    GetSizeFn
	oldCache   types.DataUsageCache
	newCache   types.DataUsageCache
	withFilter *types.BloomFilter

	dataUsageScannerDebug bool
	healFolderInclude     uint32 // Include a clean folder one in n cycles.
	healObjectSelect      uint32 // Do a heal check on an object once every n cycles. Must divide into healFolderInclude

	newFolders      []cachedFolder
	existingFolders []cachedFolder
	disks           []types.StorageAPI
}

// scanDataFolder will scanner the basepath+cache.Info.Name and return an updated cache.
// The returned cache will always be valid, but may not be updated from the existing.
// Before each operation sleepDuration is called which can be used to temporarily halt the scanner.
// If the supplied context is canceled the function will return at the first chance.
func (rt *Runtime) ScanDataFolder(ctx context.Context, basePath string, cache types.DataUsageCache, getSize GetSizeFn) (types.DataUsageCache, error) {
	t := types.UTCNow()

	logPrefix := color.Green("data-usage: ")
	logSuffix := color.Blue("- %v + %v", basePath, cache.Info.Name)
	if rt.debug() {
		defer func() {
			console.Debugf(logPrefix+" Scanner time: %v %s\n", time.Since(t), logSuffix)
		}()

	}

	switch cache.Info.Name {
	case "", types.DataUsageRoot:
		return cache, errors.New("internal error: root scan attempted")
	}

	skipHeal := cache.Info.SkipHealing

	s := folderScanner{
		rt:                    rt,
		root:                  basePath,
		getSize:               getSize,
		oldCache:              cache,
		newCache:              types.DataUsageCache{Info: cache.Info},
		newFolders:            nil,
		existingFolders:       nil,
		dataUsageScannerDebug: rt.debug(),
		healFolderInclude:     0,
		healObjectSelect:      0,
	}

	// Add disks for set healing.
	if len(cache.Disks) > 0 {
		objAPI, ok := rt.objectLayer().(interface {
			GetDisksID(...string) []types.StorageAPI
		})
		if ok {
			s.disks = objAPI.GetDisksID(cache.Disks...)
			if len(s.disks) != len(cache.Disks) {
				console.Debugf(logPrefix+"Missing disks, want %d, found %d. Cannot heal. %s\n", len(cache.Disks), len(s.disks), logSuffix)
				s.disks = s.disks[:0]
			}
		}
	}

	// Enable healing in XL mode.
	if rt.isErasure() {
		// Include a clean folder one in n cycles.
		s.healFolderInclude = healFolderIncludeProb
		// Do a heal check on an object once every n cycles. Must divide into healFolderInclude
		s.healObjectSelect = healObjectSelectProb
	}
	if len(cache.Info.BloomFilter) > 0 {
		s.withFilter = &types.BloomFilter{BloomFilter: &bloom.BloomFilter{}}
		_, err := s.withFilter.ReadFrom(bytes.NewReader(cache.Info.BloomFilter))
		if err != nil {
			rt.logIf(ctx, err, logPrefix+"Error reading bloom filter")
			s.withFilter = nil
		}
	}
	if s.dataUsageScannerDebug {
		console.Debugf(logPrefix+"Start scanning. Bloom filter: %v %s\n", s.withFilter != nil, logSuffix)
	}

	done := ctx.Done()
	var flattenLevels = 2

	if s.dataUsageScannerDebug {
		console.Debugf(logPrefix+"Cycle: %v, Entries: %v %s\n", cache.Info.NextCycle, len(cache.Cache), logSuffix)
	}

	// Always scan flattenLevels deep. Cache root is level 0.
	todo := []cachedFolder{{name: cache.Info.Name, objectHealProbDiv: 1}}
	for i := 0; i < flattenLevels; i++ {
		if s.dataUsageScannerDebug {
			console.Debugf(logPrefix+"Level %v, scanning %v directories. %s\n", i, len(todo), logSuffix)
		}
		select {
		case <-done:
			return cache, ctx.Err()
		default:
		}
		var err error
		todo, err = s.scanQueuedLevels(ctx, todo, i == flattenLevels-1, skipHeal)
		if err != nil {
			// No useful information...
			return cache, err
		}
	}

	if s.dataUsageScannerDebug {
		console.Debugf(logPrefix+"New folders: %v %s\n", s.newFolders, logSuffix)
	}

	// Add new folders first
	for _, folder := range s.newFolders {
		select {
		case <-done:
			return s.newCache, ctx.Err()
		default:
		}
		du, err := s.deepScanFolder(ctx, folder, skipHeal)
		if err != nil {
			rt.logIf(ctx, err)
			continue
		}
		if du == nil {
			console.Debugln(logPrefix + "no disk usage provided" + logSuffix)
			continue
		}

		s.newCache.Replace(folder.name, "", *du)
		// Add to parent manually
		if folder.parent != nil {
			parent := s.newCache.Cache[folder.parent.Key()]
			parent.AddChildString(folder.name)
		}
	}

	if s.dataUsageScannerDebug {
		console.Debugf(logPrefix+"Existing folders: %v %s\n", len(s.existingFolders), logSuffix)
	}

	// Do selective scanning of existing folders.
	for _, folder := range s.existingFolders {
		select {
		case <-done:
			return s.newCache, ctx.Err()
		default:
		}
		h := types.HashPath(folder.name)
		if !h.Mod(s.oldCache.Info.NextCycle, DataUsageUpdateDirCycles) {
			if !h.Mod(s.oldCache.Info.NextCycle, s.healFolderInclude/folder.objectHealProbDiv) {
				s.newCache.ReplaceHashed(h, folder.parent, s.oldCache.Cache[h.Key()])
				continue
			}
			folder.objectHealProbDiv = s.healFolderInclude
			folder.objectHealProbDiv = DataUsageUpdateDirCycles
		}
		if s.withFilter != nil {
			_, prefix := types.Path2BucketObjectWithBasePath(basePath, folder.name)
			if s.oldCache.Info.LifeCycle == nil || !s.oldCache.Info.LifeCycle.HasActiveRules(prefix, true) {
				// If folder isn't in filter, skip it completely.
				if !s.withFilter.ContainsDir(folder.name) {
					if !h.Mod(s.oldCache.Info.NextCycle, s.healFolderInclude/folder.objectHealProbDiv) {
						if s.dataUsageScannerDebug {
							console.Debugf(logPrefix+"Skipping non-updated folder: %v %s\n", folder, logSuffix)
						}
						s.newCache.ReplaceHashed(h, folder.parent, s.oldCache.Cache[h.Key()])
						continue
					}
					if s.dataUsageScannerDebug {
						console.Debugf(logPrefix+"Adding non-updated folder to heal check: %v %s\n", folder.name, logSuffix)
					}
					// Update probability of including objects
					folder.objectHealProbDiv = s.healFolderInclude
				}
			}
		}

		// Update on this cycle...
		du, err := s.deepScanFolder(ctx, folder, skipHeal)
		if err != nil {
			rt.logIf(ctx, err)
			continue
		}
		if du == nil {
			rt.logIf(ctx, errors.New("data-usage: no disk usage provided"))
			continue
		}
		s.newCache.ReplaceHashed(h, folder.parent, *du)
	}
	if s.dataUsageScannerDebug {
		console.Debugf(logPrefix+"Finished scanner, %v entries %s\n", len(s.newCache.Cache), logSuffix)
	}
	s.newCache.Info.LastUpdate = types.UTCNow()
	s.newCache.Info.NextCycle++
	return s.newCache, nil
}

// scanQueuedLevels will scan the provided folders.
// Files found in the folders will be added to f.newCache.
// If final is provided folders will be put into f.newFolders or f.existingFolders.
// If final is not provided the folders found are returned from the function.
func (f *folderScanner) scanQueuedLevels(ctx context.Context, folders []cachedFolder, final bool, skipHeal bool) ([]cachedFolder, error) {
	var nextFolders []cachedFolder
	done := ctx.Done()
	scannerLogPrefix := color.Green("folder-scanner:")
	for _, folder := range folders {
		select {
		case <-done:
			return nil, ctx.Err()
		default:
		}
		thisHash := types.HashPath(folder.name)
		existing := f.oldCache.FindChildrenCopy(thisHash)

		// If there are lifecycle rules for the prefix, remove the filter.
		filter := f.withFilter
		_, prefix := types.Path2BucketObjectWithBasePath(f.root, folder.name)
		var activeLifeCycle *lifecycle.Lifecycle
		if f.oldCache.Info.LifeCycle != nil && f.oldCache.Info.LifeCycle.HasActiveRules(prefix, true) {
			if f.dataUsageScannerDebug {
				console.Debugf(scannerLogPrefix+" Prefix %q has active rules\n", prefix)
			}
			activeLifeCycle = f.oldCache.Info.LifeCycle
			filter = nil
		}
		if _, ok := f.oldCache.Cache[thisHash.Key()]; filter != nil && ok {
			// If folder isn't in filter and we have data, skip it completely.
			if folder.name != types.DataUsageRoot && !filter.ContainsDir(folder.name) {
				if !thisHash.Mod(f.oldCache.Info.NextCycle, f.healFolderInclude/folder.objectHealProbDiv) {
					f.newCache.CopyWithChildren(&f.oldCache, thisHash, folder.parent)
					if f.dataUsageScannerDebug {
						console.Debugf(scannerLogPrefix+" Skipping non-updated folder: %v\n", folder.name)
					}
					continue
				}
				if f.dataUsageScannerDebug {
					console.Debugf(scannerLogPrefix+" Adding non-updated folder to heal check: %v\n", folder.name)
				}
				// If probability was already scannerHealFolderInclude, keep it.
				folder.objectHealProbDiv = f.healFolderInclude
			}
		}
		f.rt.scannerSleeper().Sleep(ctx, dataScannerSleepPerFolder)

		cache := types.DataUsageEntry{}

		err := types.ReadDirFn(path.Join(f.root, folder.name), func(entName string, typ os.FileMode) error {
			// Parse
			entName = types.PathClean(path.Join(folder.name, entName))
			if entName == "" {
				if f.dataUsageScannerDebug {
					console.Debugf(scannerLogPrefix+" no bucket (%s,%s)\n", f.root, entName)
				}
				return types.ErrDoneForNow
			}
			bucket, prefix := types.Path2BucketObjectWithBasePath(f.root, entName)
			if bucket == "" {
				if f.dataUsageScannerDebug {
					console.Debugf(scannerLogPrefix+" no bucket (%s,%s)\n", f.root, entName)
				}
				return types.ErrDoneForNow
			}

			if types.IsReservedOrInvalidBucket(bucket, false) {
				if f.dataUsageScannerDebug {
					console.Debugf(scannerLogPrefix+" invalid Bucket: %v, entry: %v\n", bucket, entName)
				}
				return types.ErrDoneForNow
			}

			select {
			case <-done:
				return types.ErrDoneForNow
			default:
			}

			if typ&os.ModeDir != 0 {
				h := types.HashPath(entName)
				_, exists := f.oldCache.Cache[h.Key()]
				cache.AddChildString(entName)

				this := cachedFolder{name: entName, parent: &thisHash, objectHealProbDiv: folder.objectHealProbDiv}

				delete(existing, h.Key()) // h.Key() already accounted for.

				cache.AddChild(h)

				if final {
					if exists {
						f.existingFolders = append(f.existingFolders, this)
					} else {
						f.newFolders = append(f.newFolders, this)
					}
				} else {
					nextFolders = append(nextFolders, this)
				}
				return nil
			}

			// Dynamic time delay.
			wait := f.rt.scannerSleeper().Timer(ctx)

			// Get file size, ignore errors.
			item := &ScannerItem{
				Path:       path.Join(f.root, entName),
				Typ:        typ,
				Bucket:     bucket,
				Prefix:     path.Dir(prefix),
				ObjectName: path.Base(entName),
				Debug:      f.dataUsageScannerDebug,
				LifeCycle:  activeLifeCycle,
				Heal:       thisHash.Mod(f.oldCache.Info.NextCycle, f.healObjectSelect/folder.objectHealProbDiv) && f.rt.isErasure(),
			}

			// if the drive belongs to an erasure set
			// that is already being healed, skip the
			// healing attempt on this drive.
			item.Heal = item.Heal && !skipHeal

			summary, err := f.getSize(item)
			if err == types.ErrSkipFile {
				wait() // wait to proceed to next entry.

				return nil
			}

			// successfully read means we have a valid object.

			// Remove filename i.e is the meta file to construct object name
			item.TransformMetaDir()

			// Object already accounted for, remove from heal map,
			// simply because getSize() function already heals the
			// object.
			delete(existing, path.Join(item.Bucket, item.ObjectPath()))

			cache.AddSizes(summary)
			cache.Objects++
			cache.ObjSizes.Add(summary.TotalSize)

			wait() // wait to proceed to next entry.

			return nil
		})
		if err != nil {
			return nil, err
		}

		if f.healObjectSelect == 0 {
			// If we are not scanning, return now.
			f.newCache.ReplaceHashed(thisHash, folder.parent, cache)
			continue
		}

		objAPI, ok := f.rt.objectLayer().(interface {
			GetDisksID(...string) []types.StorageAPI
			HealObjects(context.Context, string, string, madmin.HealOpts, types.HealObjectFn) error
		})
		if !ok || len(f.disks) == 0 {
			continue
		}

		bgSeq, found := f.rt.getHealSequence(BgHealingUUID)
		if !found {
			continue
		}

		// Whatever remains in 'existing' are folders at this level
		// that existed in the previous run but wasn't found now.
		//
		// This may be because of 2 reasons:
		//
		// 1) The folder/object was deleted.
		// 2) We come from another disk and this disk missed the write.
		//
		// We therefore perform a heal check.
		// If that doesn't bring it back we remove the folder and assume it was deleted.
		// This means that the next run will not look for it.
		// How to resolve results.
		resolver := metacache.MetadataResolutionParams{
			DirQuorum: types.GetReadQuorum(len(f.disks)),
			ObjQuorum: types.GetReadQuorum(len(f.disks)),
			Bucket:    "",
		}

		healObjectsPrefix := color.Green("healObjects:")
		for k := range existing {
			bucket, prefix := types.Path2BucketObject(k)
			if f.dataUsageScannerDebug {
				console.Debugf(scannerLogPrefix+" checking disappeared folder: %v/%v\n", bucket, prefix)
			}

			// Dynamic time delay.
			wait := f.rt.scannerSleeper().Timer(ctx)
			resolver.Bucket = bucket

			foundObjs := false
			dangling := false
			ctx, cancel := context.WithCancel(ctx)

			err := f.rt.ListPathRaw(ctx, ListPathRawOptions{
				Disks:          f.disks,
				Bucket:         bucket,
				Path:           prefix,
				Recursive:      true,
				ReportNotFound: true,
				MinDisks:       len(f.disks), // We want full consistency.
				// Weird, maybe transient error.
				Agreed: func(entry metacache.Entry) {
					if f.dataUsageScannerDebug {
						console.Debugf(healObjectsPrefix+" got agreement: %v\n", entry.Name)
					}
				},
				// Some disks have data for this.
				Partial: func(entries metacache.Entries, nAgreed int, errs []error) {
					if f.dataUsageScannerDebug {
						console.Debugf(healObjectsPrefix+" got partial, %d agreed, errs: %v\n", nAgreed, errs)
					}

					// agreed value less than expected quorum
					dangling = nAgreed < resolver.ObjQuorum || nAgreed < resolver.DirQuorum

					// Sleep and reset.
					wait()
					wait = f.rt.scannerSleeper().Timer(ctx)
					entry, ok := entries.Resolve(&resolver)
					if !ok {
						for _, err := range errs {
							if err != nil {
								return
							}
						}

						// If no errors, queue it for healing.
						entry, _ = entries.FirstFound()
					}

					if f.dataUsageScannerDebug {
						console.Debugf(healObjectsPrefix+" resolved to: %v, dir: %v\n", entry.Name, entry.IsDir())
					}

					if entry.IsDir() {
						return
					}
					// We got an entry which we should be able to heal.
					fiv, err := entry.FileInfoVersions(bucket)
					if err != nil {
						err := bgSeq.QueueHealTask(bucket, entry.Name, "", nil, madmin.HealItemObject)
						if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
							f.rt.logIf(ctx, err)
						}
						foundObjs = foundObjs || err == nil
						return
					}
					for _, ver := range fiv.Versions {
						// Sleep and reset.
						wait()
						wait = f.rt.scannerSleeper().Timer(ctx)
						err := bgSeq.QueueHealTask(bucket, fiv.Name, ver.VersionID, nil, madmin.HealItemObject)
						if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
							f.rt.logIf(ctx, err)
						}
						foundObjs = foundObjs || err == nil
					}
				},
				// Too many disks failed.
				Finished: func(errs []error) {
					if f.dataUsageScannerDebug {
						console.Debugf(healObjectsPrefix+" too many errors: %v\n", errs)
					}
					cancel()
				},
			})

			if f.dataUsageScannerDebug && err != nil && err != types.ErrFileNotFound {
				console.Debugf(healObjectsPrefix+" checking returned value %v (%T)\n", err, err)
			}

			// If we found one or more disks with this folder, delete it.
			if err == nil && dangling {
				if f.dataUsageScannerDebug {
					console.Debugf(healObjectsPrefix+" deleting dangling directory %s\n", prefix)
				}

				objAPI.HealObjects(ctx, bucket, prefix, madmin.HealOpts{
					Recursive: true,
					Remove:    healDeleteDangling,
				},
					func(bucket, object, versionID string) error {
						// Wait for each heal as per scanner frequency.
						wait()
						wait = f.rt.scannerSleeper().Timer(ctx)
						return bgSeq.QueueHealTask(bucket, object, versionID, nil, madmin.HealItemObject)
					})
			}

			wait()

			// Add unless healing returned an error.
			if foundObjs {
				this := cachedFolder{name: k, parent: &thisHash, objectHealProbDiv: folder.objectHealProbDiv}
				cache.AddChild(types.HashPath(k))
				if final {
					f.existingFolders = append(f.existingFolders, this)
				} else {
					nextFolders = append(nextFolders, this)
				}
			}
		}
		f.newCache.ReplaceHashed(thisHash, folder.parent, cache)
	}
	return nextFolders, nil
}

// deepScanFolder will deep scan a folder and return the size if no error occurs.
func (f *folderScanner) deepScanFolder(ctx context.Context, folder cachedFolder, skipHeal bool) (*types.DataUsageEntry, error) {
	var cache types.DataUsageEntry

	done := ctx.Done()

	var addDir func(entName string, typ os.FileMode) error
	var dirStack = []string{f.root, folder.name}

	deepScannerLogPrefix := color.Green("deep-scanner:")
	addDir = func(entName string, typ os.FileMode) error {
		select {
		case <-done:
			return types.ErrDoneForNow
		default:
		}

		if typ&os.ModeDir != 0 {
			dirStack = append(dirStack, entName)
			err := types.ReadDirFn(path.Join(dirStack...), addDir)
			dirStack = dirStack[:len(dirStack)-1]
			f.rt.scannerSleeper().Sleep(ctx, dataScannerSleepPerFolder)
			return err
		}

		// Dynamic time delay.
		wait := f.rt.scannerSleeper().Timer(ctx)

		// Get file size, ignore errors.
		dirStack = append(dirStack, entName)
		fileName := path.Join(dirStack...)
		dirStack = dirStack[:len(dirStack)-1]

		bucket, prefix := types.Path2BucketObjectWithBasePath(f.root, fileName)
		var activeLifeCycle *lifecycle.Lifecycle
		if f.oldCache.Info.LifeCycle != nil && f.oldCache.Info.LifeCycle.HasActiveRules(prefix, false) {
			if f.dataUsageScannerDebug {
				console.Debugf(deepScannerLogPrefix+" Prefix %q has active rules\n", prefix)
			}
			activeLifeCycle = f.oldCache.Info.LifeCycle
		}

		item := &ScannerItem{
			Path:       fileName,
			Typ:        typ,
			Bucket:     bucket,
			Prefix:     path.Dir(prefix),
			ObjectName: path.Base(entName),
			Debug:      f.dataUsageScannerDebug,
			LifeCycle:  activeLifeCycle,
			Heal:       types.HashPath(path.Join(prefix, entName)).Mod(f.oldCache.Info.NextCycle, f.healObjectSelect/folder.objectHealProbDiv) && f.rt.isErasure(),
		}

		// if the drive belongs to an erasure set
		// that is already being healed, skip the
		// healing attempt on this drive.
		item.Heal = item.Heal && !skipHeal

		summary, err := f.getSize(item)
		if err == types.ErrSkipFile {
			// Wait to throttle IO
			wait()

			return nil
		}

		f.rt.logIf(ctx, err)
		cache.AddSizes(summary)
		cache.Objects++
		cache.ObjSizes.Add(summary.TotalSize)

		// Wait to throttle IO
		wait()

		return nil
	}
	err := types.ReadDirFn(path.Join(dirStack...), addDir)
	if err != nil {
		return nil, err
	}
	return &cache, nil
}

// ScannerItem represents each file while walking.
type ScannerItem struct {
	Path string
	Typ  os.FileMode

	Bucket     string
	Prefix     string
	ObjectName string
	LifeCycle  *lifecycle.Lifecycle
	Heal       bool
	Debug      bool
}

type GetSizeFn func(item *ScannerItem) (types.SizeSummary, error)

// transformMetaDir will transform a directory to prefix/file.ext
func (i *ScannerItem) ObjectPath() string {
	return path.Join(i.Prefix, i.ObjectName)
}

func (i *ScannerItem) TransformMetaDir() {
	split := strings.Split(i.Prefix, types.SlashSeparator)
	if len(split) > 1 {
		i.Prefix = path.Join(split[:len(split)-1]...)
	} else {
		i.Prefix = ""
	}
	// Object name is last element
	i.ObjectName = split[len(split)-1]
}
