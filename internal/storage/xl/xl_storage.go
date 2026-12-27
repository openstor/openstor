/*
 * MinIO Cloud Storage, (C) 2016-2020 MinIO, Inc.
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
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	pathutil "path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/google/uuid"
	jsoniter "github.com/json-iterator/go"
	"github.com/klauspost/readahead"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/color"
	"github.com/openstor/openstor/pkg/console"
	"github.com/openstor/openstor/pkg/disk"
	"github.com/openstor/openstor/pkg/env"
	xioutil "github.com/openstor/openstor/pkg/ioutil"
	"github.com/openstor/openstor/pkg/osxl"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

const (
	blockSizeLarge = 2 * humanize.MiByte   // Default r/w block size for larger objects.
	blockSizeSmall = 128 * humanize.KiByte // Default r/w block size for smaller objects.

	// On regular files bigger than this;
	readAheadSize = 16 << 20
	// Read this many buffers ahead.
	readAheadBuffers = 4
	// Size of each buffer.
	readAheadBufSize = 1 << 20

	// Small file threshold below which data accompanies metadata from storage layer.
	smallFileThreshold = 128 * humanize.KiByte // Optimized for NVMe/SSDs
	// For hardrives it is possible to set this to a lower value to avoid any
	// spike in latency. But currently we are simply keeping it optimal for SSDs.

	// XL metadata file carries per object metadata.
	XLStorageFormatFile = "xl.meta"
)

// isValidVolname verifies a volname name in accordance with object
// layer requirements.
func isValidVolname(volname string) bool {
	if len(volname) < 3 {
		return false
	}

	if runtime.GOOS == "windows" {
		// Volname shouldn't have reserved characters in Windows.
		return !strings.ContainsAny(volname, `\:*?\"<>|`)
	}

	return true
}

// XLStorage - implements StorageAPI interface.
type XLStorage struct {
	rt         *Runtime
	alignedBuf []byte
	diskPath   string
	endpoint   types.Endpoint

	globalSync bool

	poolLarge sync.Pool
	poolSmall sync.Pool

	rootDisk bool

	diskID string

	// Indexes, will be -1 until assigned a set.
	poolIndex, setIndex, diskIndex int

	formatFileInfo  os.FileInfo
	formatLastCheck time.Time

	diskInfoCache types.TimedValue

	ctx context.Context
	sync.RWMutex
}

// isDirEmpty - returns whether given directory is empty or not.
func (s *XLStorage) isDirEmpty(dirname string) bool {
	entries, err := types.ReadDirN(dirname, 1)
	if err != nil {
		if err != types.ErrFileNotFound {
			s.rt.logIf(s.rt.context(), err)
		}
		return false
	}
	return len(entries) == 0
}

// Initialize a new storage disk.
func NewLocalXLStorage(path string, rt *Runtime) (*XLStorage, error) {
	u := url.URL{Path: path}
	return NewXLStorage(types.Endpoint{
		URL:     &u,
		IsLocal: true,
	}, rt)
}

// Initialize a new storage disk.
func NewXLStorage(ep types.Endpoint, rt *Runtime) (*XLStorage, error) {
	path := ep.Path
	var err error
	if path, err = types.GetValidPath(path); err != nil {
		return nil, err
	}

	var rootDisk bool
	if env.Get("OPENSTOR_CI_CD", "") != "" {
		rootDisk = true
	} else {
		if IsDocker() || IsKubernetes() {
			// Start with overlay "/" to check if
			// possible the path has device id as
			// "overlay" that would mean the path
			// is emphemeral and we should treat it
			// as root disk from the baremetal
			// terminology.
			rootDisk, err = disk.IsRootDisk(path, types.SlashSeparator)
			if err != nil {
				return nil, err
			}
			if !rootDisk {
				// No root disk was found, its possible that
				// path is referenced at "/etc/hosts" which has
				// different device ID that points to the original
				// "/" on the host system, fall back to that instead
				// to verify of the device id is same.
				rootDisk, err = disk.IsRootDisk(path, "/etc/hosts")
				if err != nil {
					return nil, err
				}
			}

		} else {
			// On baremetal setups its always "/" is the root disk.
			rootDisk, err = disk.IsRootDisk(path, types.SlashSeparator)
			if err != nil {
				return nil, err
			}
		}
	}

	p := &XLStorage{
		rt:         rt,
		alignedBuf: disk.AlignedBlock(4096),
		diskPath:   path,
		endpoint:   ep,
		poolLarge: sync.Pool{
			New: func() interface{} {
				b := disk.AlignedBlock(blockSizeLarge)
				return &b
			},
		},
		poolSmall: sync.Pool{
			New: func() interface{} {
				b := disk.AlignedBlock(blockSizeSmall)
				return &b
			},
		},
		globalSync: env.Get(config.EnvFSOSync, config.EnableOff) == config.EnableOn,
		ctx:        rt.context(),
		rootDisk:   rootDisk,
		poolIndex:  -1,
		setIndex:   -1,
		diskIndex:  -1,
	}

	_, _ = rand.Read(p.alignedBuf)

	// Create all necessary bucket folders if possible.
	if err = p.MakeVolBulk(context.TODO(), types.OpenStorMetaBucket, types.OpenStorMetaTmpBucket, types.OpenStorMetaMultipartBucket, types.DataUsageBucket); err != nil {
		return nil, err
	}

	// Check if backend is writable and supports O_DIRECT
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpFile := ".writable-check-" + hex.EncodeToString(rnd[:]) + ".tmp"
	filePath := types.PathJoin(p.diskPath, types.OpenStorMetaTmpBucket, tmpFile)
	w, err := disk.OpenFileDirectIO(filePath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0666)
	if err != nil {
		return p, err
	}
	if _, err = w.Write(p.alignedBuf[:]); err != nil {
		w.Close()
		return p, err
	}
	w.Close()
	defer rt.Remove(filePath)

	// Success.
	return p, nil
}

// Implements stringer compatible interface.
func (s *XLStorage) String() string {
	return s.diskPath
}

func (s *XLStorage) Hostname() string {
	return s.endpoint.Host
}

func (s *XLStorage) Endpoint() types.Endpoint {
	return s.endpoint
}

func (*XLStorage) Close() error {
	return nil
}

func (s *XLStorage) IsOnline() bool {
	return true
}

func (s *XLStorage) IsLocal() bool {
	return true
}

// Retrieve location indexes.
func (s *XLStorage) GetDiskLoc() (poolIdx, setIdx, diskIdx int) {
	s.RLock()
	defer s.RUnlock()
	// If unset, see if we can locate it.
	if s.poolIndex < 0 || s.setIndex < 0 || s.diskIndex < 0 {
		if s.rt != nil && s.rt.LookupDiskLoc != nil {
			pool, set, disk := s.rt.LookupDiskLoc(s.diskID)
			if pool >= 0 && set >= 0 && disk >= 0 {
				return pool, set, disk
			}
		}
		return -1, -1, -1
	}
	return s.poolIndex, s.setIndex, s.diskIndex
}

// Set location indexes.
func (s *XLStorage) SetDiskLoc(poolIdx, setIdx, diskIdx int) {
	s.poolIndex = poolIdx
	s.setIndex = setIdx
	s.diskIndex = diskIdx
}

func (s *XLStorage) Healing() *types.HealingTracker {
	healingFile := types.PathJoin(s.diskPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, types.HealingTrackerFilename)
	b, err := os.ReadFile(healingFile)
	if err != nil {
		return nil
	}
	var h types.HealingTracker
	_, err = h.UnmarshalMsg(b)
	s.rt.logIf(s.rt.context(), err)
	return &h
}

func (s *XLStorage) NSScanner(ctx context.Context, cache types.DataUsageCache) (types.DataUsageCache, error) {
	if !types.ValidStorageScannerCache(cache) {
		return types.DataUsageCache{}, types.ErrFileAccessDenied
	}
	var lc *lifecycle.Lifecycle
	var err error

	// Check if the current bucket has a configured lifecycle policy
	if s.rt != nil {
		lc, err = s.rt.lifecycleGet(cache.Info.Name)
		if err == nil && lc != nil && lc.HasActiveRules("", true) {
			cache.Info.LifeCycle = lc
			if s.rt.debug() {
				console.Debugln(color.Green("scannerDisk:") + " lifecycle: Active rules found")
			}
		}
	}

	// return initialized object layer
	objAPI := s.rt.objectLayer()
	healOpts := s.rt.healConfig()

	dataUsageInfo, err := s.rt.ScanDataFolder(ctx, s.diskPath, cache, func(item *ScannerItem) (types.SizeSummary, error) {
		// Look for `meta` at the leaf.
		if !strings.HasSuffix(item.Path, types.SlashSeparator+XLStorageFormatFile) {
			return types.SizeSummary{}, types.ErrSkipFile
		}

		buf, err := xioutil.ReadFile(item.Path)
		if err != nil {
			if s.rt.debug() {
				console.Debugf(color.Green("scannerBucket:")+" object path missing: %v: %w\n", item.Path, err)
			}
			return types.SizeSummary{}, types.ErrSkipFile
		}

		// Remove filename which is the meta file.
		item.TransformMetaDir()

		fivs, err := xlmeta.GetFileInfoVersions(buf, item.Bucket, item.ObjectPath())
		if err != nil {
			if s.rt.debug() {
				console.Debugf(color.Green("scannerBucket:")+" reading meta failed: %v: %w\n", item.Path, err)
			}
			return types.SizeSummary{}, types.ErrSkipFile
		}

		var totalSize int64

		sizeS := types.SizeSummary{}
		for _, version := range fivs.Versions {
			oi := s.rt.objectInfo(version, item.Bucket, item.ObjectPath())
			if objAPI != nil {
				totalSize += s.rt.applyActions(ctx, objAPI, item, oi, healOpts.Bitrot)
				s.rt.healReplication(ctx, objAPI, item, oi.Clone(), &sizeS)
			}
		}
		sizeS.TotalSize = totalSize
		return sizeS, nil
	})

	if err != nil {
		return dataUsageInfo, err
	}

	dataUsageInfo.Info.LastUpdate = time.Now()
	return dataUsageInfo, nil
}

// DiskInfo provides current information about disk space usage,
// total free inodes and underlying filesystem.
func (s *XLStorage) DiskInfo(context.Context) (info types.DiskInfo, err error) {
	s.diskInfoCache.Once.Do(func() {
		s.diskInfoCache.TTL = time.Second
		s.diskInfoCache.Update = func() (interface{}, error) {
			dcinfo := types.DiskInfo{
				RootDisk:  s.rootDisk,
				MountPath: s.diskPath,
				Endpoint:  s.endpoint.String(),
			}
			di, err := types.GetDiskInfo(s.diskPath)
			if err != nil {
				return dcinfo, err
			}
			dcinfo.Total = di.Total
			dcinfo.Free = di.Free
			dcinfo.Used = di.Used
			dcinfo.UsedInodes = di.Files - di.Ffree
			dcinfo.FSType = di.FSType

			diskID, err := s.GetDiskID()
			if errors.Is(err, types.ErrUnformattedDisk) {
				// if we found an unformatted disk then
				// healing is automatically true.
				dcinfo.Healing = true
			} else {
				// Check if the disk is being healed if GetDiskID
				// returned any error other than fresh disk
				dcinfo.Healing = s.Healing() != nil
			}

			dcinfo.ID = diskID
			return dcinfo, err
		}
	})

	v, err := s.diskInfoCache.Get()
	info = v.(types.DiskInfo)
	return info, err
}

// GetVolDir - will convert incoming volume names to
// corresponding valid volume names on the backend in a platform
// compatible way for all operating systems. If volume is not found
// an error is generated.
func (s *XLStorage) GetVolDir(volume string) (string, error) {
	if volume == "" || !types.ValidStoragePath(volume) {
		return "", types.ErrVolumeNotFound
	}
	volumeDir := types.PathJoin(s.diskPath, volume)
	if !types.StoragePathWithin(s.diskPath, volumeDir) || filepath.Clean(volumeDir) == filepath.Clean(s.diskPath) {
		return "", types.ErrVolumeNotFound
	}
	return volumeDir, nil
}

// GetDiskID - returns the cached disk uuid
func (s *XLStorage) GetDiskID() (string, error) {
	s.RLock()
	diskID := s.diskID
	fileInfo := s.formatFileInfo
	lastCheck := s.formatLastCheck
	s.RUnlock()

	// check if we have a valid disk ID that is less than 1 second old.
	if fileInfo != nil && diskID != "" && time.Since(lastCheck) <= time.Second {
		return diskID, nil
	}

	s.Lock()
	// If somebody else updated the disk ID and changed the time, return what they got.
	if !lastCheck.IsZero() && !s.formatLastCheck.Equal(lastCheck) && diskID != "" {
		s.Unlock()
		// Somebody else got the lock first.
		return diskID, nil
	}
	s.Unlock()

	formatFile := types.PathJoin(s.diskPath, types.OpenStorMetaBucket, types.FormatConfigFile)
	fi, err := s.rt.Lstat(formatFile)
	if err != nil {
		// If the disk is still not initialized.
		if types.IsNotExist(err) {
			if err = s.rt.Access(s.diskPath); err == nil {
				// Disk is present but missing `format.json`
				return "", types.ErrUnformattedDisk
			}
			if types.IsNotExist(err) {
				return "", types.ErrDiskNotFound
			} else if types.IsPermission(err) {
				return "", types.ErrDiskAccessDenied
			}
			s.rt.logIf(s.rt.context(), err) // log unexpected errors
			return "", types.ErrCorruptedFormat
		} else if types.IsPermission(err) {
			return "", types.ErrDiskAccessDenied
		}
		s.rt.logIf(s.rt.context(), err) // log unexpected errors
		return "", types.ErrCorruptedFormat
	}

	if xioutil.SameFile(fi, fileInfo) && diskID != "" {
		s.Lock()
		// If the file has not changed, just return the cached diskID information.
		s.formatLastCheck = time.Now()
		s.Unlock()
		return diskID, nil
	}

	b, err := xioutil.ReadFile(formatFile)
	if err != nil {
		// If the disk is still not initialized.
		if types.IsNotExist(err) {
			if err = s.rt.Access(s.diskPath); err == nil {
				// Disk is present but missing `format.json`
				return "", types.ErrUnformattedDisk
			}
			if types.IsNotExist(err) {
				return "", types.ErrDiskNotFound
			} else if types.IsPermission(err) {
				return "", types.ErrDiskAccessDenied
			}
			s.rt.logIf(s.rt.context(), err) // log unexpected errors
			return "", types.ErrCorruptedFormat
		} else if types.IsPermission(err) {
			return "", types.ErrDiskAccessDenied
		}
		s.rt.logIf(s.rt.context(), err) // log unexpected errors
		return "", types.ErrCorruptedFormat
	}

	format := &FormatErasureV3{}
	var json = jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(b, &format); err != nil {
		s.rt.logIf(s.rt.context(), err) // log unexpected errors
		return "", types.ErrCorruptedFormat
	}

	s.Lock()
	defer s.Unlock()
	s.diskID = format.Erasure.This
	s.formatFileInfo = fi
	s.formatLastCheck = time.Now()
	return s.diskID, nil
}

// Make a volume entry.
func (s *XLStorage) SetDiskID(_ string) {
	// NO-OP for XLStorage as it is handled either by XLStorageDiskIDCheck{} for local disks or
	// storage rest server for remote disks.
}

func (s *XLStorage) MakeVolBulk(ctx context.Context, volumes ...string) error {
	// Preflight the entire batch before the first mkdir.
	for _, volume := range volumes {
		if _, err := s.GetVolDir(volume); err != nil {
			return err
		}
	}
	for _, volume := range volumes {
		if err := s.MakeVol(ctx, volume); err != nil {
			if errors.Is(err, types.ErrDiskAccessDenied) {
				return types.ErrDiskAccessDenied
			}
		}
	}
	return nil
}

// Make a volume entry.
func (s *XLStorage) MakeVol(_ context.Context, volume string) error {
	if !isValidVolname(volume) {
		return types.ErrInvalidArgument
	}

	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return err
	}

	if err = s.rt.Access(volumeDir); err != nil {
		// Volume does not exist we proceed to create.
		if types.IsNotExist(err) {
			// Make a volume entry, with mode 0777 mkdir honors system umask.
			err = types.ReliableMkdirAll(volumeDir, 0777)
		}
		if types.IsPermission(err) {
			return types.ErrDiskAccessDenied
		} else if types.IsSysErrIO(err) {
			return types.ErrFaultyDisk
		}
		return err
	}

	// Stat succeeds we return errVolumeExists.
	return types.ErrVolumeExists
}

// ListVols - list volumes.
func (s *XLStorage) ListVols(context.Context) (volsInfo []types.VolInfo, err error) {
	return listVols(s.diskPath)
}

// List all the volumes from diskPath.
func listVols(dirPath string) ([]types.VolInfo, error) {
	if err := types.CheckPathLength(dirPath); err != nil {
		return nil, err
	}
	entries, err := types.ReadDir(dirPath)
	if err != nil {
		return nil, types.ErrDiskNotFound
	}
	volsInfo := make([]types.VolInfo, 0, len(entries))
	for _, entry := range entries {
		if !types.HasSuffix(entry, types.SlashSeparator) || !isValidVolname(pathutil.Clean(entry)) {
			// Skip if entry is neither a directory not a valid volume name.
			continue
		}
		volsInfo = append(volsInfo, types.VolInfo{
			Name: pathutil.Clean(entry),
		})
	}
	return volsInfo, nil
}

// StatVol - get volume info.
func (s *XLStorage) StatVol(_ context.Context, volume string) (vol types.VolInfo, err error) {
	// Verify if volume is valid and it exists.
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return types.VolInfo{}, err
	}

	// Stat a volume entry.
	var st os.FileInfo
	st, err = s.rt.Lstat(volumeDir)
	if err != nil {
		switch {
		case types.IsNotExist(err):
			return types.VolInfo{}, types.ErrVolumeNotFound
		case types.IsPermission(err):
			return types.VolInfo{}, types.ErrDiskAccessDenied
		case types.IsSysErrIO(err):
			return types.VolInfo{}, types.ErrFaultyDisk
		default:
			return types.VolInfo{}, err
		}
	}
	// As os.Lstat() doesn't carry other than ModTime(), use ModTime()
	// as CreatedTime.
	createdTime := st.ModTime()
	return types.VolInfo{
		Name:    volume,
		Created: createdTime,
	}, nil
}

// DeleteVol - delete a volume.
func (s *XLStorage) DeleteVol(_ context.Context, volume string, forceDelete bool) (err error) {
	// Verify if volume is valid and it exists.
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return err
	}

	if forceDelete {
		err = s.rt.RemoveAll(volumeDir)
	} else {
		err = s.rt.Remove(volumeDir)
	}

	if err != nil {
		switch {
		case types.IsNotExist(err):
			return types.ErrVolumeNotFound
		case types.IsSysErrNotEmpty(err):
			return types.ErrVolumeNotEmpty
		case types.IsPermission(err):
			return types.ErrDiskAccessDenied
		case types.IsSysErrIO(err):
			return types.ErrFaultyDisk
		default:
			return err
		}
	}
	return nil
}

//nolint:unused
func (s *XLStorage) isLeaf(volume string, leafPath string) bool {
	if !types.ValidStoragePath(leafPath) {
		return false
	}
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return false
	}

	if err = s.rt.Access(types.PathJoin(volumeDir, leafPath, XLStorageFormatFile)); err == nil {
		return true
	}
	return false
}

// ListDir - return all the entries at the given directory path.
// If an entry is a directory it will be returned with a trailing SlashSeparator.
func (s *XLStorage) ListDir(_ context.Context, volume, dirPath string, count int) (entries []string, err error) {
	if !types.ValidStoragePath(dirPath) {
		return nil, types.ErrFileAccessDenied
	}
	// Verify if volume is valid and it exists.
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return nil, err
	}

	dirPathAbs := types.PathJoin(volumeDir, dirPath)
	if count > 0 {
		entries, err = types.ReadDirN(dirPathAbs, count)
	} else {
		entries, err = types.ReadDir(dirPathAbs)
	}
	if err != nil {
		if err == types.ErrFileNotFound {
			if ierr := s.rt.Access(volumeDir); ierr != nil {
				if types.IsNotExist(ierr) {
					return nil, types.ErrVolumeNotFound
				} else if types.IsSysErrIO(ierr) {
					return nil, types.ErrFaultyDisk
				}
			}
		}
		return nil, err
	}

	return entries, nil
}

// DeleteVersions deletes slice of versions, it can be same object
// or multiple objects.
func (s *XLStorage) DeleteVersions(ctx context.Context, volume string, versions []types.FileInfo) []error {
	// Reject a bad late entry without deleting an earlier valid one.
	_, validationErr := s.GetVolDir(volume)
	if validationErr == nil {
		validationErr = types.ValidateStorageVersions(versions)
	}
	if validationErr != nil {
		errs := make([]error, len(versions))
		for i := range errs {
			errs[i] = validationErr
		}
		return errs
	}
	errs := make([]error, len(versions))

	for i, version := range versions {
		if err := s.DeleteVersion(ctx, volume, version.Name, version, false); err != nil {
			errs[i] = err
		}
	}

	return errs
}

// DeleteVersion - deletes FileInfo metadata for path at `meta`. forceDelMarker
// will force creating a new `meta` to create a new delete marker
func (s *XLStorage) DeleteVersion(ctx context.Context, volume, path string, fi types.FileInfo, forceDelMarker bool) error {
	if err := types.ValidateStorageFileInfo(fi, false); err != nil {
		return err
	}
	if !types.ValidStoragePath(path) {
		return types.ErrFileAccessDenied
	}
	if types.HasSuffix(path, types.SlashSeparator) {
		return s.Delete(ctx, volume, path, false)
	}

	buf, err := s.ReadAll(ctx, volume, types.PathJoin(path, XLStorageFormatFile))
	if err != nil {
		if err != types.ErrFileNotFound {
			return err
		}
		if fi.Deleted && forceDelMarker {
			// Create a new meta with a delete marker in it
			return s.WriteMetadata(ctx, volume, path, fi)
		}
		if fi.VersionID != "" {
			return types.ErrFileVersionNotFound
		}
		return types.ErrFileNotFound
	}

	if len(buf) == 0 {
		return types.ErrFileCorrupt
	}

	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return err
	}

	if !osxl.IsFormat(buf) {
		return types.ErrFileCorrupt
	}

	var xlMeta xlmeta.XLMetaV2
	if err = xlMeta.Load(buf); err != nil {
		return types.ErrFileCorrupt
	}

	dataDir, lastVersion, err := xlMeta.DeleteVersion(fi)
	if err != nil {
		return err
	}

	// transitioned objects maintains metadata on the source cluster. When transition
	// status is set, update the metadata to disk.
	if !lastVersion || fi.TransitionStatus != "" {
		var dataPath string
		// when data-dir is specified. Transition leverages existing DeleteObject
		// api call to mark object as deleted. When object is pending transition,
		// just update the metadata and avoid deleting data dir.
		if dataDir != "" && fi.TransitionStatus != lifecycle.TransitionPending {
			dataPath = types.PathJoin(volumeDir, path, dataDir)
			if err = types.CheckPathLength(dataPath); err != nil {
				return err
			}
		}

		buf, err = xlMeta.AppendTo(nil)
		if err != nil {
			return err
		}

		if fi.TransitionStatus != "" {
			err = s.writeTransitionMetadata(ctx, volume, path, buf)
		} else {
			err = s.WriteAll(ctx, volume, types.PathJoin(path, XLStorageFormatFile), buf)
		}
		if err != nil {
			return err
		}
		// The durable reference is committed before local data is removed.
		// A failed cleanup leaves a readable remote object and can be retried.
		if dataPath != "" {
			if err = types.RenameAll(dataPath, pathutil.Join(s.diskPath, types.OpenStorMetaTmpDeletedBucket, types.MustGetUUID())); err != nil && err != types.ErrFileNotFound {
				return err
			}
		}
		return nil
	}

	// Move everything to trash.
	filePath := types.RetainSlash(types.PathJoin(volumeDir, path))
	if err = types.CheckPathLength(filePath); err != nil {
		return err
	}
	err = types.RenameAll(filePath, pathutil.Join(s.diskPath, types.OpenStorMetaTmpDeletedBucket, types.MustGetUUID()))

	// Delete parents if needed.
	filePath = types.RetainSlash(pathutil.Dir(types.PathJoin(volumeDir, path)))
	if filePath == types.RetainSlash(volumeDir) {
		return err
	}
	s.deleteFile(volumeDir, filePath, false)
	return err
}

// writeTransitionMetadata preserves the old metadata (including inline data)
// when a transition write fails. A truncated meta must never discard the
// only local copy before the remote reference has been committed.
func (s *XLStorage) writeTransitionMetadata(ctx context.Context, volume, object string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	temporary := types.PathJoin(object, ".transition-"+types.MustGetUUID()+".xl.meta")
	defer s.Delete(context.Background(), volume, temporary, false)
	if err := s.WriteAll(ctx, volume, temporary, data); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.RenameFile(ctx, volume, temporary, volume, types.PathJoin(object, XLStorageFormatFile))
}

// Updates only metadata for a given version.
func (s *XLStorage) UpdateMetadata(ctx context.Context, volume, path string, patch types.MetadataPatch) error {
	fi := patch.FileInfo
	if err := types.ValidateStorageFileInfo(fi, false); err != nil {
		return err
	}
	if !types.ValidStoragePath(path) {
		return types.ErrFileAccessDenied
	}
	if len(fi.Metadata) == 0 && len(patch.DeleteMetadataKeys) == 0 && fi.ModTime.IsZero() {
		return types.ErrInvalidArgument
	}

	buf, err := s.ReadAll(ctx, volume, types.PathJoin(path, XLStorageFormatFile))
	if err != nil {
		if err == types.ErrFileNotFound {
			if fi.VersionID != "" {
				return types.ErrFileVersionNotFound
			}
		}
		return err
	}

	if len(buf) == 0 || !osxl.IsFormat(buf) {
		return types.ErrFileCorrupt
	}

	var xlMeta xlmeta.XLMetaV2
	if err = xlMeta.Load(buf); err != nil {
		s.rt.logIf(ctx, err)
		return types.ErrFileCorrupt
	}

	if err = xlMeta.UpdateObjectVersionWithDeletions(fi, patch.DeleteMetadataKeys); err != nil {
		return err
	}

	buf, err = xlMeta.AppendTo(nil)
	if err != nil {
		return err
	}

	if fi.TransitionStatus != "" {
		return s.writeTransitionMetadata(ctx, volume, path, buf)
	}
	return s.WriteAll(ctx, volume, types.PathJoin(path, XLStorageFormatFile), buf)
}

// WriteMetadata - writes FileInfo metadata for path at `meta`
func (s *XLStorage) WriteMetadata(ctx context.Context, volume, path string, fi types.FileInfo) error {
	if err := types.ValidateStorageFileInfo(fi, true); err != nil {
		return err
	}
	if !types.ValidStoragePath(path) {
		return types.ErrFileAccessDenied
	}
	return s.writeMetadata(ctx, volume, path, fi, false)
}

// RepairMetadata is the explicit quorum-validated healing path. Ordinary
// writes must never use it to overwrite corrupt metadata.
func (s *XLStorage) RepairMetadata(ctx context.Context, volume, path string, fi types.FileInfo) error {
	return s.writeMetadata(ctx, volume, path, fi, true)
}

func (s *XLStorage) writeMetadata(ctx context.Context, volume, path string, fi types.FileInfo, repair bool) error {
	if err := types.ValidateStorageFileInfo(fi, true); err != nil {
		return err
	}
	if !types.ValidStoragePath(path) {
		return types.ErrFileAccessDenied
	}
	buf, readErr := s.ReadAll(ctx, volume, types.PathJoin(path, XLStorageFormatFile))
	exists := readErr == nil
	if readErr != nil && readErr != types.ErrFileNotFound {
		return readErr
	}

	var xlMeta xlmeta.XLMetaV2
	if exists {
		if len(buf) == 0 || !osxl.IsFormat(buf) {
			if !repair {
				return types.ErrFileCorrupt
			}
			exists = false
		} else if err := xlMeta.Load(buf); err != nil {
			s.rt.logIf(ctx, err)
			if !repair {
				return types.ErrFileCorrupt
			}
			exists = false
		}
	}
	var err error
	if !exists {
		xlMeta, err = xlmeta.NewXLMetaV2(fi)
		if err != nil {
			s.rt.logIf(ctx, err)
			return err
		}
	} else if err = xlMeta.AddVersion(fi); err != nil {
		s.rt.logIf(ctx, err)
		return err
	}
	buf, err = xlMeta.AppendTo(nil)
	if err != nil {
		s.rt.logIf(ctx, err)
		return err
	}
	if fi.TransitionStatus != "" {
		return s.writeTransitionMetadata(ctx, volume, path, buf)
	}
	return s.WriteAll(ctx, volume, types.PathJoin(path, XLStorageFormatFile), buf)
}

// ReadVersion - reads metadata and returns FileInfo at path `meta`
// for all objects less than `32KiB` this call returns data as well
// along with metadata.
func (s *XLStorage) ReadVersion(ctx context.Context, volume, path, versionID string, readData bool) (fi types.FileInfo, err error) {
	if !types.ValidStoragePath(path) {
		return types.FileInfo{}, types.ErrFileAccessDenied
	}
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return fi, err
	}

	buf, err := s.ReadAll(ctx, volume, types.PathJoin(path, XLStorageFormatFile))
	if err != nil {
		if err == types.ErrFileNotFound {
			if versionID != "" {
				return fi, types.ErrFileVersionNotFound
			}
			return fi, types.ErrFileNotFound
		}
		return fi, err
	}

	if len(buf) == 0 {
		if versionID != "" {
			return fi, types.ErrFileVersionNotFound
		}
		return fi, types.ErrFileNotFound
	}

	fi, err = xlmeta.GetFileInfo(buf, volume, path, versionID, readData)
	if err != nil {
		return fi, err
	}
	if err := types.ValidateStorageFileInfo(fi, true); err != nil {
		return types.FileInfo{}, err
	}

	if readData {
		if len(fi.Data) > 0 || fi.Size == 0 {
			return fi, nil
		}

		// Reading data for small objects when
		// - object has not yet transitioned
		// - object size lesser than 128KiB
		// - object has maximum of 1 parts
		if fi.TransitionStatus == "" && fi.DataDir != "" && fi.Size <= smallFileThreshold && len(fi.Parts) == 1 {
			// Enable O_DIRECT optionally only if drive supports it.
			requireDirectIO := s.rt.storageClass().GetDMA() == storageclass.DMAReadWrite
			partPath := fmt.Sprintf("part.%d", fi.Parts[0].Number)
			fi.Data, err = s.readAllData(volumeDir, types.PathJoin(volumeDir, path, fi.DataDir, partPath), requireDirectIO)
			if err != nil {
				return types.FileInfo{}, err
			}
		}
	}

	return fi, nil
}

func (s *XLStorage) readAllData(volumeDir string, filePath string, requireDirectIO bool) (buf []byte, err error) {
	var r io.ReadCloser
	if requireDirectIO {
		var f *os.File
		f, err = disk.OpenFileDirectIO(filePath, readMode, 0666)
		r = &odirectReader{f, nil, nil, true, true, s, nil}
	} else {
		r, err = s.rt.OpenFile(filePath, readMode, 0)
	}
	if err != nil {
		if types.IsNotExist(err) {
			// Check if the object doesn't exist because its bucket
			// is missing in order to return the correct error.
			if err = s.rt.Access(volumeDir); err != nil && types.IsNotExist(err) {
				return nil, types.ErrVolumeNotFound
			}
			return nil, types.ErrFileNotFound
		} else if types.IsPermission(err) {
			return nil, types.ErrFileAccessDenied
		} else if types.IsSysErrNotDir(err) || types.IsSysErrIsDir(err) {
			return nil, types.ErrFileNotFound
		} else if types.IsSysErrHandleInvalid(err) {
			// This case is special and needs to be handled for windows.
			return nil, types.ErrFileNotFound
		} else if types.IsSysErrIO(err) {
			return nil, types.ErrFaultyDisk
		} else if types.IsSysErrTooManyFiles(err) {
			return nil, types.ErrTooManyOpenFiles
		} else if types.IsSysErrInvalidArg(err) {
			st, _ := s.rt.Lstat(filePath)
			if st != nil && st.IsDir() {
				// Linux returns InvalidArg for directory O_DIRECT
				// we need to keep this fallback code to return correct
				// errors upwards.
				return nil, types.ErrFileNotFound
			}
			return nil, types.ErrUnsupportedDisk
		}
		return nil, err
	}

	defer r.Close()
	buf, err = io.ReadAll(r)
	if err != nil {
		err = types.ToFileErr(err)
	}

	return buf, err
}

// ReadAll reads from r until an error or EOF and returns the data it read.
// A successful call returns err == nil, not err == EOF. Because ReadAll is
// defined to read from src until EOF, it does not treat an EOF from Read
// as an error to be reported.
// This API is meant to be used on files which have small memory footprint, do
// not use this on large files as it would cause server to crash.
func (s *XLStorage) ReadAll(_ context.Context, volume string, path string) (buf []byte, err error) {
	if !types.ValidStoragePath(path) {
		return nil, types.ErrFileAccessDenied
	}
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return nil, err
	}

	// Validate file path length, before reading.
	filePath := types.PathJoin(volumeDir, path)
	if err = types.CheckPathLength(filePath); err != nil {
		return nil, err
	}

	requireDirectIO := s.rt.storageClass().GetDMA() == storageclass.DMAReadWrite
	return s.readAllData(volumeDir, filePath, requireDirectIO)
}

// ReadFile reads exactly len(buf) bytes into buf. It returns the
// number of bytes copied. The error is EOF only if no bytes were
// read. On return, n == len(buf) if and only if err == nil. n == 0
// for io.EOF.
//
// If an EOF happens after reading some but not all the bytes,
// ReadFile returns ErrUnexpectedEOF.
//
// If the BitrotVerifier is not nil or not verified ReadFile
// tries to verify whether the disk has bitrot.
//
// Additionally ReadFile also starts reading from an offset. ReadFile
// semantics are same as io.ReadFull.
func (s *XLStorage) ReadFile(_ context.Context, volume string, path string, offset int64, buffer []byte, verifier *types.BitrotVerifier) (int64, error) {
	if verifier != nil && !verifier.Algorithm().Available() {
		return 0, types.ErrFileCorrupt
	}
	if !types.ValidStoragePath(path) {
		return 0, types.ErrFileAccessDenied
	}
	if offset < 0 {
		return 0, types.ErrInvalidArgument
	}

	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return 0, err
	}

	var n int

	// Stat a volume entry.
	if err = s.rt.Access(volumeDir); err != nil {
		if types.IsNotExist(err) {
			return 0, types.ErrVolumeNotFound
		} else if types.IsSysErrIO(err) {
			return 0, types.ErrFaultyDisk
		} else if types.IsPermission(err) {
			return 0, types.ErrFileAccessDenied
		}
		return 0, err
	}

	// Validate effective path length before reading.
	filePath := types.PathJoin(volumeDir, path)
	if err = types.CheckPathLength(filePath); err != nil {
		return 0, err
	}

	// Open the file for reading.
	file, err := s.rt.Open(filePath)
	if err != nil {
		switch {
		case types.IsNotExist(err):
			return 0, types.ErrFileNotFound
		case types.IsPermission(err):
			return 0, types.ErrFileAccessDenied
		case types.IsSysErrNotDir(err):
			return 0, types.ErrFileAccessDenied
		case types.IsSysErrIO(err):
			return 0, types.ErrFaultyDisk
		case types.IsSysErrTooManyFiles(err):
			return 0, types.ErrTooManyOpenFiles
		default:
			return 0, err
		}
	}

	// Close the file descriptor.
	defer file.Close()

	st, err := file.Stat()
	if err != nil {
		return 0, err
	}

	// Verify it is a regular file, otherwise subsequent Seek is
	// undefined.
	if !st.Mode().IsRegular() {
		return 0, types.ErrIsNotRegular
	}

	if verifier == nil {
		n, err = file.ReadAt(buffer, offset)
		return int64(n), err
	}

	h := verifier.Algorithm().New()
	if _, err = io.Copy(h, io.LimitReader(file, offset)); err != nil {
		return 0, err
	}

	if n, err = io.ReadFull(file, buffer); err != nil {
		return int64(n), err
	}

	if _, err = h.Write(buffer); err != nil {
		return 0, err
	}

	if _, err = io.Copy(h, file); err != nil {
		return 0, err
	}

	if !bytes.Equal(h.Sum(nil), verifier.Sum()) {
		return 0, types.ErrFileCorrupt
	}

	return int64(len(buffer)), nil
}

func (s *XLStorage) openFile(filePath string, mode int) (f *os.File, err error) {
	// Create top level directories if they don't exist.
	// with mode 0777 mkdir honors system umask.
	if err = types.MkdirAll(pathutil.Dir(filePath), 0777); err != nil {
		return nil, types.ToFileErr(err)
	}

	w, err := s.rt.OpenFile(filePath, mode|writeMode, 0666)
	if err != nil {
		// File path cannot be verified since one of the parents is a file.
		switch {
		case types.IsSysErrIsDir(err):
			return nil, types.ErrIsNotRegular
		case types.IsPermission(err):
			return nil, types.ErrFileAccessDenied
		case types.IsSysErrIO(err):
			return nil, types.ErrFaultyDisk
		case types.IsSysErrTooManyFiles(err):
			return nil, types.ErrTooManyOpenFiles
		default:
			return nil, err
		}
	}

	return w, nil
}

// To support O_DIRECT reads for erasure backends.
type odirectReader struct {
	f         *os.File
	buf       []byte
	bufp      *[]byte
	freshRead bool
	smallFile bool
	s         *XLStorage
	err       error
}

// Read - Implements Reader interface.
func (o *odirectReader) Read(buf []byte) (n int, err error) {
	if o.err != nil && (len(o.buf) == 0 || o.freshRead) {
		return 0, o.err
	}
	if o.buf == nil {
		if o.smallFile {
			o.bufp = o.s.poolSmall.Get().(*[]byte)
		} else {
			o.bufp = o.s.poolLarge.Get().(*[]byte)
		}
	}
	if o.freshRead {
		o.buf = *o.bufp
		n, err = o.f.Read(o.buf)
		if err != nil && err != io.EOF {
			if types.IsSysErrInvalidArg(err) {
				if err = disk.DisableDirectIO(o.f); err != nil {
					o.err = err
					return n, err
				}
				n, err = o.f.Read(o.buf)
			}
			if err != nil && err != io.EOF {
				o.err = err
				return n, err
			}
		}
		if n == 0 {
			// err is likely io.EOF
			o.err = err
			return n, err
		}
		o.err = err
		o.buf = o.buf[:n]
		o.freshRead = false
	}
	if len(buf) >= len(o.buf) {
		n = copy(buf, o.buf)
		o.freshRead = true
		return n, o.err
	}
	n = copy(buf, o.buf)
	o.buf = o.buf[n:]
	// There is more left in buffer, do not return any EOF yet.
	return n, nil
}

// Close - Release the buffer and close the file.
func (o *odirectReader) Close() error {
	if o.smallFile {
		o.s.poolSmall.Put(o.bufp)
	} else {
		o.s.poolLarge.Put(o.bufp)
	}
	return o.f.Close()
}

// ReadFileStream - Returns the read stream of the file.
func (s *XLStorage) ReadFileStream(_ context.Context, volume, path string, offset, length int64) (io.ReadCloser, error) {
	if offset < 0 || length < 0 || offset > int64(^uint64(0)>>1)-length {
		return nil, types.ErrInvalidArgument
	}
	if !types.ValidStoragePath(path) {
		return nil, types.ErrFileAccessDenied
	}
	if offset < 0 {
		return nil, types.ErrInvalidArgument
	}

	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return nil, err
	}

	// Validate effective path length before reading.
	filePath := types.PathJoin(volumeDir, path)
	if err = types.CheckPathLength(filePath); err != nil {
		return nil, err
	}

	var file *os.File
	// O_DIRECT only supported if offset is zero
	if offset == 0 && s.rt.storageClass().GetDMA() == storageclass.DMAReadWrite {
		file, err = disk.OpenFileDirectIO(filePath, readMode, 0666)
	} else {
		// Open the file for reading.
		file, err = s.rt.OpenFile(filePath, readMode, 0666)
	}
	if err != nil {
		switch {
		case types.IsNotExist(err):
			if err = s.rt.Access(volumeDir); err != nil && types.IsNotExist(err) {
				return nil, types.ErrVolumeNotFound
			}
			return nil, types.ErrFileNotFound
		case types.IsPermission(err):
			return nil, types.ErrFileAccessDenied
		case types.IsSysErrNotDir(err):
			return nil, types.ErrFileAccessDenied
		case types.IsSysErrIO(err):
			return nil, types.ErrFaultyDisk
		case types.IsSysErrTooManyFiles(err):
			return nil, types.ErrTooManyOpenFiles
		case types.IsSysErrInvalidArg(err):
			return nil, types.ErrUnsupportedDisk
		default:
			return nil, err
		}
	}

	st, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}

	// Verify it is a regular file, otherwise subsequent Seek is
	// undefined.
	if !st.Mode().IsRegular() {
		file.Close()
		return nil, types.ErrIsNotRegular
	}

	if offset == 0 && s.rt.storageClass().GetDMA() == storageclass.DMAReadWrite {
		or := &odirectReader{file, nil, nil, true, false, s, nil}
		if length <= smallFileThreshold {
			or = &odirectReader{file, nil, nil, true, true, s, nil}
		}
		r := struct {
			io.Reader
			io.Closer
		}{Reader: io.LimitReader(or, length), Closer: closeWrapper(func() error {
			return or.Close()
		})}
		return r, nil
	}

	r := struct {
		io.Reader
		io.Closer
	}{Reader: io.LimitReader(file, length), Closer: closeWrapper(func() error {
		return file.Close()
	})}

	if offset > 0 {
		if _, err = file.Seek(offset, io.SeekStart); err != nil {
			r.Close()
			return nil, err
		}
	}

	// Add readahead to big reads
	if length >= readAheadSize {
		rc, err := readahead.NewReadCloserSize(r, readAheadBuffers, readAheadBufSize)
		if err != nil {
			r.Close()
			return nil, err
		}
		return rc, nil
	}

	// Just add a small 64k buffer.
	r.Reader = bufio.NewReaderSize(r.Reader, 64<<10)
	return r, nil
}

// closeWrapper converts a function to an io.Closer
type closeWrapper func() error

// Close calls the wrapped function.
func (c closeWrapper) Close() error {
	return c()
}

// CreateFile - creates the file.
func (s *XLStorage) CreateFile(_ context.Context, volume, path string, fileSize int64, r io.Reader) (err error) {
	if !types.ValidStoragePath(path) {
		return types.ErrFileAccessDenied
	}
	if fileSize < -1 {
		return types.ErrInvalidArgument
	}

	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return err
	}

	filePath := types.PathJoin(volumeDir, path)
	if err = types.CheckPathLength(filePath); err != nil {
		return err
	}

	parentFilePath := pathutil.Dir(filePath)
	defer func() {
		if err != nil {
			if volume == types.OpenStorMetaTmpBucket {
				// only cleanup parent path if the
				// parent volume name is openstorMetaTmpBucket
				types.RemoveAll(parentFilePath)
			}
		}
	}()

	if fileSize >= 0 && fileSize <= smallFileThreshold {
		// For streams smaller than 128KiB we simply write them as O_DSYNC (fdatasync)
		// and not O_DIRECT to avoid the complexities of aligned I/O.
		w, err := s.openFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
		if err != nil {
			return err
		}
		defer w.Close()

		written, err := io.Copy(w, r)
		if err != nil {
			return types.ToFileErr(err)
		}

		if written < fileSize {
			return types.ErrLessData
		} else if written > fileSize {
			return types.ErrMoreData
		}

		return nil
	}

	// Create top level directories if they don't exist.
	// with mode 0777 mkdir honors system umask.
	if err = types.MkdirAll(parentFilePath, 0777); err != nil {
		return types.ToFileErr(err)
	}

	w, err := s.rt.OpenFileDirectIO(filePath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0666)
	if err != nil {
		return types.ToFileErr(err)
	}

	defer func() {
		disk.Fdatasync(w) // Only interested in flushing the size_t not mtime/atime
		w.Close()
	}()

	bufp := s.poolLarge.Get().(*[]byte)
	defer s.poolLarge.Put(bufp)

	written, err := xioutil.CopyAligned(w, r, *bufp, fileSize)
	if err != nil {
		return err
	}

	if written < fileSize && fileSize >= 0 {
		return types.ErrLessData
	} else if written > fileSize && fileSize >= 0 {
		return types.ErrMoreData
	}

	return nil
}

func (s *XLStorage) WriteAll(_ context.Context, volume string, path string, b []byte) (err error) {
	if !types.ValidStoragePath(path) {
		return types.ErrFileAccessDenied
	}
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return err
	}

	filePath := types.PathJoin(volumeDir, path)
	if err = types.CheckPathLength(filePath); err != nil {
		return err
	}

	w, err := s.openFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
	if err != nil {
		return err
	}
	defer w.Close()

	n, err := w.Write(b)
	if err != nil {
		return err
	}

	if n != len(b) {
		return io.ErrShortWrite
	}

	return nil
}

// AppendFile - append a byte array at path, if file doesn't exist at
// path this call explicitly creates it.
func (s *XLStorage) AppendFile(_ context.Context, volume string, path string, buf []byte) (err error) {
	if !types.ValidStoragePath(path) {
		return types.ErrFileAccessDenied
	}
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return err
	}

	// Stat a volume entry.
	if err = s.rt.Access(volumeDir); err != nil {
		if types.IsNotExist(err) {
			return types.ErrVolumeNotFound
		} else if types.IsPermission(err) {
			return types.ErrVolumeAccessDenied
		} else if types.IsSysErrIO(err) {
			return types.ErrFaultyDisk
		}
		return err
	}

	filePath := types.PathJoin(volumeDir, path)
	if err = types.CheckPathLength(filePath); err != nil {
		return err
	}

	var w *os.File
	// Create file if not found. Not doing O_DIRECT here to avoid the code that does buffer aligned writes.
	// AppendFile() is only used by healing code to heal objects written in old format.
	w, err = s.openFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return err
	}
	defer w.Close()

	n, err := w.Write(buf)
	if err != nil {
		return err
	}

	if n != len(buf) {
		return io.ErrShortWrite
	}

	return nil
}

// CheckParts check if path has necessary parts available.
func (s *XLStorage) CheckParts(_ context.Context, volume string, path string, fi types.FileInfo) error {
	if fi.Deleted {
		return types.ErrFileCorrupt
	}
	if err := types.ValidateStorageFileInfo(fi, true); err != nil {
		return err
	}
	if !types.ValidStoragePath(path) {
		return types.ErrFileAccessDenied
	}
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return err
	}

	// Stat a volume entry.
	if err = s.rt.Access(volumeDir); err != nil {
		if types.IsNotExist(err) {
			return types.ErrVolumeNotFound
		}
		return err
	}

	for _, part := range fi.Parts {
		partPath := types.PathJoin(path, fi.DataDir, fmt.Sprintf("part.%d", part.Number))
		filePath := types.PathJoin(volumeDir, partPath)
		if err = types.CheckPathLength(filePath); err != nil {
			return err
		}
		st, err := s.rt.Lstat(filePath)
		if err != nil {
			return types.ToFileErr(err)
		}
		if st.Mode().IsDir() {
			return types.ErrFileNotFound
		}
		// Check if shard is truncated.
		if st.Size() < fi.Erasure.ShardFileSize(part.Size) {
			return types.ErrFileCorrupt
		}
	}

	return nil
}

// CheckFile check if path has necessary metadata.
// This function does the following check, suppose
// you are creating a metadata file at "a/b/c/d/meta",
// makes sure that there is no `meta` at
// - "a/b/c/"
// - "a/b/"
// - "a/"
func (s *XLStorage) CheckFile(_ context.Context, volume string, path string) error {
	if !types.ValidStoragePath(path) {
		return types.ErrFileAccessDenied
	}
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return err
	}
	var checkFile func(p string) error
	checkFile = func(p string) error {
		if p == "." || p == types.SlashSeparator {
			return types.ErrPathNotFound
		}

		filePath := types.PathJoin(volumeDir, p, XLStorageFormatFile)
		if err := types.CheckPathLength(filePath); err != nil {
			return err
		}
		st, _ := s.rt.Lstat(filePath)
		if st == nil {
			return types.ErrPathNotFound
		}

		if st != nil {
			if !st.Mode().IsRegular() {
				// not a regular file return error.
				return types.ErrFileNotFound
			}
			// Success fully found
			return nil
		}

		return checkFile(pathutil.Dir(p))
	}

	return checkFile(path)
}

// deleteFile deletes a file or a directory if its empty unless recursive
// is set to true. If the target is successfully deleted, it will recursively
// move up the tree, deleting empty parent directories until it finds one
// with files in it. Returns nil for a non-empty directory even when
// recursive is set to false.
func (s *XLStorage) deleteFile(basePath, deletePath string, recursive bool) error {
	if basePath == "" || deletePath == "" {
		return nil
	}
	isObjectDir := types.HasSuffix(deletePath, types.SlashSeparator)
	basePath = pathutil.Clean(basePath)
	deletePath = pathutil.Clean(deletePath)
	if !types.StoragePathWithin(basePath, deletePath) {
		return types.ErrFileAccessDenied
	}
	if deletePath == basePath {
		return nil
	}

	var err error
	if recursive {
		err = types.RenameAll(deletePath, pathutil.Join(s.diskPath, types.OpenStorMetaTmpDeletedBucket, types.MustGetUUID()))
	} else {
		err = s.rt.Remove(deletePath)
	}
	if err != nil {
		switch {
		case types.IsSysErrNotEmpty(err):
			// if object is a directory, but if its not empty
			// return FileNotFound to indicate its an empty prefix.
			if isObjectDir {
				return types.ErrFileNotFound
			}
			// Ignore errors if the directory is not empty. The server relies on
			// this functionality, and sometimes uses recursion that should not
			// error on parent directories.
			return nil
		case types.IsNotExist(err):
			return types.ErrFileNotFound
		case types.IsPermission(err):
			return types.ErrFileAccessDenied
		case types.IsSysErrIO(err):
			return types.ErrFaultyDisk
		default:
			return err
		}
	}

	deletePath = pathutil.Dir(deletePath)

	// Delete parent directory obviously not recursively. Errors for
	// parent directories shouldn't trickle down.
	s.deleteFile(basePath, deletePath, false)

	return nil
}

// DeleteFile - delete a file at path.
func (s *XLStorage) Delete(_ context.Context, volume string, path string, recursive bool) (err error) {
	if !types.ValidStoragePath(path) {
		return types.ErrFileAccessDenied
	}
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return err
	}

	// Stat a volume entry.
	if err = s.rt.Access(volumeDir); err != nil {
		if types.IsNotExist(err) {
			return types.ErrVolumeNotFound
		} else if types.IsPermission(err) {
			return types.ErrVolumeAccessDenied
		} else if types.IsSysErrIO(err) {
			return types.ErrFaultyDisk
		}
		return err
	}

	// Following code is needed so that we retain SlashSeparator suffix if any in
	// path argument.
	filePath := types.PathJoin(volumeDir, path)
	if err = types.CheckPathLength(filePath); err != nil {
		return err
	}

	// Delete file and delete parent directory as well if it's empty.
	return s.deleteFile(volumeDir, filePath, recursive)
}

// RenameData - rename source path to destination path atomically, metadata and data directory.
func (s *XLStorage) RenameData(ctx context.Context, srcVolume, srcPath string, fi types.FileInfo, dstVolume, dstPath string) (err error) {
	if err := types.ValidateStorageFileInfo(fi, true); err != nil {
		return err
	}
	if !types.ValidStoragePath(srcPath) || !types.ValidStoragePath(dstPath) {
		return types.ErrFileAccessDenied
	}
	// Check both sides before reading or modifying either side.
	if _, err := s.GetVolDir(srcVolume); err != nil {
		return err
	}
	if _, err := s.GetVolDir(dstVolume); err != nil {
		return err
	}
	defer func() {
		if err == nil {
			if s.globalSync {
				types.SyncDisk()
			}
		}
	}()

	srcVolumeDir, err := s.GetVolDir(srcVolume)
	if err != nil {
		return err
	}

	dstVolumeDir, err := s.GetVolDir(dstVolume)
	if err != nil {
		return err
	}

	// Stat a volume entry.
	if err = s.rt.Access(srcVolumeDir); err != nil {
		if types.IsNotExist(err) {
			return types.ErrVolumeNotFound
		} else if types.IsSysErrIO(err) {
			return types.ErrFaultyDisk
		}
		return err
	}

	if err = s.rt.Access(dstVolumeDir); err != nil {
		if types.IsNotExist(err) {
			return types.ErrVolumeNotFound
		} else if types.IsSysErrIO(err) {
			return types.ErrFaultyDisk
		}
		return err
	}

	srcFilePath := pathutil.Join(srcVolumeDir, types.PathJoin(srcPath, XLStorageFormatFile))
	dstFilePath := pathutil.Join(dstVolumeDir, types.PathJoin(dstPath, XLStorageFormatFile))

	var srcDataPath string
	var dstDataPath string
	dataDir := types.RetainSlash(fi.DataDir)
	if dataDir != "" {
		srcDataPath = types.RetainSlash(types.PathJoin(srcVolumeDir, srcPath, dataDir))
		// make sure to always use path.Join here, do not use pathJoin as
		// it would additionally add `/` at the end and it comes in the
		// way of types.RenameAll(), parentDir creation.
		dstDataPath = pathutil.Join(dstVolumeDir, dstPath, dataDir)
	}

	if err = types.CheckPathLength(srcFilePath); err != nil {
		return err
	}

	if err = types.CheckPathLength(dstFilePath); err != nil {
		return err
	}

	dstBuf, err := xioutil.ReadFile(dstFilePath)
	if err != nil {
		if !types.IsNotExist(err) {
			return types.ToFileErr(err)
		}
		// Verification to ensure that we don't have objects already created
		// at this location with directories we do not understand.
		entries, err := types.ReadDirN(pathutil.Dir(dstFilePath), 1)
		if err != nil && err != types.ErrFileNotFound {
			return err
		}
		if len(entries) > 0 {
			entry := pathutil.Clean(entries[0])
			if _, uerr := uuid.Parse(entry); uerr != nil {
				return types.ErrFileParentIsFile
			}
		}
	}

	var xlMeta xlmeta.XLMetaV2
	if err == nil {
		if len(dstBuf) == 0 || !osxl.IsFormat(dstBuf) {
			return types.ErrFileCorrupt
		}
		if err = xlMeta.Load(dstBuf); err != nil {
			s.rt.logIf(s.ctx, err)
			return types.ErrFileCorrupt
		}
	}

	// Check the version that AddVersion will replace, rather than the latest
	// version. A failed earlier ReadVersion must not let an upload or heal erase
	// the only durable destination or deletion intent of a tiered object.
	versionID := fi.VersionID
	if versionID == "" {
		versionID = types.NullVersionID
	}
	previous, previousErr := xlMeta.ToFileInfo(dstVolume, dstPath, versionID)
	if previousErr != nil && previousErr != types.ErrFileNotFound && previousErr != types.ErrFileVersionNotFound {
		return previousErr
	}
	if previousErr == nil && !previous.Deleted && previous.TransitionStatus != "" {
		sameDestination := previous.Metadata[types.TransitionReferenceKey] == fi.Metadata[types.TransitionReferenceKey]
		oldRef, newRef := xlmeta.ParseTransitionedObject(previous.Metadata), xlmeta.ParseTransitionedObject(fi.Metadata)
		if oldRef != nil && newRef != nil {
			sameRemoteVersion := oldRef.VersionID == newRef.VersionID ||
				(previous.TransitionStatus == lifecycle.TransitionPending && fi.TransitionStatus == lifecycle.TransitionComplete && oldRef.VersionID == "")
			sameDestination = oldRef.ARN == newRef.ARN && oldRef.Key == newRef.Key &&
				oldRef.StorageClass == newRef.StorageClass && sameRemoteVersion
		}
		previousInfo := s.rt.objectInfo(previous, dstVolume, dstPath)
		intent := previous.Metadata[types.TransitionDeleteIntentKey]
		if fi.TransitionStatus == "" || !sameDestination ||
			(intent != "" && intent != fi.Metadata[types.TransitionDeleteIntentKey]) ||
			!types.SameTransitionSource(s.rt.objectInfo(fi, dstVolume, dstPath), &previousInfo) {
			return types.ErrMethodNotAllowed
		}
	}

	if fi.VersionID == "" && multipart.NullUploadIdentity(fi.Metadata[checksum.UploadIdentityMetadataKey]) {
		current, currentErr := xlMeta.ToFileInfo(dstVolume, dstPath, "")
		if currentErr == nil && current.VersionID == "" && current.ModTime.After(fi.ModTime) &&
			!multipart.SameUploadIdentity(fi.Metadata[checksum.UploadIdentityMetadataKey], current.Metadata[checksum.UploadIdentityMetadataKey]) {
			// Reject before AddVersion or oldDstDataPath cleanup can replace
			// the newer null generation or move its data to deleted storage.
			return types.ErrConditionalRequestConflict
		}
		if currentErr != nil && currentErr != types.ErrFileNotFound && currentErr != types.ErrFileVersionNotFound {
			return currentErr
		}
	}

	var oldDstDataPath string
	if fi.VersionID == "" {
		// return the latest "null" versionId info
		ofi, err := xlMeta.ToFileInfo(dstVolume, dstPath, types.NullVersionID)
		if err == nil && !ofi.Deleted {
			dataDir, parseErr := uuid.Parse(ofi.DataDir)
			if parseErr == nil {
				var versionID [16]byte
				count, countErr := xlMeta.SharedDataDirCount(versionID, [16]byte(dataDir))
				if countErr != nil {
					return countErr
				}
				if count == 0 {
					oldDstDataPath = types.PathJoin(dstVolumeDir, dstPath, ofi.DataDir)
				}
			}
		}
	}

	if fi.TransitionStatus != "" {
		// Reads expose the status separately from Metadata. Persist it during
		// healing without changing metadata maps shared by other disk writers.
		fi.Metadata = types.CloneMSS(fi.Metadata)
		if fi.Metadata == nil {
			fi.Metadata = make(map[string]string)
		}
		fi.Metadata[types.ReservedMetadataPrefixLower+"transition-status"] = fi.TransitionStatus
	}
	if err = xlMeta.AddVersion(fi); err != nil {
		return err
	}

	dstBuf, err = xlMeta.AppendTo(nil)
	if err != nil {
		s.rt.logIf(ctx, err)
		return types.ErrFileCorrupt
	}

	if srcDataPath != "" {
		if err = s.WriteAll(ctx, srcVolume, types.PathJoin(srcPath, XLStorageFormatFile), dstBuf); err != nil {
			return err
		}

		if oldDstDataPath != "" {
			types.RenameAll(oldDstDataPath, pathutil.Join(s.diskPath, types.OpenStorMetaTmpDeletedBucket, types.MustGetUUID()))
		}

		// renameAll only for objects that have meta not saved inline.
		if len(fi.Data) == 0 && fi.Size > 0 {
			types.RenameAll(dstDataPath, pathutil.Join(s.diskPath, types.OpenStorMetaTmpDeletedBucket, types.MustGetUUID()))
			if err = types.RenameAll(srcDataPath, dstDataPath); err != nil {
				s.rt.logIf(ctx, err)
				return types.ToFileErr(err)
			}
		}

		// Commit meta-file
		if err = types.RenameAll(srcFilePath, dstFilePath); err != nil {
			s.rt.logIf(ctx, err)
			return types.ToFileErr(err)
		}
	} else {
		// Write meta-file directly, no data
		if err = s.WriteAll(ctx, dstVolume, types.PathJoin(dstPath, XLStorageFormatFile), dstBuf); err != nil {
			s.rt.logIf(ctx, err)
			return err
		}
	}

	// Remove parent dir of the source file if empty
	parentDir := pathutil.Dir(srcFilePath)
	s.deleteFile(srcVolumeDir, parentDir, false)
	return nil
}

// RenameFile - rename source path to destination path atomically.
func (s *XLStorage) RenameFile(_ context.Context, srcVolume, srcPath, dstVolume, dstPath string) (err error) {
	if !types.ValidStoragePath(srcPath) || !types.ValidStoragePath(dstPath) {
		return types.ErrFileAccessDenied
	}
	// Check both sides before reading or modifying either side.
	if _, err := s.GetVolDir(srcVolume); err != nil {
		return err
	}
	if _, err := s.GetVolDir(dstVolume); err != nil {
		return err
	}
	srcVolumeDir, err := s.GetVolDir(srcVolume)
	if err != nil {
		return err
	}
	dstVolumeDir, err := s.GetVolDir(dstVolume)
	if err != nil {
		return err
	}
	// Stat a volume entry.
	if err = s.rt.Access(srcVolumeDir); err != nil {
		if types.IsNotExist(err) {
			return types.ErrVolumeNotFound
		} else if types.IsSysErrIO(err) {
			return types.ErrFaultyDisk
		}
		return err
	}

	if err = s.rt.Access(dstVolumeDir); err != nil {
		if types.IsNotExist(err) {
			return types.ErrVolumeNotFound
		} else if types.IsSysErrIO(err) {
			return types.ErrFaultyDisk
		}
		return err
	}

	srcIsDir := types.HasSuffix(srcPath, types.SlashSeparator)
	dstIsDir := types.HasSuffix(dstPath, types.SlashSeparator)
	// Either src and dst have to be directories or files, else return error.
	if !(srcIsDir && dstIsDir || !srcIsDir && !dstIsDir) {
		return types.ErrFileAccessDenied
	}
	srcFilePath := pathutil.Join(srcVolumeDir, srcPath)
	if err = types.CheckPathLength(srcFilePath); err != nil {
		return err
	}
	dstFilePath := pathutil.Join(dstVolumeDir, dstPath)
	if err = types.CheckPathLength(dstFilePath); err != nil {
		return err
	}
	if srcIsDir {
		// If source is a directory, we expect the destination to be non-existent but we
		// we still need to allow overwriting an empty directory since it represents
		// an object empty directory.
		dirInfo, err := s.rt.Lstat(dstFilePath)
		if types.IsSysErrIO(err) {
			return types.ErrFaultyDisk
		}
		if err != nil {
			if !types.IsNotExist(err) {
				return err
			}
		} else {
			if !dirInfo.IsDir() {
				return types.ErrFileAccessDenied
			}
			if err = s.rt.Remove(dstFilePath); err != nil {
				if types.IsSysErrNotEmpty(err) {
					return types.ErrFileAccessDenied
				}
				return err
			}
		}
	}

	if err = types.RenameAll(srcFilePath, dstFilePath); err != nil {
		return types.ToFileErr(err)
	}

	// Remove parent dir of the source file if empty
	parentDir := pathutil.Dir(srcFilePath)
	s.deleteFile(srcVolumeDir, parentDir, false)

	return nil
}

func (s *XLStorage) bitrotVerify(partPath string, partSize int64, algo types.BitrotAlgorithm, sum []byte, shardSize int64) error {
	// Open the file for reading.
	file, err := s.rt.Open(partPath)
	if err != nil {
		return types.ToFileErr(err)
	}

	// Close the file descriptor.
	defer file.Close()
	fi, err := file.Stat()
	if err != nil {
		// Unable to stat on the file, return an expected error
		// for healing code to fix this file.
		return err
	}
	return BitrotVerify(file, fi.Size(), partSize, algo, sum, shardSize)
}

func (s *XLStorage) VerifyFile(_ context.Context, volume, path string, fi types.FileInfo) (err error) {
	if err := types.ValidateStorageVerifyInfo(fi); err != nil {
		return err
	}
	if !types.ValidStoragePath(path) {
		return types.ErrFileAccessDenied
	}
	volumeDir, err := s.GetVolDir(volume)
	if err != nil {
		return err
	}

	// Stat a volume entry.
	if err = s.rt.Access(volumeDir); err != nil {
		if types.IsNotExist(err) {
			return types.ErrVolumeNotFound
		} else if types.IsSysErrIO(err) {
			return types.ErrFaultyDisk
		} else if types.IsPermission(err) {
			return types.ErrVolumeAccessDenied
		}
		return err
	}

	erasure := fi.Erasure
	for _, part := range fi.Parts {
		checksumInfo := erasure.GetChecksumInfo(part.Number)
		partPath := types.PathJoin(volumeDir, path, fi.DataDir, fmt.Sprintf("part.%d", part.Number))
		if err := s.bitrotVerify(partPath,
			erasure.ShardFileSize(part.Size),
			checksumInfo.Algorithm,
			checksumInfo.Hash, erasure.ShardSize()); err != nil {
			if !types.IsErr(err, []error{types.ErrFileNotFound, types.ErrVolumeNotFound, types.ErrFileCorrupt}...) {
				logger.GetReqInfo(s.ctx).AppendTags("disk", s.String())
				s.rt.logIf(s.ctx, err)
			}
			return err
		}
	}

	return nil
}
