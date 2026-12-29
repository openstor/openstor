/*
 * MinIO Cloud Storage, (C) 2019,2020 MinIO, Inc.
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
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/pkg/dsync"
	"github.com/openstor/openstor/pkg/sync/errgroup"
	"github.com/openstor/openstor/pkg/wildcard"
)

type ErasureServerPools struct {
	rt          *Runtime
	ServerPools []*ErasureSets

	// Shut down async operations
	shutdown context.CancelFunc
}

func (z *ErasureServerPools) SinglePool() bool {
	return len(z.ServerPools) == 1
}

// NewServerPools initializes a static server pool of erasure sets using explicit configuration and dependencies.
func NewServerPools(ctx context.Context, endpointServerPools types.EndpointServerPools, cfg Config, deps Deps) (types.ObjectLayer, error) {
	return NewRuntime(cfg, deps).newErasureServerPools(ctx, endpointServerPools)
}

// initialize new pool of erasure sets.
func (rt *Runtime) newErasureServerPools(ctx context.Context, endpointServerPools types.EndpointServerPools) (types.ObjectLayer, error) {
	var (
		deploymentID       string
		distributionAlgo   string
		commonParityDrives int
		err                error

		formats      = make([]*FormatErasureV3, len(endpointServerPools))
		storageDisks = make([][]types.StorageAPI, len(endpointServerPools))
		z            = &ErasureServerPools{rt: rt, ServerPools: make([]*ErasureSets, len(endpointServerPools))}
	)

	var localDrives []string

	local := endpointServerPools.FirstLocal()
	for i, ep := range endpointServerPools {
		for _, endpoint := range ep.Endpoints {
			if endpoint.IsLocal {
				localDrives = append(localDrives, endpoint.Path)
			}
		}

		// If storage class is not set during startup, default values are used
		// -- Default for Reduced Redundancy Storage class is, parity = 2
		// -- Default for Standard Storage class is, parity = 2 - disks 4, 5
		// -- Default for Standard Storage class is, parity = 3 - disks 6, 7
		// -- Default for Standard Storage class is, parity = 4 - disks 8 to 16
		if commonParityDrives == 0 {
			commonParityDrives = ECDrivesNoConfig(ep.DrivesPerSet)
		}

		if err = storageclass.ValidateParity(commonParityDrives, ep.DrivesPerSet); err != nil {
			return nil, fmt.Errorf("All current serverPools should have same parity ratio - expected %d, got %d", commonParityDrives, ECDrivesNoConfig(ep.DrivesPerSet))
		}

		storageDisks[i], formats[i], err = rt.WaitForFormatErasure(local, ep.Endpoints, i+1,
			ep.SetCount, ep.DrivesPerSet, deploymentID, distributionAlgo)
		if err != nil {
			return nil, err
		}

		if deploymentID == "" {
			// all zones should have same deployment ID
			deploymentID = formats[i].ID
		}

		if distributionAlgo == "" {
			distributionAlgo = formats[i].Erasure.DistributionAlgo
		}

		// Validate if users brought different DeploymentID pools.
		if deploymentID != formats[i].ID {
			return nil, fmt.Errorf("All serverPools should have same deployment ID expected %s, got %s", deploymentID, formats[i].ID)
		}

		z.ServerPools[i], err = rt.NewErasureSets(ctx, ep.Endpoints, storageDisks[i], formats[i], commonParityDrives, i)
		if err != nil {
			return nil, err
		}
	}
	_, z.shutdown = context.WithCancel(ctx)
	rt.startDataUpdateTracker(rt.context(), localDrives...)
	return z, nil
}

func (z *ErasureServerPools) NewNSLock(bucket string, objects ...string) storagelock.RWLocker {
	return z.ServerPools[0].NewNSLock(bucket, objects...)
}

type poolObjectNSLock struct {
	storagelock.RWLocker
	pools   *ErasureServerPools
	bucket  string
	object  string
	version string
	poolIdx int
}

// Revalidate verifies the object version still belongs to the selected pool
// while the lock is held, preventing NoLock metadata writes after migration.
func (l *poolObjectNSLock) Revalidate(ctx context.Context) error {
	idx, err := l.pools.getPoolIdxExistingWithOpts(ctx, l.bucket, l.object, types.ObjectOptions{NoLock: true, VersionID: l.version})
	if err != nil {
		return err
	}
	if idx != l.poolIdx {
		return types.ErrObjectLockPoolChanged
	}
	return nil
}

// NewObjectNSLock returns the namespace lock for the pool and hashed set that
// owns the selected object version. The lock key matches the encoded storage
// object name used by normal read and write operations.
func (z *ErasureServerPools) NewObjectNSLock(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectNSLock, error) {
	object = types.EncodeDirObject(object)
	newLock := func(idx int) types.ObjectNSLock {
		return &poolObjectNSLock{
			RWLocker: z.ServerPools[idx].NewNSLock(bucket, object),
			pools:    z,
			bucket:   bucket,
			object:   object,
			version:  opts.VersionID,
			poolIdx:  idx,
		}
	}
	if z.SinglePool() {
		return newLock(0), nil
	}
	idx, err := z.getPoolIdxExistingWithOpts(ctx, bucket, object, types.ObjectOptions{NoLock: true, VersionID: opts.VersionID})
	if err != nil {
		return nil, err
	}
	return newLock(idx), nil
}

// GetDisksID will return disks by their ID.
func (z *ErasureServerPools) GetDisksID(ids ...string) []types.StorageAPI {
	idMap := make(map[string]struct{})
	for _, id := range ids {
		idMap[id] = struct{}{}
	}
	res := make([]types.StorageAPI, 0, len(idMap))
	for _, s := range z.ServerPools {
		s.ErasureDisksMu.RLock()
		defer s.ErasureDisksMu.RUnlock()
		for _, disks := range s.ErasureDisks {
			for _, disk := range disks {
				if disk == OfflineDisk {
					continue
				}
				if id, _ := disk.GetDiskID(); id != "" {
					if _, ok := idMap[id]; ok {
						res = append(res, disk)
					}
				}
			}
		}
	}
	return res
}

func (z *ErasureServerPools) SetDriveCounts() []int {
	setDriveCounts := make([]int, len(z.ServerPools))
	for i := range z.ServerPools {
		setDriveCounts[i] = z.ServerPools[i].SetDriveCount()
	}
	return setDriveCounts
}

type serverPoolsAvailableSpace []poolAvailableSpace

type poolAvailableSpace struct {
	Index     int
	Available uint64
}

// TotalAvailable - total available space
func (p serverPoolsAvailableSpace) TotalAvailable() uint64 {
	total := uint64(0)
	for _, z := range p {
		total += z.Available
	}
	return total
}

// getAvailablePoolIdx will return an index that can hold size bytes.
// -1 is returned if no serverPools have available space for the size given.
func (z *ErasureServerPools) getAvailablePoolIdx(ctx context.Context, size int64) int {
	serverPools := z.getServerPoolsAvailableSpace(ctx, size)
	total := serverPools.TotalAvailable()
	if total == 0 {
		return -1
	}
	// choose when we reach this many
	choose := rand.Uint64() % total
	atTotal := uint64(0)
	for _, pool := range serverPools {
		atTotal += pool.Available
		if atTotal > choose && pool.Available > 0 {
			return pool.Index
		}
	}
	// Should not happen, but print values just in case.
	z.rt.logIf(ctx, fmt.Errorf("reached end of serverPools (total: %v, atTotal: %v, choose: %v)", total, atTotal, choose))
	return -1
}

// getServerPoolsAvailableSpace will return the available space of each pool after storing the content.
// If there is not enough space the pool will return 0 bytes available.
// Negative sizes are seen as 0 bytes.
func (z *ErasureServerPools) getServerPoolsAvailableSpace(ctx context.Context, size int64) serverPoolsAvailableSpace {
	if size < 0 {
		size = 0
	}
	var serverPools = make(serverPoolsAvailableSpace, len(z.ServerPools))

	storageInfos := make([]types.StorageInfo, len(z.ServerPools))
	g := errgroup.WithNErrs(len(z.ServerPools))
	for index := range z.ServerPools {
		index := index
		g.Go(func() error {
			storageInfos[index] = z.ServerPools[index].StorageUsageInfo(ctx)
			return nil
		}, index)
	}

	// Wait for the go routines.
	g.Wait()

	for i, zinfo := range storageInfos {
		var available uint64
		var total uint64
		for _, disk := range zinfo.Disks {
			total += disk.TotalSpace
			available += disk.TotalSpace - disk.UsedSpace
		}
		// Make sure we can fit "size" on to the disk without getting above the diskFillFraction
		if available < uint64(size) {
			available = 0
		}
		if available > 0 {
			// How much will be left after adding the file.
			available -= -uint64(size)

			// wantLeft is how much space there at least must be left.
			wantLeft := uint64(float64(total) * (1.0 - diskFillFraction))
			if available <= wantLeft {
				available = 0
			}
		}
		serverPools[i] = poolAvailableSpace{
			Index:     i,
			Available: available,
		}
	}
	return serverPools
}

// getPoolIdxExisting returns the (first) found object pool index containing an object.
// If the object exists, but the latest version is a delete marker, the index with it is still returned.
// If the object does not exist ObjectNotFound error is returned.
// If any other error is found, it is returned.
// The check is skipped if there is only one zone, and 0, nil is always returned in that case.
func (z *ErasureServerPools) getPoolIdxExisting(ctx context.Context, bucket, object string) (idx int, err error) {
	return z.getPoolIdxExistingWithOpts(ctx, bucket, object, types.ObjectOptions{})
}

func (z *ErasureServerPools) getPoolIdxExistingWithOpts(ctx context.Context, bucket, object string, opts types.ObjectOptions) (idx int, err error) {
	if z.SinglePool() {
		return 0, nil
	}

	errs := make([]error, len(z.ServerPools))
	objInfos := make([]types.ObjectInfo, len(z.ServerPools))

	var wg sync.WaitGroup
	for i, pool := range z.ServerPools {
		wg.Add(1)
		go func(i int, pool *ErasureSets) {
			defer wg.Done()
			objInfos[i], errs[i] = pool.GetObjectInfo(ctx, bucket, object, opts)
		}(i, pool)
	}
	wg.Wait()

	for i, err := range errs {
		if err == nil {
			return i, nil
		}
		if objInfos[i].DeleteMarker && objInfos[i].Name != "" {
			// A specifically selected delete marker reports MethodNotAllowed
			// when read, but it still identifies the pool for its deletion.
			return i, nil
		}
		if types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err) {
			// No object exists or its a delete marker,
			// check objInfo to confirm.
			if objInfos[i].DeleteMarker && objInfos[i].Name != "" {
				return i, nil
			}

			// objInfo is not valid, truly the object doesn't
			// exist proceed to next pool.
			continue
		}
		return -1, err
	}

	if opts.VersionID != "" {
		return -1, types.ToObjectErr(types.ErrFileVersionNotFound, bucket, object, opts.VersionID)
	}
	return -1, types.ToObjectErr(types.ErrFileNotFound, bucket, object)
}

// getPoolIdx returns the found previous object and its corresponding pool idx,
// if none are found falls back to most available space pool.
func (z *ErasureServerPools) getPoolIdx(ctx context.Context, bucket, object string, size int64) (idx int, err error) {
	return z.getPoolIdxWithOpts(ctx, bucket, object, size, types.ObjectOptions{})
}

func (z *ErasureServerPools) getPoolIdxWithOpts(ctx context.Context, bucket, object string, size int64, opts types.ObjectOptions) (idx int, err error) {
	if z.SinglePool() {
		return 0, nil
	}

	errs := make([]error, len(z.ServerPools))
	objInfos := make([]types.ObjectInfo, len(z.ServerPools))

	var wg sync.WaitGroup
	for i, pool := range z.ServerPools {
		wg.Add(1)
		go func(i int, pool *ErasureSets) {
			defer wg.Done()
			objInfos[i], errs[i] = pool.GetObjectInfo(ctx, bucket, object, opts)
		}(i, pool)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil && !types.IsErrObjectNotFound(err) {
			return -1, err
		}
		if types.IsErrObjectNotFound(err) {
			// No object exists or its a delete marker,
			// check objInfo to confirm.
			if objInfos[i].DeleteMarker && objInfos[i].Name != "" {
				return i, nil
			}
			// objInfo is not valid, truly the object doesn't
			// exist proceed to next pool.
			continue
		}
		// object exists at this pool.
		return i, nil
	}

	// We multiply the size by 2 to account for erasure coding.
	idx = z.getAvailablePoolIdx(ctx, size*2)
	if idx < 0 {
		return -1, types.ToObjectErr(types.ErrDiskFull)
	}
	return idx, nil
}

func (z *ErasureServerPools) Shutdown(ctx context.Context) error {
	defer z.shutdown()

	g := errgroup.WithNErrs(len(z.ServerPools))

	for index := range z.ServerPools {
		index := index
		g.Go(func() error {
			return z.ServerPools[index].Shutdown(ctx)
		}, index)
	}

	for _, err := range g.Wait() {
		if err != nil {
			z.rt.logIf(ctx, err)
		}
		// let's the rest shutdown
	}
	return nil
}

// BackendInfo implements the exported API.
func (z *ErasureServerPools) BackendInfo() (b admin.BackendInfo) {
	b.Type = admin.Erasure

	scParity := z.rt.storageClass().GetParityForSC(storageclass.STANDARD)
	if scParity <= 0 {
		scParity = z.ServerPools[0].defaultParityCount
	}
	rrSCParity := z.rt.storageClass().GetParityForSC(storageclass.RRS)

	// Data blocks can vary per pool, but parity is same.
	for _, setDriveCount := range z.SetDriveCounts() {
		b.StandardSCData = append(b.StandardSCData, setDriveCount-scParity)
		b.RRSCData = append(b.RRSCData, setDriveCount-rrSCParity)
	}

	b.StandardSCParity = scParity
	b.RRSCParity = rrSCParity
	return
}

func (z *ErasureServerPools) LocalStorageInfo(ctx context.Context) (types.StorageInfo, []error) {
	var storageInfo types.StorageInfo

	storageInfos := make([]types.StorageInfo, len(z.ServerPools))
	storageInfosErrs := make([][]error, len(z.ServerPools))
	g := errgroup.WithNErrs(len(z.ServerPools))
	for index := range z.ServerPools {
		index := index
		g.Go(func() error {
			storageInfos[index], storageInfosErrs[index] = z.ServerPools[index].LocalStorageInfo(ctx)
			return nil
		}, index)
	}

	// Wait for the go routines.
	g.Wait()

	storageInfo.Backend = z.BackendInfo()
	for _, lstorageInfo := range storageInfos {
		storageInfo.Disks = append(storageInfo.Disks, lstorageInfo.Disks...)
	}

	var errs []error
	for i := range z.ServerPools {
		errs = append(errs, storageInfosErrs[i]...)
	}
	return storageInfo, errs
}

func (z *ErasureServerPools) StorageInfo(ctx context.Context) (types.StorageInfo, []error) {
	var storageInfo types.StorageInfo

	storageInfos := make([]types.StorageInfo, len(z.ServerPools))
	storageInfosErrs := make([][]error, len(z.ServerPools))
	g := errgroup.WithNErrs(len(z.ServerPools))
	for index := range z.ServerPools {
		index := index
		g.Go(func() error {
			storageInfos[index], storageInfosErrs[index] = z.ServerPools[index].StorageInfo(ctx)
			return nil
		}, index)
	}

	// Wait for the go routines.
	g.Wait()

	storageInfo.Backend = z.BackendInfo()
	for _, lstorageInfo := range storageInfos {
		storageInfo.Disks = append(storageInfo.Disks, lstorageInfo.Disks...)
	}

	var errs []error
	for i := range z.ServerPools {
		errs = append(errs, storageInfosErrs[i]...)
	}
	return storageInfo, errs
}

// NSScanner implements the exported API.
func (z *ErasureServerPools) NSScanner(ctx context.Context, bf *types.BloomFilter, updates chan<- admin.DataUsageInfo) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	var mu sync.Mutex
	var results []types.DataUsageCache
	var firstErr error

	allBuckets, err := z.ListBuckets(ctx)
	if err != nil {
		return err
	}

	if len(allBuckets) == 0 {
		updates <- admin.DataUsageInfo{} // no buckets found update data usage to reflect latest state
		return nil
	}

	// Scanner latest allBuckets first.
	sort.Slice(allBuckets, func(i, j int) bool {
		return allBuckets[i].Created.After(allBuckets[j].Created)
	})

	// Collect for each set in serverPools.
	for _, z := range z.ServerPools {
		for _, erObj := range z.Sets {
			wg.Add(1)
			results = append(results, types.DataUsageCache{})
			go func(i int, erObj *ErasureObjects) {
				updates := make(chan types.DataUsageCache, 1)
				defer close(updates)
				// Start update collector.
				go func() {
					defer wg.Done()
					for info := range updates {
						mu.Lock()
						results[i] = info
						mu.Unlock()
					}
				}()
				// Start scanner. Blocks until done.
				err := erObj.nsScanner(ctx, allBuckets, bf, updates)
				if err != nil {
					z.rt.logIf(ctx, err)
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					// Cancel remaining...
					cancel()
					mu.Unlock()
					return
				}
			}(len(results)-1, erObj)
		}
	}
	updateCloser := make(chan chan struct{})
	go func() {
		updateTicker := time.NewTicker(30 * time.Second)
		defer updateTicker.Stop()
		var lastUpdate time.Time

		// We need to merge since we will get the same buckets from each pool.
		// Therefore to get the exact bucket sizes we must merge before we can convert.
		var allMerged types.DataUsageCache

		update := func() {
			mu.Lock()
			defer mu.Unlock()

			allMerged = types.DataUsageCache{Info: types.DataUsageCacheInfo{Name: types.DataUsageRoot}}
			for _, info := range results {
				if info.Info.LastUpdate.IsZero() {
					// Not filled yet.
					return
				}
				allMerged.Merge(info)
			}
			if allMerged.Root() != nil && allMerged.Info.LastUpdate.After(lastUpdate) {
				updates <- allMerged.DUI(allMerged.Info.Name, allBuckets)
				lastUpdate = allMerged.Info.LastUpdate
			}
		}
		for {
			select {
			case <-ctx.Done():
				return
			case v := <-updateCloser:
				update()
				// Enforce quotas when all is done.
				if firstErr == nil {
					for _, b := range allBuckets {
						z.rt.EnforceFIFOQuota(ctx, z, b.Name, allMerged.BucketUsageInfo(b.Name))
					}
				}
				close(v)
				return
			case <-updateTicker.C:
				update()
			}
		}
	}()

	wg.Wait()
	ch := make(chan struct{})
	select {
	case updateCloser <- ch:
		<-ch
	case <-ctx.Done():
		if firstErr == nil {
			firstErr = ctx.Err()
		}
	}
	return firstErr
}

// MakeBucketWithLocation - creates a new bucket across all serverPools simultaneously
// even if one of the sets fail to create buckets, we proceed all the successful
// operations.
func (z *ErasureServerPools) MakeBucketWithLocation(ctx context.Context, bucket string, opts types.BucketOptions) error {
	transaction := z.NewNSLock(types.OpenStorMetaBucket, z.rt.BucketMetadataTransactionKey(bucket))
	locked, err := transaction.GetLock(ctx, storagelock.NewDynamicTimeout(10*time.Second, time.Second))
	if err != nil {
		return err
	}
	ctx = locked
	defer transaction.Unlock()

	g := errgroup.WithNErrs(len(z.ServerPools))

	// Create buckets in parallel across all sets.
	for index := range z.ServerPools {
		index := index
		g.Go(func() error {
			return z.ServerPools[index].MakeBucketWithLocation(ctx, bucket, opts)
		}, index)
	}

	errs := g.Wait()
	// Return the first encountered error
	for _, err := range errs {
		if err != nil {
			return err
		}
	}

	if err := z.rt.SaveBucketMetadata(ctx, z, bucket, opts); err != nil {
		return types.ToObjectErr(err, bucket)
	}

	// Success.
	return nil

}

func (z *ErasureServerPools) GetObjectNInfo(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, lockType types.LockType, opts types.ObjectOptions) (gr *types.GetObjectReader, err error) {
	if err = z.rt.CheckGetObjArgs(ctx, bucket, object); err != nil {
		return nil, err
	}

	object = types.EncodeDirObject(object)

	if z.SinglePool() {
		return z.ServerPools[0].GetObjectNInfo(ctx, bucket, object, rs, h, lockType, opts)
	}

	var unlockOnDefer bool
	var nsUnlocker = func() {}
	defer func() {
		if unlockOnDefer {
			nsUnlocker()
		}
	}()

	// Acquire lock
	if lockType != types.NoLock {
		lock := z.NewNSLock(bucket, object)
		switch lockType {
		case types.WriteLock:
			ctx, err = lock.GetLock(ctx, z.rt.operationTimeout())
			if err != nil {
				return nil, err
			}
			nsUnlocker = lock.Unlock
		case types.ReadLock:
			ctx, err = lock.GetRLock(ctx, z.rt.operationTimeout())
			if err != nil {
				return nil, err
			}
			nsUnlocker = lock.RUnlock
		}
		unlockOnDefer = true
	}

	errs := make([]error, len(z.ServerPools))
	grs := make([]*types.GetObjectReader, len(z.ServerPools))

	lockType = types.NoLock // do not take locks at lower levels
	var wg sync.WaitGroup
	for i, pool := range z.ServerPools {
		wg.Add(1)
		go func(i int, pool *ErasureSets) {
			defer wg.Done()
			grs[i], errs[i] = pool.GetObjectNInfo(ctx, bucket, object, rs, h, lockType, opts)
		}(i, pool)
	}
	wg.Wait()

	found := -1
	for i, err := range errs {
		if err == nil {
			found = i
			break
		}
		if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
			for _, grr := range grs {
				if grr != nil {
					grr.Close()
				}
			}
			return gr, err
		}
	}

	if found >= 0 {
		return grs[found], nil
	}

	object = types.DecodeDirObject(object)
	if opts.VersionID != "" {
		return gr, types.VersionNotFound{Bucket: bucket, Object: object, VersionID: opts.VersionID}
	}
	return gr, types.ObjectNotFound{Bucket: bucket, Object: object}
}

func (z *ErasureServerPools) GetObjectInfo(ctx context.Context, bucket, object string, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	if err = z.rt.CheckGetObjArgs(ctx, bucket, object); err != nil {
		return objInfo, err
	}

	object = types.EncodeDirObject(object)

	if z.SinglePool() {
		return z.ServerPools[0].GetObjectInfo(ctx, bucket, object, opts)
	}

	// Lock the object before reading.
	if !opts.NoLock {
		lk := z.NewNSLock(bucket, object)
		ctx, err = lk.GetRLock(ctx, z.rt.operationTimeout())
		if err != nil {
			return types.ObjectInfo{}, err
		}
		defer lk.RUnlock()
	}

	errs := make([]error, len(z.ServerPools))
	objInfos := make([]types.ObjectInfo, len(z.ServerPools))

	opts.NoLock = true // avoid taking locks at lower levels for multi-pool setups.
	var wg sync.WaitGroup
	for i, pool := range z.ServerPools {
		wg.Add(1)
		go func(i int, pool *ErasureSets) {
			defer wg.Done()
			objInfos[i], errs[i] = pool.GetObjectInfo(ctx, bucket, object, opts)
		}(i, pool)
	}
	wg.Wait()

	found := -1
	for i, err := range errs {
		if err == nil {
			found = i
			break
		}
		if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
			// some errors such as MethodNotAllowed for delete marker
			// should be returned upwards.
			return objInfos[i], err
		}
	}

	if found >= 0 {
		return objInfos[found], nil
	}

	object = types.DecodeDirObject(object)
	if opts.VersionID != "" {
		return objInfo, types.VersionNotFound{Bucket: bucket, Object: object, VersionID: opts.VersionID}
	}
	return objInfo, types.ObjectNotFound{Bucket: bucket, Object: object}
}

// PutObject - writes an object to least used erasure pool.
func (z *ErasureServerPools) PutObject(ctx context.Context, bucket string, object string, data *types.PutObjReader, opts types.ObjectOptions) (types.ObjectInfo, error) {
	// Validate put object input args.
	if err := z.rt.CheckPutObjectArgs(ctx, bucket, object, z); err != nil {
		return types.ObjectInfo{}, err
	}

	object = types.EncodeDirObject(object)

	if z.SinglePool() {
		return z.ServerPools[0].PutObject(ctx, bucket, object, data, opts)
	}

	idx, err := z.getPoolIdxWithOpts(ctx, bucket, object, data.Size(), types.ObjectOptions{NoLock: opts.NoLock})
	if err != nil {
		return types.ObjectInfo{}, err
	}

	// Overwrite the object at the right pool
	return z.ServerPools[idx].PutObject(ctx, bucket, object, data, opts)
}

func (z *ErasureServerPools) DeleteObject(ctx context.Context, bucket string, object string, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	if err = z.rt.CheckDelObjArgs(ctx, bucket, object); err != nil {
		return objInfo, err
	}

	object = types.EncodeDirObject(object)
	if z.SinglePool() {
		return z.ServerPools[0].DeleteObject(ctx, bucket, object, opts)
	}

	idx, err := z.getPoolIdxExistingWithOpts(ctx, bucket, object, types.ObjectOptions{NoLock: opts.NoLock, VersionID: opts.VersionID})
	if err != nil {
		return objInfo, err
	}

	return z.ServerPools[idx].DeleteObject(ctx, bucket, object, opts)
}

func (z *ErasureServerPools) DeleteObjects(ctx context.Context, bucket string, objects []types.ObjectToDelete, opts types.ObjectOptions) ([]types.DeletedObject, []error) {
	derrs := make([]error, len(objects))
	dobjects := make([]types.DeletedObject, len(objects))
	objSets := set.NewStringSet()
	for i := range derrs {
		objects[i].ObjectName = types.EncodeDirObject(objects[i].ObjectName)

		derrs[i] = z.rt.CheckDelObjArgs(ctx, bucket, objects[i].ObjectName)
		objSets.Add(objects[i].ObjectName)
	}

	if z.SinglePool() {
		if !opts.NoLock {
			multiDeleteLock := z.NewNSLock(bucket, objSets.ToSlice()...)
			lockedCtx, err := multiDeleteLock.GetLock(ctx, z.rt.operationTimeout())
			if err != nil {
				for i := range derrs {
					derrs[i] = err
				}
				return dobjects, derrs
			}
			ctx = lockedCtx
			defer multiDeleteLock.Unlock()
			opts.NoLock = true
		}
		return z.ServerPools[0].DeleteObjects(ctx, bucket, objects, opts)
	}

	// Hold a lock for every selected pool from before condition evaluation
	// through commit. Acquiring in pool order avoids cross-pool lock cycles.
	var poolLocks []storagelock.RWLocker
	if !opts.NoLock {
		names := objSets.ToSlice()
		for _, pool := range z.ServerPools {
			lock := pool.NewNSLock(bucket, names...)
			lockedCtx, err := lock.GetLock(ctx, z.rt.operationTimeout())
			if err != nil {
				for i := len(poolLocks) - 1; i >= 0; i-- {
					poolLocks[i].Unlock()
				}
				for j := range derrs {
					derrs[j] = err
				}
				return dobjects, derrs
			}
			ctx = lockedCtx
			poolLocks = append(poolLocks, lock)
		}
		defer func() {
			for i := len(poolLocks) - 1; i >= 0; i-- {
				poolLocks[i].Unlock()
			}
		}()
	}

	poolObjIdxMap := map[int][]types.ObjectToDelete{}
	origIndexMap := map[int][]int{}
	for j, obj := range objects {
		idx, err := z.getPoolIdxExistingWithOpts(ctx, bucket, obj.ObjectName, types.ObjectOptions{NoLock: true, VersionID: obj.VersionID})
		if types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err) {
			derrs[j] = err
			continue
		}
		if err != nil {
			for i := range derrs {
				derrs[i] = err
			}
			return dobjects, derrs
		}
		poolObjIdxMap[idx] = append(poolObjIdxMap[idx], obj)
		origIndexMap[idx] = append(origIndexMap[idx], j)
	}

	opts.NoLock = true
	type preparedPoolDelete struct {
		pool    *ErasureSets
		objs    []types.ObjectToDelete
		indexes []int
		batch   *preparedErasureDeleteBatch
	}
	preparedPools := make([]preparedPoolDelete, 0, len(z.ServerPools))
	authorizationFailed := false
	for idx, pool := range z.ServerPools {
		objs := poolObjIdxMap[idx]
		if len(objs) == 0 {
			continue
		}
		batch, failed := pool.prepareDeleteBatch(ctx, bucket, objs, opts)
		if failed {
			authorizationFailed = true
		}
		preparedPools = append(preparedPools, preparedPoolDelete{
			pool: pool, objs: objs, indexes: origIndexMap[idx], batch: batch,
		})
	}

	for _, prepared := range preparedPools {
		deletedObjects, errs := prepared.pool.commitDeleteBatch(ctx, bucket, prepared.objs, opts, prepared.batch, authorizationFailed)
		for i, derr := range errs {
			if derr != nil {
				derrs[prepared.indexes[i]] = derr
			}
			dobjects[prepared.indexes[i]] = deletedObjects[i]
		}
	}
	return dobjects, derrs
}

func (z *ErasureServerPools) CopyObject(ctx context.Context, srcBucket, srcObject, dstBucket, dstObject string, srcInfo types.ObjectInfo, srcOpts, dstOpts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	if err = z.rt.CheckConditionalCopyOptions(dstOpts); err != nil {
		return objInfo, err
	}
	srcObject = types.EncodeDirObject(srcObject)
	dstObject = types.EncodeDirObject(dstObject)

	cpSrcDstSame := types.IsStringEqual(types.PathJoin(srcBucket, srcObject), types.PathJoin(dstBucket, dstObject))
	if cpSrcDstSame && dstOpts.CopySourceExpected == nil {
		source := srcInfo.Clone()
		dstOpts.CopySourceExpected = &source
		dstOpts.CopySourceVersionID = srcOpts.VersionID
		dstOpts.CopySourceIdentityOnly = true
	}

	poolIdx, err := z.getPoolIdxWithOpts(ctx, dstBucket, dstObject, srcInfo.Size, types.ObjectOptions{NoLock: dstOpts.NoLock})
	if err != nil {
		return objInfo, err
	}

	if cpSrcDstSame && srcInfo.MetadataOnly {
		switch multipart.ResolveSelfCopyStorageRoute(srcOpts.VersionID, dstOpts.VersionID, dstOpts.Versioned, srcInfo.TransitionStatus) {
		case multipart.SelfCopyStorageInPlaceMetadata:
			return z.ServerPools[poolIdx].CopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
		case multipart.SelfCopyStorageVersionReference:
			srcInfo.VersionOnly = true
			return z.ServerPools[poolIdx].CopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
		}
	}

	copyMetadata := types.CloneMSS(srcInfo.UserDefined)
	if cpSrcDstSame {
		// A full self-copy rewrite compacts the physical parts while preserving
		// the original logical multipart boundaries and their checksum state.
		if err = multipart.MarkPreservedLogicalPartState(copyMetadata, dstBucket, dstObject); err != nil {
			return objInfo, err
		}
	}
	if !cpSrcDstSame {
		logicalSize := multipart.LogicalCopySize(srcInfo)
		if err = multipart.SanitizeCrossCopyMetadata(copyMetadata, dstBucket, dstObject, logicalSize, dstOpts.DestinationObjectLockMetadata); err != nil {
			return objInfo, err
		}
		versionID := dstOpts.VersionID
		switch {
		case dstOpts.Versioned:
			if versionID == "" {
				versionID = types.MustGetUUID()
				dstOpts.VersionID = versionID
			}
		case dstOpts.VersionSuspended:
			if versionID == "" {
				versionID = types.NullVersionID
			}
		default:
			versionID = ""
		}
		initiated := dstOpts.MTime
		if initiated.IsZero() {
			initiated = types.UTCNow()
		}
		dstOpts.MTime = initiated
		if err = multipart.EnsureFreshUploadIdentity(copyMetadata, dstBucket, dstObject, versionID, versionID == types.NullVersionID, initiated, copyMetadata["x-amz-storage-class"]); err != nil {
			return objInfo, err
		}
	}
	putOpts := types.ObjectOptions{
		ServerSideEncryption:   dstOpts.ServerSideEncryption,
		UserDefined:            copyMetadata,
		Versioned:              dstOpts.Versioned,
		VersionSuspended:       dstOpts.VersionSuspended,
		RequireNewObject:       dstOpts.RequireNewObject,
		IfMatch:                dstOpts.IfMatch,
		MutationPrecondition:   dstOpts.MutationPrecondition,
		VersionID:              dstOpts.VersionID,
		MTime:                  dstOpts.MTime,
		NoLock:                 dstOpts.NoLock,
		TransitionExpected:     dstOpts.TransitionExpected,
		TransitionRestore:      dstOpts.TransitionRestore,
		TransitionedObject:     dstOpts.TransitionedObject,
		CopySourceExpected:     dstOpts.CopySourceExpected,
		CopySourceVersionID:    dstOpts.CopySourceVersionID,
		CopySourceIdentityOnly: dstOpts.CopySourceIdentityOnly,
	}

	return z.ServerPools[poolIdx].PutObject(ctx, dstBucket, dstObject, srcInfo.PutObjReader, putOpts)
}

func (z *ErasureServerPools) ListObjectsV2(ctx context.Context, bucket, prefix, continuationToken, delimiter string, maxKeys int, _ bool, startAfter string) (types.ListObjectsV2Info, error) {
	marker := continuationToken
	if marker == "" {
		marker = startAfter
	}

	loi, err := z.ListObjects(ctx, bucket, prefix, marker, delimiter, maxKeys)
	if err != nil {
		return types.ListObjectsV2Info{}, err
	}

	listObjectsV2Info := types.ListObjectsV2Info{
		IsTruncated:           loi.IsTruncated,
		ContinuationToken:     continuationToken,
		NextContinuationToken: loi.NextMarker,
		Objects:               loi.Objects,
		Prefixes:              loi.Prefixes,
	}
	return listObjectsV2Info, err
}

func (z *ErasureServerPools) ListObjectVersions(ctx context.Context, bucket, prefix, marker, versionMarker, delimiter string, maxKeys int) (types.ListObjectVersionsInfo, error) {
	loi := types.ListObjectVersionsInfo{}
	if marker == "" && versionMarker != "" {
		return loi, types.NotImplemented{}
	}

	opts := metacache.ListPathOptions{
		Bucket:      bucket,
		Prefix:      prefix,
		Separator:   delimiter,
		Limit:       maxKeysPlusOne(maxKeys, marker != ""),
		Marker:      marker,
		InclDeleted: true,
		AskDisks:    z.rt.listQuorum(),
	}

	// Shortcut for APN/1.0 Veeam/1.0 Backup/10.0
	// It requests unique blocks with a specific prefix.
	// We skip scanning the parent directory for
	// more objects matching the prefix.
	ri := logger.GetReqInfo(ctx)
	if ri != nil && strings.Contains(ri.UserAgent, `1.0 Veeam/1.0 Backup`) && strings.HasSuffix(prefix, ".blk") {
		opts.SetDiscardResult(true)
		opts.Transient = true
	}

	merged, err := z.listPath(ctx, opts)
	if err != nil && err != io.EOF {
		return loi, err
	}
	if versionMarker == "" {
		// If we are not looking for a specific version skip it.
		marker, _ = metacache.ParseMarker(marker)
		merged.ForwardPast(marker)
	}
	objects := merged.FileInfoVersions(bucket, prefix, delimiter, versionMarker, z.rt.objectInfo)
	loi.IsTruncated = err == nil && len(objects) > 0
	if maxKeys > 0 && len(objects) > maxKeys {
		objects = objects[:maxKeys]
		loi.IsTruncated = true
	}
	for _, obj := range objects {
		if obj.IsDir && obj.ModTime.IsZero() && delimiter != "" {
			loi.Prefixes = append(loi.Prefixes, obj.Name)
		} else {
			loi.Objects = append(loi.Objects, obj)
		}
	}
	if loi.IsTruncated {
		last := objects[len(objects)-1]
		loi.NextMarker = metacache.EncodeMarker(last.Name, merged.ListID, z.rt.logger())
		loi.NextVersionIDMarker = last.VersionID
	}
	return loi, nil
}

func maxKeysPlusOne(maxKeys int, addOne bool) int {
	if maxKeys < 0 || maxKeys > types.MaxObjectList {
		maxKeys = types.MaxObjectList
	}
	if addOne {
		maxKeys++
	}
	return maxKeys
}

func (z *ErasureServerPools) ListObjects(ctx context.Context, bucket, prefix, marker, delimiter string, maxKeys int) (types.ListObjectsInfo, error) {
	var loi types.ListObjectsInfo

	merged, err := z.listPath(ctx, metacache.ListPathOptions{
		Bucket:      bucket,
		Prefix:      prefix,
		Separator:   delimiter,
		Limit:       maxKeysPlusOne(maxKeys, marker != ""),
		Marker:      marker,
		InclDeleted: false,
		AskDisks:    z.rt.listQuorum(),
	})
	if err != nil && err != io.EOF {
		z.rt.logIf(ctx, err)
		return loi, err
	}
	marker, _ = metacache.ParseMarker(marker)
	merged.ForwardPast(marker)

	// Default is recursive, if delimiter is set then list non recursive.
	objects := merged.FileInfos(bucket, prefix, delimiter, z.rt.objectInfo)
	loi.IsTruncated = err == nil && len(objects) > 0
	if maxKeys > 0 && len(objects) > maxKeys {
		objects = objects[:maxKeys]
		loi.IsTruncated = true
	}
	for _, obj := range objects {
		if obj.IsDir && obj.ModTime.IsZero() && delimiter != "" {
			loi.Prefixes = append(loi.Prefixes, obj.Name)
		} else {
			loi.Objects = append(loi.Objects, obj)
		}
	}
	if loi.IsTruncated {
		last := objects[len(objects)-1]
		loi.NextMarker = metacache.EncodeMarker(last.Name, merged.ListID, z.rt.logger())
	}
	return loi, nil
}

func (z *ErasureServerPools) ListMultipartUploads(ctx context.Context, bucket, prefix, keyMarker, uploadIDMarker, delimiter string, maxUploads int) (types.ListMultipartsInfo, error) {
	if err := z.rt.CheckListMultipartArgs(ctx, bucket, prefix, keyMarker, uploadIDMarker, delimiter, z); err != nil {
		return types.ListMultipartsInfo{}, err
	}

	if z.SinglePool() {
		return z.ServerPools[0].ListMultipartUploads(ctx, bucket, prefix, keyMarker, uploadIDMarker, delimiter, maxUploads)
	}

	var poolResult = types.ListMultipartsInfo{}
	poolResult.MaxUploads = maxUploads
	poolResult.KeyMarker = keyMarker
	poolResult.Prefix = prefix
	poolResult.Delimiter = delimiter
	for _, pool := range z.ServerPools {
		result, err := pool.ListMultipartUploads(ctx, bucket, prefix, keyMarker, uploadIDMarker,
			delimiter, maxUploads)
		if err != nil {
			return result, err
		}
		poolResult.Uploads = append(poolResult.Uploads, result.Uploads...)
	}
	return poolResult, nil
}

// Initiate a new multipart upload on a hashedSet based on object name.
func (z *ErasureServerPools) NewMultipartUpload(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.MultipartInitiation, error) {
	if err := z.rt.CheckNewMultipartArgs(ctx, bucket, object, z); err != nil {
		return types.MultipartInitiation{}, err
	}

	if z.SinglePool() {
		return z.ServerPools[0].NewMultipartUpload(ctx, bucket, object, opts)
	}

	for idx, pool := range z.ServerPools {
		result, err := pool.ListMultipartUploads(ctx, bucket, object, "", "", "", types.MaxUploadsList)
		if err != nil {
			return types.MultipartInitiation{}, err
		}
		// If there is a multipart upload with the same bucket/object name,
		// create the new multipart in the same pool, this will avoid
		// creating two multiparts uploads in two different pools
		if len(result.Uploads) != 0 {
			return z.ServerPools[idx].NewMultipartUpload(ctx, bucket, object, opts)
		}
	}

	// We multiply the size by 2 to account for erasure coding.
	idx := z.getAvailablePoolIdx(ctx, (1<<30)*2)
	if idx < 0 {
		return types.MultipartInitiation{}, types.ToObjectErr(types.ErrDiskFull)
	}

	return z.ServerPools[idx].NewMultipartUpload(ctx, bucket, object, opts)
}

// Copies a part of an object from source hashedSet to destination hashedSet.
func (z *ErasureServerPools) CopyObjectPart(ctx context.Context, srcBucket, srcObject, destBucket, destObject string, uploadID string, partID int, _ int64, _ int64, srcInfo types.ObjectInfo, _, dstOpts types.ObjectOptions) (types.PartInfo, error) {
	if err := z.rt.CheckNewMultipartArgs(ctx, srcBucket, srcObject, z); err != nil {
		return types.PartInfo{}, err
	}

	reader := srcInfo.PutObjReader
	if reader == nil {
		reader = types.NewPutObjReader(srcInfo.Reader)
	}
	return z.PutObjectPart(ctx, destBucket, destObject, uploadID, partID, reader, dstOpts)
}

// PutObjectPart - writes part of an object to hashedSet based on the object name.
func (z *ErasureServerPools) PutObjectPart(ctx context.Context, bucket, object, uploadID string, partID int, data *types.PutObjReader, opts types.ObjectOptions) (types.PartInfo, error) {
	if err := z.rt.CheckPutObjectPartArgs(ctx, bucket, object, z); err != nil {
		return types.PartInfo{}, err
	}

	if z.SinglePool() {
		return z.ServerPools[0].PutObjectPart(ctx, bucket, object, uploadID, partID, data, opts)
	}

	for _, pool := range z.ServerPools {
		_, err := pool.GetMultipartInfo(ctx, bucket, object, uploadID, opts)
		if err == nil {
			return pool.PutObjectPart(ctx, bucket, object, uploadID, partID, data, opts)
		}
		switch err.(type) {
		case types.InvalidUploadID:
			// Look for information on the next pool
			continue
		}
		// Any other unhandled errors such as quorum return.
		return types.PartInfo{}, err
	}

	return types.PartInfo{}, types.InvalidUploadID{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}
}

func (z *ErasureServerPools) GetMultipartInfo(ctx context.Context, bucket, object, uploadID string, opts types.ObjectOptions) (types.MultipartInfo, error) {
	if err := z.rt.CheckListPartsArgs(ctx, bucket, object, z); err != nil {
		return types.MultipartInfo{}, err
	}

	if z.SinglePool() {
		return z.ServerPools[0].GetMultipartInfo(ctx, bucket, object, uploadID, opts)
	}
	for _, pool := range z.ServerPools {
		mi, err := pool.GetMultipartInfo(ctx, bucket, object, uploadID, opts)
		if err == nil {
			return mi, nil
		}
		switch err.(type) {
		case types.InvalidUploadID:
			// upload id not found, continue to the next pool.
			continue
		}
		// any other unhandled error return right here.
		return types.MultipartInfo{}, err
	}
	return types.MultipartInfo{}, types.InvalidUploadID{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}

}

// ListObjectParts - lists all uploaded parts to an object in hashedSet.
func (z *ErasureServerPools) ListObjectParts(ctx context.Context, bucket, object, uploadID string, partNumberMarker int, maxParts int, opts types.ObjectOptions) (types.ListPartsInfo, error) {
	if err := z.rt.CheckListPartsArgs(ctx, bucket, object, z); err != nil {
		return types.ListPartsInfo{}, err
	}

	if z.SinglePool() {
		return z.ServerPools[0].ListObjectParts(ctx, bucket, object, uploadID, partNumberMarker, maxParts, opts)
	}
	for _, pool := range z.ServerPools {
		_, err := pool.GetMultipartInfo(ctx, bucket, object, uploadID, opts)
		if err == nil {
			return pool.ListObjectParts(ctx, bucket, object, uploadID, partNumberMarker, maxParts, opts)
		}
		switch err.(type) {
		case types.InvalidUploadID:
			continue
		}
		return types.ListPartsInfo{}, err
	}
	return types.ListPartsInfo{}, types.InvalidUploadID{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}
}

// Aborts an in-progress multipart operation on hashedSet based on the object name.
func (z *ErasureServerPools) AbortMultipartUpload(ctx context.Context, bucket, object, uploadID string, opts types.ObjectOptions) error {
	if err := z.rt.CheckAbortMultipartArgs(ctx, bucket, object, z); err != nil {
		return err
	}

	if z.SinglePool() {
		return z.ServerPools[0].AbortMultipartUpload(ctx, bucket, object, uploadID, opts)
	}

	for _, pool := range z.ServerPools {
		_, err := pool.GetMultipartInfo(ctx, bucket, object, uploadID, opts)
		if err == nil {
			return pool.AbortMultipartUpload(ctx, bucket, object, uploadID, opts)
		}
		switch err.(type) {
		case types.InvalidUploadID:
			// upload id not found move to next pool
			continue
		}
		return err
	}
	return types.InvalidUploadID{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}
}

// CompleteMultipartUpload - completes a pending multipart transaction, on hashedSet based on object name.
func (z *ErasureServerPools) CompleteMultipartUpload(ctx context.Context, bucket, object, uploadID string, uploadedParts []types.CompletePart, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	if err = z.rt.CheckCompleteMultipartArgs(ctx, bucket, object, z); err != nil {
		return objInfo, err
	}

	if z.SinglePool() {
		return z.ServerPools[0].CompleteMultipartUpload(ctx, bucket, object, uploadID, uploadedParts, opts)
	}

	for _, pool := range z.ServerPools {
		_, err := pool.GetMultipartInfo(ctx, bucket, object, uploadID, opts)
		if err == nil {
			return pool.CompleteMultipartUpload(ctx, bucket, object, uploadID, uploadedParts, opts)
		}
	}

	return objInfo, types.InvalidUploadID{
		Bucket:   bucket,
		Object:   object,
		UploadID: uploadID,
	}
}

// GetBucketInfo - returns bucket info from one of the erasure coded serverPools.
func (z *ErasureServerPools) GetBucketInfo(ctx context.Context, bucket string) (bucketInfo types.BucketInfo, err error) {
	if z.SinglePool() {
		bucketInfo, err = z.ServerPools[0].GetBucketInfo(ctx, bucket)
		if err != nil {
			return bucketInfo, err
		}
		if created, ok := z.rt.bucketCreatedTime(bucket); ok {
			bucketInfo.Created = created
		}
		return bucketInfo, nil
	}
	for _, pool := range z.ServerPools {
		bucketInfo, err = pool.GetBucketInfo(ctx, bucket)
		if err != nil {
			if types.IsErrBucketNotFound(err) {
				continue
			}
			return bucketInfo, err
		}
		if created, ok := z.rt.bucketCreatedTime(bucket); ok {
			bucketInfo.Created = created
		}
		return bucketInfo, nil
	}
	return bucketInfo, types.BucketNotFound{
		Bucket: bucket,
	}
}

// IsNotificationSupported returns whether bucket notification is applicable for this layer.
func (z *ErasureServerPools) IsNotificationSupported() bool {
	return true
}

// IsListenSupported returns whether listen bucket notification is applicable for this layer.
func (z *ErasureServerPools) IsListenSupported() bool {
	return true
}

// IsEncryptionSupported returns whether server side encryption is implemented for this layer.
func (z *ErasureServerPools) IsEncryptionSupported() bool {
	return true
}

// IsCompressionSupported returns whether compression is applicable for this layer.
func (z *ErasureServerPools) IsCompressionSupported() bool {
	return true
}

func (z *ErasureServerPools) IsTaggingSupported() bool {
	return true
}

// DeleteBucket - deletes a bucket on all serverPools simultaneously,
// even if one of the serverPools fail to delete buckets, we proceed to
// undo a successful operation.
func (z *ErasureServerPools) DeleteBucket(ctx context.Context, bucket string, forceDelete bool) error {
	transaction := z.NewNSLock(types.OpenStorMetaBucket, z.rt.BucketMetadataTransactionKey(bucket))
	locked, err := transaction.GetLock(ctx, storagelock.NewDynamicTimeout(10*time.Second, time.Second))
	if err != nil {
		return err
	}
	ctx = locked
	defer transaction.Unlock()

	if z.SinglePool() {
		return z.ServerPools[0].DeleteBucket(ctx, bucket, forceDelete)
	}
	g := errgroup.WithNErrs(len(z.ServerPools))

	// Delete buckets in parallel across all serverPools.
	for index := range z.ServerPools {
		index := index
		g.Go(func() error {
			return z.ServerPools[index].DeleteBucket(ctx, bucket, forceDelete)
		}, index)
	}

	errs := g.Wait()

	// For any write quorum failure, we undo all the delete
	// buckets operation by creating all the buckets again.
	for _, err := range errs {
		if err != nil {
			if _, ok := err.(types.InsufficientWriteQuorum); ok {
				undoDeleteBucketServerPools(ctx, bucket, z.ServerPools, errs)
			}

			return err
		}
	}

	// Success.
	return nil
}

// deleteAll will delete a bucket+prefix unconditionally across all disks.
// Note that set distribution is ignored so it should only be used in cases where
// data is not distributed across sets.
// Errors are logged but individual disk failures are not returned.
func (z *ErasureServerPools) deleteAll(ctx context.Context, bucket, prefix string) {
	for _, servers := range z.ServerPools {
		for _, set := range servers.Sets {
			set.deleteAll(ctx, bucket, prefix)
		}
	}
}

// renameAll will rename bucket+prefix unconditionally across all disks to
// openstorMetaTmpBucket + unique uuid,
// Note that set distribution is ignored so it should only be used in cases where
// data is not distributed across sets. Errors are logged but individual
// disk failures are not returned.
func (z *ErasureServerPools) renameAll(ctx context.Context, bucket, prefix string) {
	for _, servers := range z.ServerPools {
		for _, set := range servers.Sets {
			set.renameAll(ctx, bucket, prefix)
		}
	}
}

// This function is used to undo a successful DeleteBucket operation.
func undoDeleteBucketServerPools(ctx context.Context, bucket string, serverPools []*ErasureSets, errs []error) {
	g := errgroup.WithNErrs(len(serverPools))

	// Undo previous delete bucket on all underlying serverPools.
	for index := range serverPools {
		index := index
		g.Go(func() error {
			if errs[index] == nil {
				return serverPools[index].MakeBucketWithLocation(ctx, bucket, types.BucketOptions{})
			}
			return nil
		}, index)
	}

	g.Wait()
}

// List all buckets from one of the serverPools, we are not doing merge
// sort here just for simplification. As per design it is assumed
// that all buckets are present on all serverPools.
func (z *ErasureServerPools) ListBuckets(ctx context.Context) (buckets []types.BucketInfo, err error) {
	if z.SinglePool() {
		buckets, err = z.ServerPools[0].ListBuckets(ctx)
	} else {
		for _, pool := range z.ServerPools {
			buckets, err = pool.ListBuckets(ctx)
			if err != nil {
				z.rt.logIf(ctx, err)
				continue
			}
			break
		}
	}
	if err != nil {
		return nil, err
	}
	for i := range buckets {
		if created, ok := z.rt.bucketCreatedTime(buckets[i].Name); ok {
			buckets[i].Created = created
		}
	}
	return buckets, nil
}

// HealFormat implements the exported API.
func (z *ErasureServerPools) HealFormat(ctx context.Context, dryRun bool) (admin.HealResultItem, error) {
	var err error
	// Acquire lock on format.json
	formatLock := z.NewNSLock(types.OpenStorMetaBucket, types.FormatConfigFile)
	ctx, err = formatLock.GetLock(ctx, z.rt.operationTimeout())
	if err != nil {
		return admin.HealResultItem{}, err
	}
	defer formatLock.Unlock()

	var r = admin.HealResultItem{
		Type:   admin.HealItemMetadata,
		Detail: "disk-format",
	}

	var countNoHeal int
	for _, pool := range z.ServerPools {
		result, err := pool.HealFormat(ctx, dryRun)
		if err != nil && !errors.Is(err, types.ErrNoHealRequired) {
			z.rt.logIf(ctx, err)
			continue
		}
		// Count errNoHealRequired across all serverPools,
		// to return appropriate error to the caller
		if errors.Is(err, types.ErrNoHealRequired) {
			countNoHeal++
		}
		r.DiskCount += result.DiskCount
		r.SetCount += result.SetCount
		r.Before.Drives = append(r.Before.Drives, result.Before.Drives...)
		r.After.Drives = append(r.After.Drives, result.After.Drives...)
	}

	// No heal returned by all serverPools, return errNoHealRequired
	if countNoHeal == len(z.ServerPools) {
		return r, types.ErrNoHealRequired
	}

	return r, nil
}

// HealBucket implements the exported API.
func (z *ErasureServerPools) HealBucket(ctx context.Context, bucket string, opts admin.HealOpts) (admin.HealResultItem, error) {
	var r = admin.HealResultItem{
		Type:   admin.HealItemBucket,
		Bucket: bucket,
	}

	// Attempt heal on the bucket metadata, ignore any failures
	_, _ = z.HealObject(ctx, types.OpenStorMetaBucket, types.PathJoin(types.BucketMetaPrefix, bucket, ".metadata.bin"), "", opts)

	for _, pool := range z.ServerPools {
		result, err := pool.HealBucket(ctx, bucket, opts)
		if err != nil {
			switch err.(type) {
			case types.BucketNotFound:
				continue
			}
			return result, err
		}
		r.DiskCount += result.DiskCount
		r.SetCount += result.SetCount
		r.Before.Drives = append(r.Before.Drives, result.Before.Drives...)
		r.After.Drives = append(r.After.Drives, result.After.Drives...)
	}

	return r, nil
}

// Walk a bucket, optionally prefix recursively, until we have returned
// all the content to objectInfo channel, it is callers responsibility
// to allocate a receive channel for ObjectInfo, upon any unhandled
// error walker returns error. Optionally if context.Done() is received
// then Walk() stops the walker.
func (z *ErasureServerPools) Walk(ctx context.Context, bucket, prefix string, results chan<- types.ObjectInfo, opts types.ObjectOptions) error {
	if err := z.rt.CheckListArgs(ctx, bucket, prefix, "", z); err != nil {
		// Upon error close the channel.
		close(results)
		return err
	}

	if opts.WalkVersions {
		go func() {
			defer close(results)

			var marker, versionIDMarker string
			for {
				loi, err := z.ListObjectVersions(ctx, bucket, prefix, marker, versionIDMarker, "", 1000)
				if err != nil {
					break
				}

				for _, obj := range loi.Objects {
					results <- obj
				}

				if !loi.IsTruncated {
					break
				}

				marker = loi.NextMarker
				versionIDMarker = loi.NextVersionIDMarker
			}
		}()
		return nil
	}

	go func() {
		defer close(results)

		var marker string
		for {
			loi, err := z.ListObjects(ctx, bucket, prefix, marker, "", 1000)
			if err != nil {
				break
			}

			for _, obj := range loi.Objects {
				results <- obj
			}

			if !loi.IsTruncated {
				break
			}

			marker = loi.NextMarker
		}
	}()

	return nil
}

// HealObjectFn closure function heals the object.

// HealObjects implements the exported API.
func (z *ErasureServerPools) HealObjects(ctx context.Context, bucket, prefix string, _ admin.HealOpts, healObject types.HealObjectFn) error {
	errCh := make(chan error)
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		defer close(errCh)
		defer cancel()

		for _, erasureSet := range z.ServerPools {
			var wg sync.WaitGroup
			for _, set := range erasureSet.Sets {
				set := set
				wg.Add(1)
				go func() {
					defer wg.Done()

					disks, _ := set.getOnlineDisksWithHealing()
					if len(disks) == 0 {
						errCh <- errors.New("HealObjects: No non-healing disks found")
						cancel()
						return
					}

					healEntry := func(entry metacache.Entry) {
						if entry.IsDir() {
							return
						}
						// We might land at .metacache, .trash, .multipart
						// no need to heal them skip, only when bucket
						// is '.openstor.sys'
						if bucket == types.OpenStorMetaBucket {
							if wildcard.Match("buckets/*/.metacache/*", entry.Name) {
								return
							}
							if wildcard.Match("tmp/*", entry.Name) {
								return
							}
							if wildcard.Match("multipart/*", entry.Name) {
								return
							}
							if wildcard.Match("tmp-old/*", entry.Name) {
								return
							}
						}
						fivs, err := entry.FileInfoVersions(bucket)
						if err != nil {
							errCh <- err
							cancel()
							return
						}
						z.rt.WaitForLowHTTPReq(z.rt.healConfig().IOCount, z.rt.healConfig().Sleep)
						for _, version := range fivs.Versions {
							if err := healObject(bucket, version.Name, version.VersionID); err != nil {
								errCh <- err
								cancel()
								return
							}
						}
					}

					// How to resolve partial results.
					resolver := metacache.MetadataResolutionParams{
						DirQuorum: 1,
						ObjQuorum: 1,
						Bucket:    bucket,
					}

					path := metacache.BaseDirFromPrefix(prefix)
					if path == "" {
						path = prefix
					}

					if err := z.rt.ListPathRaw(ctx, ListPathRawOptions{
						Disks:          disks,
						Bucket:         bucket,
						Path:           path,
						Recursive:      true,
						ForwardTo:      "",
						MinDisks:       1,
						ReportNotFound: false,
						Agreed:         healEntry,
						Partial: func(entries metacache.Entries, _ int, _ []error) {
							entry, ok := entries.Resolve(&resolver)
							if ok {
								healEntry(*entry)
							}
						},
						Finished: nil,
					}); err != nil {
						cancel()
						return
					}
				}()
			}
			wg.Wait()
		}
	}()
	return <-errCh
}

// HealObject implements the exported API.
func (z *ErasureServerPools) HealObject(ctx context.Context, bucket, object, versionID string, opts admin.HealOpts) (admin.HealResultItem, error) {
	object = types.EncodeDirObject(object)

	for _, pool := range z.ServerPools {
		result, err := pool.HealObject(ctx, bucket, object, versionID, opts)
		result.Object = types.DecodeDirObject(result.Object)
		if err != nil {
			if types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err) {
				continue
			}
			return result, err
		}
		return result, nil
	}
	if versionID != "" {
		return admin.HealResultItem{}, types.VersionNotFound{
			Bucket:    bucket,
			Object:    object,
			VersionID: versionID,
		}
	}
	return admin.HealResultItem{}, types.ObjectNotFound{
		Bucket: bucket,
		Object: object,
	}
}

// GetMetrics - returns metrics of local disks
func (z *ErasureServerPools) GetMetrics(ctx context.Context) (*types.BackendMetrics, error) {
	z.rt.logIf(ctx, types.NotImplemented{})
	return &types.BackendMetrics{}, types.NotImplemented{}
}

func (z *ErasureServerPools) getPoolAndSet(id string) (poolIdx, setIdx, diskIdx int, err error) {
	for poolIdx := range z.ServerPools {
		format := z.ServerPools[poolIdx].Format
		for setIdx, set := range format.Erasure.Sets {
			for i, diskID := range set {
				if diskID == id {
					return poolIdx, setIdx, i, nil
				}
			}
		}
	}
	return -1, -1, -1, fmt.Errorf("DiskID(%s) %w", id, types.ErrDiskNotFound)
}

// HealthOptions takes input options to return specific information

// HealthResult returns the current state of the system, also
// additionally with any specific heuristic information which
// was queried

// ReadHealth returns if the cluster can serve read requests
func (z *ErasureServerPools) ReadHealth(ctx context.Context) bool {
	erasureSetUpCount := make([][]int, len(z.ServerPools))
	for i := range z.ServerPools {
		erasureSetUpCount[i] = make([]int, len(z.ServerPools[i].Sets))
	}

	diskIDs := z.rt.GetLocalDiskIDs(ctx)
	diskIDs = append(diskIDs, z.LocalDiskIDs())

	for _, localDiskIDs := range diskIDs {
		for _, id := range localDiskIDs {
			poolIdx, setIdx, _, err := z.getPoolAndSet(id)
			if err != nil {
				z.rt.logIf(ctx, err)
				continue
			}
			erasureSetUpCount[poolIdx][setIdx]++
		}
	}

	b := z.BackendInfo()
	readQuorum := b.StandardSCData[0]

	for poolIdx := range erasureSetUpCount {
		for setIdx := range erasureSetUpCount[poolIdx] {
			if erasureSetUpCount[poolIdx][setIdx] < readQuorum {
				return false
			}
		}
	}
	return true
}

// Health - returns current status of the object layer health,
// provides if write access exists across sets, additionally
// can be used to query scenarios if health may be lost
// if this node is taken down by an external orchestrator.
func (z *ErasureServerPools) Health(ctx context.Context, opts types.HealthOptions) types.HealthResult {
	erasureSetUpCount := make([][]int, len(z.ServerPools))
	for i := range z.ServerPools {
		erasureSetUpCount[i] = make([]int, len(z.ServerPools[i].Sets))
	}

	diskIDs := z.rt.GetLocalDiskIDs(ctx)
	if !opts.Maintenance {
		diskIDs = append(diskIDs, z.LocalDiskIDs())
	}

	for _, localDiskIDs := range diskIDs {
		for _, id := range localDiskIDs {
			poolIdx, setIdx, _, err := z.getPoolAndSet(id)
			if err != nil {
				z.rt.logIf(ctx, err)
				continue
			}
			erasureSetUpCount[poolIdx][setIdx]++
		}
	}

	reqInfo := (&logger.ReqInfo{}).AppendTags("maintenance", strconv.FormatBool(opts.Maintenance))

	b := z.BackendInfo()
	writeQuorum := b.StandardSCData[0]
	if writeQuorum == b.StandardSCParity {
		writeQuorum++
	}

	var aggHealStateResult admin.BgHealState
	if opts.Maintenance {
		// check if local disks are being healed, if they are being healed
		// we need to tell healthy status as 'false' so that this server
		// is not taken down for maintenance
		var err error
		aggHealStateResult, err = z.rt.GetAggregatedHealState(ctx, nil)
		if err != nil {
			z.rt.logIf(logger.SetReqInfo(ctx, reqInfo), fmt.Errorf("Unable to verify global heal status: %w", err))
			return types.HealthResult{
				Healthy: false,
			}
		}

		if len(aggHealStateResult.HealDisks) > 0 {
			z.rt.logIf(logger.SetReqInfo(ctx, reqInfo), fmt.Errorf("Total drives to be healed %d", len(aggHealStateResult.HealDisks)))
		}
	}

	for poolIdx := range erasureSetUpCount {
		for setIdx := range erasureSetUpCount[poolIdx] {
			if erasureSetUpCount[poolIdx][setIdx] < writeQuorum {
				z.rt.logIf(logger.SetReqInfo(ctx, reqInfo),
					fmt.Errorf("Write quorum may be lost on pool: %d, set: %d, expected write quorum: %d",
						poolIdx, setIdx, writeQuorum))
				return types.HealthResult{
					Healthy:       false,
					HealingDrives: len(aggHealStateResult.HealDisks),
					PoolID:        poolIdx,
					SetID:         setIdx,
					WriteQuorum:   writeQuorum,
				}
			}
		}
	}

	// when maintenance is not specified we don't have
	// to look at the healing side of the code.
	if !opts.Maintenance {
		return types.HealthResult{
			Healthy:     true,
			WriteQuorum: writeQuorum,
		}
	}

	return types.HealthResult{
		Healthy:       len(aggHealStateResult.HealDisks) == 0,
		HealingDrives: len(aggHealStateResult.HealDisks),
		WriteQuorum:   writeQuorum,
	}
}

// PutObjectMetadata - replace or add tags to an existing object
func (z *ErasureServerPools) PutObjectMetadata(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	object = types.EncodeDirObject(object)
	if z.SinglePool() {
		return z.ServerPools[0].PutObjectMetadata(ctx, bucket, object, opts)
	}

	// We don't know the size here set 1GiB atleast.
	idx, err := z.getPoolIdxExistingWithOpts(ctx, bucket, object, types.ObjectOptions{NoLock: opts.NoLock, VersionID: opts.VersionID})
	if err != nil {
		return types.ObjectInfo{}, err
	}

	return z.ServerPools[idx].PutObjectMetadata(ctx, bucket, object, opts)
}

// PutObjectTags - replace or add tags to an existing object
func (z *ErasureServerPools) PutObjectTags(ctx context.Context, bucket, object string, tags string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	object = types.EncodeDirObject(object)
	if z.SinglePool() {
		return z.ServerPools[0].PutObjectTags(ctx, bucket, object, tags, opts)
	}

	// We don't know the size here set 1GiB atleast.
	idx, err := z.getPoolIdxExisting(ctx, bucket, object)
	if err != nil {
		return types.ObjectInfo{}, err
	}

	return z.ServerPools[idx].PutObjectTags(ctx, bucket, object, tags, opts)
}

// DeleteObjectTags - delete object tags from an existing object
func (z *ErasureServerPools) DeleteObjectTags(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	object = types.EncodeDirObject(object)
	if z.SinglePool() {
		return z.ServerPools[0].DeleteObjectTags(ctx, bucket, object, opts)
	}

	idx, err := z.getPoolIdxExisting(ctx, bucket, object)
	if err != nil {
		return types.ObjectInfo{}, err
	}

	return z.ServerPools[idx].DeleteObjectTags(ctx, bucket, object, opts)
}

// GetObjectTags - get object tags from an existing object
func (z *ErasureServerPools) GetObjectTags(ctx context.Context, bucket, object string, opts types.ObjectOptions) (*tags.Tags, error) {
	object = types.EncodeDirObject(object)
	if z.SinglePool() {
		return z.ServerPools[0].GetObjectTags(ctx, bucket, object, opts)
	}

	idx, err := z.getPoolIdxExisting(ctx, bucket, object)
	if err != nil {
		return nil, err
	}

	return z.ServerPools[idx].GetObjectTags(ctx, bucket, object, opts)
}

const diskFillFraction = 0.95

// LocalDiskIDs returns disk IDs of local disks across pools.
func (z *ErasureServerPools) LocalDiskIDs() []string {
	var ids []string
	for poolIdx := range z.ServerPools {
		for _, set := range z.ServerPools[poolIdx].Sets {
			disks := set.getDisks()
			for _, disk := range disks {
				if disk == nil || !disk.IsLocal() {
					continue
				}
				id, err := disk.GetDiskID()
				if err != nil || id == "" {
					continue
				}
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// GetPoolAndSet returns pool, set and disk indexes for the disk id.
func (z *ErasureServerPools) GetPoolAndSet(id string) (int, int, int, error) {
	return z.getPoolAndSet(id)
}

// DeleteAll removes all objects under prefix in the sys bucket.
func (z *ErasureServerPools) DeleteAll(ctx context.Context, bucket, prefix string) {
	z.deleteAll(ctx, bucket, prefix)
}

// RenameAll renames all objects under prefix in the sys bucket.
func (z *ErasureServerPools) RenameAll(ctx context.Context, bucket, prefix string) {
	z.renameAll(ctx, bucket, prefix)
}

// ServerPoolCount returns the number of configured pools.
func (z *ErasureServerPools) ServerPoolCount() int { return len(z.ServerPools) }

// FindDiskSet returns the erasure set index for a format on a pool.
func (z *ErasureServerPools) FindDiskSet(poolIdx int, format *FormatErasureV3) (int, error) {
	if poolIdx < 0 || poolIdx >= len(z.ServerPools) {
		return 0, types.ErrDiskNotFound
	}
	pool := z.ServerPools[poolIdx]
	pool.ErasureDisksMu.RLock()
	defer pool.ErasureDisksMu.RUnlock()
	setIndex, _, err := findDiskIndex(pool.Format, format)
	return setIndex, err
}

// HealErasureSet heals the selected erasure set.
func (z *ErasureServerPools) HealErasureSet(ctx context.Context, poolIdx, setIdx int, buckets []types.BucketInfo, tracker *types.HealingTracker) error {
	return z.ServerPools[poolIdx].Sets[setIdx].HealErasureSet(ctx, buckets, tracker)
}

// UpdateObjectMetaInPoolSet updates object metadata in a selected pool/set.
func (z *ErasureServerPools) UpdateObjectMetaInPoolSet(ctx context.Context, poolIdx int, bucket, object string, fi types.FileInfo) error {
	return z.ServerPools[poolIdx].GetHashedSet(object).updateObjectMeta(ctx, bucket, object, fi, nil)
}

// UpdateObjectReplicationMetadata updates replication status/tags in the pool
// that owns the existing object version. The caller holds the owning pool lock,
// so the lookup and metadata write intentionally use NoLock semantics.
func (z *ErasureServerPools) UpdateObjectReplicationMetadata(ctx context.Context, bucket, object string, objInfo types.ObjectInfo) error {
	object = types.EncodeDirObject(object)
	idx, err := z.getPoolIdxExistingWithOpts(ctx, bucket, object, types.ObjectOptions{NoLock: true, VersionID: objInfo.VersionID})
	if err != nil {
		return err
	}
	fi := types.FileInfo{VersionID: objInfo.VersionID, Metadata: make(map[string]string, 2)}
	if status, ok := objInfo.UserDefined[xhttp.AmzBucketReplicationStatus]; ok {
		fi.Metadata[xhttp.AmzBucketReplicationStatus] = status
	}
	if objInfo.UserTags != "" {
		fi.Metadata[xhttp.AmzObjectTagging] = objInfo.UserTags
	}
	return z.UpdateObjectMetaInPoolSet(ctx, idx, bucket, object, fi)
}

// LockersForPath returns dsync lockers for a path in the first pool.
func (z *ErasureServerPools) LockersForPath(path string) ([]dsync.NetLocker, string) {
	lockers, owner := z.ServerPools[0].GetHashedSet(path).getLockers()
	return lockers, owner
}

// GetPoolIdx returns the pool index selected for the object write.
func (z *ErasureServerPools) GetPoolIdx(ctx context.Context, bucket, object string, size int64) (int, error) {
	return z.getPoolIdx(ctx, bucket, object, size)
}

// NewErasureServerPoolsWithSets builds a pool wrapper over existing sets.
func NewErasureServerPoolsWithSets(rt *Runtime, sets []*ErasureSets) *ErasureServerPools {
	return &ErasureServerPools{rt: rt, ServerPools: sets}
}
