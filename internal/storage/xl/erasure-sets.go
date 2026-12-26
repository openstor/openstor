/*
 * MinIO Cloud Storage, (C) 2018-2019 MinIO, Inc.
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
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math/rand"
	"net/http"
	"sort"
	"sync"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"

	"github.com/dchest/siphash"
	"github.com/dustin/go-humanize"
	"github.com/google/uuid"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/pkg/bpool"
	"github.com/openstor/openstor/pkg/console"
	"github.com/openstor/openstor/pkg/dsync"
	"github.com/openstor/openstor/pkg/env"
	"github.com/openstor/openstor/pkg/madmin"
	"github.com/openstor/openstor/pkg/sync/errgroup"
)

// setsDsyncLockers is encapsulated type for Close()
type setsDsyncLockers [][]dsync.NetLocker

const envOpenStorDeleteCleanupInterval = "OPENSTOR_DELETE_CLEANUP_INTERVAL"

// ErasureSets implements ObjectLayer combining a static list of erasure coded
// object sets. NOTE: There is no dynamic scaling allowed or intended in
// current design.
type ErasureSets struct {
	rt   *Runtime
	Sets []*ErasureObjects

	// Reference format.
	Format *FormatErasureV3

	// ErasureDisks mutex to lock ErasureDisks.
	ErasureDisksMu sync.RWMutex

	// Re-ordered list of disks per set.
	ErasureDisks [][]types.StorageAPI

	// Distributed locker clients.
	erasureLockers setsDsyncLockers

	// Distributed lock owner (constant per running instance).
	erasureLockOwner string

	// List of endpoints provided on the command line.
	endpoints types.Endpoints

	// String version of all the endpoints, an optimization
	// to avoid url.String() conversion taking CPU on
	// large disk setups.
	endpointStrings []string

	// Total number of sets and the number of disks per set.
	SetCount, DriveCount int
	defaultParityCount   int

	poolIndex int

	// A channel to send the set index to the MRF when
	// any disk belonging to that set is connected
	setReconnectEvent chan int

	// Distribution algorithm of choice.
	DistributionAlgo string
	deploymentID     [16]byte

	disksStorageInfoCache types.TimedValue

	mrfMU         sync.Mutex
	mrfOperations map[healSource]int

	// Lifecycle management for goroutines started in NewErasureSets.
	cancelCtx context.Context
	cancelFn  context.CancelFunc
	wg        sync.WaitGroup
}

func isEndpointConnected(diskMap map[string]types.StorageAPI, endpoint string) bool {
	disk := diskMap[endpoint]
	if disk == nil {
		return false
	}
	return disk.IsOnline()
}

func (s *ErasureSets) getDiskMap() map[string]types.StorageAPI {
	diskMap := make(map[string]types.StorageAPI)

	s.ErasureDisksMu.RLock()
	defer s.ErasureDisksMu.RUnlock()

	for i := 0; i < s.SetCount; i++ {
		for j := 0; j < s.DriveCount; j++ {
			disk := s.ErasureDisks[i][j]
			if disk == OfflineDisk {
				continue
			}
			if !disk.IsOnline() {
				continue
			}
			diskMap[disk.String()] = disk
		}
	}
	return diskMap
}

// findDiskIndex - returns the i,j'th position of the input `diskID` against the reference
// format, after successful validation.
//   - i'th position is the set index
//   - j'th position is the disk index in the current set
func findDiskIndexByDiskID(refFormat *FormatErasureV3, diskID string) (int, int, error) {
	if diskID == OfflineDiskUUID {
		return -1, -1, fmt.Errorf("diskID: %s is offline", diskID)
	}
	for i := 0; i < len(refFormat.Erasure.Sets); i++ {
		for j := 0; j < len(refFormat.Erasure.Sets[0]); j++ {
			if refFormat.Erasure.Sets[i][j] == diskID {
				return i, j, nil
			}
		}
	}

	return -1, -1, fmt.Errorf("diskID: %s not found", diskID)
}

// findDiskIndex - returns the i,j'th position of the input `format` against the reference
// format, after successful validation.
//   - i'th position is the set index
//   - j'th position is the disk index in the current set
func findDiskIndex(refFormat, format *FormatErasureV3) (int, int, error) {
	if err := FormatErasureV3Check(refFormat, format); err != nil {
		return 0, 0, err
	}

	if format.Erasure.This == OfflineDiskUUID {
		return -1, -1, fmt.Errorf("diskID: %s is offline", format.Erasure.This)
	}

	for i := 0; i < len(refFormat.Erasure.Sets); i++ {
		for j := 0; j < len(refFormat.Erasure.Sets[0]); j++ {
			if refFormat.Erasure.Sets[i][j] == format.Erasure.This {
				return i, j, nil
			}
		}
	}

	return -1, -1, fmt.Errorf("diskID: %s not found", format.Erasure.This)
}

// connectDisks - attempt to connect all the endpoints, loads format
// and re-arranges the disks in proper position.
func (s *ErasureSets) connectDisks() {
	var wg sync.WaitGroup
	var setsJustConnected = make([]bool, s.SetCount)
	diskMap := s.getDiskMap()
	for _, endpoint := range s.endpoints {
		diskPath := endpoint.String()
		if endpoint.IsLocal {
			diskPath = endpoint.Path
		}
		if isEndpointConnected(diskMap, diskPath) {
			continue
		}
		wg.Add(1)
		go func(endpoint types.Endpoint) {
			defer wg.Done()
			disk, format, err := s.rt.ConnectEndpoint(endpoint)
			if err != nil {
				if endpoint.IsLocal && errors.Is(err, types.ErrUnformattedDisk) {
					s.rt.PushHealLocalDisks(endpoint)
					s.rt.info(fmt.Sprintf("Found unformatted drive %s, attempting to heal...", endpoint))
				} else {
					s.rt.PrintEndpointError(endpoint, err, true)
				}
				return
			}
			if disk.IsLocal() && disk.Healing() != nil {
				s.rt.PushHealLocalDisks(disk.Endpoint())
				s.rt.info(fmt.Sprintf("Found the drive %s that needs healing, attempting to heal...", disk))
			}
			s.ErasureDisksMu.RLock()
			setIndex, diskIndex, err := findDiskIndex(s.Format, format)
			s.ErasureDisksMu.RUnlock()
			if err != nil {
				s.rt.PrintEndpointError(endpoint, err, false)
				return
			}

			s.ErasureDisksMu.Lock()
			if s.ErasureDisks[setIndex][diskIndex] != nil {
				s.ErasureDisks[setIndex][diskIndex].Close()
			}
			if disk.IsLocal() {
				disk.SetDiskID(format.Erasure.This)
				s.ErasureDisks[setIndex][diskIndex] = disk
			} else {
				// Enable healthcheck disk for remote endpoint.
				disk, err = s.rt.Deps.NewStorageAPI(endpoint, true)
				if err != nil {
					s.rt.PrintEndpointError(endpoint, err, false)
					return
				}
				disk.SetDiskID(format.Erasure.This)
				s.ErasureDisks[setIndex][diskIndex] = disk
			}
			disk.SetDiskLoc(s.poolIndex, setIndex, diskIndex)
			s.endpointStrings[setIndex*s.DriveCount+diskIndex] = disk.String()
			setsJustConnected[setIndex] = true
			s.ErasureDisksMu.Unlock()
		}(endpoint)
	}

	wg.Wait()

	go func() {
		idler := time.NewTimer(100 * time.Millisecond)
		defer idler.Stop()

		for setIndex, justConnected := range setsJustConnected {
			if !justConnected {
				continue
			}

			// Send a new set connect event with a timeout
			idler.Reset(100 * time.Millisecond)
			select {
			case s.setReconnectEvent <- setIndex:
			case <-idler.C:
			}
		}
	}()
}

// monitorAndConnectEndpoints this is a monitoring loop to keep track of disconnected
// endpoints by reconnecting them and making sure to place them into right position in
// the set topology, this monitoring happens at a given monitoring interval.
func (s *ErasureSets) MonitorAndConnectEndpoints(ctx context.Context, monitorInterval time.Duration) {
	r := rand.New(rand.NewSource(time.Now().UnixNano()))

	monitor := time.NewTimer(time.Duration(r.Float64() * float64(time.Second)))
	defer monitor.Stop()
	select {
	case <-ctx.Done():
		return
	case <-monitor.C:
	}
	if ctx.Err() != nil {
		return
	}

	// Pre-emptively connect the disks if possible.
	s.connectDisks()

	monitor.Reset(monitorInterval)

	for {
		select {
		case <-ctx.Done():
			return
		case <-monitor.C:
			if ctx.Err() != nil {
				return
			}
			// Reset the timer once fired for required interval.
			monitor.Reset(monitorInterval)

			if s.rt.debug() {
				console.Debugln("running disk monitoring")
			}

			s.connectDisks()
		}
	}
}

func (s *ErasureSets) GetLockers(setIndex int) func() ([]dsync.NetLocker, string) {
	return func() ([]dsync.NetLocker, string) {
		lockers := make([]dsync.NetLocker, len(s.erasureLockers[setIndex]))
		copy(lockers, s.erasureLockers[setIndex])
		return lockers, s.erasureLockOwner
	}
}

func (s *ErasureSets) GetEndpoints(setIndex int) func() []string {
	return func() []string {
		s.ErasureDisksMu.RLock()
		defer s.ErasureDisksMu.RUnlock()

		eps := make([]string, s.DriveCount)
		for i := 0; i < s.DriveCount; i++ {
			eps[i] = s.endpointStrings[setIndex*s.DriveCount+i]
		}
		return eps
	}
}

// GetDisks returns a closure for a given set, which provides list of disks per set.
func (s *ErasureSets) GetDisks(setIndex int) func() []types.StorageAPI {
	return func() []types.StorageAPI {
		s.ErasureDisksMu.RLock()
		defer s.ErasureDisksMu.RUnlock()
		disks := make([]types.StorageAPI, s.DriveCount)
		copy(disks, s.ErasureDisks[setIndex])
		return disks
	}
}

// defaultMonitorConnectEndpointInterval is the interval to monitor endpoint connections.
// Must be bigger than defaultMonitorNewDiskInterval.
const defaultMonitorConnectEndpointInterval = defaultMonitorNewDiskInterval + time.Second*5

// Initialize new set of erasure coded sets.
func (rt *Runtime) NewErasureSets(ctx context.Context, endpoints types.Endpoints, storageDisks []types.StorageAPI, format *FormatErasureV3, defaultParityCount, poolIdx int) (*ErasureSets, error) {
	SetCount := len(format.Erasure.Sets)
	SetDriveCount := len(format.Erasure.Sets[0])

	endpointStrings := make([]string, len(endpoints))

	// Initialize the erasure sets instance.
	s := &ErasureSets{
		rt:                 rt,
		Sets:               make([]*ErasureObjects, SetCount),
		ErasureDisks:       make([][]types.StorageAPI, SetCount),
		erasureLockers:     make([][]dsync.NetLocker, SetCount),
		erasureLockOwner:   rt.localNodeName(),
		endpoints:          endpoints,
		endpointStrings:    endpointStrings,
		SetCount:           SetCount,
		DriveCount:         SetDriveCount,
		defaultParityCount: defaultParityCount,
		Format:             format,
		setReconnectEvent:  make(chan int),
		DistributionAlgo:   format.Erasure.DistributionAlgo,
		deploymentID:       uuid.MustParse(format.ID),
		mrfOperations:      make(map[healSource]int),
		poolIndex:          poolIdx,
	}

	// Bind a cancellable context that owns all background goroutines spawned below.
	s.cancelCtx, s.cancelFn = context.WithCancel(ctx)

	mutex := storagelock.NewNSLockMap(rt.isDistErasure())

	// Number of buffers, max 2GB
	n := (2 * humanize.GiByte) / (types.BlockSizeV2 * 2)

	// Initialize byte pool once for all sets, bpool size is set to
	// SetCount * SetDriveCount with each memory upto blockSizeV2.
	bp := bpool.NewBytePoolCap(n, types.BlockSizeV2, types.BlockSizeV2*2)

	for i := 0; i < SetCount; i++ {
		s.ErasureDisks[i] = make([]types.StorageAPI, SetDriveCount)
	}

	var erasureLockers = map[string]dsync.NetLocker{}
	for _, endpoint := range endpoints {
		if _, ok := erasureLockers[endpoint.Host]; !ok {
			erasureLockers[endpoint.Host] = rt.Deps.NewLockAPI(endpoint)
		}
	}

	for i := 0; i < SetCount; i++ {
		var lockerEpSet = set.NewStringSet()
		for j := 0; j < SetDriveCount; j++ {
			endpoint := endpoints[i*SetDriveCount+j]
			// Only add lockers only one per endpoint and per erasure set.
			if locker, ok := erasureLockers[endpoint.Host]; ok && !lockerEpSet.Contains(endpoint.Host) {
				lockerEpSet.Add(endpoint.Host)
				s.erasureLockers[i] = append(s.erasureLockers[i], locker)
			}
			disk := storageDisks[i*SetDriveCount+j]
			if disk == nil {
				continue
			}
			diskID, derr := disk.GetDiskID()
			if derr != nil {
				continue
			}
			m, n, err := findDiskIndexByDiskID(format, diskID)
			if err != nil {
				continue
			}
			disk.SetDiskLoc(s.poolIndex, m, n)
			s.endpointStrings[m*SetDriveCount+n] = disk.String()
			s.ErasureDisks[m][n] = disk
		}

		// Initialize erasure objects for a given set.
		s.Sets[i] = &ErasureObjects{
			rt:                    rt,
			setIndex:              i,
			poolIndex:             poolIdx,
			setDriveCount:         SetDriveCount,
			defaultParityCount:    defaultParityCount,
			DisksFn:               s.GetDisks(i),
			getLockers:            s.GetLockers(i),
			getEndpoints:          s.GetEndpoints(i),
			deletedCleanupSleeper: NewDynamicSleeper(10, 2*time.Second),
			nsMutex:               mutex,
			bp:                    bp,
			MRFOpCh:               make(chan partialOperation, 10000),
		}
	}

	// cleanup ".trash/" folder every 5m minutes with sufficient sleep cycles, between each
	// deletes a dynamic sleeper is used with a factor of 10 ratio with max delay between
	// deletes to be 2 seconds.
	deletedObjectsCleanupInterval, err := time.ParseDuration(env.Get(envOpenStorDeleteCleanupInterval, "5m"))
	if err != nil {
		return nil, err
	}

	// start cleanup stale uploads go-routine.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.cleanupStaleUploads(s.cancelCtx, staleUploadsCleanupInterval, staleUploadsExpiry)
	}()

	// start cleanup of deleted objects.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.cleanupDeletedObjects(s.cancelCtx, deletedObjectsCleanupInterval)
	}()

	// Start the disk monitoring and connect routine.
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.MonitorAndConnectEndpoints(s.cancelCtx, defaultMonitorConnectEndpointInterval)
	}()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.maintainMRFList(s.cancelCtx)
	}()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		s.healMRFRoutine(s.cancelCtx)
	}()

	return s, nil
}

func (s *ErasureSets) cleanupDeletedObjects(ctx context.Context, cleanupInterval time.Duration) {
	timer := time.NewTimer(cleanupInterval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			// Reset for the next interval
			timer.Reset(cleanupInterval)

			for _, set := range s.Sets {
				set.cleanupDeletedObjects(ctx)
			}
		}
	}
}

func (s *ErasureSets) cleanupStaleUploads(ctx context.Context, cleanupInterval, expiry time.Duration) {
	timer := time.NewTimer(cleanupInterval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			// Reset for the next interval
			timer.Reset(cleanupInterval)

			for _, set := range s.Sets {
				set.cleanupStaleUploads(ctx, expiry)
			}
		}
	}
}

const objectErasureMapKey = "objectErasureMap"

type auditObjectOp struct {
	Pool  int      `json:"poolId"`
	Set   int      `json:"setId"`
	Disks []string `json:"disks"`
}

func auditObjectErasureSet(ctx context.Context, object string, set *ErasureObjects) {
	if set.rt.logger() == nil || len(set.rt.logger().AuditTargets()) == 0 {
		return
	}

	object = types.DecodeDirObject(object)

	op := auditObjectOp{
		Pool:  set.poolIndex + 1,
		Set:   set.setIndex + 1,
		Disks: set.getEndpoints(),
	}

	var objectErasureSetTag map[string]auditObjectOp
	reqInfo := logger.GetReqInfo(ctx)
	for _, kv := range reqInfo.GetTags() {
		if kv.Key == objectErasureMapKey {
			objectErasureSetTag = kv.Val.(map[string]auditObjectOp)
			break
		}
	}

	if objectErasureSetTag == nil {
		objectErasureSetTag = make(map[string]auditObjectOp)
	}

	objectErasureSetTag[object] = op
	reqInfo.SetTags(objectErasureMapKey, objectErasureSetTag)
}

// NewNSLock - initialize a new namespace storagelock.RWLocker instance.
func (s *ErasureSets) NewNSLock(bucket string, objects ...string) storagelock.RWLocker {
	if len(objects) == 1 {
		return s.GetHashedSet(objects[0]).NewNSLock(bucket, objects...)
	}
	return s.GetHashedSet("").NewNSLock(bucket, objects...)
}

// SetDriveCount returns the current drives per set.
func (s *ErasureSets) SetDriveCount() int {
	return s.DriveCount
}

// ParityCount returns the default parity count used while erasure
// coding objects
func (s *ErasureSets) ParityCount() int {
	return s.defaultParityCount
}

// StorageUsageInfo - combines output of StorageInfo across all erasure coded object sets.
// This only returns disk usage info for ServerPools to perform placement decision, this call
// is not implemented in Object interface and is not meant to be used by other object
// layer implementations.
func (s *ErasureSets) StorageUsageInfo(ctx context.Context) types.StorageInfo {
	storageUsageInfo := func() types.StorageInfo {
		var storageInfo types.StorageInfo
		storageInfos := make([]types.StorageInfo, len(s.Sets))
		storageInfo.Backend.Type = madmin.Erasure

		g := errgroup.WithNErrs(len(s.Sets))
		for index := range s.Sets {
			index := index
			g.Go(func() error {
				// ignoring errors on purpose
				storageInfos[index], _ = s.Sets[index].StorageInfo(ctx)
				return nil
			}, index)
		}

		// Wait for the go routines.
		g.Wait()

		for _, lstorageInfo := range storageInfos {
			storageInfo.Disks = append(storageInfo.Disks, lstorageInfo.Disks...)
		}

		return storageInfo
	}

	s.disksStorageInfoCache.Once.Do(func() {
		s.disksStorageInfoCache.TTL = time.Second
		s.disksStorageInfoCache.Update = func() (interface{}, error) {
			return storageUsageInfo(), nil
		}
	})

	v, _ := s.disksStorageInfoCache.Get()
	return v.(types.StorageInfo)
}

// StorageInfo - combines output of StorageInfo across all erasure coded object sets.
func (s *ErasureSets) StorageInfo(ctx context.Context) (types.StorageInfo, []error) {
	var storageInfo madmin.StorageInfo

	storageInfos := make([]madmin.StorageInfo, len(s.Sets))
	storageInfoErrs := make([][]error, len(s.Sets))

	g := errgroup.WithNErrs(len(s.Sets))
	for index := range s.Sets {
		index := index
		g.Go(func() error {
			storageInfos[index], storageInfoErrs[index] = s.Sets[index].StorageInfo(ctx)
			return nil
		}, index)
	}

	// Wait for the go routines.
	g.Wait()

	for _, lstorageInfo := range storageInfos {
		storageInfo.Disks = append(storageInfo.Disks, lstorageInfo.Disks...)
	}

	errs := make([]error, 0, len(s.Sets)*s.DriveCount)
	for i := range s.Sets {
		errs = append(errs, storageInfoErrs[i]...)
	}

	return storageInfo, errs
}

// StorageInfo - combines output of StorageInfo across all erasure coded object sets.
func (s *ErasureSets) LocalStorageInfo(ctx context.Context) (types.StorageInfo, []error) {
	var storageInfo types.StorageInfo

	storageInfos := make([]types.StorageInfo, len(s.Sets))
	storageInfoErrs := make([][]error, len(s.Sets))

	g := errgroup.WithNErrs(len(s.Sets))
	for index := range s.Sets {
		index := index
		g.Go(func() error {
			storageInfos[index], storageInfoErrs[index] = s.Sets[index].LocalStorageInfo(ctx)
			return nil
		}, index)
	}

	// Wait for the go routines.
	g.Wait()

	for _, lstorageInfo := range storageInfos {
		storageInfo.Disks = append(storageInfo.Disks, lstorageInfo.Disks...)
	}

	var errs []error
	for i := range s.Sets {
		errs = append(errs, storageInfoErrs[i]...)
	}

	return storageInfo, errs
}

// Shutdown shutsdown all erasure coded sets in parallel
// returns error upon first error.
func (s *ErasureSets) Shutdown(ctx context.Context) error {
	// Signal all background goroutines owned by this ErasureSets to stop.
	if s.cancelFn != nil {
		s.cancelFn()
	}

	g := errgroup.WithNErrs(len(s.Sets))

	for index := range s.Sets {
		index := index
		g.Go(func() error {
			return s.Sets[index].Shutdown(ctx)
		}, index)
	}

	for _, err := range g.Wait() {
		if err != nil {
			return err
		}
	}

	// Close setReconnectEvent so that healMRFRoutine's range exits.
	select {
	case _, ok := <-s.setReconnectEvent:
		if ok {
			close(s.setReconnectEvent)
		}
	default:
		close(s.setReconnectEvent)
	}

	// Wait for owned goroutines to exit, with a hard deadline so a stuck
	// goroutine cannot make Shutdown block forever.
	waitDone := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(30 * time.Second):
		s.rt.logIf(ctx, errors.New("ErasureSets.Shutdown: timed out waiting for background goroutines"))
	}

	return nil
}

// MakeBucketLocation - creates a new bucket across all sets simultaneously,
// then return the first encountered error
func (s *ErasureSets) MakeBucketWithLocation(ctx context.Context, bucket string, opts types.BucketOptions) error {
	g := errgroup.WithNErrs(len(s.Sets))

	// Create buckets in parallel across all sets.
	for index := range s.Sets {
		index := index
		g.Go(func() error {
			return s.Sets[index].MakeBucketWithLocation(ctx, bucket, opts)
		}, index)
	}

	errs := g.Wait()

	// Return the first encountered error
	for _, err := range errs {
		if err != nil {
			return err
		}
	}

	// Success.
	return nil
}

// hashes the key returning an integer based on the input algorithm.
// This function currently supports
// - CRCMOD
// - SIPMOD
// - all new algos.
func SipHashMod(key string, cardinality int, id [16]byte) int {
	if cardinality <= 0 {
		return -1
	}
	// use the faster version as per siphash docs
	// https://github.com/dchest/siphash#usage
	k0, k1 := binary.LittleEndian.Uint64(id[0:8]), binary.LittleEndian.Uint64(id[8:16])
	sum64 := siphash.Hash(k0, k1, []byte(key))
	return int(sum64 % uint64(cardinality))
}

func CrcHashMod(key string, cardinality int) int {
	if cardinality <= 0 {
		return -1
	}
	keyCrc := crc32.Checksum([]byte(key), crc32.IEEETable)
	return int(keyCrc % uint32(cardinality))
}

func HashKey(algo string, key string, cardinality int, id [16]byte) int {
	switch algo {
	case FormatErasureVersionV2DistributionAlgoV1:
		return CrcHashMod(key, cardinality)
	case FormatErasureVersionV3DistributionAlgoV2, FormatErasureVersionV3DistributionAlgoV3:
		return SipHashMod(key, cardinality, id)
	default:
		// Unknown algorithm returns -1, also if cardinality is lesser than 0.
		return -1
	}
}

// Returns always a same erasure coded set for a given input.
func (s *ErasureSets) getHashedSetIndex(input string) int {
	return HashKey(s.DistributionAlgo, input, len(s.Sets), s.deploymentID)
}

// Returns always a same erasure coded set for a given input.
func (s *ErasureSets) GetHashedSet(input string) (set *ErasureObjects) {
	return s.Sets[s.getHashedSetIndex(input)]
}

// GetBucketInfo - returns bucket info from one of the erasure coded set.
func (s *ErasureSets) GetBucketInfo(ctx context.Context, bucket string) (bucketInfo types.BucketInfo, err error) {
	return s.GetHashedSet("").GetBucketInfo(ctx, bucket)
}

// IsNotificationSupported returns whether bucket notification is applicable for this layer.
func (s *ErasureSets) IsNotificationSupported() bool {
	return s.GetHashedSet("").IsNotificationSupported()
}

// IsListenSupported returns whether listen bucket notification is applicable for this layer.
func (s *ErasureSets) IsListenSupported() bool {
	return true
}

// IsEncryptionSupported returns whether server side encryption is implemented for this layer.
func (s *ErasureSets) IsEncryptionSupported() bool {
	return s.GetHashedSet("").IsEncryptionSupported()
}

// IsCompressionSupported returns whether compression is applicable for this layer.
func (s *ErasureSets) IsCompressionSupported() bool {
	return s.GetHashedSet("").IsCompressionSupported()
}

func (s *ErasureSets) IsTaggingSupported() bool {
	return true
}

// DeleteBucket - deletes a bucket on all sets simultaneously,
// even if one of the sets fail to delete buckets, we proceed to
// undo a successful operation.
func (s *ErasureSets) DeleteBucket(ctx context.Context, bucket string, forceDelete bool) error {
	g := errgroup.WithNErrs(len(s.Sets))

	// Delete buckets in parallel across all sets.
	for index := range s.Sets {
		index := index
		g.Go(func() error {
			return s.Sets[index].DeleteBucket(ctx, bucket, forceDelete)
		}, index)
	}

	errs := g.Wait()
	// For any failure, we attempt undo all the delete buckets operation
	// by creating buckets again on all sets which were successfully deleted.
	for _, err := range errs {
		if err != nil {
			undoDeleteBucketSets(ctx, bucket, s.Sets, errs)
			return err
		}
	}

	// Delete all bucket metadata.
	s.rt.DeleteBucketMetadata(ctx, s, bucket)

	// Success.
	return nil
}

// This function is used to undo a successful DeleteBucket operation.
func undoDeleteBucketSets(ctx context.Context, bucket string, sets []*ErasureObjects, errs []error) {
	g := errgroup.WithNErrs(len(sets))

	// Undo previous delete bucket on all underlying sets.
	for index := range sets {
		index := index
		g.Go(func() error {
			if errs[index] == nil {
				return sets[index].MakeBucketWithLocation(ctx, bucket, types.BucketOptions{})
			}
			return nil
		}, index)
	}

	g.Wait()
}

// List all buckets from one of the set, we are not doing merge
// sort here just for simplification. As per design it is assumed
// that all buckets are present on all sets.
func (s *ErasureSets) ListBuckets(ctx context.Context) (buckets []types.BucketInfo, err error) {
	var listBuckets []types.BucketInfo
	var healBuckets = map[string]types.VolInfo{}
	for _, set := range s.Sets {
		// lists all unique buckets across drives.
		if err := listAllBuckets(ctx, set.getDisks(), healBuckets); err != nil {
			return nil, err
		}
	}

	for _, v := range healBuckets {
		listBuckets = append(listBuckets, types.BucketInfo(v))
	}

	sort.Slice(listBuckets, func(i, j int) bool {
		return listBuckets[i].Name < listBuckets[j].Name
	})

	return listBuckets, nil
}

// --- Object Operations ---

// GetObjectNInfo - returns object info and locked object ReadCloser
func (s *ErasureSets) GetObjectNInfo(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, lockType types.LockType, opts types.ObjectOptions) (gr *types.GetObjectReader, err error) {
	set := s.GetHashedSet(object)
	auditObjectErasureSet(ctx, object, set)
	return set.GetObjectNInfo(ctx, bucket, object, rs, h, lockType, opts)
}

func (s *ErasureSets) parentDirIsObject(ctx context.Context, bucket, parent string) bool {
	if parent == "." {
		return false
	}
	return s.GetHashedSet(parent).parentDirIsObject(ctx, bucket, parent)
}

// PutObject - writes an object to hashedSet based on the object name.
func (s *ErasureSets) PutObject(ctx context.Context, bucket string, object string, data *types.PutObjReader, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	set := s.GetHashedSet(object)
	auditObjectErasureSet(ctx, object, set)
	opts.ParentIsObject = s.parentDirIsObject
	return set.PutObject(ctx, bucket, object, data, opts)
}

// GetObjectInfo - reads object metadata from the hashedSet based on the object name.
func (s *ErasureSets) GetObjectInfo(ctx context.Context, bucket, object string, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	set := s.GetHashedSet(object)
	auditObjectErasureSet(ctx, object, set)
	return set.GetObjectInfo(ctx, bucket, object, opts)
}

// DeleteObject - deletes an object from the hashedSet based on the object name.
func (s *ErasureSets) DeleteObject(ctx context.Context, bucket string, object string, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	set := s.GetHashedSet(object)
	auditObjectErasureSet(ctx, object, set)
	return set.DeleteObject(ctx, bucket, object, opts)
}

// DeleteObjects - bulk delete of objects
// Bulk delete is only possible within one set. For that purpose
// objects are group by set first, and then bulk delete is invoked
// for each set, the error response of each delete will be returned
func (s *ErasureSets) DeleteObjects(ctx context.Context, bucket string, objects []types.ObjectToDelete, opts types.ObjectOptions) ([]types.DeletedObject, []error) {
	if !opts.NoLock && len(objects) != 0 {
		if s.rt == nil {
			errs := make([]error, len(objects))
			for i := range errs {
				errs[i] = types.ErrServerNotInitialized
			}
			return make([]types.DeletedObject, len(objects)), errs
		}
		uniqueNames := make(map[string]struct{}, len(objects))
		names := make([]string, 0, len(objects))
		for _, object := range objects {
			if _, ok := uniqueNames[object.ObjectName]; ok {
				continue
			}
			uniqueNames[object.ObjectName] = struct{}{}
			names = append(names, object.ObjectName)
		}
		lock := s.NewNSLock(bucket, names...)
		lockedCtx, err := lock.GetLock(ctx, s.rt.operationTimeout())
		if err != nil {
			errs := make([]error, len(objects))
			for i := range errs {
				errs[i] = err
			}
			return make([]types.DeletedObject, len(objects)), errs
		}
		defer lock.Unlock()
		ctx = lockedCtx
		opts.NoLock = true
	}

	batch, authorizationFailed := s.prepareDeleteBatch(ctx, bucket, objects, opts)
	return s.commitDeleteBatch(ctx, bucket, objects, opts, batch, authorizationFailed)
}

type erasureDeleteObject struct {
	origIndex int
	object    types.ObjectToDelete
}

type erasureDeleteGroup struct {
	set  *ErasureObjects
	objs []erasureDeleteObject
}

type preparedErasureDeleteGroup struct {
	set      *ErasureObjects
	objs     []erasureDeleteObject
	prepared []preparedErasureDelete
}

type preparedErasureDeleteBatch struct {
	groups []preparedErasureDeleteGroup
}

func (s *ErasureSets) groupDeleteObjects(objects []types.ObjectToDelete) []erasureDeleteGroup {
	var groups []erasureDeleteGroup
	groupBySet := make(map[int]int)
	for i, object := range objects {
		index := s.getHashedSetIndex(object.ObjectName)
		groupIndex, ok := groupBySet[index]
		if !ok {
			groupIndex = len(groups)
			groupBySet[index] = groupIndex
			groups = append(groups, erasureDeleteGroup{set: s.GetHashedSet(object.ObjectName)})
		}
		groups[groupIndex].objs = append(groups[groupIndex].objs, erasureDeleteObject{origIndex: i, object: object})
	}
	return groups
}

func erasureDeleteNames(objs []erasureDeleteObject) []types.ObjectToDelete {
	names := make([]types.ObjectToDelete, len(objs))
	for i, obj := range objs {
		names[i] = obj.object
	}
	return names
}

// prepareDeleteBatch evaluates every locked condition before any set mutates.
func (s *ErasureSets) prepareDeleteBatch(ctx context.Context, bucket string, objects []types.ObjectToDelete, opts types.ObjectOptions) (*preparedErasureDeleteBatch, bool) {
	groups := s.groupDeleteObjects(objects)
	batch := &preparedErasureDeleteBatch{groups: make([]preparedErasureDeleteGroup, len(groups))}
	authorizationFailed := false
	for groupIndex, group := range groups {
		prepared, failed := group.set.prepareDeleteObjects(ctx, bucket, erasureDeleteNames(group.objs), opts)
		batch.groups[groupIndex] = preparedErasureDeleteGroup{set: group.set, objs: group.objs, prepared: prepared}
		if failed {
			authorizationFailed = true
		}
	}
	return batch, authorizationFailed
}

// commitDeleteBatch mutates sets only after every prepared condition in the
// batch succeeded. A batch-wide authorization failure suppresses all mutation.
func (s *ErasureSets) commitDeleteBatch(ctx context.Context, bucket string, objects []types.ObjectToDelete, opts types.ObjectOptions, batch *preparedErasureDeleteBatch, authorizationFailed bool) ([]types.DeletedObject, []error) {
	delErrs := make([]error, len(objects))
	delObjects := make([]types.DeletedObject, len(objects))
	for _, group := range batch.groups {
		dobjects, errs := group.set.deletePreparedObjects(ctx, bucket, erasureDeleteNames(group.objs), opts, group.prepared, authorizationFailed)
		for i, obj := range group.objs {
			delErrs[obj.origIndex] = errs[i]
			delObjects[obj.origIndex] = dobjects[i]
			if errs[i] == nil {
				auditObjectErasureSet(ctx, obj.object.ObjectName, group.set)
			}
		}
	}
	return delObjects, delErrs
}

func (s *ErasureSets) CopyObject(ctx context.Context, srcBucket, srcObject, dstBucket, dstObject string, srcInfo types.ObjectInfo, srcOpts, dstOpts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	if err = s.rt.CheckConditionalCopyOptions(dstOpts); err != nil {
		return objInfo, err
	}
	srcSet := s.GetHashedSet(srcObject)
	dstSet := s.GetHashedSet(dstObject)
	if srcBucket == dstBucket && srcObject == dstObject && dstOpts.CopySourceExpected == nil {
		source := srcInfo.Clone()
		dstOpts.CopySourceExpected = &source
		dstOpts.CopySourceVersionID = srcOpts.VersionID
		dstOpts.CopySourceIdentityOnly = true
	}

	auditObjectErasureSet(ctx, dstObject, dstSet)

	cpSrcDstSame := types.IsStringEqual(types.PathJoin(srcBucket, srcObject), types.PathJoin(dstBucket, dstObject))
	// Check if this request is only metadata update.
	if cpSrcDstSame && srcInfo.MetadataOnly {
		// Version ID is set for the destination and source == destination version ID.
		// perform an in-place update.
		if dstOpts.VersionID != "" && srcOpts.VersionID == dstOpts.VersionID {
			return srcSet.CopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
		}
		// Destination is not versioned and source version ID is empty
		// perform an in-place update.
		if !dstOpts.Versioned && srcOpts.VersionID == "" {
			return srcSet.CopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
		}
		// CopyObject optimization where we don't create an entire copy
		// of the content, instead we add a reference, we disallow legacy
		// objects to be self referenced in this manner so make sure
		// that we actually create a new dataDir for legacy objects.
		if dstOpts.Versioned && srcInfo.TransitionStatus == "" {
			srcInfo.VersionOnly = true
			return srcSet.CopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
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

	return dstSet.putObject(ctx, dstBucket, dstObject, srcInfo.PutObjReader, putOpts)
}

func (s *ErasureSets) ListMultipartUploads(ctx context.Context, bucket, prefix, keyMarker, uploadIDMarker, delimiter string, maxUploads int) (result types.ListMultipartsInfo, err error) {
	// In list multipart uploads we are going to treat input prefix as the object,
	// this means that we are not supporting directory navigation.
	set := s.GetHashedSet(prefix)
	auditObjectErasureSet(ctx, prefix, set)
	return set.ListMultipartUploads(ctx, bucket, prefix, keyMarker, uploadIDMarker, delimiter, maxUploads)
}

// Initiate a new multipart upload on a hashedSet based on object name.
func (s *ErasureSets) NewMultipartUpload(ctx context.Context, bucket, object string, opts types.ObjectOptions) (initiation types.MultipartInitiation, err error) {
	set := s.GetHashedSet(object)
	auditObjectErasureSet(ctx, object, set)
	return set.NewMultipartUpload(ctx, bucket, object, opts)
}

// Copies a part of an object from source hashedSet to destination hashedSet.
func (s *ErasureSets) CopyObjectPart(ctx context.Context, _, _, destBucket, destObject string, uploadID string, partID int,
	_ int64, _ int64, srcInfo types.ObjectInfo, _, dstOpts types.ObjectOptions) (partInfo types.PartInfo, err error) {
	destSet := s.GetHashedSet(destObject)
	auditObjectErasureSet(ctx, destObject, destSet)
	reader := srcInfo.PutObjReader
	if reader == nil {
		reader = types.NewPutObjReader(srcInfo.Reader)
	}
	return destSet.PutObjectPart(ctx, destBucket, destObject, uploadID, partID, reader, dstOpts)
}

// PutObjectPart - writes part of an object to hashedSet based on the object name.
func (s *ErasureSets) PutObjectPart(ctx context.Context, bucket, object, uploadID string, partID int, data *types.PutObjReader, opts types.ObjectOptions) (info types.PartInfo, err error) {
	set := s.GetHashedSet(object)
	auditObjectErasureSet(ctx, object, set)
	return set.PutObjectPart(ctx, bucket, object, uploadID, partID, data, opts)
}

// GetMultipartInfo - return multipart metadata info uploaded at hashedSet.
func (s *ErasureSets) GetMultipartInfo(ctx context.Context, bucket, object, uploadID string, opts types.ObjectOptions) (result types.MultipartInfo, err error) {
	set := s.GetHashedSet(object)
	auditObjectErasureSet(ctx, object, set)
	return set.GetMultipartInfo(ctx, bucket, object, uploadID, opts)
}

// ListObjectParts - lists all uploaded parts to an object in hashedSet.
func (s *ErasureSets) ListObjectParts(ctx context.Context, bucket, object, uploadID string, partNumberMarker int, maxParts int, opts types.ObjectOptions) (result types.ListPartsInfo, err error) {
	set := s.GetHashedSet(object)
	auditObjectErasureSet(ctx, object, set)
	return set.ListObjectParts(ctx, bucket, object, uploadID, partNumberMarker, maxParts, opts)
}

// Aborts an in-progress multipart operation on hashedSet based on the object name.
func (s *ErasureSets) AbortMultipartUpload(ctx context.Context, bucket, object, uploadID string, opts types.ObjectOptions) error {
	set := s.GetHashedSet(object)
	auditObjectErasureSet(ctx, object, set)
	return set.AbortMultipartUpload(ctx, bucket, object, uploadID, opts)
}

// CompleteMultipartUpload - completes a pending multipart transaction, on hashedSet based on object name.
func (s *ErasureSets) CompleteMultipartUpload(ctx context.Context, bucket, object, uploadID string, uploadedParts []types.CompletePart, opts types.ObjectOptions) (objInfo types.ObjectInfo, err error) {
	set := s.GetHashedSet(object)
	auditObjectErasureSet(ctx, object, set)
	opts.ParentIsObject = s.parentDirIsObject
	return set.CompleteMultipartUpload(ctx, bucket, object, uploadID, uploadedParts, opts)
}

/*

All disks online
-----------------
- All Unformatted - format all and return success.
- Some Unformatted - format all and return success.
- Any JBOD inconsistent - return failure
- Some are corrupt (missing format.json) - return failure
- Any unrecognized disks - return failure

Some disks are offline and we have quorum.
-----------------
- Some unformatted - format all and return success,
  treat disks offline as corrupted.
- Any JBOD inconsistent - return failure
- Some are corrupt (missing format.json)
- Any unrecognized disks - return failure

No read quorum
-----------------
failure for all cases.

// Pseudo code for managing `format.json`.

// Generic checks.
if (no quorum) return error
if (any disk is corrupt) return error // Always error
if (jbod inconsistent) return error // Always error.
if (disks not recognized) // Always error.

// Specific checks.
if (all disks online)
  if (all disks return format.json)
     if (jbod consistent)
        if (all disks recognized)
          return
  else
     if (all disks return format.json not found)
        return error
     else (some disks return format.json not found)
        (heal format)
        return
     fi
   fi
else
   if (some disks return format.json not found)
        // Offline disks are marked as dead.
        (heal format) // Offline disks should be marked as dead.
        return success
   fi
fi
*/

// HealFormat - heals missing `format.json` on fresh unformatted disks.
func (s *ErasureSets) HealFormat(ctx context.Context, dryRun bool) (res madmin.HealResultItem, err error) {
	storageDisks, errs := s.rt.InitStorageDisksWithErrorsWithoutHealthCheck(s.endpoints)
	for i, derr := range errs {
		if derr != nil && derr != types.ErrDiskNotFound {
			return madmin.HealResultItem{}, fmt.Errorf("Disk %s: %w", s.endpoints[i], derr)
		}
	}

	defer func(storageDisks []types.StorageAPI) {
		if err != nil {
			CloseStorageDisks(storageDisks)
		}
	}(storageDisks)

	formats, sErrs := LoadFormatErasureAll(storageDisks, true)
	if err = s.rt.CheckFormatErasureValues(formats, storageDisks, s.DriveCount); err != nil {
		return madmin.HealResultItem{}, err
	}

	// Mark all root disks down
	s.rt.MarkRootDisksAsDown(storageDisks, sErrs)

	refFormat, err := GetFormatErasureInQuorum(formats)
	if err != nil {
		return res, err
	}

	// Prepare heal-result
	res = madmin.HealResultItem{
		Type:      madmin.HealItemMetadata,
		Detail:    "disk-format",
		DiskCount: s.SetCount * s.DriveCount,
		SetCount:  s.SetCount,
	}

	// Fetch all the drive info status.
	beforeDrives := FormatsToDrivesInfo(s.endpoints, formats, sErrs)

	res.After.Drives = make([]madmin.HealDriveInfo, len(beforeDrives))
	res.Before.Drives = make([]madmin.HealDriveInfo, len(beforeDrives))
	// Copy "after" drive state too from before.
	for k, v := range beforeDrives {
		res.Before.Drives[k] = v
		res.After.Drives[k] = v
	}

	if CountErrs(sErrs, types.ErrUnformattedDisk) == 0 {
		return res, types.ErrNoHealRequired
	}

	// Initialize a new set of set formats which will be written to disk.
	newFormatSets := NewHealFormatSets(refFormat, s.SetCount, s.DriveCount, formats, sErrs)

	if !dryRun {
		var tmpNewFormats = make([]*FormatErasureV3, s.SetCount*s.DriveCount)
		for i := range newFormatSets {
			for j := range newFormatSets[i] {
				if newFormatSets[i][j] == nil {
					continue
				}
				res.After.Drives[i*s.DriveCount+j].UUID = newFormatSets[i][j].Erasure.This
				res.After.Drives[i*s.DriveCount+j].State = madmin.DriveStateOk
				tmpNewFormats[i*s.DriveCount+j] = newFormatSets[i][j]
			}
		}

		// Save new formats `format.json` on unformatted disks.
		if err = s.rt.SaveUnformattedFormat(ctx, storageDisks, tmpNewFormats); err != nil {
			return madmin.HealResultItem{}, err
		}

		s.ErasureDisksMu.Lock()

		for index, format := range tmpNewFormats {
			if format == nil {
				continue
			}

			m, n, err := findDiskIndexByDiskID(refFormat, format.Erasure.This)
			if err != nil {
				continue
			}

			if s.ErasureDisks[m][n] != nil {
				s.ErasureDisks[m][n].Close()
			}
			storageDisks[index].SetDiskLoc(s.poolIndex, m, n)
			s.ErasureDisks[m][n] = storageDisks[index]
			s.endpointStrings[m*s.DriveCount+n] = storageDisks[index].String()
		}

		// Replace reference format with what was loaded from disks.
		s.Format = refFormat

		s.ErasureDisksMu.Unlock()
	}

	return res, nil
}

// HealBucket - heals inconsistent buckets and bucket metadata on all sets.
func (s *ErasureSets) HealBucket(ctx context.Context, bucket string, opts madmin.HealOpts) (result madmin.HealResultItem, err error) {
	// Initialize heal result info
	result = madmin.HealResultItem{
		Type:      madmin.HealItemBucket,
		Bucket:    bucket,
		DiskCount: s.SetCount * s.DriveCount,
		SetCount:  s.SetCount,
	}

	for _, set := range s.Sets {
		var healResult madmin.HealResultItem
		healResult, err = set.HealBucket(ctx, bucket, opts)
		if err != nil {
			return result, types.ToObjectErr(err, bucket)
		}
		result.Before.Drives = append(result.Before.Drives, healResult.Before.Drives...)
		result.After.Drives = append(result.After.Drives, healResult.After.Drives...)
	}

	// Check if we had quorum to write, if not return an appropriate error.
	_, afterDriveOnline := result.GetOnlineCounts()
	if afterDriveOnline < ((s.SetCount*s.DriveCount)/2)+1 {
		return result, types.ToObjectErr(types.ErrErasureWriteQuorum, bucket)
	}

	return result, nil
}

// HealObject - heals inconsistent object on a hashedSet based on object name.
func (s *ErasureSets) HealObject(ctx context.Context, bucket, object, versionID string, opts madmin.HealOpts) (madmin.HealResultItem, error) {
	return s.GetHashedSet(object).HealObject(ctx, bucket, object, versionID, opts)
}

// PutObjectMetadata - replace or add metadata to an existing object/version
func (s *ErasureSets) PutObjectMetadata(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	er := s.GetHashedSet(object)
	return er.PutObjectMetadata(ctx, bucket, object, opts)
}

// PutObjectTags - replace or add tags to an existing object
func (s *ErasureSets) PutObjectTags(ctx context.Context, bucket, object string, tags string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	er := s.GetHashedSet(object)
	return er.PutObjectTags(ctx, bucket, object, tags, opts)
}

// DeleteObjectTags - delete object tags from an existing object
func (s *ErasureSets) DeleteObjectTags(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	er := s.GetHashedSet(object)
	return er.DeleteObjectTags(ctx, bucket, object, opts)
}

// GetObjectTags - get object tags from an existing object
func (s *ErasureSets) GetObjectTags(ctx context.Context, bucket, object string, opts types.ObjectOptions) (*tags.Tags, error) {
	er := s.GetHashedSet(object)
	return er.GetObjectTags(ctx, bucket, object, opts)
}

// maintainMRFList gathers the list of successful partial uploads
// from all underlying er.Sets and puts them in a global map which
// should not have more than 10000 entries.
func (s *ErasureSets) maintainMRFList(ctx context.Context) {
	var agg = make(chan partialOperation, 10000)
	var aggWG sync.WaitGroup
	for i, er := range s.Sets {
		aggWG.Add(1)
		go func(c <-chan partialOperation, setIndex int) {
			defer aggWG.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case msg, ok := <-c:
					if !ok {
						return
					}
					msg.failedSet = setIndex
					select {
					case agg <- msg:
					case <-ctx.Done():
						return
					default:
					}
				}
			}
		}(er.MRFOpCh, i)
	}

	// Close agg once all aggregator goroutines finish so the consumer below exits cleanly.
	go func() {
		aggWG.Wait()
		close(agg)
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case fOp, ok := <-agg:
			if !ok {
				return
			}
			s.mrfMU.Lock()
			if len(s.mrfOperations) > 10000 {
				s.mrfMU.Unlock()
				continue
			}
			s.mrfOperations[healSource{
				bucket:    fOp.bucket,
				object:    fOp.object,
				versionID: fOp.versionID,
				opts:      &madmin.HealOpts{Remove: true},
			}] = fOp.failedSet
			s.mrfMU.Unlock()
		}
	}
}

// healMRFRoutine monitors new disks connection, sweep the MRF list
// to find objects related to the new disk that needs to be healed.
func (s *ErasureSets) healMRFRoutine(ctx context.Context) {
	// Wait until background heal state is initialized
	bgSeq := s.rt.mustGetHealSequence(ctx)
	if bgSeq == nil {
		return
	}

	for {
		select {
		case <-ctx.Done():
			return
		case setIndex, ok := <-s.setReconnectEvent:
			if !ok {
				return
			}
			// Get the list of objects related the er.set
			// to which the connected disk belongs.
			var mrfOperations []healSource
			s.mrfMU.Lock()
			for k, v := range s.mrfOperations {
				if v == setIndex {
					mrfOperations = append(mrfOperations, k)
				}
			}
			s.mrfMU.Unlock()

			// Heal objects
			for _, u := range mrfOperations {
				s.rt.WaitForLowHTTPReq(s.rt.healConfig().IOCount, s.rt.healConfig().Sleep)

				// Send an object to background heal, exit early on cancel.
				select {
				case <-ctx.Done():
					return
				default:
					bgSeq.EnqueueSource(u.bucket, u.object, u.versionID, healOptsValue(u.opts))
				}

				s.mrfMU.Lock()
				delete(s.mrfOperations, u)
				s.mrfMU.Unlock()
			}
		}
	}
}

const (
	staleUploadsCleanupInterval = 12 * time.Hour
	staleUploadsExpiry          = 24 * time.Hour
)
