/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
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

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dustin/go-humanize"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/color"
	"github.com/openstor/openstor/pkg/console"
)

const (
	defaultMonitorNewDiskInterval = time.Second * 10
)

// loadHealingTracker will load the healing tracker from the supplied disk.
// The disk ID will be validated against the loaded one.
func loadHealingTracker(ctx context.Context, disk types.StorageAPI) (*types.HealingTracker, error) {
	if disk == nil {
		return nil, errors.New("loadHealingTracker: nil disk given")
	}
	diskID, err := disk.GetDiskID()
	if err != nil {
		return nil, err
	}
	b, err := disk.ReadAll(ctx, types.OpenStorMetaBucket, types.PathJoin(types.BucketMetaPrefix, types.SlashSeparator, types.HealingTrackerFilename))
	if err != nil {
		return nil, err
	}
	var h types.HealingTracker
	_, err = h.UnmarshalMsg(b)
	if err != nil {
		return nil, err
	}
	if h.ID != diskID && h.ID != "" {
		return nil, fmt.Errorf("loadHealingTracker: disk id mismatch expected %s, got %s", h.ID, diskID)
	}
	h.Disk = disk
	h.ID = diskID
	return &h, nil
}

// newHealingTracker will create a new healing tracker for the disk.
func newHealingTracker(disk types.StorageAPI) *types.HealingTracker {
	diskID, _ := disk.GetDiskID()
	h := types.HealingTracker{
		Disk:     disk,
		ID:       diskID,
		Path:     disk.String(),
		Endpoint: disk.Endpoint().String(),
		Started:  time.Now().UTC(),
	}
	h.PoolIndex, h.SetIndex, h.DiskIndex = disk.GetDiskLoc()
	return &h
}

// updateHealingTracker updates the tracker on the disk.
func (rt *App) updateHealingTracker(ctx context.Context, h *types.HealingTracker) error {
	if h.Disk.Healing() == nil {
		return fmt.Errorf("healingTracker: disk %q is not marked as healing", h.ID)
	}
	if h.ID == "" || h.PoolIndex < 0 || h.SetIndex < 0 || h.DiskIndex < 0 {
		h.ID, _ = h.Disk.GetDiskID()
		h.PoolIndex, h.SetIndex, h.DiskIndex = h.Disk.GetDiskLoc()
	}
	return rt.saveHealingTracker(ctx, h)
}

// saveHealingTracker unconditionally saves the tracker.
func (rt *App) saveHealingTracker(ctx context.Context, h *types.HealingTracker) error {
	if h.PoolIndex < 0 || h.SetIndex < 0 || h.DiskIndex < 0 {
		if api := rt.newObjectLayerFn(); api != nil {
			if ep, ok := api.(*xl.ErasureServerPools); ok {
				h.PoolIndex, h.SetIndex, h.DiskIndex, _ = ep.GetPoolAndSet(h.ID)
			}
		}
	}
	h.LastUpdate = time.Now().UTC()
	htrackerBytes, err := h.MarshalMsg(nil)
	if err != nil {
		return err
	}
	if state := rt.cmdBackgroundHealState(); state != nil {
		state.UpdateHealStatus(h)
	}
	return h.Disk.WriteAll(ctx, types.OpenStorMetaBucket,
		types.PathJoin(types.BucketMetaPrefix, types.SlashSeparator, types.HealingTrackerFilename),
		htrackerBytes)
}

func (rt *App) initAutoHeal(ctx context.Context, objAPI types.ObjectLayer) {
	z, ok := objAPI.(*xl.ErasureServerPools)
	if !ok {
		return
	}

	rt.initBackgroundHealing(ctx, objAPI) // start quick background healing

	bgSeq := xl.MustGetHealSequence(ctx, rt.cmdBackgroundHealState)
	if bgSeq == nil {
		return
	}

	state := rt.cmdBackgroundHealState()
	if state == nil {
		return
	}
	state.PushHealLocalDisks(rt.getLocalDisksToHeal()...)

	if drivesToHeal := state.HealDriveCount(); drivesToHeal > 0 {
		rt.logger.Info(fmt.Sprintf("Found drives to heal %d, waiting until %s to heal the content...",
			drivesToHeal, defaultMonitorNewDiskInterval))

		// Heal any disk format and metadata early, if possible.
		// Start with format healing
		if err := bgSeq.HealDiskFormat(); err != nil {
			if rt.newObjectLayerFn() != nil {
				// log only in situations, when object layer
				// has fully initialized.
				rt.logger.LogIf(bgSeq.Context(), err)
			}
		}
	}

	if err := bgSeq.HealDiskMeta(objAPI); err != nil {
		if rt.newObjectLayerFn() != nil {
			// log only in situations, when object layer
			// has fully initialized.
			rt.logger.LogIf(bgSeq.Context(), err)
		}
	}

	go rt.monitorLocalDisksAndHeal(ctx, z, bgSeq)
}

func (rt *App) getLocalDisksToHeal() (disksToHeal types.Endpoints) {
	for _, ep := range rt.endpoints {
		for _, endpoint := range ep.Endpoints {
			if !endpoint.IsLocal {
				continue
			}
			// Try to connect to the current endpoint
			// and reformat if the current disk is not formatted
			disk, _, err := rt.cmdXLRuntime().ConnectEndpoint(endpoint)
			if errors.Is(err, types.ErrUnformattedDisk) {
				disksToHeal = append(disksToHeal, endpoint)
			} else if err == nil && disk != nil && disk.Healing() != nil {
				disksToHeal = append(disksToHeal, disk.Endpoint())
			}
		}
	}
	return disksToHeal

}

func (rt *App) initBackgroundHealing(ctx context.Context, objAPI types.ObjectLayer) {
	// Run the background healer
	rt.backgroundHealRoutine = xl.NewHealRoutine()
	go rt.backgroundHealRoutine.Run(ctx, objAPI)

	if state := rt.cmdBackgroundHealState(); state != nil {
		state.LaunchNewHealSequence(xl.NewBackgroundHealSequence(ctx, rt.cmdXLRuntime()), objAPI)
	}
}

// monitorLocalDisksAndHeal - ensures that detected new disks are healed
//  1. Only the concerned erasure set will be listed and healed
//  2. Only the node hosting the disk is responsible to perform the heal
func (rt *App) monitorLocalDisksAndHeal(ctx context.Context, z *xl.ErasureServerPools, bgSeq *xl.HealSequence) {
	// Perform automatic disk healing when a disk is replaced locally.
	diskCheckTimer := time.NewTimer(defaultMonitorNewDiskInterval)
	defer diskCheckTimer.Stop()
	bgState := rt.cmdBackgroundHealState()
	if bgState == nil {
		return
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-diskCheckTimer.C:
			// Reset to next interval.
			diskCheckTimer.Reset(defaultMonitorNewDiskInterval)

			var erasureSetInPoolDisksToHeal []map[int][]types.StorageAPI

			healDisks := bgState.GetHealLocalDiskEndpoints()
			if len(healDisks) > 0 {
				// Reformat disks
				bgSeq.EnqueueBucket(types.SlashSeparator)

				// Ensure that reformatting disks is finished
				bgSeq.EnqueueBucket(xl.NopHeal)

				rt.logger.Info(fmt.Sprintf("Found drives to heal %d, proceeding to heal content...",
					len(healDisks)))

				erasureSetInPoolDisksToHeal = make([]map[int][]types.StorageAPI, z.ServerPoolCount())
				for i := 0; i < z.ServerPoolCount(); i++ {
					erasureSetInPoolDisksToHeal[i] = map[int][]types.StorageAPI{}
				}
			}

			if rt.debugLog {
				console.Debugf(color.Green("healDisk:")+" disk check timer fired, attempting to heal %d drives\n", len(healDisks))
			}

			// heal only if new disks found.
			for _, endpoint := range healDisks {
				disk, format, err := rt.cmdXLRuntime().ConnectEndpoint(endpoint)
				if err != nil {
					func(ep types.Endpoint, err error, once bool) { rt.cmdXLRuntime().PrintEndpointError(ep, err, once) }(endpoint, err, true)
					continue
				}

				poolIdx := rt.endpoints.GetLocalPoolIdx(disk.Endpoint())
				if poolIdx < 0 {
					continue
				}

				// Calculate the set index where the current endpoint belongs
				setIndex, err := z.FindDiskSet(poolIdx, format)
				if err != nil {
					rt.cmdXLRuntime().PrintEndpointError(endpoint, err, false)
					continue
				}
				_ = setIndex

				erasureSetInPoolDisksToHeal[poolIdx][setIndex] = append(erasureSetInPoolDisksToHeal[poolIdx][setIndex], disk)
			}

			buckets, _ := z.ListBuckets(ctx)

			buckets = append(buckets, types.BucketInfo{
				Name: types.PathJoin(types.OpenStorMetaBucket, openstorConfigPrefix),
			})

			// Buckets data are dispersed in multiple zones/sets, make
			// sure to heal all bucket metadata configuration.
			buckets = append(buckets, []types.BucketInfo{
				{Name: types.PathJoin(types.OpenStorMetaBucket, types.BucketMetaPrefix)},
			}...)

			// Heal latest buckets first.
			sort.Slice(buckets, func(i, j int) bool {
				a, b := strings.HasPrefix(buckets[i].Name, types.OpenStorMetaBucket), strings.HasPrefix(buckets[j].Name, types.OpenStorMetaBucket)
				if a != b {
					return a
				}
				return buckets[i].Created.After(buckets[j].Created)
			})

			// TODO(klauspost): This will block until all heals are done,
			// in the future this should be able to start healing other sets at once.
			var wg sync.WaitGroup
			for i, setMap := range erasureSetInPoolDisksToHeal {
				i := i
				for setIndex, disks := range setMap {
					if len(disks) == 0 {
						continue
					}
					wg.Add(1)
					go func(setIndex int, disks []types.StorageAPI) {
						defer wg.Done()
						for _, disk := range disks {
							rt.logger.Info("Healing disk '%v' on %s pool", disk, humanize.Ordinal(i+1))

							// So someone changed the drives underneath, healing tracker missing.
							tracker, err := loadHealingTracker(ctx, disk)
							if err != nil {
								rt.logger.Info("Healing tracker missing on '%s', disk was swapped again on %s pool", disk, humanize.Ordinal(i+1))
								tracker = newHealingTracker(disk)
							}

							tracker.PoolIndex, tracker.SetIndex, tracker.DiskIndex = disk.GetDiskLoc()
							tracker.SetQueuedBuckets(buckets)
							if err := rt.saveHealingTracker(ctx, tracker); err != nil {
								rt.logger.LogIf(ctx, err)
								// Unable to write healing tracker, permission denied or some
								// other unexpected error occurred. Proceed to look for new
								// disks to be healed again, we cannot proceed further.
								return
							}

							err = z.HealErasureSet(ctx, i, setIndex, buckets, tracker)
							if err != nil {
								rt.logger.LogIf(ctx, err)
								continue
							}

							rt.logger.Info("Healing disk '%s' on %s pool complete", disk, humanize.Ordinal(i+1))
							var buf bytes.Buffer
							tracker.PrintTo(&buf)
							rt.logger.Info("Summary:\n%s", buf.String())
							rt.logger.LogIf(ctx, tracker.Delete(ctx))

							// Only upon success pop the healed disk.
							bgState.PopHealLocalDisks(disk.Endpoint())
						}
					}(setIndex, disks)
				}
			}
			wg.Wait()
		}
	}
}
