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

package xl

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/madmin"
)

// NewBackgroundHealSequence creates a background healing sequence
// operation which scans all objects and heals them.
func NewBackgroundHealSequence(ctx context.Context, rt *Runtime) *HealSequence {
	reqInfo := &logger.ReqInfo{API: "BackgroundHeal"}
	ctx, cancelCtx := context.WithCancel(logger.SetReqInfo(ctx, reqInfo))

	hs := madmin.HealOpts{
		// Remove objects that do not have read-quorum
		Remove:   true,
		ScanMode: madmin.HealNormalScan,
	}

	return &HealSequence{
		sourceCh:    make(chan HealSource),
		respCh:      make(chan HealResult),
		startTime:   types.UTCNow(),
		clientToken: types.BgHealingUUID,
		// run-background heal with reserved bucket
		bucket:   types.OpenStorReservedBucket,
		settings: hs,
		currentStatus: HealSequenceStatus{
			Summary:      HealNotStartedStatus,
			HealSettings: hs,
		},
		cancelCtx:          cancelCtx,
		ctx:                ctx,
		reportProgress:     false,
		scannedItemsMap:    make(map[madmin.HealItemType]int64),
		healedItemsMap:     make(map[madmin.HealItemType]int64),
		healFailedItemsMap: make(map[string]int64),
		rt:                 rt,
	}
}

// GetBackgroundHealStatus returns the current background healing status.
func GetBackgroundHealStatus(ctx context.Context, state *AllHealState, o types.ObjectLayer, localDisks func() types.Endpoints) (madmin.BgHealState, bool) {
	if state == nil {
		return madmin.BgHealState{}, false
	}

	bgSeq, ok := state.GetHealSequenceByToken(types.BgHealingUUID)
	if !ok {
		return madmin.BgHealState{}, false
	}

	healDisksMap := map[string]struct{}{}
	if localDisks != nil {
		for _, ep := range localDisks() {
			healDisksMap[ep.String()] = struct{}{}
		}
	}
	status := madmin.BgHealState{
		ScannedItemsCount: bgSeq.ScannedItemsCount(),
	}

	if o == nil {
		healing := state.GetLocalHealingDisks()
		for _, disk := range healing {
			status.HealDisks = append(status.HealDisks, disk.Endpoint)
		}
		return status, true
	}

	// ignores any errors here.
	si, _ := o.StorageInfo(ctx)

	indexed := make(map[string][]madmin.Disk)
	for _, disk := range si.Disks {
		setIdx := fmt.Sprintf("%d-%d", disk.PoolIndex, disk.SetIndex)
		indexed[setIdx] = append(indexed[setIdx], disk)
	}

	for id, disks := range indexed {
		ss := madmin.SetStatus{
			ID:        id,
			SetIndex:  disks[0].SetIndex,
			PoolIndex: disks[0].PoolIndex,
		}
		for _, disk := range disks {
			ss.Disks = append(ss.Disks, disk)
			if disk.Healing {
				ss.HealStatus = "Healing"
				ss.HealPriority = "high"
				status.HealDisks = append(status.HealDisks, disk.Endpoint)
			}
		}
		SortDisks(ss.Disks)
		status.Sets = append(status.Sets, ss)
	}
	sort.Slice(status.Sets, func(i, j int) bool {
		return status.Sets[i].ID < status.Sets[j].ID
	})

	return status, true
}

// MustGetHealSequence waits for the background heal sequence to become available.
func MustGetHealSequence(ctx context.Context, getState func() *AllHealState) *HealSequence {
	for {
		hstate := getState()
		if hstate == nil {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
			continue
		}
		bgSeq, ok := hstate.GetHealSequenceByToken(types.BgHealingUUID)
		if !ok {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(time.Second):
			}
			continue
		}
		return bgSeq
	}
}

// QueueHealObject heals the given object path in depth to fix bitrot.
func (ahs *AllHealState) QueueHealObject(bucket, object, versionID string, scan madmin.HealScanMode) {
	if ahs == nil {
		return
	}
	bgSeq, ok := ahs.GetHealSequenceByToken(types.BgHealingUUID)
	if ok {
		bgSeq.sourceCh <- HealSource{
			bucket:    bucket,
			object:    object,
			versionID: versionID,
			opts: &madmin.HealOpts{
				Remove:   true, // if found dangling purge it.
				ScanMode: scan,
			},
		}
	}
}
