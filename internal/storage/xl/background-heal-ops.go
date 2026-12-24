/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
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
	"context"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/madmin"
)

// HealTask represents what to heal along with options.
//
//	path: '/' => Heal disk formats along with metadata
//	path: 'bucket/' or '/bucket/' => Heal bucket
//	path: 'bucket/object' => Heal object
type HealTask struct {
	Bucket     string
	Object     string
	VersionID  string
	Opts       madmin.HealOpts
	ResponseCh chan HealResult
}

// HealResult represents a healing result with a possible error.
type HealResult struct {
	Result madmin.HealResultItem
	Err    error
}

// HealRoutine receives heal tasks to heal buckets, objects, and format.json.
type HealRoutine struct {
	tasks  chan HealTask
	doneCh chan struct{}
}

// NewHealRoutine creates an idle heal task execution routine.
func NewHealRoutine() *HealRoutine {
	return &HealRoutine{
		tasks:  make(chan HealTask),
		doneCh: make(chan struct{}),
	}
}

// QueueHealTask adds a new task to the tasks queue.
func (h *HealRoutine) QueueHealTask(task HealTask) {
	h.tasks <- task
}

// Run waits for heal requests and processes them.
func (h *HealRoutine) Run(ctx context.Context, objAPI types.ObjectLayer) {
	for {
		select {
		case task, ok := <-h.tasks:
			if !ok {
				return
			}

			var res madmin.HealResultItem
			var err error
			switch task.Bucket {
			case NopHeal:
				continue
			case types.SlashSeparator:
				res, err = healDiskFormat(ctx, objAPI, task.Opts)
			default:
				if task.Object == "" {
					res, err = objAPI.HealBucket(ctx, task.Bucket, task.Opts)
				} else {
					res, err = objAPI.HealObject(ctx, task.Bucket, task.Object, task.VersionID, task.Opts)
				}
			}
			task.ResponseCh <- HealResult{Result: res, Err: err}

		case <-h.doneCh:
			return
		case <-ctx.Done():
			return
		}
	}
}

// healDiskFormat heals format.json, returning whether a failure occurred.
func healDiskFormat(ctx context.Context, objAPI types.ObjectLayer, opts madmin.HealOpts) (madmin.HealResultItem, error) {
	res, err := objAPI.HealFormat(ctx, opts.DryRun)
	// Ignore error returned when disks have already healed.
	if err != nil && err != types.ErrNoHealRequired {
		return madmin.HealResultItem{}, err
	}
	return res, nil
}
