/*
 * MinIO Cloud Storage, (C) 2017 MinIO, Inc.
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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
)

// HealStatusSummary - overall short summary of a healing sequence
type HealStatusSummary string

// HealStatusSummary constants
const (
	HealNotStartedStatus HealStatusSummary = "not started"
	HealRunningStatus                      = "running"
	HealStoppedStatus                      = "stopped"
	HealFinishedStatus                     = "finished"
)

const (
	// a heal sequence with this many un-consumed heal result
	// items blocks until heal-status consumption resumes or is
	// aborted due to timeout.
	maxUnconsumedHealResultItems = 1000

	// if no heal-results are consumed (via the heal-status API)
	// for this timeout duration, the heal sequence is aborted.
	healUnconsumedTimeout = 24 * time.Hour

	// time-duration to keep heal sequence state after it
	// completes.
	keepHealSeqStateDuration = time.Minute * 10
)

var (
	errHealIdleTimeout   = fmt.Errorf("healing results were not consumed for too long")
	errHealStopSignalled = fmt.Errorf("heal stop signaled")

	ErrHealAlreadyRunning     = errors.New("heal is already running")
	ErrHealOverlappingPaths   = errors.New("heal path overlaps with an existing heal path")
	ErrHealInvalidClientToken = errors.New("invalid heal client token")
	ErrInternalHealState      = errors.New("internal heal error")
)

func (h *HealSequence) healAPIError(ctx context.Context, err error) error {
	return fmt.Errorf("Heal internal error: %s", h.rt.healErrorDetail(ctx, err))
}

// HealSequenceStatus - accumulated status of the heal sequence
type HealSequenceStatus struct {
	// summary and detail for failures
	Summary       HealStatusSummary `json:"Summary"`
	FailureDetail string            `json:"Detail,omitempty"`
	StartTime     time.Time         `json:"StartTime"`

	// settings for the heal sequence
	HealSettings admin.HealOpts `json:"Settings"`

	// slice of available heal result records
	Items []admin.HealResultItem `json:"Items"`
}

// structure to hold state of all heal sequences in server memory
type AllHealState struct {
	sync.RWMutex

	rt *Runtime

	// map of heal path to heal sequence
	healSeqMap     map[string]*HealSequence // Indexed by endpoint
	healLocalDisks map[types.Endpoint]struct{}
	healStatus     map[string]types.HealingTracker // Indexed by disk ID
}

// NewHealState - initialize global heal state management
func NewHealState(ctx context.Context, cleanup bool, rt *Runtime) *AllHealState {
	hstate := &AllHealState{
		rt:             rt,
		healSeqMap:     make(map[string]*HealSequence),
		healLocalDisks: map[types.Endpoint]struct{}{},
		healStatus:     make(map[string]types.HealingTracker),
	}
	if cleanup {
		go hstate.periodicHealSeqsClean(ctx)
	}
	return hstate
}

func (ahs *AllHealState) HealDriveCount() int {
	ahs.RLock()
	defer ahs.RUnlock()

	return len(ahs.healLocalDisks)
}

func (ahs *AllHealState) PopHealLocalDisks(healLocalDisks ...types.Endpoint) {
	ahs.Lock()
	defer ahs.Unlock()

	for _, ep := range healLocalDisks {
		delete(ahs.healLocalDisks, ep)
	}
	for id, disk := range ahs.healStatus {
		for _, ep := range healLocalDisks {
			if disk.Endpoint == ep.String() {
				delete(ahs.healStatus, id)
			}
		}
	}
}

// UpdateHealStatus will update the heal status.
func (ahs *AllHealState) UpdateHealStatus(tracker *types.HealingTracker) {
	ahs.Lock()
	defer ahs.Unlock()
	ahs.healStatus[tracker.ID] = *tracker
}

// Sort by zone, set and disk index
func SortDisks(disks []admin.Disk) {
	sort.Slice(disks, func(i, j int) bool {
		a, b := &disks[i], &disks[j]
		if a.PoolIndex != b.PoolIndex {
			return a.PoolIndex < b.PoolIndex
		}
		if a.SetIndex != b.SetIndex {
			return a.SetIndex < b.SetIndex
		}
		return a.DiskIndex < b.DiskIndex
	})
}

// GetLocalHealingDisks returns local healing disks indexed by endpoint.
func (ahs *AllHealState) GetLocalHealingDisks() map[string]admin.HealingDisk {
	ahs.RLock()
	defer ahs.RUnlock()
	dst := make(map[string]admin.HealingDisk, len(ahs.healStatus))
	for _, v := range ahs.healStatus {
		dst[v.Endpoint] = v.ToHealingDisk()
	}

	return dst
}

func (ahs *AllHealState) GetHealLocalDiskEndpoints() types.Endpoints {
	ahs.RLock()
	defer ahs.RUnlock()

	var endpoints types.Endpoints
	for ep := range ahs.healLocalDisks {
		endpoints = append(endpoints, ep)
	}
	return endpoints
}

func (ahs *AllHealState) PushHealLocalDisks(healLocalDisks ...types.Endpoint) {
	ahs.Lock()
	defer ahs.Unlock()

	for _, ep := range healLocalDisks {
		ahs.healLocalDisks[ep] = struct{}{}
	}
}

func (ahs *AllHealState) periodicHealSeqsClean(ctx context.Context) {
	// Launch clean-up routine to remove this heal sequence (after
	// it ends) from the global state after timeout has elapsed.
	periodicTimer := time.NewTimer(time.Minute * 5)
	defer periodicTimer.Stop()

	for {
		select {
		case <-periodicTimer.C:
			periodicTimer.Reset(time.Minute * 5)
			now := types.UTCNow()
			ahs.Lock()
			for path, h := range ahs.healSeqMap {
				if h.HasEnded() && h.endTime.Add(keepHealSeqStateDuration).Before(now) {
					delete(ahs.healSeqMap, path)
				}
			}
			ahs.Unlock()
		case <-ctx.Done():
			// server could be restarting - need
			// to exit immediately
			return
		}
	}
}

// GetHealSequenceByToken - Retrieve a heal sequence by token. The second
// argument returns if a heal sequence actually exists.
func (ahs *AllHealState) GetHealSequenceByToken(token string) (h *HealSequence, exists bool) {
	ahs.Lock()
	defer ahs.Unlock()
	for _, healSeq := range ahs.healSeqMap {
		if healSeq.clientToken == token {
			return healSeq, true
		}
	}
	return nil, false
}

// GetHealSequence - Retrieve a heal sequence by path. The second
// argument returns if a heal sequence actually exists.
func (ahs *AllHealState) GetHealSequence(path string) (h *HealSequence, exists bool) {
	ahs.Lock()
	defer ahs.Unlock()
	h, exists = ahs.healSeqMap[path]
	return h, exists
}

func (ahs *AllHealState) StopHealSequence(path string) ([]byte, error) {
	var hsp admin.HealStopSuccess
	he, exists := ahs.GetHealSequence(path)
	if !exists {
		hsp = admin.HealStopSuccess{
			ClientToken: "unknown",
			StartTime:   types.UTCNow(),
		}
	} else {
		clientToken := he.clientToken
		if ahs.rt != nil && ahs.rt.isDistErasure() {
			clientToken = fmt.Sprintf("%s@%d", he.clientToken, ahs.rt.localProxyIndex())
		}

		hsp = admin.HealStopSuccess{
			ClientToken:   clientToken,
			ClientAddress: he.clientAddress,
			StartTime:     he.startTime,
		}

		he.stop()
		for !he.HasEnded() {
			time.Sleep(1 * time.Second)
		}
		ahs.Lock()
		defer ahs.Unlock()
		// Heal sequence explicitly stopped, remove it.
		delete(ahs.healSeqMap, path)
	}

	b, err := json.Marshal(&hsp)
	return b, err
}

// LaunchNewHealSequence - launches a background routine that performs
// healing according to the HealSequence argument. For each heal
// sequence, state is stored in the `globalAllHealState`, which is a
// map of the heal path to `HealSequence` which holds state about the
// heal sequence.
//
// Heal results are persisted in server memory for
// `keepHealSeqStateDuration`. This function also launches a
// background routine to clean up heal results after the
// aforementioned duration.
func (ahs *AllHealState) LaunchNewHealSequence(h *HealSequence, objAPI types.ObjectLayer) (
	respBytes []byte, apiErr error, errMsg string) {

	if h.forceStarted {
		_, apiErr = ahs.StopHealSequence(types.PathJoin(h.bucket, h.object))
		if apiErr != nil {
			return respBytes, apiErr, ""
		}
	} else {
		oh, exists := ahs.GetHealSequence(types.PathJoin(h.bucket, h.object))
		if exists && !oh.HasEnded() {
			errMsg = "Heal is already running on the given path " +
				"(use force-start option to stop and start afresh). " +
				fmt.Sprintf("The heal was started by IP %s at %s, token is %s",
					h.clientAddress, h.startTime.Format(http.TimeFormat), h.clientToken)
			return nil, ErrHealAlreadyRunning, errMsg
		}
	}

	ahs.Lock()
	defer ahs.Unlock()

	// Check if new heal sequence to be started overlaps with any
	// existing, running sequence
	hpath := types.PathJoin(h.bucket, h.object)
	for k, hSeq := range ahs.healSeqMap {
		if !hSeq.HasEnded() && (types.HasPrefix(k, hpath) || types.HasPrefix(hpath, k)) {
			errMsg = "The provided heal sequence path overlaps with an existing " +
				fmt.Sprintf("heal path: %s", k)
			return nil, ErrHealOverlappingPaths, errMsg
		}
	}

	// Add heal state and start sequence
	ahs.healSeqMap[hpath] = h

	// Launch top-level background heal go-routine
	go h.healSequenceStart(objAPI)

	clientToken := h.clientToken
	if ahs.rt != nil && ahs.rt.isDistErasure() {
		clientToken = fmt.Sprintf("%s@%d", h.clientToken, ahs.rt.localProxyIndex())
	}

	b, err := json.Marshal(admin.HealStartSuccess{
		ClientToken:   clientToken,
		ClientAddress: h.clientAddress,
		StartTime:     h.startTime,
	})
	if err != nil {
		if ahs.rt != nil {
			ahs.rt.logIf(h.ctx, err)
		}
		return nil, err, ""
	}
	return b, nil, ""
}

// PopHealStatusJSON - Called by heal-status API. It fetches the heal
// status results from global state and returns its JSON
// representation. The clientToken helps ensure there aren't
// conflicting clients fetching status.
func (ahs *AllHealState) PopHealStatusJSON(hpath string,
	clientToken string) ([]byte, error) {

	// fetch heal state for given path
	h, exists := ahs.GetHealSequence(hpath)
	if !exists {
		// heal sequence doesn't exist, must have finished.
		jbytes, err := json.Marshal(HealSequenceStatus{
			Summary: HealFinishedStatus,
		})
		return jbytes, err
	}

	// Check if client-token is valid
	if clientToken != h.clientToken {
		return nil, ErrHealInvalidClientToken
	}

	// Take lock to access and update the heal-sequence
	h.mutex.Lock()
	defer h.mutex.Unlock()

	numItems := len(h.currentStatus.Items)

	// calculate index of most recently available heal result
	// record.
	lastResultIndex := h.lastSentResultIndex
	if numItems > 0 {
		lastResultIndex = h.currentStatus.Items[numItems-1].ResultIndex
	}

	h.lastSentResultIndex = lastResultIndex

	jbytes, err := json.Marshal(h.currentStatus)
	if err != nil {
		h.currentStatus.Items = nil

		if h.rt != nil {
			h.rt.logIf(h.ctx, err)
		}
		return nil, ErrInternalHealState
	}

	h.currentStatus.Items = nil

	return jbytes, nil
}

// HealSource denotes single entity and heal option.
type HealSource struct {
	bucket    string
	object    string
	versionID string
	opts      *admin.HealOpts // optional heal option overrides default setting
}

// HealSequence - state for each heal sequence initiated on the
// server.
type HealSequence struct {
	// bucket, and object on which heal seq. was initiated
	bucket, object string

	// A channel of entities (format, buckets, objects) to heal
	sourceCh chan HealSource

	// A channel of entities with heal result
	respCh chan HealResult

	// Report healing progress
	reportProgress bool

	// time at which heal sequence was started
	startTime time.Time

	// time at which heal sequence has ended
	endTime time.Time

	// Heal client info
	clientToken, clientAddress string

	// was this heal sequence force started?
	forceStarted bool

	// heal settings applied to this heal sequence
	settings admin.HealOpts

	// current accumulated status of the heal sequence
	currentStatus HealSequenceStatus

	// channel signaled by background routine when traversal has
	// completed
	traverseAndHealDoneCh chan error

	// canceler to cancel heal sequence.
	cancelCtx context.CancelFunc

	// the last result index sent to client
	lastSentResultIndex int64

	// Number of total items scanned against item type
	scannedItemsMap map[admin.HealItemType]int64

	// Number of total items healed against item type
	healedItemsMap map[admin.HealItemType]int64

	// Number of total items where healing failed against endpoint and drive state
	healFailedItemsMap map[string]int64

	// The time of the last scan/heal activity
	lastHealActivity time.Time

	// Holds the request-info for logging
	ctx context.Context

	// used to lock this structure as it is concurrently accessed
	mutex sync.RWMutex

	rt *Runtime
}

// NewHealSequence - creates healSettings, assumes bucket and
// objPrefix are already validated.
func NewHealSequence(ctx context.Context, bucket, objPrefix, clientAddr string,
	hs admin.HealOpts, forceStart bool, rt *Runtime) *HealSequence {

	reqInfo := &logger.ReqInfo{RemoteHost: clientAddr, API: "Heal", BucketName: bucket}
	reqInfo.AppendTags("prefix", objPrefix)
	ctx, cancel := context.WithCancel(logger.SetReqInfo(ctx, reqInfo))

	clientToken := types.MustGetUUID()

	return &HealSequence{
		respCh:         make(chan HealResult),
		bucket:         bucket,
		object:         objPrefix,
		reportProgress: true,
		startTime:      types.UTCNow(),
		clientToken:    clientToken,
		clientAddress:  clientAddr,
		forceStarted:   forceStart,
		settings:       hs,
		currentStatus: HealSequenceStatus{
			Summary:      HealNotStartedStatus,
			HealSettings: hs,
		},
		traverseAndHealDoneCh: make(chan error),
		cancelCtx:             cancel,
		ctx:                   ctx,
		scannedItemsMap:       make(map[admin.HealItemType]int64),
		healedItemsMap:        make(map[admin.HealItemType]int64),
		healFailedItemsMap:    make(map[string]int64),
		rt:                    rt,
	}
}

// resetHealStatusCounters - reset the HealSequence status counters between
// each monthly background heal scanning activity.
// This is used only in case of Background healing scenario, where
// we use a single long running HealSequence which reactively heals
// objects passed to the SourceCh.
//
//nolint:unused
func (h *HealSequence) resetHealStatusCounters() {
	h.mutex.Lock()
	defer h.mutex.Unlock()

	h.currentStatus.Items = []admin.HealResultItem{}
	h.lastSentResultIndex = 0
	h.scannedItemsMap = make(map[admin.HealItemType]int64)
	h.healedItemsMap = make(map[admin.HealItemType]int64)
	h.healFailedItemsMap = make(map[string]int64)
}

// ScannedItemsCount - returns a count of all scanned items
func (h *HealSequence) ScannedItemsCount() int64 {
	var count int64
	h.mutex.RLock()
	defer h.mutex.RUnlock()

	for _, v := range h.scannedItemsMap {
		count = count + v
	}
	return count
}

// ScannedItemsMap - returns map of all scanned items against type
func (h *HealSequence) ScannedItemsMap() map[admin.HealItemType]int64 {
	h.mutex.RLock()
	defer h.mutex.RUnlock()

	// Make a copy before returning the value
	retMap := make(map[admin.HealItemType]int64, len(h.scannedItemsMap))
	for k, v := range h.scannedItemsMap {
		retMap[k] = v
	}

	return retMap
}

// HealedItemsMap - returns the map of all healed items against type
func (h *HealSequence) HealedItemsMap() map[admin.HealItemType]int64 {
	h.mutex.RLock()
	defer h.mutex.RUnlock()

	// Make a copy before returning the value
	retMap := make(map[admin.HealItemType]int64, len(h.healedItemsMap))
	for k, v := range h.healedItemsMap {
		retMap[k] = v
	}

	return retMap
}

// HealFailedItemsMap - returns map of all items where heal failed against
// drive endpoint and status
func (h *HealSequence) HealFailedItemsMap() map[string]int64 {
	h.mutex.RLock()
	defer h.mutex.RUnlock()

	// Make a copy before returning the value
	retMap := make(map[string]int64, len(h.healFailedItemsMap))
	for k, v := range h.healFailedItemsMap {
		retMap[k] = v
	}

	return retMap
}

// isQuitting - determines if the heal sequence is quitting (due to an
// external signal)
func (h *HealSequence) isQuitting() bool {
	select {
	case <-h.ctx.Done():
		return true
	default:
		return false
	}
}

// check if the heal sequence has ended
// ClientToken returns the client token for this heal sequence.
func (h *HealSequence) ClientToken() string { return h.clientToken }

// ClientAddress returns the client address for this heal sequence.
func (h *HealSequence) ClientAddress() string { return h.clientAddress }

// StartTime returns when the heal sequence started.
func (h *HealSequence) StartTime() time.Time { return h.startTime }

// HasPendingItems reports whether unread heal results exist.
func (h *HealSequence) HasPendingItems() bool {
	h.mutex.RLock()
	defer h.mutex.RUnlock()
	return len(h.currentStatus.Items) > 0
}

// Context returns the heal sequence context.
func (h *HealSequence) Context() context.Context { return h.ctx }

// LastHealActivity returns the last scan or heal activity time.
func (h *HealSequence) LastHealActivity() time.Time {
	h.mutex.RLock()
	defer h.mutex.RUnlock()
	return h.lastHealActivity
}

// QueueHealTask submits a heal request through the background heal routine.
func (h *HealSequence) QueueHealTask(bucket, object, versionID string, opts *admin.HealOpts, itemType admin.HealItemType) error {
	source := HealSource{bucket: bucket, object: object, versionID: versionID, opts: opts}
	return h.queueHealTask(source, itemType)
}

// EnqueueSource queues a background heal source request.
func (h *HealSequence) EnqueueSource(bucket, object, versionID string, opts admin.HealOpts) {
	h.sourceCh <- HealSource{bucket: bucket, object: object, versionID: versionID, opts: &opts}
}

// EnqueueBucket queues a background bucket or disk heal request using sequence defaults.
func (h *HealSequence) EnqueueBucket(bucket string) {
	h.sourceCh <- HealSource{bucket: bucket}
}

// StopAllSequences stops all currently active heal sequences.
func (ahs *AllHealState) StopAllSequences() {
	ahs.Lock()
	defer ahs.Unlock()
	for _, v := range ahs.healSeqMap {
		if !v.HasEnded() {
			v.stop()
		}
	}
}

func (h *HealSequence) HasEnded() bool {
	h.mutex.RLock()
	defer h.mutex.RUnlock()
	// background heal never ends
	if h.clientToken == types.BgHealingUUID {
		return false
	}
	return !h.endTime.IsZero()
}

// stops the heal sequence - safe to call multiple times.
func (h *HealSequence) stop() {
	h.cancelCtx()
}

// pushHealResultItem - pushes a heal result item for consumption in
// the heal-status API. It blocks if there are
// maxUnconsumedHealResultItems. When it blocks, the heal sequence
// routine is effectively paused - this happens when the server has
// accumulated the maximum number of heal records per heal
// sequence. When the client consumes further records, the heal
// sequence automatically resumes. The return value indicates if the
// operation succeeded.
func (h *HealSequence) pushHealResultItem(r admin.HealResultItem) error {
	// start a timer to keep an upper time limit to find an empty
	// slot to add the given heal result - if no slot is found it
	// means that the server is holding the maximum amount of
	// heal-results in memory and the client has not consumed it
	// for too long.
	unconsumedTimer := time.NewTimer(healUnconsumedTimeout)
	defer func() {
		// stop the timeout timer so it is garbage collected.
		if !unconsumedTimer.Stop() {
			<-unconsumedTimer.C
		}
	}()

	var itemsLen int
	for {
		h.mutex.Lock()
		itemsLen = len(h.currentStatus.Items)
		if itemsLen == maxUnconsumedHealResultItems {
			// wait for a second, or quit if an external
			// stop signal is received or the
			// unconsumedTimer fires.
			select {
			// Check after a second
			case <-time.After(time.Second):
				h.mutex.Unlock()
				continue

			case <-h.ctx.Done():
				h.mutex.Unlock()
				// discard result and return.
				return errHealStopSignalled

			// Timeout if no results consumed for too long.
			case <-unconsumedTimer.C:
				h.mutex.Unlock()
				return errHealIdleTimeout
			}
		}
		break
	}

	// Set the correct result index for the new result item
	if itemsLen > 0 {
		r.ResultIndex = 1 + h.currentStatus.Items[itemsLen-1].ResultIndex
	} else {
		r.ResultIndex = 1 + h.lastSentResultIndex
	}

	// append to results
	h.currentStatus.Items = append(h.currentStatus.Items, r)

	// release lock
	h.mutex.Unlock()

	return nil
}

// healSequenceStart - this is the top-level background heal
// routine. It launches another go-routine that actually traverses
// on-disk data, checks and heals according to the selected
// settings. This go-routine itself, (1) monitors the traversal
// routine for completion, and (2) listens for external stop
// signals. When either event happens, it sets the finish status for
// the heal-sequence.
func (h *HealSequence) healSequenceStart(objAPI types.ObjectLayer) {
	// Set status as running
	h.mutex.Lock()
	h.currentStatus.Summary = HealRunningStatus
	h.currentStatus.StartTime = types.UTCNow()
	h.mutex.Unlock()

	if h.sourceCh == nil {
		go h.traverseAndHeal(objAPI)
	} else {
		go h.healFromSourceCh()
	}

	select {
	case err, ok := <-h.traverseAndHealDoneCh:
		if !ok {
			return
		}
		h.mutex.Lock()
		h.endTime = types.UTCNow()
		// Heal traversal is complete.
		if err == nil {
			// heal traversal succeeded.
			h.currentStatus.Summary = HealFinishedStatus
		} else {
			// heal traversal had an error.
			h.currentStatus.Summary = HealStoppedStatus
			h.currentStatus.FailureDetail = err.Error()
		}
		h.mutex.Unlock()
	case <-h.ctx.Done():
		h.mutex.Lock()
		h.endTime = types.UTCNow()
		h.currentStatus.Summary = HealFinishedStatus
		h.mutex.Unlock()

		// drain traverse channel so the traversal
		// go-routine does not leak.
		go func() {
			// Eventually the traversal go-routine closes
			// the channel and returns, so this go-routine
			// itself will not leak.
			<-h.traverseAndHealDoneCh
		}()
	}
}

// LogHeal implements the exported API.
func (h *HealSequence) LogHeal(healType admin.HealItemType) {
	h.mutex.Lock()
	h.scannedItemsMap[healType]++
	h.lastHealActivity = types.UTCNow()
	h.mutex.Unlock()
}

func (h *HealSequence) queueHealTask(source HealSource, healType admin.HealItemType) error {
	opts := h.rt.healConfig()

	// Send heal request
	task := HealTask{
		Bucket:     source.bucket,
		Object:     source.object,
		VersionID:  source.versionID,
		Opts:       h.settings,
		ResponseCh: h.respCh,
	}
	if source.opts != nil {
		task.Opts = *source.opts
	}
	if opts.Bitrot {
		task.Opts.ScanMode = admin.HealDeepScan
	}

	// Wait and proceed if there are active requests
	h.rt.WaitForLowHTTPReq(opts.IOCount, opts.Sleep)

	h.mutex.Lock()
	h.scannedItemsMap[healType]++
	h.lastHealActivity = types.UTCNow()
	h.mutex.Unlock()

	h.rt.queueHealTask(task)

	select {
	case res := <-h.respCh:
		if !h.reportProgress {
			// Object might have been deleted, by the time heal
			// was attempted, we should ignore this object and
			// return the error and not calculate this object
			// as part of the metrics.
			if types.IsErrObjectNotFound(res.Err) || types.IsErrVersionNotFound(res.Err) {
				// Return the error so that caller can handle it.
				return res.Err
			}

			h.mutex.Lock()
			defer h.mutex.Unlock()

			// Progress is not reported in case of background heal processing.
			// Instead we increment relevant counter based on the heal result
			// for prometheus reporting.
			if res.Err != nil {
				for _, d := range res.Result.After.Drives {
					// For failed items we report the endpoint and drive state
					// This will help users take corrective actions for drives
					h.healFailedItemsMap[d.Endpoint+","+d.State]++
				}
			} else {
				// Only object type reported for successful healing
				h.healedItemsMap[res.Result.Type]++
			}

			// Report caller of any failure
			return res.Err
		}
		res.Result.Type = healType
		if res.Err != nil {
			// Object might have been deleted, by the time heal
			// was attempted, we should ignore this object and return success.
			if types.IsErrObjectNotFound(res.Err) || types.IsErrVersionNotFound(res.Err) {
				return nil
			}
			// Only report object error
			if healType != admin.HealItemObject {
				return res.Err
			}
			res.Result.Detail = res.Err.Error()
		}
		return h.pushHealResultItem(res.Result)
	case <-h.ctx.Done():
		return nil
	}
}

func (h *HealSequence) healItemsFromSourceCh() error {
	for {
		select {
		case source, ok := <-h.sourceCh:
			if !ok {
				return nil
			}

			var itemType admin.HealItemType
			switch source.bucket {
			case NopHeal:
				continue
			case types.SlashSeparator:
				itemType = admin.HealItemMetadata
			default:
				if source.object == "" {
					itemType = admin.HealItemBucket
				} else {
					itemType = admin.HealItemObject
				}
			}

			if err := h.queueHealTask(source, itemType); err != nil {
				switch err.(type) {
				case types.ObjectExistsAsDirectory:
				case types.ObjectNotFound:
				case types.VersionNotFound:
				default:
					h.rt.logIf(h.ctx, fmt.Errorf("Heal attempt failed for %s: %w", types.PathJoin(source.bucket, source.object), err))
				}
			}
		case <-h.ctx.Done():
			return nil
		}
	}
}

func (h *HealSequence) healFromSourceCh() {
	h.healItemsFromSourceCh()
}

func (h *HealSequence) HealDiskMeta(objAPI types.ObjectLayer) error {
	// Try to pro-actively heal backend-encrypted file.
	if err := h.queueHealTask(HealSource{
		bucket: types.OpenStorMetaBucket,
		object: backendEncryptedFile,
	}, admin.HealItemBucketMetadata); err != nil {
		if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
			return err
		}
	}

	// Start healing the config prefix.
	return h.healOpenStorSysMeta(objAPI, openstorConfigPrefix)()
}

func (h *HealSequence) healItems(objAPI types.ObjectLayer, bucketsOnly bool) error {
	if err := h.HealDiskMeta(objAPI); err != nil {
		return err
	}

	// Heal buckets and objects
	return h.healBuckets(objAPI, bucketsOnly)
}

// traverseAndHeal - traverses on-disk data and performs healing
// according to settings. At each "safe" point it also checks if an
// external quit signal has been received and quits if so. Since the
// healing traversal may be mutating on-disk data when an external
// quit signal is received, this routine cannot quit immediately and
// has to wait until a safe point is reached, such as between scanning
// two objects.
func (h *HealSequence) traverseAndHeal(objAPI types.ObjectLayer) {
	bucketsOnly := false // Heals buckets and objects also.
	h.traverseAndHealDoneCh <- h.healItems(objAPI, bucketsOnly)
	close(h.traverseAndHealDoneCh)
}

// healOpenStorSysMeta - heals all files under a given meta prefix, returns a function
// which in-turn heals the respective meta directory path and any files in int.
func (h *HealSequence) healOpenStorSysMeta(objAPI types.ObjectLayer, metaPrefix string) func() error {
	return func() error {
		// NOTE: Healing on meta is run regardless
		// of any bucket being selected, this is to ensure that
		// meta are always upto date and correct.
		return objAPI.HealObjects(h.ctx, types.OpenStorMetaBucket, metaPrefix, h.settings, func(bucket, object, versionID string) error {
			if h.isQuitting() {
				return errHealStopSignalled
			}

			err := h.queueHealTask(HealSource{
				bucket:    bucket,
				object:    object,
				versionID: versionID,
			}, admin.HealItemBucketMetadata)
			// Object might have been deleted, by the time heal
			// was attempted we ignore this object an move on.
			if types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err) {
				return nil
			}
			return err
		})
	}
}

// healDiskFormat - heals format.json, return value indicates if a
// failure error occurred.
func (h *HealSequence) HealDiskFormat() error {
	if h.isQuitting() {
		return errHealStopSignalled
	}

	return h.queueHealTask(HealSource{bucket: types.SlashSeparator}, admin.HealItemMetadata)
}

// healBuckets - check for all buckets heal or just particular bucket.
func (h *HealSequence) healBuckets(objAPI types.ObjectLayer, bucketsOnly bool) error {
	if h.isQuitting() {
		return errHealStopSignalled
	}

	// 1. If a bucket was specified, heal only the bucket.
	if h.bucket != "" {
		return h.healBucket(objAPI, h.bucket, bucketsOnly)
	}

	buckets, err := objAPI.ListBuckets(h.ctx)
	if err != nil {
		return h.healAPIError(h.ctx, err)
	}

	// Heal latest buckets first.
	sort.Slice(buckets, func(i, j int) bool {
		return buckets[i].Created.After(buckets[j].Created)
	})

	for _, bucket := range buckets {
		if err = h.healBucket(objAPI, bucket.Name, bucketsOnly); err != nil {
			return err
		}
	}

	return nil
}

// healBucket - traverses and heals given bucket
func (h *HealSequence) healBucket(objAPI types.ObjectLayer, bucket string, bucketsOnly bool) error {
	if err := h.queueHealTask(HealSource{bucket: bucket}, admin.HealItemBucket); err != nil {
		if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
			return err
		}
	}

	if bucketsOnly {
		return nil
	}

	if !h.settings.Recursive {
		if h.object != "" {
			// Check if an object named as the objPrefix exists,
			// and if so heal it.
			oi, err := objAPI.GetObjectInfo(h.ctx, bucket, h.object, types.ObjectOptions{})
			if err == nil {
				if err = h.healObject(bucket, h.object, oi.VersionID); err != nil {
					if types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err) {
						return nil
					}
					return err
				}
			}
		}

		return nil
	}

	if err := objAPI.HealObjects(h.ctx, bucket, h.object, h.settings, h.healObject); err != nil {
		// Object might have been deleted, by the time heal
		// was attempted we ignore this object an move on.
		if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
			return h.healAPIError(h.ctx, err)
		}
	}
	return nil
}

// healObject - heal the given object and record result
func (h *HealSequence) healObject(bucket, object, versionID string) error {
	if h.isQuitting() {
		return errHealStopSignalled
	}

	err := h.queueHealTask(HealSource{
		bucket:    bucket,
		object:    object,
		versionID: versionID,
	}, admin.HealItemObject)
	return err
}
