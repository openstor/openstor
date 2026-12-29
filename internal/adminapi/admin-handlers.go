/*
 * MinIO Cloud Storage, (C) 2016-2020 MinIO, Inc.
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

package adminapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	health "github.com/openstor/openstor-sdk/v8/pkg/admin/health"
	"github.com/openstor/openstor/internal/s3api"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/logger/message/log"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/handlers"
	"github.com/openstor/openstor/pkg/madmin"
	xnet "github.com/openstor/openstor/pkg/net"
)

const (
	maxEConfigJSONSize = 262272
)

// Only valid query params for mgmt admin APIs.
const (
	mgmtBucket      = "bucket"
	mgmtPrefix      = "prefix"
	mgmtClientToken = "clientToken"
	mgmtForceStart  = "forceStart"
	mgmtForceStop   = "forceStop"
)

// ServiceHandler - POST /openstor/admin/v3/service?action={action}
// ----------
// restarts/stops openstor server gracefully. In a distributed setup,
func (a *Handler) ServiceHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "Service")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	// "action" is supplied as a query parameter (e.g. /service?action=restart),
	// not a path variable. Read it from r.URL.Query() so the route handler
	// resolves the requested action correctly.
	action := r.URL.Query().Get("action")

	var serviceSig ServiceSignal
	switch madmin.ServiceAction(action) {
	case madmin.ServiceActionRestart:
		serviceSig = ServiceRestart
	case madmin.ServiceActionStop:
		serviceSig = ServiceStop
	default:
		a.proto.Logger.LogIf(ctx, fmt.Errorf("Unrecognized service action %s requested", action), logger.Application)
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrMalformedPOSTRequest), r.URL)
		return
	}

	var objectAPI types.ObjectLayer
	switch serviceSig {
	case ServiceRestart:
		objectAPI, _ = a.validateAdminReq(ctx, w, r, iampolicy.ServiceRestartAdminAction)
	case ServiceStop:
		objectAPI, _ = a.validateAdminReq(ctx, w, r, iampolicy.ServiceStopAdminAction)
	}
	if objectAPI == nil {
		return
	}

	// Notify all other OpenStor peers signal service.
	for _, nerr := range a.Peer.SignalService(serviceSig) {
		if nerr.Err != nil {
			logger.GetReqInfo(ctx).SetTags("peerAddress", nerr.Host.String())
			a.proto.Logger.LogIf(ctx, nerr.Err)
		}
	}

	// Reply to the client before restarting, stopping OpenStor server.
	a.proto.WriteSuccessResponseHeadersOnly(w)

	a.SendServiceSignal(serviceSig)
}

// ServerProperties holds some server information such as, version, region
// uptime, etc..
type ServerProperties struct {
	Uptime       int64    `json:"uptime"`
	Version      string   `json:"version"`
	CommitID     string   `json:"commitID"`
	DeploymentID string   `json:"deploymentID"`
	Region       string   `json:"region"`
	SQSARN       []string `json:"sqsARN"`
}

// ServerConnStats holds transferred bytes from/to the server
type ServerConnStats struct {
	TotalInputBytes  uint64 `json:"transferred"`
	TotalOutputBytes uint64 `json:"received"`
	Throughput       uint64 `json:"throughput,omitempty"`
	S3InputBytes     uint64 `json:"transferredS3"`
	S3OutputBytes    uint64 `json:"receivedS3"`
}

// ServerHTTPAPIStats holds total number of HTTP operations from/to the server,
// including the average duration the call was spent.
type ServerHTTPAPIStats struct {
	APIStats map[string]int `json:"apiStats"`
}

// ServerHTTPStats holds all type of http operations performed to/from the server
// including their average execution time.
type ServerHTTPStats struct {
	S3RequestsInQueue      int32              `json:"s3RequestsInQueue"`
	CurrentS3Requests      ServerHTTPAPIStats `json:"currentS3Requests"`
	TotalS3Requests        ServerHTTPAPIStats `json:"totalS3Requests"`
	TotalS3Errors          ServerHTTPAPIStats `json:"totalS3Errors"`
	TotalS3Canceled        ServerHTTPAPIStats `json:"totalS3Canceled"`
	TotalS3RejectedAuth    uint64             `json:"totalS3RejectedAuth"`
	TotalS3RejectedTime    uint64             `json:"totalS3RejectedTime"`
	TotalS3RejectedHeader  uint64             `json:"totalS3RejectedHeader"`
	TotalS3RejectedInvalid uint64             `json:"totalS3RejectedInvalid"`
}

// StorageInfoHandler - GET /openstor/admin/v3/storageinfo
// ----------
// Get server information
func (a *Handler) StorageInfoHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "StorageInfo")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminReq(ctx, w, r, iampolicy.StorageInfoAdminAction)
	if objectAPI == nil {
		return
	}

	// ignores any errors here.
	storageInfo, _ := objectAPI.StorageInfo(ctx)

	// Collect any disk healing.
	healing, _ := a.getAggregatedBackgroundHealState(ctx, nil)
	healDisks := make(map[string]struct{}, len(healing.HealDisks))
	for _, disk := range healing.HealDisks {
		healDisks[disk] = struct{}{}
	}

	// find all disks which belong to each respective endpoints
	for i, disk := range storageInfo.Disks {
		if _, ok := healDisks[disk.Endpoint]; ok {
			storageInfo.Disks[i].Healing = true
		}
	}

	// Marshal API response
	jsonBytes, err := json.Marshal(storageInfo)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Reply with storage information (across nodes in a
	// distributed setup) as json.
	a.proto.WriteSuccessResponseJSON(w, jsonBytes)

}

// DataUsageInfoHandler - GET /openstor/admin/v3/datausage
// ----------
// Get server/cluster data usage info
func (a *Handler) DataUsageInfoHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "DataUsageInfo")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminReq(ctx, w, r, iampolicy.DataUsageInfoAdminAction)
	if objectAPI == nil {
		return
	}

	dataUsageInfo, err := a.XLBridge.LoadDataUsage(ctx, objectAPI)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	dataUsageInfoJSON, err := json.Marshal(dataUsageInfo)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, dataUsageInfoJSON)
}

func (a *Handler) lriToLockEntry(l storagelock.LockRequesterInfo, resource, server string) *madmin.LockEntry {
	entry := &madmin.LockEntry{
		Timestamp:  l.Timestamp,
		Resource:   resource,
		ServerList: []string{server},
		Source:     l.Source,
		Owner:      l.Owner,
		ID:         l.UID,
		Quorum:     l.Quorum,
	}
	if l.Writer {
		entry.Type = "WRITE"
	} else {
		entry.Type = "READ"
	}
	return entry
}

func (a *Handler) topLockEntries(peerLocks []*PeerLocks, stale bool) madmin.LockEntries {
	entryMap := make(map[string]*madmin.LockEntry)
	for _, peerLock := range peerLocks {
		if peerLock == nil {
			continue
		}
		for k, v := range peerLock.Locks {
			for _, lockReqInfo := range v {
				if val, ok := entryMap[lockReqInfo.UID]; ok {
					val.ServerList = append(val.ServerList, peerLock.Addr)
				} else {
					entryMap[lockReqInfo.UID] = a.lriToLockEntry(lockReqInfo, k, peerLock.Addr)
				}
			}
		}
	}
	var lockEntries madmin.LockEntries
	for _, v := range entryMap {
		if stale {
			lockEntries = append(lockEntries, *v)
			continue
		}
		if len(v.ServerList) >= v.Quorum {
			lockEntries = append(lockEntries, *v)
		}
	}
	sort.Sort(lockEntries)
	return lockEntries
}

// PeerLocks holds server information result of one node
type PeerLocks struct {
	Addr  string
	Locks map[string][]storagelock.LockRequesterInfo
}

// ForceUnlockHandler force unlocks requested resource
func (a *Handler) ForceUnlockHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ForceUnlock")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminReq(ctx, w, r, iampolicy.ForceUnlockAdminAction)
	if objectAPI == nil {
		return
	}

	paths := strings.Split(a.proto.URLVar(r, "paths"), ",")
	supported, err := a.XLBridge.ForceUnlock(ctx, objectAPI, paths)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
	if !supported {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrNotImplemented), r.URL)
		return
	}
}

// TopLocksHandler Get list of locks in use
func (a *Handler) TopLocksHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "TopLocks")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminReq(ctx, w, r, iampolicy.TopLocksAdminAction)
	if objectAPI == nil {
		return
	}

	count := 10 // by default list only top 10 entries
	if countStr := r.URL.Query().Get("count"); countStr != "" {
		var err error
		count, err = strconv.Atoi(countStr)
		if err != nil {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
			return
		}
	}
	stale := r.URL.Query().Get("stale") == "true" // list also stale locks

	peerLocks := a.Peer.GetLocks(ctx, r)

	topLocks := a.topLockEntries(peerLocks, stale)

	// Marshal API response upto requested count.
	if len(topLocks) > count && count > 0 {
		topLocks = topLocks[:count]
	}

	jsonBytes, err := json.Marshal(topLocks)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Reply with storage information (across nodes in a
	// distributed setup) as json.
	a.proto.WriteSuccessResponseJSON(w, jsonBytes)
}

// StartProfilingResult contains the status of the starting
// profiling action in a given server
type StartProfilingResult struct {
	NodeName string `json:"nodeName"`
	Success  bool   `json:"success"`
	Error    string `json:"error"`
}

// StartProfilingHandler - POST /openstor/admin/v3/profiling/start?profilerType={profilerType}
// ----------
// Enable server profiling
func (a *Handler) StartProfilingHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "StartProfiling")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	// Validate request signature.
	_, adminAPIErr := a.proto.CheckAdminRequestAuth(ctx, r, iampolicy.ProfilingAdminAction, "")
	if adminAPIErr != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(adminAPIErr), r.URL)
		return
	}

	if a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	profiles := strings.Split(a.proto.URLVar(r, "profilerType"), ",")
	thisAddr, err := xnet.ParseHost(a.proto.Config.LocalNodeName)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.ProfilerMu.Lock()
	defer a.proto.ProfilerMu.Unlock()

	if a.proto.Profiler == nil {
		a.proto.Profiler = make(map[string]s3api.OpenStorProfiler, 10)
	}

	// Stop profiler of all types if already running
	for k, v := range a.proto.Profiler {
		for _, p := range profiles {
			if p == k {
				v.Stop()
				delete(a.proto.Profiler, k)
			}
		}
	}

	// Start profiling on remote servers.
	var hostErrs []NotificationPeerErr
	for _, profiler := range profiles {
		hostErrs = append(hostErrs, a.Peer.StartProfiling(profiler)...)

		// Start profiling locally as well.
		prof, err := a.proto.StartProfiler(profiler)
		if err != nil {
			hostErrs = append(hostErrs, NotificationPeerErr{
				Host: *thisAddr,
				Err:  err,
			})
		} else {
			a.proto.Profiler[profiler] = prof
			hostErrs = append(hostErrs, NotificationPeerErr{
				Host: *thisAddr,
			})
		}
	}

	var startProfilingResult []StartProfilingResult

	for _, nerr := range hostErrs {
		result := StartProfilingResult{NodeName: nerr.Host.String()}
		if nerr.Err != nil {
			result.Error = nerr.Err.Error()
		} else {
			result.Success = true
		}
		startProfilingResult = append(startProfilingResult, result)
	}

	// Create JSON result and send it to the client
	startProfilingResultInBytes, err := json.Marshal(startProfilingResult)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, startProfilingResultInBytes)
}

// dummyFileInfo represents a dummy representation of a profile data file
// present only in memory, it helps to generate the zip stream.
type dummyFileInfo struct {
	name    string
	size    int64
	mode    os.FileMode
	modTime time.Time
	isDir   bool
	sys     interface{}
}

func (f dummyFileInfo) Name() string       { return f.name }
func (f dummyFileInfo) Size() int64        { return f.size }
func (f dummyFileInfo) Mode() os.FileMode  { return f.mode }
func (f dummyFileInfo) ModTime() time.Time { return f.modTime }
func (f dummyFileInfo) IsDir() bool        { return f.isDir }
func (f dummyFileInfo) Sys() interface{}   { return f.sys }

// DownloadProfilingHandler - POST /openstor/admin/v3/profiling/download
// ----------
// Download profiling information of all nodes in a zip format
func (a *Handler) DownloadProfilingHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "DownloadProfiling")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	// Validate request signature.
	_, adminAPIErr := a.proto.CheckAdminRequestAuth(ctx, r, iampolicy.ProfilingAdminAction, "")
	if adminAPIErr != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(adminAPIErr), r.URL)
		return
	}

	if a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	if !a.Peer.DownloadProfilingData(ctx, w) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminProfilerNotEnabled), r.URL)
		return
	}
}

type healInitParams struct {
	bucket, objPrefix     string
	hs                    madmin.HealOpts
	clientToken           string
	forceStart, forceStop bool
}

// extractHealInitParams - Validates params for heal init API.
func (a *Handler) extractHealInitParams(vars map[string]string, qParams url.Values, r io.Reader) (hip healInitParams, err s3api.APIErrorCode) {
	hip.bucket = vars[mgmtBucket]
	var decodeErr error
	hip.objPrefix, decodeErr = a.proto.UnescapePath(vars[mgmtPrefix])
	if decodeErr != nil {
		return hip, s3api.ErrInvalidObjectName
	}

	if hip.bucket == "" {
		if hip.objPrefix != "" {
			// Bucket is required if object-prefix is given
			err = s3api.ErrHealMissingBucket
			return
		}
	} else if types.IsReservedOrInvalidBucket(hip.bucket, false) {
		err = s3api.ErrInvalidBucketName
		return
	}

	// empty prefix is valid.
	if !types.IsValidObjectPrefix(hip.objPrefix) {
		err = s3api.ErrInvalidObjectName
		return
	}

	if len(qParams[mgmtClientToken]) > 0 {
		hip.clientToken = qParams[mgmtClientToken][0]
	}
	if _, ok := qParams[mgmtForceStart]; ok {
		hip.forceStart = true
	}
	if _, ok := qParams[mgmtForceStop]; ok {
		hip.forceStop = true
	}

	// Invalid request conditions:
	//
	//   Cannot have both forceStart and forceStop in the same
	//   request; If clientToken is provided, request can only be
	//   to continue receiving logs, so it cannot be start or
	//   stop;
	if (hip.forceStart && hip.forceStop) ||
		(hip.clientToken != "" && (hip.forceStart || hip.forceStop)) {
		err = s3api.ErrInvalidRequest
		return
	}

	// ignore body if clientToken is provided
	if hip.clientToken == "" {
		jerr := json.NewDecoder(r).Decode(&hip.hs)
		if jerr != nil {
			a.proto.Logger.LogIf(a.proto.Context, jerr, logger.Application)
			err = s3api.ErrRequestBodyParse
			return
		}
	}

	err = s3api.ErrNone
	return
}

// HealHandler - POST /openstor/admin/v3/heal/
// -----------
// Start heal processing and return heal status items.
//
// On a successful heal sequence start, a unique client token is
// returned. Subsequent requests to this endpoint providing the client
// token will receive heal status records from the running heal
// sequence.
//
// If no client token is provided, and a heal sequence is in progress
// an error is returned with information about the running heal
// sequence. However, if the force-start flag is provided, the server
// aborts the running heal sequence and starts a new one.
func (a *Handler) HealHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "Heal")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminReq(ctx, w, r, iampolicy.HealAdminAction)
	if objectAPI == nil {
		return
	}

	// Check if this setup has an erasure coded backend.
	if !a.proto.Capabilities.IsErasure {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrHealNotImplemented), r.URL)
		return
	}

	hip, errCode := a.extractHealInitParams(a.proto.URLVars(r), r.URL.Query(), r.Body)
	if errCode != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(errCode), r.URL)
		return
	}

	// Analyze the heal token and route the request accordingly
	token, success := a.proto.ProxyRequestByToken(ctx, w, r, hip.clientToken)
	if success {
		return
	}
	hip.clientToken = token
	// if request was not successful, try this server locally if token
	// is not found the call will fail anyways. if token is empty
	// try this server to generate a new token.

	type healResp struct {
		respBytes []byte
		apiErr    s3api.APIErrorCode
		errBody   string
	}

	// Define a closure to start sending whitespace to client
	// after 10s unless a response item comes in
	keepConnLive := func(w http.ResponseWriter, r *http.Request, respCh chan healResp) {
		ticker := time.NewTicker(time.Second * 10)
		defer ticker.Stop()
		started := false
	forLoop:
		for {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				if !started {
					// Start writing response to client
					started = true
					a.proto.SetCommonHeaders(w)
					a.proto.SetEventStreamHeaders(w)
					// Set 200 OK status
					w.WriteHeader(200)
				}
				// Send whitespace and keep connection open
				w.Write([]byte(" "))
				w.(http.Flusher).Flush()
			case hr := <-respCh:
				switch hr.apiErr {
				case s3api.ErrNone:
					if started {
						w.Write(hr.respBytes)
						w.(http.Flusher).Flush()
					} else {
						a.proto.WriteSuccessResponseJSON(w, hr.respBytes)
					}
				default:
					apiErr := a.proto.APIErrorFor(hr.apiErr)
					var errorRespJSON []byte
					if hr.errBody == "" {
						errorRespJSON = a.proto.EncodeResponseJSON(a.proto.GetAPIErrorResponse(ctx, apiErr,
							r.URL.Path, w.Header().Get(xhttp.AmzRequestID),
							a.proto.Config.DeploymentID))
					} else {
						errorRespJSON = a.proto.EncodeResponseJSON(s3api.APIErrorResponse{
							Code:      apiErr.Code,
							Message:   hr.errBody,
							Resource:  r.URL.Path,
							RequestID: w.Header().Get(xhttp.AmzRequestID),
							HostID:    a.proto.Config.DeploymentID,
						})
					}
					if !started {
						a.proto.SetCommonHeaders(w)
						w.Header().Set(xhttp.ContentType, string(s3api.MimeJSON))
						w.WriteHeader(apiErr.HTTPStatusCode)
					}
					w.Write(errorRespJSON)
					w.(http.Flusher).Flush()
				}
				break forLoop
			}
		}
	}

	healPath := types.PathJoin(hip.bucket, hip.objPrefix)
	if hip.clientToken == "" && !hip.forceStart && !hip.forceStop {
		nh, exists := a.Heal.GetSequence(healPath)
		if exists && !nh.HasEnded && nh.HasPendingItems {
			clientToken := nh.ClientToken
			if a.proto.Capabilities.IsDistErasure {
				clientToken = fmt.Sprintf("%s@%d", nh.ClientToken, GetProxyEndpointLocalIndex(a.proto.Config.ProxyEndpoints))
			}
			b, err := json.Marshal(madmin.HealStartSuccess{
				ClientToken:   clientToken,
				ClientAddress: nh.ClientAddress,
				StartTime:     nh.StartTime,
			})
			if err != nil {
				a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
				return
			}
			// Client token not specified but a heal sequence exists on a path,
			// Send the token back to client.
			a.proto.WriteSuccessResponseJSON(w, b)
			return
		}
	}

	if hip.clientToken != "" && !hip.forceStart && !hip.forceStop {
		// Since clientToken is given, fetch heal status from running
		// heal sequence.
		respBytes, errCode := a.Heal.PopStatus(healPath, hip.clientToken)
		if errCode != s3api.ErrNone {
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(errCode), r.URL)
		} else {
			a.proto.WriteSuccessResponseJSON(w, respBytes)
		}
		return
	}

	// A client may disconnect while the heal start/stop operation finishes.
	// Its single result must not leave the producer blocked without a reader.
	respCh := make(chan healResp, 1)
	switch {
	case hip.forceStop:
		go func() {
			respBytes, apiErr := a.Heal.Stop(healPath)
			hr := healResp{respBytes: respBytes, apiErr: apiErr}
			respCh <- hr
		}()
	case hip.clientToken == "":
		req := HealRequest{
			Bucket:     hip.bucket,
			Prefix:     hip.objPrefix,
			Opts:       hip.hs,
			ForceStart: hip.forceStart,
			ClientAddr: handlers.GetSourceIP(r),
		}
		go func() {
			respBytes, apiErr, errMsg := a.Heal.Launch(a.proto.Context, req, objectAPI)
			hr := healResp{respBytes, apiErr, errMsg}
			respCh <- hr
		}()
	}

	// Due to the force-starting functionality, the Launch
	// call above can take a long time - to keep the
	// connection alive, we start sending whitespace
	keepConnLive(w, r, respCh)
}

// getAggregatedBackgroundHealState returns the heal state of disks.
// If no ObjectLayer is provided no set status is returned.
func (a *Handler) getAggregatedBackgroundHealState(ctx context.Context, o types.ObjectLayer) (madmin.BgHealState, error) {
	// Get local heal status first
	bgHealStates, ok := a.Heal.BackgroundStatus(ctx, o)
	if !ok {
		return bgHealStates, types.ErrServerNotInitialized
	}

	if a.proto.Capabilities.IsDistErasure {
		// Get heal status from other peers
		peersHealStates, nerrs := a.Peer.BackgroundHealStatus()
		var errCount int
		for _, nerr := range nerrs {
			if nerr.Err != nil {
				a.proto.Logger.LogIf(ctx, nerr.Err)
				errCount++
			}
		}
		if errCount == len(nerrs) {
			return madmin.BgHealState{}, fmt.Errorf("all remote servers failed to report heal status, cluster is unhealthy")
		}
		bgHealStates.Merge(peersHealStates...)
	}

	return bgHealStates, nil
}

func (a *Handler) BackgroundHealStatusHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "HealBackgroundStatus")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminReq(ctx, w, r, iampolicy.HealAdminAction)
	if objectAPI == nil {
		return
	}

	// Check if this setup has an erasure coded backend.
	if !a.proto.Capabilities.IsErasure {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrHealNotImplemented), r.URL)
		return
	}

	aggregateHealStateResult, err := a.getAggregatedBackgroundHealState(r.Context(), objectAPI)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	if err := json.NewEncoder(w).Encode(aggregateHealStateResult); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	w.(http.Flusher).Flush()
}

func (a *Handler) validateAdminReq(ctx context.Context, w http.ResponseWriter, r *http.Request, action iampolicy.AdminAction) (types.ObjectLayer, auth.Credentials) {
	var cred auth.Credentials
	var adminAPIErr s3api.APIErrorCode
	// Get current object layer instance.
	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI == nil || a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return nil, cred
	}

	// Validate request signature.
	cred, adminAPIErr = a.proto.CheckAdminRequestAuth(ctx, r, action, "")
	if adminAPIErr != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(adminAPIErr), r.URL)
		return nil, cred
	}

	return objectAPI, cred
}

// AdminError - is a generic error for all admin APIs.
type AdminError struct {
	Code       string
	Message    string
	StatusCode int
}

func (ae AdminError) Error() string {
	return ae.Message
}

// ToAdminAPIErrCode - converts errErasureWriteQuorum error to admin API
// specific error.
func (a *Handler) ToAdminAPIErrCode(ctx context.Context, err error) s3api.APIErrorCode {
	switch err {
	case types.ErrErasureWriteQuorum:
		return s3api.ErrAdminConfigNoQuorum
	default:
		return a.proto.ToAPIErrorCode(ctx, err)
	}
}

func (a *Handler) ToAdminAPIErr(ctx context.Context, err error) s3api.APIError {
	if err == nil {
		return s3api.NoError
	}

	var apiErr s3api.APIError
	switch e := err.(type) {
	case iampolicy.Error:
		apiErr = s3api.APIError{
			Code:           "XOpenStorMalformedIAMPolicy",
			Description:    e.Error(),
			HTTPStatusCode: http.StatusBadRequest,
		}
	case config.Error:
		apiErr = s3api.APIError{
			Code:           "XOpenStorConfigError",
			Description:    e.Error(),
			HTTPStatusCode: http.StatusBadRequest,
		}
	case AdminError:
		apiErr = s3api.APIError{
			Code:           e.Code,
			Description:    e.Message,
			HTTPStatusCode: e.StatusCode,
		}
	default:
		switch {
		case errors.Is(err, types.ErrConfigNotFound):
			apiErr = s3api.APIError{
				Code:           "XOpenStorConfigError",
				Description:    err.Error(),
				HTTPStatusCode: http.StatusNotFound,
			}
		case errors.Is(err, types.ErrIAMActionNotAllowed):
			apiErr = s3api.APIError{
				Code:           "XOpenStorIAMActionNotAllowed",
				Description:    err.Error(),
				HTTPStatusCode: http.StatusForbidden,
			}
		case errors.Is(err, types.ErrIAMNotInitialized):
			apiErr = s3api.APIError{
				Code:           "XOpenStorIAMNotInitialized",
				Description:    err.Error(),
				HTTPStatusCode: http.StatusServiceUnavailable,
			}
		default:
			apiErr = a.proto.APIErrorWithErr(a.ToAdminAPIErrCode(ctx, err), err)
		}
	}
	return apiErr
}

// Returns true if the admin.TraceInfo should be traced,
// false if certain conditions are not met.
// - input entry is not of the type *admin.TraceInfo*
// - errOnly entries are to be traced, not status code 2xx, 3xx.
// - admin.TraceInfo type is asked by opts
func (a *Handler) MustTrace(entry interface{}, opts madmin.ServiceTraceOpts) (shouldTrace bool) {
	trcInfo, ok := entry.(admin.TraceInfo)
	if !ok {
		return false
	}

	// Override shouldTrace decision with errOnly filtering
	defer func() {
		if shouldTrace && opts.OnlyErrors {
			shouldTrace = trcInfo.RespInfo.StatusCode >= http.StatusBadRequest
		}
	}()

	if opts.Threshold > 0 {
		var latency time.Duration
		switch trcInfo.TraceType {
		case admin.TraceOS:
			latency = trcInfo.OSStats.Duration
		case admin.TraceStorage:
			latency = trcInfo.StorageStats.Duration
		case admin.TraceHTTP:
			latency = trcInfo.CallStats.Latency
		}
		if latency < opts.Threshold {
			return false
		}
	}

	if opts.Internal && trcInfo.TraceType == admin.TraceHTTP && types.HasPrefix(trcInfo.ReqInfo.Path, s3api.OpenStorReservedBucketPath+types.SlashSeparator) {
		return true
	}

	if opts.S3 && trcInfo.TraceType == admin.TraceHTTP && !types.HasPrefix(trcInfo.ReqInfo.Path, s3api.OpenStorReservedBucketPath+types.SlashSeparator) {
		return true
	}

	if opts.Storage && trcInfo.TraceType == admin.TraceStorage {
		return true
	}

	return opts.OS && trcInfo.TraceType == admin.TraceOS
}

func (a *Handler) extractTraceOptions(r *http.Request) (opts madmin.ServiceTraceOpts, err error) {
	q := r.URL.Query()

	opts.OnlyErrors = q.Get("err") == "true"
	opts.S3 = q.Get("s3") == "true"
	opts.Internal = q.Get("internal") == "true"
	opts.Storage = q.Get("storage") == "true"
	opts.OS = q.Get("os") == "true"

	// Support deprecated 'all' query
	if q.Get("all") == "true" {
		opts.S3 = true
		opts.Internal = true
		opts.Storage = true
		opts.OS = true
	}

	if t := q.Get("threshold"); t != "" {
		d, err := time.ParseDuration(t)
		if err != nil {
			return opts, err
		}
		opts.Threshold = d
	}
	return
}

// TraceHandler - POST /openstor/admin/v3/trace
// ----------
// The handler sends http trace to the connected HTTP client.
func (a *Handler) TraceHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "HTTPTrace")

	// Validate request signature.
	_, adminAPIErr := a.proto.CheckAdminRequestAuth(ctx, r, iampolicy.TraceAdminAction, "")
	if adminAPIErr != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(adminAPIErr), r.URL)
		return
	}

	traceOpts, err := a.extractTraceOptions(r)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}

	a.proto.SetEventStreamHeaders(w)

	// Trace Publisher and peer-trace-client uses nonblocking send and hence does not wait for slow receivers.
	// Use buffered channel to take care of burst sends or slow w.Write()
	traceCh := make(chan interface{}, 4000)

	a.proto.TraceBus.Subscribe(traceCh, ctx.Done(), func(entry interface{}) bool {
		return a.MustTrace(entry, traceOpts)
	})
	a.Peer.SubscribePeerTrace(ctx, traceCh, ctx.Done(), traceOpts)

	keepAliveTicker := time.NewTicker(500 * time.Millisecond)
	defer keepAliveTicker.Stop()

	enc := json.NewEncoder(w)
	for {
		select {
		case entry := <-traceCh:
			if err := enc.Encode(entry); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		case <-keepAliveTicker.C:
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		case <-ctx.Done():
			return
		}
	}
}

// The handler sends console logs to the connected HTTP client.
func (a *Handler) ConsoleLogHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ConsoleLog")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminReq(ctx, w, r, iampolicy.ConsoleLogAdminAction)
	if objectAPI == nil {
		return
	}
	node := r.URL.Query().Get("node")
	// limit buffered console entries if client requested it.
	limitStr := r.URL.Query().Get("limit")
	limitLines, err := strconv.Atoi(limitStr)
	if err != nil {
		limitLines = 10
	}

	logKind := r.URL.Query().Get("logType")
	if logKind == "" {
		logKind = string(logger.All)
	}
	logKind = strings.ToUpper(logKind)

	// Avoid reusing tcp connection if read timeout is hit
	// This is needed to make r.Context().Done() work as
	// expected in case of read timeout
	w.Header().Set("Connection", "close")

	a.proto.SetEventStreamHeaders(w)

	logCh := make(chan interface{}, 4000)

	a.ConsoleSys.Subscribe(logCh, ctx.Done(), node, limitLines, logKind, nil)
	a.Peer.SubscribePeerConsoleLog(ctx, logCh, ctx.Done(), node)

	enc := json.NewEncoder(w)

	keepAliveTicker := time.NewTicker(500 * time.Millisecond)
	defer keepAliveTicker.Stop()

	for {
		select {
		case entry := <-logCh:
			log, ok := entry.(log.Info)
			if ok && log.SendLog(node, logKind) {
				if err := enc.Encode(log); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		case <-keepAliveTicker.C:
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		case <-ctx.Done():
			return
		}
	}
}

// HealthInfoHandler - GET /openstor/admin/v3/healthinfo
// ----------
// Get server health info
func (a *Handler) HealthInfoHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "HealthInfo")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminReq(ctx, w, r, iampolicy.HealthInfoAdminAction)
	if objectAPI == nil {
		return
	}

	query := r.URL.Query()
	healthInfo := health.HealthInfo{}
	healthInfoCh := make(chan health.HealthInfo)

	enc := json.NewEncoder(w)
	a.proto.SetCommonHeaders(w)

	a.proto.SetEventStreamHeaders(w)

	w.WriteHeader(http.StatusOK)

	errResp := func(err error) {
		errorResponse := a.proto.GetAPIErrorResponse(ctx, a.ToAdminAPIErr(ctx, err), r.URL.String(),
			w.Header().Get(xhttp.AmzRequestID), a.proto.Config.DeploymentID)
		encodedErrorResponse := a.proto.EncodeResponse(errorResponse)
		healthInfo.Error = string(encodedErrorResponse)
		a.proto.Logger.LogIf(ctx, enc.Encode(healthInfo))
	}

	deadline := 3600 * time.Second
	if dstr := r.URL.Query().Get("deadline"); dstr != "" {
		var err error
		deadline, err = time.ParseDuration(dstr)
		if err != nil {
			errResp(err)
			return
		}
	}

	deadlinedCtx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	partialWrite := func(oinfo health.HealthInfo) {
		select {
		case healthInfoCh <- oinfo:
		case <-deadlinedCtx.Done():
		}
	}

	var err error
	nsLock := objectAPI.NewNSLock(types.OpenStorMetaBucket, "health-check-in-progress")
	ctx, err = nsLock.GetLock(ctx, storagelock.NewDynamicTimeout(deadline, deadline))
	if err != nil { // returns a locked lock
		errResp(err)
		return
	}
	defer nsLock.Unlock()

	go func() {
		defer close(healthInfoCh)

		if cpu := query.Get("syscpu"); cpu == "true" {
			cpuInfo := a.GetLocalCPUInfo(deadlinedCtx, r)

			healthInfo.Sys.CPUInfo = append(healthInfo.Sys.CPUInfo, cpuInfo)
			healthInfo.Sys.CPUInfo = append(healthInfo.Sys.CPUInfo, a.Peer.CPUInfo(deadlinedCtx)...)
			partialWrite(healthInfo)
		}

		if diskHw := query.Get("sysdiskhw"); diskHw == "true" {
			diskHwInfo := a.GetLocalDiskHwInfo(deadlinedCtx, r)

			healthInfo.Sys.DiskHwInfo = append(healthInfo.Sys.DiskHwInfo, diskHwInfo)
			healthInfo.Sys.DiskHwInfo = append(healthInfo.Sys.DiskHwInfo, a.Peer.DiskHwInfo(deadlinedCtx)...)
			partialWrite(healthInfo)
		}

		if osInfo := query.Get("sysosinfo"); osInfo == "true" {
			osInfo := a.GetLocalOsInfo(deadlinedCtx, r)

			healthInfo.Sys.OsInfo = append(healthInfo.Sys.OsInfo, osInfo)
			healthInfo.Sys.OsInfo = append(healthInfo.Sys.OsInfo, a.Peer.OsInfo(deadlinedCtx)...)
			partialWrite(healthInfo)
		}

		if mem := query.Get("sysmem"); mem == "true" {
			memInfo := a.GetLocalMemInfo(deadlinedCtx, r)

			healthInfo.Sys.MemInfo = append(healthInfo.Sys.MemInfo, memInfo)
			healthInfo.Sys.MemInfo = append(healthInfo.Sys.MemInfo, a.Peer.MemInfo(deadlinedCtx)...)
			partialWrite(healthInfo)
		}

		if proc := query.Get("sysprocess"); proc == "true" {
			procInfo := a.GetLocalProcInfo(deadlinedCtx, r)

			healthInfo.Sys.ProcInfo = append(healthInfo.Sys.ProcInfo, procInfo)
			healthInfo.Sys.ProcInfo = append(healthInfo.Sys.ProcInfo, a.Peer.ProcInfo(deadlinedCtx)...)
			partialWrite(healthInfo)
		}

		if config := query.Get("openstorconfig"); config == "true" {
			cfg, err := a.ConfigBackend.Read(ctx, objectAPI)
			a.proto.Logger.LogIf(ctx, err)
			healthInfo.OpenStor.Config = cfg
			partialWrite(healthInfo)
		}

		if drive := query.Get("perfdrive"); drive == "true" {
			// Get drive perf details from local server's drive(s)
			drivePerfSerial := a.GetLocalDrives(deadlinedCtx, false, a.proto.Config.Endpoints, r)
			drivePerfParallel := a.GetLocalDrives(deadlinedCtx, true, a.proto.Config.Endpoints, r)

			errStr := ""
			if drivePerfSerial.Error != "" {
				errStr = "serial: " + drivePerfSerial.Error
			}
			if drivePerfParallel.Error != "" {
				errStr = errStr + " parallel: " + drivePerfParallel.Error
			}

			driveInfo := health.ServerDrivesInfo{
				Addr:     drivePerfSerial.Addr,
				Serial:   drivePerfSerial.Serial,
				Parallel: drivePerfParallel.Parallel,
				Error:    errStr,
			}
			healthInfo.Perf.DriveInfo = append(healthInfo.Perf.DriveInfo, driveInfo)
			partialWrite(healthInfo)

			// Notify all other OpenStor peers to report drive perf numbers
			driveInfos := a.Peer.DrivePerfInfoChan(deadlinedCtx)
			for obd := range driveInfos {
				healthInfo.Perf.DriveInfo = append(healthInfo.Perf.DriveInfo, obd)
				partialWrite(healthInfo)
			}
			partialWrite(healthInfo)
		}

		if net := query.Get("perfnet"); net == "true" && a.proto.Capabilities.IsDistErasure {
			healthInfo.Perf.Net = append(healthInfo.Perf.Net, a.Peer.NetInfo(deadlinedCtx))
			partialWrite(healthInfo)

			netInfos := a.Peer.DispatchNetPerfChan(deadlinedCtx)
			for netInfo := range netInfos {
				healthInfo.Perf.Net = append(healthInfo.Perf.Net, netInfo)
				partialWrite(healthInfo)
			}
			partialWrite(healthInfo)

			healthInfo.Perf.NetParallel = a.Peer.NetPerfParallelInfo(deadlinedCtx)
			partialWrite(healthInfo)
		}

	}()

	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case oinfo, ok := <-healthInfoCh:
			if !ok {
				return
			}
			if err := enc.Encode(oinfo); err != nil {
				a.proto.Logger.LogIf(ctx, err)
				return
			}
			w.(http.Flusher).Flush()
		case <-ticker.C:
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		case <-deadlinedCtx.Done():
			w.(http.Flusher).Flush()
			return
		}
	}

}

// BandwidthMonitorHandler - GET /openstor/admin/v3/bandwidth
// ----------
// Get bandwidth consumption information
func (a *Handler) BandwidthMonitorHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "BandwidthMonitor")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	// Validate request signature.
	_, adminAPIErr := a.proto.CheckAdminRequestAuth(ctx, r, iampolicy.BandwidthMonitorAction, "")
	if adminAPIErr != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(adminAPIErr), r.URL)
		return
	}

	rnd := rand.New(rand.NewSource(time.Now().UnixNano()))

	a.proto.SetEventStreamHeaders(w)
	reportCh := make(chan admin.BandwidthReport)
	keepAliveTicker := time.NewTicker(500 * time.Millisecond)
	defer keepAliveTicker.Stop()
	bucketsRequestedString := r.URL.Query().Get("buckets")
	bucketsRequested := strings.Split(bucketsRequestedString, ",")
	go func() {
		defer close(reportCh)
		for {
			select {
			case <-ctx.Done():
				return
			case reportCh <- a.Peer.GetBandwidthReports(ctx, bucketsRequested...):
				time.Sleep(time.Duration(rnd.Float64() * float64(2*time.Second)))
			}
		}
	}()
	for {
		select {
		case report, ok := <-reportCh:
			if !ok {
				return
			}
			if err := json.NewEncoder(w).Encode(report); err != nil {
				a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
				return
			}
			w.(http.Flusher).Flush()
		case <-keepAliveTicker.C:
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		case <-ctx.Done():
			return
		}
	}
}

// ServerInfoHandler - GET /openstor/admin/v3/info
// ----------
// Get server information
func (a *Handler) ServerInfoHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ServerInfo")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	// Validate request signature.
	_, adminAPIErr := a.proto.CheckAdminRequestAuth(ctx, r, iampolicy.ServerInfoAdminAction, "")
	if adminAPIErr != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(adminAPIErr), r.URL)
		return
	}

	log, audit := a.fetchLoggerInfo()

	// Get the notification target info
	notifyTarget := a.fetchLambdaInfo()

	local := a.GetLocalServerProperty(a.proto.Config.Endpoints, r)
	servers := a.Peer.ServerInfo()
	servers = append(servers, local)

	a.assignPoolNumbers(servers)

	var backend interface{}
	mode := madmin.ItemInitializing

	buckets := madmin.Buckets{}
	objects := madmin.Objects{}
	usage := madmin.Usage{}

	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI != nil {
		mode = madmin.ItemOnline

		// Load data usage
		dataUsageInfo, err := a.XLBridge.LoadDataUsage(ctx, objectAPI)
		if err == nil {
			buckets = madmin.Buckets{Count: dataUsageInfo.BucketsCount}
			objects = madmin.Objects{Count: dataUsageInfo.ObjectsTotalCount}
			usage = madmin.Usage{Size: dataUsageInfo.ObjectsTotalSize}
		} else {
			buckets = madmin.Buckets{Error: err.Error()}
			objects = madmin.Objects{Error: err.Error()}
			usage = madmin.Usage{Error: err.Error()}
		}

		// Fetching the backend information
		backendInfo := objectAPI.BackendInfo()
		if backendInfo.Type == madmin.Erasure {
			// Calculate the number of online/offline disks of all nodes
			var allDisks []madmin.Disk
			for _, s := range servers {
				allDisks = append(allDisks, s.Disks...)
			}
			onlineDisks, offlineDisks := types.GetOnlineOfflineDisksStats(allDisks)

			backend = madmin.ErasureBackend{
				Type:             madmin.ErasureType,
				OnlineDisks:      onlineDisks.Sum(),
				OfflineDisks:     offlineDisks.Sum(),
				StandardSCParity: backendInfo.StandardSCParity,
				RRSCParity:       backendInfo.RRSCParity,
			}
		} else {
			backend = madmin.FSBackend{
				Type: madmin.FsType,
			}
		}
	}

	domain := a.proto.Config.DomainNames
	services := madmin.Services{
		Logger:        log,
		Audit:         audit,
		Notifications: notifyTarget,
	}

	infoMsg := madmin.InfoMessage{
		Mode:         string(mode),
		Domain:       domain,
		Region:       a.proto.Config.ServerRegion,
		SQSARN:       a.Peer.GetARNList(false),
		DeploymentID: a.proto.Config.DeploymentID,
		Buckets:      buckets,
		Objects:      objects,
		Usage:        usage,
		Services:     services,
		Backend:      backend,
		Servers:      servers,
	}

	// Marshal API response
	jsonBytes, err := json.Marshal(infoMsg)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Reply with storage information (across nodes in a
	// distributed setup) as json.
	a.proto.WriteSuccessResponseJSON(w, jsonBytes)
}

func (a *Handler) assignPoolNumbers(servers []madmin.ServerProperties) {
	for i := range servers {
		for idx, ge := range a.proto.Config.Endpoints {
			for _, endpoint := range ge.Endpoints {
				if servers[i].Endpoint == endpoint.Host {
					servers[i].PoolNumber = idx + 1
				} else if host, err := xnet.ParseHost(servers[i].Endpoint); err == nil {
					if host.Name == endpoint.Hostname() {
						servers[i].PoolNumber = idx + 1
					}
				}
			}
		}
	}
}

func (a *Handler) fetchLambdaInfo() []map[string][]madmin.TargetIDStatus {

	lambdaMap := make(map[string][]madmin.TargetIDStatus)

	for _, tgt := range a.ConfigTargetList.Targets() {
		targetIDStatus := make(map[string]madmin.Status)
		active, _ := tgt.IsActive()
		targetID := tgt.ID()
		if active {
			targetIDStatus[targetID.ID] = madmin.Status{Status: string(madmin.ItemOnline)}
		} else {
			targetIDStatus[targetID.ID] = madmin.Status{Status: string(madmin.ItemOffline)}
		}
		list := lambdaMap[targetID.Name]
		list = append(list, targetIDStatus)
		lambdaMap[targetID.Name] = list
	}

	for _, tgt := range a.EnvTargetList.Targets() {
		targetIDStatus := make(map[string]madmin.Status)
		active, _ := tgt.IsActive()
		targetID := tgt.ID()
		if active {
			targetIDStatus[targetID.ID] = madmin.Status{Status: string(madmin.ItemOnline)}
		} else {
			targetIDStatus[targetID.ID] = madmin.Status{Status: string(madmin.ItemOffline)}
		}
		list := lambdaMap[targetID.Name]
		list = append(list, targetIDStatus)
		lambdaMap[targetID.Name] = list
	}

	notify := make([]map[string][]madmin.TargetIDStatus, len(lambdaMap))
	counter := 0
	for key, value := range lambdaMap {
		v := make(map[string][]madmin.TargetIDStatus)
		v[key] = value
		notify[counter] = v
		counter++
	}
	return notify
}

// fetchLoggerDetails return log info
func (a *Handler) fetchLoggerInfo() ([]madmin.Logger, []madmin.Audit) {
	var loggerInfo []madmin.Logger
	var auditloggerInfo []madmin.Audit
	for _, target := range a.proto.Logger.Targets() {
		if target.Endpoint() != "" {
			tgt := target.String()
			err := a.checkConnection(target.Endpoint(), 15*time.Second)
			if err == nil {
				mapLog := make(map[string]madmin.Status)
				mapLog[tgt] = madmin.Status{Status: string(madmin.ItemOnline)}
				loggerInfo = append(loggerInfo, mapLog)
			} else {
				mapLog := make(map[string]madmin.Status)
				mapLog[tgt] = madmin.Status{Status: string(madmin.ItemOffline)}
				loggerInfo = append(loggerInfo, mapLog)
			}
		}
	}

	for _, target := range a.proto.Logger.AuditTargets() {
		if target.Endpoint() != "" {
			tgt := target.String()
			err := a.checkConnection(target.Endpoint(), 15*time.Second)
			if err == nil {
				mapAudit := make(map[string]madmin.Status)
				mapAudit[tgt] = madmin.Status{Status: string(madmin.ItemOnline)}
				auditloggerInfo = append(auditloggerInfo, mapAudit)
			} else {
				mapAudit := make(map[string]madmin.Status)
				mapAudit[tgt] = madmin.Status{Status: string(madmin.ItemOffline)}
				auditloggerInfo = append(auditloggerInfo, mapAudit)
			}
		}
	}

	return loggerInfo, auditloggerInfo
}

// checkConnection - ping an endpoint , return err in case of no connection
func (a *Handler) checkConnection(endpointStr string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(a.proto.Context, timeout)
	defer cancel()

	client := &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           xhttp.NewCustomDialContext(timeout),
		ResponseHeaderTimeout: 5 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 5 * time.Second,
		TLSClientConfig:       &tls.Config{RootCAs: a.proto.RootCAs},
		// Go net/http automatically unzip if content-type is
		// gzip disable this feature, as we are always interested
		// in raw stream.
		DisableCompression: true,
	}}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, endpointStr, nil)
	if err != nil {
		return err
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer xhttp.DrainBody(resp.Body)
	return nil
}
