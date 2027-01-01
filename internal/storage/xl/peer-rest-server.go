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
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	health "github.com/openstor/openstor-sdk/v8/pkg/admin/health"
	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
	b "github.com/openstor/openstor/pkg/bucket/bandwidth"
	"github.com/openstor/openstor/pkg/event"
	"github.com/tinylib/msgp/msgp"
)

// PeerRESTServer abstracts a node over the network.
type PeerRESTServer struct {
	rt *Runtime
}

// NewPeerRESTServer creates a peer REST handler over the given runtime.
func NewPeerRESTServer(rt *Runtime) *PeerRESTServer {
	return &PeerRESTServer{rt: rt}
}

// GetLocksHandler - returns list of older lock from the server.
func (s *PeerRESTServer) GetLocksHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	ctx := s.rt.newContext(r, w, "GetLocks")
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(s.rt.peerHook().LocalLockServer().DupLockMap()))

	w.(http.Flusher).Flush()

}

// DeletePolicyHandler - deletes a policy on the server.
func (s *PeerRESTServer) DeletePolicyHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	objAPI := s.rt.objectLayer()
	if objAPI == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	policyName := r.URL.Query().Get(PeerRESTPolicy)
	if policyName == "" {
		s.writeErrorResponse(w, errors.New("policyName is missing"))
		return
	}

	if err := s.rt.peerHook().DeletePolicy(policyName); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	w.(http.Flusher).Flush()
}

// LoadPolicyHandler - reloads a policy on the server.
func (s *PeerRESTServer) LoadPolicyHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	objAPI := s.rt.objectLayer()
	if objAPI == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	policyName := r.URL.Query().Get(PeerRESTPolicy)
	if policyName == "" {
		s.writeErrorResponse(w, errors.New("policyName is missing"))
		return
	}

	if err := s.rt.peerHook().LoadPolicy(r.Context(), objAPI, policyName); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	w.(http.Flusher).Flush()
}

// LoadPolicyMappingHandler - reloads a policy mapping on the server.
func (s *PeerRESTServer) LoadPolicyMappingHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	objAPI := s.rt.objectLayer()
	if objAPI == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	userOrGroup := r.URL.Query().Get(PeerRESTUserOrGroup)
	if userOrGroup == "" {
		s.writeErrorResponse(w, errors.New("user-or-group is missing"))
		return
	}
	isGroup := r.URL.Query().Get(PeerRESTIsGroup) == "true"

	if err := s.rt.peerHook().LoadPolicyMapping(r.Context(), objAPI, userOrGroup, isGroup); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	w.(http.Flusher).Flush()
}

// DeleteServiceAccountHandler - deletes a service account on the server.
func (s *PeerRESTServer) DeleteServiceAccountHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	objAPI := s.rt.objectLayer()
	if objAPI == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	accessKey := r.URL.Query().Get(PeerRESTUser)
	if accessKey == "" {
		s.writeErrorResponse(w, errors.New("service account name is missing"))
		return
	}

	if err := s.rt.peerHook().DeleteServiceAccount(r.Context(), accessKey); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	w.(http.Flusher).Flush()
}

// LoadServiceAccountHandler - reloads a service account on the server.
func (s *PeerRESTServer) LoadServiceAccountHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	objAPI := s.rt.objectLayer()
	if objAPI == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	accessKey := r.URL.Query().Get(PeerRESTUser)
	if accessKey == "" {
		s.writeErrorResponse(w, errors.New("service account parameter is missing"))
		return
	}

	if err := s.rt.peerHook().LoadServiceAccount(accessKey); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	w.(http.Flusher).Flush()
}

// InvalidateTempHandler applies a generation-checked temporary credential
// invalidation from a peer.
func (s *PeerRESTServer) InvalidateTempHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}
	objAPI := s.rt.objectLayer()
	if objAPI == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}
	accessKey := r.URL.Query().Get(PeerRESTUser)
	generation := r.URL.Query().Get(PeerRESTSessionGeneration)
	if accessKey == "" || generation == "" {
		s.writeErrorResponse(w, errors.New("access key or generation is missing"))
		return
	}
	revision, err := strconv.ParseUint(r.URL.Query().Get(PeerRESTRevision), 10, 64)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	if err = s.rt.peerHook().InvalidateTemp(r.Context(), accessKey, generation, revision); err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	w.(http.Flusher).Flush()
}

// InvalidateParentHandler applies a parent/root/provider generation mutation
// from a peer, purging every matching cached generation independently of any
// individual session message.
func (s *PeerRESTServer) InvalidateParentHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}
	objAPI := s.rt.objectLayer()
	if objAPI == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}
	revision, err := strconv.ParseUint(r.URL.Query().Get(PeerRESTRevision), 10, 64)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	if err = s.rt.peerHook().InvalidateParent(r.Context(), r.URL.Query().Get(PeerRESTParentKind), r.URL.Query().Get(PeerRESTParentUser), r.URL.Query().Get(PeerRESTProviderID), r.URL.Query().Get(PeerRESTParentEpoch), revision); err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	w.(http.Flusher).Flush()
}

// DeleteUserHandler - deletes a user on the server.
func (s *PeerRESTServer) DeleteUserHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	objAPI := s.rt.objectLayer()
	if objAPI == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	accessKey := r.URL.Query().Get(PeerRESTUser)
	if accessKey == "" {
		s.writeErrorResponse(w, errors.New("username is missing"))
		return
	}

	if err := s.rt.peerHook().DeleteUser(accessKey); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	w.(http.Flusher).Flush()
}

// LoadUserHandler - reloads a user on the server.
func (s *PeerRESTServer) LoadUserHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	objAPI := s.rt.objectLayer()
	if objAPI == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	accessKey := r.URL.Query().Get(PeerRESTUser)
	if accessKey == "" {
		s.writeErrorResponse(w, errors.New("username is missing"))
		return
	}

	temp, err := strconv.ParseBool(r.URL.Query().Get(PeerRESTUserTemp))
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	if err = s.rt.peerHook().LoadUser(r.Context(), objAPI, accessKey, temp); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	w.(http.Flusher).Flush()
}

// LoadGroupHandler - reloads group along with members list.
func (s *PeerRESTServer) LoadGroupHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	objAPI := s.rt.objectLayer()
	if objAPI == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	group := r.URL.Query().Get(PeerRESTGroup)
	err := s.rt.peerHook().LoadGroup(r.Context(), objAPI, group)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	w.(http.Flusher).Flush()
}

// StartProfilingHandler - Issues the start profiling command.
func (s *PeerRESTServer) StartProfilingHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	profiles := strings.Split(r.URL.Query().Get(PeerRESTProfiler), ",")
	if len(profiles) == 0 {
		s.writeErrorResponse(w, errors.New("profiler name is missing"))
		return
	}
	if err := s.rt.peerHook().StartProfiling(profiles); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	w.(http.Flusher).Flush()
}

// DownloadProfilingDataHandler - returns profiled data.
func (s *PeerRESTServer) DownloadProfilingDataHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	ctx := s.rt.newContext(r, w, "DownloadProfiling")
	profileData, err := s.rt.peerHook().DownloadProfileData()
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	defer w.(http.Flusher).Flush()
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(profileData))
}

// ServerInfoHandler - returns Server Info
func (s *PeerRESTServer) ServerInfoHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	ctx := s.rt.newContext(r, w, "ServerInfo")
	info := s.rt.peerHook().LocalServerProperty(r)

	defer w.(http.Flusher).Flush()
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(info))
}

func (s *PeerRESTServer) NetInfoHandler(w http.ResponseWriter, r *http.Request) {
	ctx := s.rt.newContext(r, w, "NetInfo")
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	// Use this trailer to send additional headers after sending body
	w.Header().Set("Trailer", "FinalStatus")

	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)

	n, err := io.Copy(io.Discard, r.Body)
	if err == io.ErrUnexpectedEOF {
		w.Header().Set("FinalStatus", err.Error())
		return
	}
	if err != nil && err != io.EOF {
		s.rt.logIf(ctx, err)
		w.Header().Set("FinalStatus", err.Error())
		return
	}
	if n != r.ContentLength {
		err := fmt.Errorf("Subnet health: short read: expected %d found %d", r.ContentLength, n)

		s.rt.logIf(ctx, err)
		w.Header().Set("FinalStatus", err.Error())
		return
	}
	w.Header().Set("FinalStatus", "Success")
	w.(http.Flusher).Flush()
}

func (s *PeerRESTServer) DispatchNetInfoHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	done := KeepHTTPResponseAlive(w)

	ctx := s.rt.newContext(r, w, "DispatchNetInfo")
	info := s.rt.peerHook().DispatchNetInfo(ctx)

	done(nil)
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(info))
	w.(http.Flusher).Flush()
}

// DriveInfoHandler - returns Drive info.
func (s *PeerRESTServer) DriveInfoHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	ctx, cancel := context.WithCancel(s.rt.newContext(r, w, "DriveInfo"))
	defer cancel()
	infoSerial := s.rt.peerHook().LocalDrives(ctx, false, r)
	infoParallel := s.rt.peerHook().LocalDrives(ctx, true, r)

	errStr := ""
	if infoSerial.Error != "" {
		errStr = "serial: " + infoSerial.Error
	}
	if infoParallel.Error != "" {
		errStr = errStr + " parallel: " + infoParallel.Error
	}
	info := health.ServerDrivesInfo{
		Addr:     infoSerial.Addr,
		Serial:   infoSerial.Serial,
		Parallel: infoParallel.Parallel,
		Error:    errStr,
	}
	defer w.(http.Flusher).Flush()
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(info))
}

// CPUInfoHandler - returns CPU info.
func (s *PeerRESTServer) CPUInfoHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	info := s.rt.peerHook().CPUInfo(ctx, r)

	defer w.(http.Flusher).Flush()
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(info))
}

// DiskHwInfoHandler - returns Disk HW info.
func (s *PeerRESTServer) DiskHwInfoHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	info := s.rt.peerHook().DiskHwInfo(ctx, r)

	defer w.(http.Flusher).Flush()
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(info))
}

// OsInfoHandler - returns Os info.
func (s *PeerRESTServer) OsInfoHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	info := s.rt.peerHook().OsInfo(ctx, r)

	defer w.(http.Flusher).Flush()
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(info))
}

// ProcInfoHandler - returns Proc info.
func (s *PeerRESTServer) ProcInfoHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	info := s.rt.peerHook().ProcInfo(ctx, r)

	defer w.(http.Flusher).Flush()
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(info))
}

// MemInfoHandler - returns Memory info.
func (s *PeerRESTServer) MemInfoHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	info := s.rt.peerHook().MemInfo(ctx, r)

	defer w.(http.Flusher).Flush()
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(info))
}

// DeleteBucketMetadataHandler - Delete in memory bucket metadata
func (s *PeerRESTServer) DeleteBucketMetadataHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	bucketName := r.URL.Query().Get(PeerRESTBucket)
	if bucketName == "" {
		s.writeErrorResponse(w, errors.New("Bucket name is missing"))
		return
	}

	s.rt.peerHook().DeleteBucketMetadata(bucketName)
}

// GetBucketStatsHandler - fetches current in-memory bucket stats, currently only
// returns BucketReplicationStatus
func (s *PeerRESTServer) GetBucketStatsHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	bucketName := r.URL.Query().Get(PeerRESTBucket)
	if bucketName == "" {
		s.writeErrorResponse(w, errors.New("Bucket name is missing"))
		return
	}

	bs := s.rt.peerHook().GetBucketStats(bucketName)
	defer w.(http.Flusher).Flush()
	s.rt.logIf(r.Context(), msgp.Encode(w, &bs))
}

// LoadBucketMetadataHandler - reloads in memory bucket metadata
func (s *PeerRESTServer) LoadBucketMetadataHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	bucketName := r.URL.Query().Get(PeerRESTBucket)
	if bucketName == "" {
		s.writeErrorResponse(w, errors.New("Bucket name is missing"))
		return
	}

	objAPI := s.rt.objectLayer()
	if objAPI == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	if err := s.rt.peerHook().LoadBucketMetadata(r.Context(), objAPI, bucketName); err != nil {
		s.writeErrorResponse(w, err)
		return
	}
}

// CycleServerBloomFilterHandler cycles bloom filter on server.
func (s *PeerRESTServer) CycleServerBloomFilterHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	ctx := s.rt.newContext(r, w, "CycleServerBloomFilter")

	var req types.BloomFilterRequest
	err := gob.NewDecoder(r.Body).Decode(&req)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	tracker := s.rt.dataUpdateTracker()
	if tracker == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}
	bf, err := tracker.CycleFilter(ctx, req)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(bf))
}

func (s *PeerRESTServer) GetMetacacheListingHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}
	ctx := s.rt.newContext(r, w, "GetMetacacheListing")

	var opts metacache.ListPathOptions
	err := gob.NewDecoder(r.Body).Decode(&opts)
	if err != nil && err != io.EOF {
		s.writeErrorResponse(w, err)
		return
	}
	opts.SetLogger(s.rt.logger(), s.rt.debug())
	if s.rt.Metacache == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}
	resp := s.rt.Metacache.GetBucket(ctx, opts.Bucket).FindCache(opts)
	s.rt.logIf(ctx, msgp.Encode(w, &resp))
}

func (s *PeerRESTServer) UpdateMetacacheListingHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}
	ctx := s.rt.newContext(r, w, "UpdateMetacacheListing")

	var req metacache.Cache
	err := msgp.Decode(r.Body, &req)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	if s.rt.Metacache == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}
	cache, err := s.rt.Metacache.UpdateCacheEntry(req)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	// Return updated metadata.
	s.rt.logIf(ctx, msgp.Encode(w, &cache))
}

// PutBucketNotificationHandler - Set bucket policy.
func (s *PeerRESTServer) PutBucketNotificationHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	bucketName := r.URL.Query().Get(PeerRESTBucket)
	if bucketName == "" {
		s.writeErrorResponse(w, errors.New("Bucket name is missing"))
		return
	}

	var rulesMap event.RulesMap
	if r.ContentLength < 0 {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}

	err := gob.NewDecoder(r.Body).Decode(&rulesMap)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	s.rt.peerHook().AddNotificationRules(bucketName, rulesMap)
	w.(http.Flusher).Flush()
}

// HealthHandler - returns true of health
func (s *PeerRESTServer) HealthHandler(w http.ResponseWriter, r *http.Request) {
	s.IsValid(w, r)
}

// GetLocalDiskIDs - Return disk IDs of all the local disks.
func (s *PeerRESTServer) GetLocalDiskIDs(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	ctx := s.rt.newContext(r, w, "GetLocalDiskIDs")

	objLayer := s.rt.objectLayer()

	// Service not initialized yet
	if objLayer == nil {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	z, ok := objLayer.(*ErasureServerPools)
	if !ok {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	ids := z.LocalDiskIDs()
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(ids))
	w.(http.Flusher).Flush()
}

// SignalServiceHandler - signal service handler.
func (s *PeerRESTServer) SignalServiceHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	signalString := r.URL.Query().Get(PeerRESTSignal)
	if signalString == "" {
		s.writeErrorResponse(w, errors.New("signal name is missing"))
		return
	}
	si, err := strconv.Atoi(signalString)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	defer w.(http.Flusher).Flush()
	if err = s.rt.peerHook().SignalService(r.Context(), s.rt.objectLayer(), si); err != nil {
		s.writeErrorResponse(w, err)
		return
	}
}

// ListenHandler sends http trace messages back to peer rest client
func (s *PeerRESTServer) ListenHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("invalid request"))
		return
	}

	values := r.URL.Query()

	var prefix string
	if len(values[PeerRESTListenPrefix]) > 1 {
		s.writeErrorResponse(w, errors.New("invalid request"))
		return
	}

	if len(values[PeerRESTListenPrefix]) == 1 {
		if err := event.ValidateFilterRuleValue(values[PeerRESTListenPrefix][0]); err != nil {
			s.writeErrorResponse(w, err)
			return
		}

		prefix = values[PeerRESTListenPrefix][0]
	}

	var suffix string
	if len(values[PeerRESTListenSuffix]) > 1 {
		s.writeErrorResponse(w, errors.New("invalid request"))
		return
	}

	if len(values[PeerRESTListenSuffix]) == 1 {
		if err := event.ValidateFilterRuleValue(values[PeerRESTListenSuffix][0]); err != nil {
			s.writeErrorResponse(w, err)
			return
		}

		suffix = values[PeerRESTListenSuffix][0]
	}

	pattern := event.NewPattern(prefix, suffix)

	var eventNames []event.Name
	for _, ev := range values[PeerRESTListenEvents] {
		eventName, err := event.ParseName(ev)
		if err != nil {
			s.writeErrorResponse(w, err)
			return
		}

		eventNames = append(eventNames, eventName)
	}

	rulesMap := event.NewRulesMap(eventNames, pattern, event.TargetID{ID: types.MustGetUUID()})

	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()

	doneCh := make(chan struct{})
	defer close(doneCh)

	// Listen Publisher uses nonblocking publish and hence does not wait for slow subscribers.
	// Use buffered channel to take care of burst sends or slow w.Write()
	ch := make(chan interface{}, 2000)

	s.rt.peerHook().SubscribeHTTPListen(ch, doneCh, func(evI interface{}) bool {
		ev, ok := evI.(event.Event)
		if !ok {
			return false
		}
		if ev.S3.Bucket.Name != "" && values.Get(PeerRESTListenBucket) != "" {
			if ev.S3.Bucket.Name != values.Get(PeerRESTListenBucket) {
				return false
			}
		}
		return rulesMap.MatchSimple(ev.EventName, ev.S3.Object.Key)
	})

	keepAliveTicker := time.NewTicker(500 * time.Millisecond)
	defer keepAliveTicker.Stop()

	enc := gob.NewEncoder(w)
	for {
		select {
		case ev := <-ch:
			if err := enc.Encode(ev); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		case <-keepAliveTicker.C:
			if err := enc.Encode(&event.Event{}); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}
}

func extractTraceOptsFromPeerRequest(r *http.Request) (opts admin.ServiceTraceOpts, err error) {

	q := r.URL.Query()
	opts.OnlyErrors = q.Get(PeerRESTTraceErr) == "true"
	opts.Storage = q.Get(PeerRESTTraceStorage) == "true"
	opts.Internal = q.Get(PeerRESTTraceInternal) == "true"
	opts.S3 = q.Get(PeerRESTTraceS3) == "true"
	opts.OS = q.Get(PeerRESTTraceOS) == "true"

	if t := q.Get(PeerRESTTraceThreshold); t != "" {
		d, err := time.ParseDuration(t)
		if err != nil {
			return opts, err
		}
		opts.Threshold = d
	}
	return
}

// TraceHandler sends http trace messages back to peer rest client
func (s *PeerRESTServer) TraceHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	traceOpts, err := extractTraceOptsFromPeerRequest(r)
	if err != nil {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()

	doneCh := make(chan struct{})
	defer close(doneCh)

	// Trace Publisher uses nonblocking publish and hence does not wait for slow subscribers.
	// Use buffered channel to take care of burst sends or slow w.Write()
	ch := make(chan interface{}, 2000)

	s.rt.peerHook().SubscribeTrace(ch, doneCh, traceOpts)

	keepAliveTicker := time.NewTicker(500 * time.Millisecond)
	defer keepAliveTicker.Stop()

	enc := gob.NewEncoder(w)
	for {
		select {
		case entry := <-ch:
			if err := enc.Encode(entry); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		case <-keepAliveTicker.C:
			if err := enc.Encode(&admin.TraceInfo{}); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}
}

func (s *PeerRESTServer) BackgroundHealStatusHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("invalid request"))
		return
	}
	ctx := s.rt.newContext(r, w, "BackgroundHealStatus")

	state, ok := s.rt.peerHook().BackgroundHealStatus(ctx, s.rt.objectLayer())
	if !ok {
		s.writeErrorResponse(w, types.ErrServerNotInitialized)
		return
	}

	defer w.(http.Flusher).Flush()
	s.rt.logIf(ctx, gob.NewEncoder(w).Encode(state))
}

// ConsoleLogHandler sends console logs of this node back to peer rest client
func (s *PeerRESTServer) ConsoleLogHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("Invalid request"))
		return
	}

	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()

	doneCh := make(chan struct{})
	defer close(doneCh)

	ch := make(chan interface{}, 2000)
	s.rt.peerHook().SubscribeConsoleLog(ch, doneCh)

	enc := gob.NewEncoder(w)
	for {
		select {
		case entry := <-ch:
			if err := enc.Encode(entry); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func (s *PeerRESTServer) writeErrorResponse(w http.ResponseWriter, err error) {
	w.WriteHeader(http.StatusForbidden)
	w.Write([]byte(err.Error()))
}

// IsValid - To authenticate and verify the time difference.
func (s *PeerRESTServer) IsValid(w http.ResponseWriter, r *http.Request) bool {
	if err := s.rt.ValidateInternalRequest(r); err != nil {
		s.writeErrorResponse(w, err)
		return false
	}
	return true
}

// GetBandwidth gets the bandwidth for the buckets requested.
func (s *PeerRESTServer) GetBandwidth(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("invalid request"))
		return
	}
	bucketsString := r.URL.Query().Get("buckets")
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()

	doneCh := make(chan struct{})
	defer close(doneCh)

	selectBuckets := b.SelectBuckets(strings.Split(bucketsString, ",")...)
	report := s.rt.peerHook().BandwidthReport(selectBuckets)

	enc := gob.NewEncoder(w)
	if err := enc.Encode(report); err != nil {
		s.writeErrorResponse(w, errors.New("Encoding report failed: "+err.Error()))
		return
	}
	w.(http.Flusher).Flush()
}

// GetPeerMetrics gets the metrics to be federated across peers.
func (s *PeerRESTServer) GetPeerMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		s.writeErrorResponse(w, errors.New("invalid request"))
	}
	w.WriteHeader(http.StatusOK)
	w.(http.Flusher).Flush()

	doneCh := make(chan struct{})
	defer close(doneCh)

	enc := gob.NewEncoder(w)

	ch := s.rt.peerHook().PeerMetrics(r.Context())
	for m := range ch {
		if err := enc.Encode(m); err != nil {
			s.writeErrorResponse(w, errors.New("Encoding metric failed: "+err.Error()))
			return
		}
	}
	w.(http.Flusher).Flush()
}
