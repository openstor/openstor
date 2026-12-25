// Copyright (c) 2026 OpenStor contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
)

// preStartRESTServer serves the internal storage, lock, peer, and bootstrap
// REST endpoints while the object layer and subsystems are being assembled.
// Distributed startup needs lock and storage REST peers before the full S3
// application exists; once initialization completes the full HTTP server takes
// over the same address.
type preStartRESTServer struct {
	server   *http.Server
	listener net.Listener
}

func (p *preStartRESTServer) Close() error {
	if p == nil {
		return nil
	}
	if p.server != nil {
		_ = p.server.Close()
	}
	if p.listener != nil {
		_ = p.listener.Close()
	}
	return nil
}

func (rt *App) startPreStartREST() (*preStartRESTServer, error) {
	if !rt.isDistErasure {
		return nil, nil
	}
	mux := http.NewServeMux()
	rt.registerPreStartStorageREST(mux)
	rt.registerPreStartLockREST(mux)
	rt.registerPreStartBootstrapREST(mux)
	rt.registerPreStartPeerREST(mux)

	ln, err := net.Listen("tcp", rt.openStorAddr)
	if err != nil {
		return nil, fmt.Errorf("pre-start REST listener: %w", err)
	}
	if rt.isTLS {
		if rt.tlsCerts == nil {
			ln.Close()
			return nil, errors.New("pre-start REST listener requires TLS certificates")
		}
		tlsConfig := &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: rt.tlsCerts.GetCertificate,
			NextProtos:     []string{"http/1.1"},
		}
		ln = tls.NewListener(ln, tlsConfig)
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			rt.logger.LogIf(rt.ctx, fmt.Errorf("pre-start REST server: %w", err))
		}
	}()
	return &preStartRESTServer{server: srv, listener: ln}, nil
}

func (rt *App) registerPreStartStorageREST(mux *http.ServeMux) {
	for _, ep := range rt.endpoints {
		for _, endpoint := range ep.Endpoints {
			if !endpoint.IsLocal {
				continue
			}
			storage, err := xl.NewXLStorage(endpoint, rt.cmdXLRuntime())
			if err != nil {
				xl.LogFatalErrs(rt.cmdXLRuntime(), err, endpoint, false)
				continue
			}
			s := xl.NewStorageRESTServer(storage, rt.cmdXLRuntime())
			base := path.Join(xl.StorageRESTPrefix, endpoint.Path, xl.StorageRESTVersionPrefix)
			register := func(suffix string, handler http.HandlerFunc) {
				mux.HandleFunc(base+suffix, func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodPost {
						http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
						return
					}
					handler(w, r)
				})
			}
			register(xl.StorageRESTMethodHealth, s.HealthHandler)
			register(xl.StorageRESTMethodDiskInfo, s.DiskInfoHandler)
			register(xl.StorageRESTMethodNSScanner, s.NSScannerHandler)
			register(xl.StorageRESTMethodMakeVol, s.MakeVolHandler)
			register(xl.StorageRESTMethodMakeVolBulk, s.MakeVolBulkHandler)
			register(xl.StorageRESTMethodStatVol, s.StatVolHandler)
			register(xl.StorageRESTMethodDeleteVol, s.DeleteVolHandler)
			register(xl.StorageRESTMethodListVols, s.ListVolsHandler)
			register(xl.StorageRESTMethodAppendFile, s.AppendFileHandler)
			register(xl.StorageRESTMethodWriteAll, s.WriteAllHandler)
			register(xl.StorageRESTMethodWriteMetadata, s.WriteMetadataHandler)
			register(xl.StorageRESTMethodRepairMetadata, s.RepairMetadataHandler)
			register(xl.StorageRESTMethodUpdateMetadata, s.UpdateMetadataHandler)
			register(xl.StorageRESTMethodDeleteVersion, s.DeleteVersionHandler)
			register(xl.StorageRESTMethodReadVersion, s.ReadVersionHandler)
			register(xl.StorageRESTMethodRenameData, s.RenameDataHandler)
			register(xl.StorageRESTMethodCreateFile, s.CreateFileHandler)
			register(xl.StorageRESTMethodCheckFile, s.CheckFileHandler)
			register(xl.StorageRESTMethodCheckParts, s.CheckPartsHandler)
			register(xl.StorageRESTMethodReadAll, s.ReadAllHandler)
			register(xl.StorageRESTMethodReadFile, s.ReadFileHandler)
			register(xl.StorageRESTMethodReadFileStream, s.ReadFileStreamHandler)
			register(xl.StorageRESTMethodListDir, s.ListDirHandler)
			register(xl.StorageRESTMethodDeleteVersions, s.DeleteVersionsHandler)
			register(xl.StorageRESTMethodDeleteFile, s.DeleteFileHandler)
			register(xl.StorageRESTMethodRenameFile, s.RenameFileHandler)
			register(xl.StorageRESTMethodVerifyFile, s.VerifyFileHandler)
			register(xl.StorageRESTMethodWalkDir, s.WalkDirHandler)
		}
	}
}

func (rt *App) registerPreStartLockREST(mux *http.ServeMux) {
	ll := rt.lockServer
	if ll == nil {
		ll = storagelock.NewLocalLocker(rt.endpoints.Localhost())
		rt.lockServer = ll
	}
	s := xl.NewLockRESTServer(ll, rt.cmdXLRuntime())
	base := xl.LockRESTPrefix + xl.LockRESTVersionPrefix
	for suffix, handler := range map[string]http.HandlerFunc{
		xl.LockRESTMethodHealth:      s.HealthHandler,
		xl.LockRESTMethodRefresh:     s.RefreshHandler,
		xl.LockRESTMethodLock:        s.LockHandler,
		xl.LockRESTMethodRLock:       s.RLockHandler,
		xl.LockRESTMethodUnlock:      s.UnlockHandler,
		xl.LockRESTMethodRUnlock:     s.RUnlockHandler,
		xl.LockRESTMethodForceUnlock: s.ForceUnlockHandler,
	} {
		h := handler
		mux.HandleFunc(base+suffix, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			h(w, r)
		})
	}
}

func (rt *App) registerPreStartBootstrapREST(mux *http.ServeMux) {
	s := &bootstrapRESTServer{app: rt}
	base := bootstrapRESTPrefix + bootstrapRESTVersionPrefix
	mux.HandleFunc(base+bootstrapRESTMethodHealth, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.HealthHandler(w, r)
	})
	mux.HandleFunc(base+bootstrapRESTMethodVerify, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.VerifyHandler(w, r)
	})
}

func (rt *App) registerPreStartPeerREST(mux *http.ServeMux) {
	s := xl.NewPeerRESTServer(rt.cmdXLRuntime())
	base := xl.PeerRESTPrefix + xl.PeerRESTVersionPrefix
	for suffix, handler := range map[string]http.HandlerFunc{
		xl.PeerRESTMethodHealth:                 s.HealthHandler,
		xl.PeerRESTMethodGetLocks:               s.GetLocksHandler,
		xl.PeerRESTMethodServerInfo:             s.ServerInfoHandler,
		xl.PeerRESTMethodProcInfo:               s.ProcInfoHandler,
		xl.PeerRESTMethodMemInfo:                s.MemInfoHandler,
		xl.PeerRESTMethodOsInfo:                 s.OsInfoHandler,
		xl.PeerRESTMethodDiskHwInfo:             s.DiskHwInfoHandler,
		xl.PeerRESTMethodCPUInfo:                s.CPUInfoHandler,
		xl.PeerRESTMethodDriveInfo:              s.DriveInfoHandler,
		xl.PeerRESTMethodNetInfo:                s.NetInfoHandler,
		xl.PeerRESTMethodDispatchNetInfo:        s.DispatchNetInfoHandler,
		xl.PeerRESTMethodCycleBloom:             s.CycleServerBloomFilterHandler,
		xl.PeerRESTMethodDeleteBucketMetadata:   s.DeleteBucketMetadataHandler,
		xl.PeerRESTMethodLoadBucketMetadata:     s.LoadBucketMetadataHandler,
		xl.PeerRESTMethodGetBucketStats:         s.GetBucketStatsHandler,
		xl.PeerRESTMethodSignalService:          s.SignalServiceHandler,
		xl.PeerRESTMethodDeletePolicy:           s.DeletePolicyHandler,
		xl.PeerRESTMethodLoadPolicy:             s.LoadPolicyHandler,
		xl.PeerRESTMethodLoadPolicyMapping:      s.LoadPolicyMappingHandler,
		xl.PeerRESTMethodDeleteUser:             s.DeleteUserHandler,
		xl.PeerRESTMethodDeleteServiceAccount:   s.DeleteServiceAccountHandler,
		xl.PeerRESTMethodLoadUser:               s.LoadUserHandler,
		xl.PeerRESTMethodLoadServiceAccount:     s.LoadServiceAccountHandler,
		xl.PeerRESTMethodLoadGroup:              s.LoadGroupHandler,
		xl.PeerRESTMethodStartProfiling:         s.StartProfilingHandler,
		xl.PeerRESTMethodDownloadProfilingData:  s.DownloadProfilingDataHandler,
		xl.PeerRESTMethodTrace:                  s.TraceHandler,
		xl.PeerRESTMethodListen:                 s.ListenHandler,
		xl.PeerRESTMethodBackgroundHealStatus:   s.BackgroundHealStatusHandler,
		xl.PeerRESTMethodLog:                    s.ConsoleLogHandler,
		xl.PeerRESTMethodGetLocalDiskIDs:        s.GetLocalDiskIDs,
		xl.PeerRESTMethodGetBandwidth:           s.GetBandwidth,
		xl.PeerRESTMethodGetMetacacheListing:    s.GetMetacacheListingHandler,
		xl.PeerRESTMethodUpdateMetacacheListing: s.UpdateMetacacheListingHandler,
		xl.PeerRESTMethodGetPeerMetrics:         s.GetPeerMetrics,
	} {
		h := handler
		mux.HandleFunc(base+suffix, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			h(w, r)
		})
	}
}

// Keep types import anchored for endpoint pools used by callers.
var _ types.EndpointServerPools
