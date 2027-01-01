/*
 * MinIO Cloud Storage, (C) 2018-2019 MinIO, Inc.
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

package server

import (
	"net/http"
	"path"

	"github.com/gofiber/fiber/v3"
	"github.com/openstor/openstor/internal/s3api"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
)

func (rt *App) registerInternalPOST(app *fiber.App, routePath string, handler s3api.OpenStorHandler, queries map[string]string) {
	rules := []s3api.RouteRule{rt.s3.BuildRouteRule([]string{http.MethodPost}, handler, false, true, queries)}
	app.All(routePath, func(c fiber.Ctx) error {
		matched, err := rt.s3.DispatchInternalRules(c, rules)
		if !matched {
			return rt.s3.MethodNotAllowedHandlerFiber("Internal")(c)
		}
		return err
	})
}

func (rt *App) internalHdr(h func(http.ResponseWriter, *http.Request)) s3api.OpenStorHandler {
	return rt.s3.WrapInternalHandler(rt.s3.ToOpenStorHandler(h))
}

func (rt *App) internalAll(h func(http.ResponseWriter, *http.Request)) s3api.OpenStorHandler {
	return rt.s3.HTTPTraceAll(rt.s3.ToOpenStorHandler(h))
}

func (rt *App) internalRaw(h func(http.ResponseWriter, *http.Request)) s3api.OpenStorHandler {
	return rt.s3.ToOpenStorHandler(h)
}

// internalRawStream is the streaming counterpart of internalRaw. It must be
// used for internal handlers that produce an unbounded (infinite event stream)
// or long-lived / large streamed response: the buffered bridge cannot flush
// mid-handler (responseBodyWriter has no Flush), so such handlers would buffer
// their output in memory, never deliver it incrementally, defeat their
// keepalive, and (for infinite streams) never terminate on peer disconnect.
func (rt *App) internalRawStream(h func(http.ResponseWriter, *http.Request)) s3api.OpenStorHandler {
	return rt.s3.ToOpenStorStreamHandler(h)
}

// internalHdrStream is the streaming counterpart of internalHdr; it preserves
// the header-only trace wrapping (TraceFiber is stream-aware and does not drain
// a SetBodyStream body) while bridging the handler through the streaming path.
func (rt *App) internalHdrStream(h func(http.ResponseWriter, *http.Request)) s3api.OpenStorHandler {
	return rt.s3.HTTPTraceHdrs(rt.s3.ToOpenStorStreamHandler(h))
}

func (rt *App) registerStorageRESTHandlersFiber(app *fiber.App, endpointServerPools types.EndpointServerPools) {
	for _, ep := range endpointServerPools {
		for _, endpoint := range ep.Endpoints {
			if !endpoint.IsLocal {
				continue
			}
			storage, err := xl.NewXLStorage(endpoint, rt.cmdXLRuntime())
			if err != nil {
				xl.LogFatalErrs(rt.cmdXLRuntime(), err, endpoint, false)
			}

			server := xl.NewStorageRESTServer(storage, rt.cmdXLRuntime())
			base := path.Join(xl.StorageRESTPrefix, endpoint.Path, xl.StorageRESTVersionPrefix)

			rt.registerInternalPOST(app, base+xl.StorageRESTMethodHealth, rt.internalHdr(server.HealthHandler), nil)
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodDiskInfo, rt.internalHdr(server.DiskInfoHandler), nil)
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodNSScanner, rt.internalHdrStream(server.NSScannerHandler), nil)
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodMakeVol, rt.internalHdr(server.MakeVolHandler), rt.s3.QueryRules(xl.StorageRESTVolume))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodMakeVolBulk, rt.internalHdr(server.MakeVolBulkHandler), rt.s3.QueryRules(xl.StorageRESTVolumes))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodStatVol, rt.internalHdr(server.StatVolHandler), rt.s3.QueryRules(xl.StorageRESTVolume))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodDeleteVol, rt.internalHdr(server.DeleteVolHandler), rt.s3.QueryRules(xl.StorageRESTVolume))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodListVols, rt.internalHdr(server.ListVolsHandler), nil)

			rt.registerInternalPOST(app, base+xl.StorageRESTMethodAppendFile, rt.internalHdr(server.AppendFileHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodWriteAll, rt.internalHdr(server.WriteAllHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodWriteMetadata, rt.internalHdr(server.WriteMetadataHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodRepairMetadata, rt.internalHdr(server.RepairMetadataHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodUpdateMetadata, rt.internalHdr(server.UpdateMetadataHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodDeleteVersion, rt.internalHdr(server.DeleteVersionHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTForceDelMarker))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodReadVersion, rt.internalHdr(server.ReadVersionHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTVersionID, xl.StorageRESTReadData))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodRenameData, rt.internalHdr(server.RenameDataHandler), rt.s3.QueryRules(xl.StorageRESTSrcVolume, xl.StorageRESTSrcPath, xl.StorageRESTDstVolume, xl.StorageRESTDstPath))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodCreateFile, rt.internalHdr(server.CreateFileHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTLength))

			rt.registerInternalPOST(app, base+xl.StorageRESTMethodCheckFile, rt.internalHdr(server.CheckFileHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodCheckParts, rt.internalHdr(server.CheckPartsHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))

			rt.registerInternalPOST(app, base+xl.StorageRESTMethodReadAll, rt.internalHdr(server.ReadAllHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodReadFile, rt.internalHdr(server.ReadFileHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTOffset, xl.StorageRESTLength, xl.StorageRESTBitrotAlgo, xl.StorageRESTBitrotHash))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodReadFileStream, rt.internalHdrStream(server.ReadFileStreamHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTOffset, xl.StorageRESTLength))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodListDir, rt.internalHdr(server.ListDirHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTDirPath, xl.StorageRESTCount))

			rt.registerInternalPOST(app, base+xl.StorageRESTMethodDeleteVersions, rt.internalHdr(server.DeleteVersionsHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTTotalVersions))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodDeleteFile, rt.internalHdr(server.DeleteFileHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTRecursive))

			rt.registerInternalPOST(app, base+xl.StorageRESTMethodRenameFile, rt.internalHdr(server.RenameFileHandler), rt.s3.QueryRules(xl.StorageRESTSrcVolume, xl.StorageRESTSrcPath, xl.StorageRESTDstVolume, xl.StorageRESTDstPath))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodVerifyFile, rt.internalHdrStream(server.VerifyFileHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			rt.registerInternalPOST(app, base+xl.StorageRESTMethodWalkDir, rt.internalHdrStream(server.WalkDirHandler), rt.s3.QueryRules(xl.StorageRESTVolume, xl.StorageRESTDirPath, xl.StorageRESTRecursive))
		}
	}
}

func (rt *App) registerPeerRESTHandlersFiber(app *fiber.App) {
	server := xl.NewPeerRESTServer(rt.cmdXLRuntime())
	base := xl.PeerRESTPrefix + xl.PeerRESTVersionPrefix

	rt.registerInternalPOST(app, base+xl.PeerRESTMethodHealth, rt.internalHdr(server.HealthHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodGetLocks, rt.internalHdr(server.GetLocksHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodServerInfo, rt.internalHdr(server.ServerInfoHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodProcInfo, rt.internalHdr(server.ProcInfoHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodMemInfo, rt.internalHdr(server.MemInfoHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodOsInfo, rt.internalHdr(server.OsInfoHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodDiskHwInfo, rt.internalHdr(server.DiskHwInfoHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodCPUInfo, rt.internalHdr(server.CPUInfoHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodDriveInfo, rt.internalHdr(server.DriveInfoHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodNetInfo, rt.internalHdr(server.NetInfoHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodDispatchNetInfo, rt.internalHdr(server.DispatchNetInfoHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodCycleBloom, rt.internalHdr(server.CycleServerBloomFilterHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodDeleteBucketMetadata, rt.internalHdr(server.DeleteBucketMetadataHandler), rt.s3.QueryRules(xl.PeerRESTBucket))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodLoadBucketMetadata, rt.internalHdr(server.LoadBucketMetadataHandler), rt.s3.QueryRules(xl.PeerRESTBucket))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodGetBucketStats, rt.internalHdr(server.GetBucketStatsHandler), rt.s3.QueryRules(xl.PeerRESTBucket))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodSignalService, rt.internalHdr(server.SignalServiceHandler), rt.s3.QueryRules(xl.PeerRESTSignal))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodDeletePolicy, rt.internalAll(server.DeletePolicyHandler), rt.s3.QueryRules(xl.PeerRESTPolicy))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodLoadPolicy, rt.internalAll(server.LoadPolicyHandler), rt.s3.QueryRules(xl.PeerRESTPolicy))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodLoadPolicyMapping, rt.internalAll(server.LoadPolicyMappingHandler), rt.s3.QueryRules(xl.PeerRESTUserOrGroup))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodDeleteUser, rt.internalAll(server.DeleteUserHandler), rt.s3.QueryRules(xl.PeerRESTUser))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodDeleteServiceAccount, rt.internalAll(server.DeleteServiceAccountHandler), rt.s3.QueryRules(xl.PeerRESTUser))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodInvalidateTemp, rt.internalAll(server.InvalidateTempHandler), rt.s3.QueryRules(xl.PeerRESTUser, xl.PeerRESTSessionGeneration, xl.PeerRESTRevision))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodInvalidateParent, rt.internalAll(server.InvalidateParentHandler), rt.s3.QueryRules(xl.PeerRESTParentKind, xl.PeerRESTRevision))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodLoadUser, rt.internalAll(server.LoadUserHandler), rt.s3.QueryRules(xl.PeerRESTUser, xl.PeerRESTUserTemp))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodLoadServiceAccount, rt.internalAll(server.LoadServiceAccountHandler), rt.s3.QueryRules(xl.PeerRESTUser))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodLoadGroup, rt.internalAll(server.LoadGroupHandler), rt.s3.QueryRules(xl.PeerRESTGroup))

	rt.registerInternalPOST(app, base+xl.PeerRESTMethodStartProfiling, rt.internalAll(server.StartProfilingHandler), rt.s3.QueryRules(xl.PeerRESTProfiler))
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodDownloadProfilingData, rt.internalHdr(server.DownloadProfilingDataHandler), nil)
	// Trace / Listen / Log are unbounded event streams: they must use the
	// streaming bridge or the buffered bridge would never deliver events, never
	// terminate on peer disconnect, and leak a goroutine + memory per request.
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodTrace, rt.internalRawStream(server.TraceHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodListen, rt.internalHdrStream(server.ListenHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodBackgroundHealStatus, rt.internalRaw(server.BackgroundHealStatusHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodLog, rt.internalRawStream(server.ConsoleLogHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodGetLocalDiskIDs, rt.internalHdr(server.GetLocalDiskIDs), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodGetBandwidth, rt.internalHdr(server.GetBandwidth), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodGetMetacacheListing, rt.internalHdr(server.GetMetacacheListingHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodUpdateMetacacheListing, rt.internalHdr(server.UpdateMetacacheListingHandler), nil)
	rt.registerInternalPOST(app, base+xl.PeerRESTMethodGetPeerMetrics, rt.internalHdr(server.GetPeerMetrics), nil)
}

func (rt *App) registerBootstrapRESTHandlersFiber(app *fiber.App) {
	server := &bootstrapRESTServer{app: rt}
	base := bootstrapRESTPrefix + bootstrapRESTVersionPrefix

	rt.registerInternalPOST(app, base+bootstrapRESTMethodHealth, rt.internalHdr(server.HealthHandler), nil)
	rt.registerInternalPOST(app, base+bootstrapRESTMethodVerify, rt.internalHdr(server.VerifyHandler), nil)
}

func (rt *App) registerLockRESTHandlersFiber(app *fiber.App) {
	ll := rt.lockServer
	if ll == nil {
		ll = storagelock.NewLocalLocker(rt.endpoints.Localhost())
		rt.lockServer = ll
	}
	lockServer := xl.NewLockRESTServer(ll, rt.cmdXLRuntime())

	base := xl.LockRESTPrefix + xl.LockRESTVersionPrefix

	rt.registerInternalPOST(app, base+xl.LockRESTMethodHealth, rt.internalHdr(lockServer.HealthHandler), nil)
	rt.registerInternalPOST(app, base+xl.LockRESTMethodRefresh, rt.internalHdr(lockServer.RefreshHandler), nil)
	rt.registerInternalPOST(app, base+xl.LockRESTMethodLock, rt.internalHdr(lockServer.LockHandler), nil)
	rt.registerInternalPOST(app, base+xl.LockRESTMethodRLock, rt.internalHdr(lockServer.RLockHandler), nil)
	rt.registerInternalPOST(app, base+xl.LockRESTMethodUnlock, rt.internalHdr(lockServer.UnlockHandler), nil)
	rt.registerInternalPOST(app, base+xl.LockRESTMethodRUnlock, rt.internalHdr(lockServer.RUnlockHandler), nil)
	rt.registerInternalPOST(app, base+xl.LockRESTMethodForceUnlock, rt.internalAll(lockServer.ForceUnlockHandler), nil)

	rt.lockServer = ll

	go xl.RunLockMaintenance(rt.ctx, rt.cmdXLRuntime(), ll)
}
