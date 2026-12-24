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

package cmd

import (
	"net/http"
	"path"

	"github.com/gofiber/fiber/v3"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
)

func registerInternalPOST(app *fiber.App, routePath string, handler OpenStorHandler, queries map[string]string) {
	rules := []routeRule{{
		methods: []string{http.MethodPost},
		queries: queries,
		handler: handler,
	}}
	app.All(routePath, func(c fiber.Ctx) error {
		matched, err := dispatchInternalRules(c, rules)
		if !matched {
			return methodNotAllowedHandlerFiber("Internal")(c)
		}
		return err
	})
}

func internalHdr(h func(http.ResponseWriter, *http.Request)) OpenStorHandler {
	return wrapInternalHandler(toOpenStorHandler(h))
}

func internalAll(h func(http.ResponseWriter, *http.Request)) OpenStorHandler {
	return httpTraceAllFiber(toOpenStorHandler(h))
}

func internalRaw(h func(http.ResponseWriter, *http.Request)) OpenStorHandler {
	return toOpenStorHandler(h)
}

// internalRawStream is the streaming counterpart of internalRaw. It must be
// used for internal handlers that produce an unbounded (infinite event stream)
// or long-lived / large streamed response: the buffered bridge cannot flush
// mid-handler (responseBodyWriter has no Flush), so such handlers would buffer
// their output in memory, never deliver it incrementally, defeat their
// keepalive, and (for infinite streams) never terminate on peer disconnect.
func internalRawStream(h func(http.ResponseWriter, *http.Request)) OpenStorHandler {
	return toOpenStorStreamHandler(h)
}

// internalHdrStream is the streaming counterpart of internalHdr; it preserves
// the header-only trace wrapping (TraceFiber is stream-aware and does not drain
// a SetBodyStream body) while bridging the handler through the streaming path.
func internalHdrStream(h func(http.ResponseWriter, *http.Request)) OpenStorHandler {
	return httpTraceHdrsFiber(toOpenStorStreamHandler(h))
}

func registerStorageRESTHandlersFiber(app *fiber.App, endpointServerPools types.EndpointServerPools) {
	for _, ep := range endpointServerPools {
		for _, endpoint := range ep.Endpoints {
			if !endpoint.IsLocal {
				continue
			}
			storage, err := xl.NewXLStorage(endpoint, cmdXLRuntime())
			if err != nil {
				xl.LogFatalErrs(cmdXLRuntime(), err, endpoint, false)
			}

			server := xl.NewStorageRESTServer(storage, cmdXLRuntime())
			base := path.Join(xl.StorageRESTPrefix, endpoint.Path, xl.StorageRESTVersionPrefix)

			registerInternalPOST(app, base+xl.StorageRESTMethodHealth, internalHdr(server.HealthHandler), nil)
			registerInternalPOST(app, base+xl.StorageRESTMethodDiskInfo, internalHdr(server.DiskInfoHandler), nil)
			registerInternalPOST(app, base+xl.StorageRESTMethodNSScanner, internalHdrStream(server.NSScannerHandler), nil)
			registerInternalPOST(app, base+xl.StorageRESTMethodMakeVol, internalHdr(server.MakeVolHandler), queryRules(xl.StorageRESTVolume))
			registerInternalPOST(app, base+xl.StorageRESTMethodMakeVolBulk, internalHdr(server.MakeVolBulkHandler), queryRules(xl.StorageRESTVolumes))
			registerInternalPOST(app, base+xl.StorageRESTMethodStatVol, internalHdr(server.StatVolHandler), queryRules(xl.StorageRESTVolume))
			registerInternalPOST(app, base+xl.StorageRESTMethodDeleteVol, internalHdr(server.DeleteVolHandler), queryRules(xl.StorageRESTVolume))
			registerInternalPOST(app, base+xl.StorageRESTMethodListVols, internalHdr(server.ListVolsHandler), nil)

			registerInternalPOST(app, base+xl.StorageRESTMethodAppendFile, internalHdr(server.AppendFileHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			registerInternalPOST(app, base+xl.StorageRESTMethodWriteAll, internalHdr(server.WriteAllHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			registerInternalPOST(app, base+xl.StorageRESTMethodWriteMetadata, internalHdr(server.WriteMetadataHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			registerInternalPOST(app, base+xl.StorageRESTMethodRepairMetadata, internalHdr(server.RepairMetadataHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			registerInternalPOST(app, base+xl.StorageRESTMethodUpdateMetadata, internalHdr(server.UpdateMetadataHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			registerInternalPOST(app, base+xl.StorageRESTMethodDeleteVersion, internalHdr(server.DeleteVersionHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTForceDelMarker))
			registerInternalPOST(app, base+xl.StorageRESTMethodReadVersion, internalHdr(server.ReadVersionHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTVersionID, xl.StorageRESTReadData))
			registerInternalPOST(app, base+xl.StorageRESTMethodRenameData, internalHdr(server.RenameDataHandler), queryRules(xl.StorageRESTSrcVolume, xl.StorageRESTSrcPath, xl.StorageRESTDstVolume, xl.StorageRESTDstPath))
			registerInternalPOST(app, base+xl.StorageRESTMethodCreateFile, internalHdr(server.CreateFileHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTLength))

			registerInternalPOST(app, base+xl.StorageRESTMethodCheckFile, internalHdr(server.CheckFileHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			registerInternalPOST(app, base+xl.StorageRESTMethodCheckParts, internalHdr(server.CheckPartsHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))

			registerInternalPOST(app, base+xl.StorageRESTMethodReadAll, internalHdr(server.ReadAllHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			registerInternalPOST(app, base+xl.StorageRESTMethodReadFile, internalHdr(server.ReadFileHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTOffset, xl.StorageRESTLength, xl.StorageRESTBitrotAlgo, xl.StorageRESTBitrotHash))
			registerInternalPOST(app, base+xl.StorageRESTMethodReadFileStream, internalHdrStream(server.ReadFileStreamHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTOffset, xl.StorageRESTLength))
			registerInternalPOST(app, base+xl.StorageRESTMethodListDir, internalHdr(server.ListDirHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTDirPath, xl.StorageRESTCount))

			registerInternalPOST(app, base+xl.StorageRESTMethodDeleteVersions, internalHdr(server.DeleteVersionsHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTTotalVersions))
			registerInternalPOST(app, base+xl.StorageRESTMethodDeleteFile, internalHdr(server.DeleteFileHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath, xl.StorageRESTRecursive))

			registerInternalPOST(app, base+xl.StorageRESTMethodRenameFile, internalHdr(server.RenameFileHandler), queryRules(xl.StorageRESTSrcVolume, xl.StorageRESTSrcPath, xl.StorageRESTDstVolume, xl.StorageRESTDstPath))
			registerInternalPOST(app, base+xl.StorageRESTMethodVerifyFile, internalHdrStream(server.VerifyFileHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTFilePath))
			registerInternalPOST(app, base+xl.StorageRESTMethodWalkDir, internalHdrStream(server.WalkDirHandler), queryRules(xl.StorageRESTVolume, xl.StorageRESTDirPath, xl.StorageRESTRecursive))
		}
	}
}

func registerPeerRESTHandlersFiber(app *fiber.App) {
	server := xl.NewPeerRESTServer(cmdXLRuntime())
	base := xl.PeerRESTPrefix + xl.PeerRESTVersionPrefix

	registerInternalPOST(app, base+xl.PeerRESTMethodHealth, internalHdr(server.HealthHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodGetLocks, internalHdr(server.GetLocksHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodServerInfo, internalHdr(server.ServerInfoHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodProcInfo, internalHdr(server.ProcInfoHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodMemInfo, internalHdr(server.MemInfoHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodOsInfo, internalHdr(server.OsInfoHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodDiskHwInfo, internalHdr(server.DiskHwInfoHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodCPUInfo, internalHdr(server.CPUInfoHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodDriveInfo, internalHdr(server.DriveInfoHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodNetInfo, internalHdr(server.NetInfoHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodDispatchNetInfo, internalHdr(server.DispatchNetInfoHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodCycleBloom, internalHdr(server.CycleServerBloomFilterHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodDeleteBucketMetadata, internalHdr(server.DeleteBucketMetadataHandler), queryRules(xl.PeerRESTBucket))
	registerInternalPOST(app, base+xl.PeerRESTMethodLoadBucketMetadata, internalHdr(server.LoadBucketMetadataHandler), queryRules(xl.PeerRESTBucket))
	registerInternalPOST(app, base+xl.PeerRESTMethodGetBucketStats, internalHdr(server.GetBucketStatsHandler), queryRules(xl.PeerRESTBucket))
	registerInternalPOST(app, base+xl.PeerRESTMethodSignalService, internalHdr(server.SignalServiceHandler), queryRules(xl.PeerRESTSignal))
	registerInternalPOST(app, base+xl.PeerRESTMethodDeletePolicy, internalAll(server.DeletePolicyHandler), queryRules(xl.PeerRESTPolicy))
	registerInternalPOST(app, base+xl.PeerRESTMethodLoadPolicy, internalAll(server.LoadPolicyHandler), queryRules(xl.PeerRESTPolicy))
	registerInternalPOST(app, base+xl.PeerRESTMethodLoadPolicyMapping, internalAll(server.LoadPolicyMappingHandler), queryRules(xl.PeerRESTUserOrGroup))
	registerInternalPOST(app, base+xl.PeerRESTMethodDeleteUser, internalAll(server.DeleteUserHandler), queryRules(xl.PeerRESTUser))
	registerInternalPOST(app, base+xl.PeerRESTMethodDeleteServiceAccount, internalAll(server.DeleteServiceAccountHandler), queryRules(xl.PeerRESTUser))
	registerInternalPOST(app, base+xl.PeerRESTMethodLoadUser, internalAll(server.LoadUserHandler), queryRules(xl.PeerRESTUser, xl.PeerRESTUserTemp))
	registerInternalPOST(app, base+xl.PeerRESTMethodLoadServiceAccount, internalAll(server.LoadServiceAccountHandler), queryRules(xl.PeerRESTUser))
	registerInternalPOST(app, base+xl.PeerRESTMethodLoadGroup, internalAll(server.LoadGroupHandler), queryRules(xl.PeerRESTGroup))

	registerInternalPOST(app, base+xl.PeerRESTMethodStartProfiling, internalAll(server.StartProfilingHandler), queryRules(xl.PeerRESTProfiler))
	registerInternalPOST(app, base+xl.PeerRESTMethodDownloadProfilingData, internalHdr(server.DownloadProfilingDataHandler), nil)
	// Trace / Listen / Log are unbounded event streams: they must use the
	// streaming bridge or the buffered bridge would never deliver events, never
	// terminate on peer disconnect, and leak a goroutine + memory per request.
	registerInternalPOST(app, base+xl.PeerRESTMethodTrace, internalRawStream(server.TraceHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodListen, internalHdrStream(server.ListenHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodBackgroundHealStatus, internalRaw(server.BackgroundHealStatusHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodLog, internalRawStream(server.ConsoleLogHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodGetLocalDiskIDs, internalHdr(server.GetLocalDiskIDs), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodGetBandwidth, internalHdr(server.GetBandwidth), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodGetMetacacheListing, internalHdr(server.GetMetacacheListingHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodUpdateMetacacheListing, internalHdr(server.UpdateMetacacheListingHandler), nil)
	registerInternalPOST(app, base+xl.PeerRESTMethodGetPeerMetrics, internalHdr(server.GetPeerMetrics), nil)
}

func registerBootstrapRESTHandlersFiber(app *fiber.App) {
	server := &bootstrapRESTServer{}
	base := bootstrapRESTPrefix + bootstrapRESTVersionPrefix

	registerInternalPOST(app, base+bootstrapRESTMethodHealth, internalHdr(server.HealthHandler), nil)
	registerInternalPOST(app, base+bootstrapRESTMethodVerify, internalHdr(server.VerifyHandler), nil)
}

func registerLockRESTHandlersFiber(app *fiber.App) {
	ll := globalLockServer
	if ll == nil {
		ll = storagelock.NewLocalLocker(globalEndpoints.Localhost())
		globalLockServer = ll
	}
	lockServer := xl.NewLockRESTServer(ll, cmdXLRuntime())

	base := xl.LockRESTPrefix + xl.LockRESTVersionPrefix

	registerInternalPOST(app, base+xl.LockRESTMethodHealth, internalHdr(lockServer.HealthHandler), nil)
	registerInternalPOST(app, base+xl.LockRESTMethodRefresh, internalHdr(lockServer.RefreshHandler), nil)
	registerInternalPOST(app, base+xl.LockRESTMethodLock, internalHdr(lockServer.LockHandler), nil)
	registerInternalPOST(app, base+xl.LockRESTMethodRLock, internalHdr(lockServer.RLockHandler), nil)
	registerInternalPOST(app, base+xl.LockRESTMethodUnlock, internalHdr(lockServer.UnlockHandler), nil)
	registerInternalPOST(app, base+xl.LockRESTMethodRUnlock, internalHdr(lockServer.RUnlockHandler), nil)
	registerInternalPOST(app, base+xl.LockRESTMethodForceUnlock, internalAll(lockServer.ForceUnlockHandler), nil)

	globalLockServer = ll

	go xl.RunLockMaintenance(GlobalContext, cmdXLRuntime(), ll)
}
