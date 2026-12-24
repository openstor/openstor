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
	server := &peerRESTServer{}
	base := peerRESTPrefix + peerRESTVersionPrefix

	registerInternalPOST(app, base+peerRESTMethodHealth, internalHdr(server.HealthHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodGetLocks, internalHdr(server.GetLocksHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodServerInfo, internalHdr(server.ServerInfoHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodProcInfo, internalHdr(server.ProcInfoHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodMemInfo, internalHdr(server.MemInfoHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodOsInfo, internalHdr(server.OsInfoHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodDiskHwInfo, internalHdr(server.DiskHwInfoHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodCPUInfo, internalHdr(server.CPUInfoHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodDriveInfo, internalHdr(server.DriveInfoHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodNetInfo, internalHdr(server.NetInfoHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodDispatchNetInfo, internalHdr(server.DispatchNetInfoHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodCycleBloom, internalHdr(server.CycleServerBloomFilterHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodDeleteBucketMetadata, internalHdr(server.DeleteBucketMetadataHandler), queryRules(peerRESTBucket))
	registerInternalPOST(app, base+peerRESTMethodLoadBucketMetadata, internalHdr(server.LoadBucketMetadataHandler), queryRules(peerRESTBucket))
	registerInternalPOST(app, base+peerRESTMethodGetBucketStats, internalHdr(server.GetBucketStatsHandler), queryRules(peerRESTBucket))
	registerInternalPOST(app, base+peerRESTMethodSignalService, internalHdr(server.SignalServiceHandler), queryRules(peerRESTSignal))
	registerInternalPOST(app, base+peerRESTMethodDeletePolicy, internalAll(server.DeletePolicyHandler), queryRules(peerRESTPolicy))
	registerInternalPOST(app, base+peerRESTMethodLoadPolicy, internalAll(server.LoadPolicyHandler), queryRules(peerRESTPolicy))
	registerInternalPOST(app, base+peerRESTMethodLoadPolicyMapping, internalAll(server.LoadPolicyMappingHandler), queryRules(peerRESTUserOrGroup))
	registerInternalPOST(app, base+peerRESTMethodDeleteUser, internalAll(server.DeleteUserHandler), queryRules(peerRESTUser))
	registerInternalPOST(app, base+peerRESTMethodDeleteServiceAccount, internalAll(server.DeleteServiceAccountHandler), queryRules(peerRESTUser))
	registerInternalPOST(app, base+peerRESTMethodLoadUser, internalAll(server.LoadUserHandler), queryRules(peerRESTUser, peerRESTUserTemp))
	registerInternalPOST(app, base+peerRESTMethodLoadServiceAccount, internalAll(server.LoadServiceAccountHandler), queryRules(peerRESTUser))
	registerInternalPOST(app, base+peerRESTMethodLoadGroup, internalAll(server.LoadGroupHandler), queryRules(peerRESTGroup))

	registerInternalPOST(app, base+peerRESTMethodStartProfiling, internalAll(server.StartProfilingHandler), queryRules(peerRESTProfiler))
	registerInternalPOST(app, base+peerRESTMethodDownloadProfilingData, internalHdr(server.DownloadProfilingDataHandler), nil)
	// Trace / Listen / Log are unbounded event streams: they must use the
	// streaming bridge or the buffered bridge would never deliver events, never
	// terminate on peer disconnect, and leak a goroutine + memory per request.
	registerInternalPOST(app, base+peerRESTMethodTrace, internalRawStream(server.TraceHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodListen, internalHdrStream(server.ListenHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodBackgroundHealStatus, internalRaw(server.BackgroundHealStatusHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodLog, internalRawStream(server.ConsoleLogHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodGetLocalDiskIDs, internalHdr(server.GetLocalDiskIDs), nil)
	registerInternalPOST(app, base+peerRESTMethodGetBandwidth, internalHdr(server.GetBandwidth), nil)
	registerInternalPOST(app, base+peerRESTMethodGetMetacacheListing, internalHdr(server.GetMetacacheListingHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodUpdateMetacacheListing, internalHdr(server.UpdateMetacacheListingHandler), nil)
	registerInternalPOST(app, base+peerRESTMethodGetPeerMetrics, internalHdr(server.GetPeerMetrics), nil)
}

func registerBootstrapRESTHandlersFiber(app *fiber.App) {
	server := &bootstrapRESTServer{}
	base := bootstrapRESTPrefix + bootstrapRESTVersionPrefix

	registerInternalPOST(app, base+bootstrapRESTMethodHealth, internalHdr(server.HealthHandler), nil)
	registerInternalPOST(app, base+bootstrapRESTMethodVerify, internalHdr(server.VerifyHandler), nil)
}

func registerLockRESTHandlersFiber(app *fiber.App) {
	ll := storagelock.NewLocalLocker(globalEndpoints.Localhost())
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
