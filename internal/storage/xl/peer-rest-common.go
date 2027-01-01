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

import "github.com/openstor/openstor/internal/storage/types"

const (
	PeerRESTVersion       = "v14" // Add GetBucketStats API
	PeerRESTVersionPrefix = types.SlashSeparator + PeerRESTVersion
	PeerRESTPrefix        = types.SlashSeparator + types.OpenStorReservedBucket + "/peer"
	PeerRESTPath          = PeerRESTPrefix + PeerRESTVersionPrefix
)

const (
	PeerRESTMethodHealth                 = "/health"
	PeerRESTMethodServerInfo             = "/serverinfo"
	PeerRESTMethodDriveInfo              = "/driveinfo"
	PeerRESTMethodNetInfo                = "/netinfo"
	PeerRESTMethodCPUInfo                = "/cpuinfo"
	PeerRESTMethodDiskHwInfo             = "/diskhwinfo"
	PeerRESTMethodOsInfo                 = "/osinfo"
	PeerRESTMethodMemInfo                = "/meminfo"
	PeerRESTMethodProcInfo               = "/procinfo"
	PeerRESTMethodDispatchNetInfo        = "/dispatchnetinfo"
	PeerRESTMethodDeleteBucketMetadata   = "/deletebucketmetadata"
	PeerRESTMethodLoadBucketMetadata     = "/loadbucketmetadata"
	PeerRESTMethodGetBucketStats         = "/getbucketstats"
	PeerRESTMethodSignalService          = "/signalservice"
	PeerRESTMethodBackgroundHealStatus   = "/backgroundhealstatus"
	PeerRESTMethodGetLocks               = "/getlocks"
	PeerRESTMethodLoadUser               = "/loaduser"
	PeerRESTMethodLoadServiceAccount     = "/loadserviceaccount"
	PeerRESTMethodDeleteUser             = "/deleteuser"
	PeerRESTMethodDeleteServiceAccount   = "/deleteserviceaccount"
	PeerRESTMethodInvalidateTemp         = "/invalidatetemp"
	PeerRESTMethodInvalidateParent       = "/invalidateparent"
	PeerRESTMethodLoadPolicy             = "/loadpolicy"
	PeerRESTMethodLoadPolicyMapping      = "/loadpolicymapping"
	PeerRESTMethodDeletePolicy           = "/deletepolicy"
	PeerRESTMethodLoadGroup              = "/loadgroup"
	PeerRESTMethodStartProfiling         = "/startprofiling"
	PeerRESTMethodDownloadProfilingData  = "/downloadprofilingdata"
	PeerRESTMethodCycleBloom             = "/cyclebloom"
	PeerRESTMethodTrace                  = "/trace"
	PeerRESTMethodListen                 = "/listen"
	PeerRESTMethodLog                    = "/log"
	PeerRESTMethodGetLocalDiskIDs        = "/getlocaldiskids"
	PeerRESTMethodGetBandwidth           = "/bandwidth"
	PeerRESTMethodGetMetacacheListing    = "/getmetacache"
	PeerRESTMethodUpdateMetacacheListing = "/updatemetacache"
	PeerRESTMethodGetPeerMetrics         = "/peermetrics"
)

// PeerREST query parameter keys for internode peer requests.
const (
	PeerRESTBucket            = "bucket"
	PeerRESTBuckets           = "buckets"
	PeerRESTUser              = "user"
	PeerRESTGroup             = "group"
	PeerRESTUserTemp          = "user-temp"
	PeerRESTSessionGeneration = "session-generation"
	PeerRESTParentEpoch       = "parent-epoch"
	PeerRESTParentKind        = "parent-kind"
	PeerRESTParentUser        = "parent-user"
	PeerRESTProviderID        = "provider-id"
	PeerRESTRevision          = "revision"
	PeerRESTPolicy            = "policy"
	PeerRESTUserOrGroup       = "user-or-group"
	PeerRESTIsGroup           = "is-group"
	PeerRESTSignal            = "signal"
	PeerRESTProfiler          = "profiler"
	PeerRESTTraceErr          = "err"
	PeerRESTTraceInternal     = "internal"
	PeerRESTTraceStorage      = "storage"
	PeerRESTTraceS3           = "s3"
	PeerRESTTraceOS           = "os"
	PeerRESTTraceThreshold    = "threshold"

	PeerRESTListenBucket = "bucket"
	PeerRESTListenPrefix = "prefix"
	PeerRESTListenSuffix = "suffix"
	PeerRESTListenEvents = "events"
)
