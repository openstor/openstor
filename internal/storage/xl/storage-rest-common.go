/*
 * MinIO Cloud Storage, (C) 2018-2019 MinIO, Inc.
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
	StorageRESTVersion       = "v33" // UpdateMetadata uses MetadataPatch to preserve FileInfo tuple layout
	StorageRESTVersionPrefix = types.SlashSeparator + StorageRESTVersion
	StorageRESTPrefix        = types.SlashSeparator + types.OpenStorReservedBucket + "/storage"
)

const (
	StorageRESTMethodHealth      = "/health"
	StorageRESTMethodDiskInfo    = "/diskinfo"
	StorageRESTMethodNSScanner   = "/nsscanner"
	StorageRESTMethodMakeVol     = "/makevol"
	StorageRESTMethodMakeVolBulk = "/makevolbulk"
	StorageRESTMethodStatVol     = "/statvol"
	StorageRESTMethodDeleteVol   = "/deletevol"
	StorageRESTMethodListVols    = "/listvols"

	StorageRESTMethodAppendFile     = "/appendfile"
	StorageRESTMethodCreateFile     = "/createfile"
	StorageRESTMethodWriteAll       = "/writeall"
	StorageRESTMethodWriteMetadata  = "/writemetadata"
	StorageRESTMethodRepairMetadata = "/repairmetadata"
	StorageRESTMethodUpdateMetadata = "/updatemetadata"
	StorageRESTMethodDeleteVersion  = "/deleteversion"
	StorageRESTMethodReadVersion    = "/readversion"
	StorageRESTMethodRenameData     = "/renamedata"
	StorageRESTMethodCheckParts     = "/checkparts"
	StorageRESTMethodCheckFile      = "/checkfile"
	StorageRESTMethodReadAll        = "/readall"
	StorageRESTMethodReadFile       = "/readfile"
	StorageRESTMethodReadFileStream = "/readfilestream"
	StorageRESTMethodListDir        = "/listdir"
	StorageRESTMethodDeleteFile     = "/deletefile"
	StorageRESTMethodDeleteVersions = "/deleteverions"
	StorageRESTMethodRenameFile     = "/renamefile"
	StorageRESTMethodVerifyFile     = "/verifyfile"
	StorageRESTMethodWalkDir        = "/walkdir"
)

const (
	StorageRESTVolume         = "volume"
	StorageRESTVolumes        = "volumes"
	StorageRESTDirPath        = "dir-path"
	StorageRESTFilePath       = "file-path"
	StorageRESTForceDelMarker = "force-delete-marker"
	StorageRESTVersionID      = "version-id"
	StorageRESTReadData       = "read-data"
	StorageRESTTotalVersions  = "total-versions"
	StorageRESTSrcVolume      = "source-volume"
	StorageRESTSrcPath        = "source-path"
	StorageRESTDstVolume      = "destination-volume"
	StorageRESTDstPath        = "destination-path"
	StorageRESTOffset         = "offset"
	StorageRESTLength         = "length"
	StorageRESTCount          = "count"
	StorageRESTPrefixFilter   = "prefix"
	StorageRESTForwardFilter  = "forward"
	StorageRESTRecursive      = "recursive"
	StorageRESTReportNotFound = "report-notfound"
	StorageRESTBitrotAlgo     = "bitrot-algo"
	StorageRESTBitrotHash     = "bitrot-hash"
	StorageRESTDiskID         = "disk-id"
	StorageRESTForceDelete    = "force-delete"
)
