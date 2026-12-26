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

package types

import (
	"time"
)

//go:generate msgp -file=$GOFILE

// DiskInfo is an extended type which returns current disk usage per path.
// The above means that any added/deleted fields are incompatible.
//
//msgp:tuple DiskInfo
type DiskInfo struct {
	Total      uint64
	Free       uint64
	Used       uint64
	UsedInodes uint64
	FSType     string
	RootDisk   bool
	Healing    bool
	Endpoint   string
	MountPath  string
	ID         string
	Metrics    DiskMetrics
	Error      string
}

// DiskMetrics has the information about XL Storage APIs the number of calls
// of each API and the moving average of the duration of each API.
type DiskMetrics struct {
	APILatencies map[string]string `json:"apiLatencies,omitempty"`
	APICalls     map[string]uint64 `json:"apiCalls,omitempty"`
}

// VolsInfo is a collection of volume(bucket) information.
type VolsInfo []VolInfo

// VolInfo - represents volume stat information.
// The above means that any added/deleted fields are incompatible.
//
//msgp:tuple VolInfo
type VolInfo struct {
	Name    string
	Created time.Time
}

// FilesInfo represent a list of files, additionally indicates if the list is last.
type FilesInfo struct {
	Files       []FileInfo
	IsTruncated bool
}

// FilesInfoVersions represents a list of file versions, additionally indicates if the list is last.
type FilesInfoVersions struct {
	FilesVersions []FileInfoVersions
	IsTruncated   bool
}

// FileInfoVersions represent a list of versions for a given file.
type FileInfoVersions struct {
	Volume        string
	Name          string
	IsEmptyDir    bool
	LatestModTime time.Time
	Versions      []FileInfo
}

// FindVersionIndex will return the version index where the version was found.
// Returns -1 if not found.
func (f *FileInfoVersions) FindVersionIndex(v string) int {
	if f == nil || v == "" {
		return -1
	}
	for i, ver := range f.Versions {
		if ver.VersionID == v || (v == NullVersionID && ver.VersionID == "") {
			return i
		}
	}
	return -1
}

// FileInfo - represents file stat information.
// The above means that any added/deleted fields are incompatible.
//
//msgp:tuple FileInfo
type FileInfo struct {
	Volume                        string
	Name                          string
	VersionID                     string
	IsLatest                      bool
	Deleted                       bool
	TransitionStatus              string
	DataDir                       string
	ModTime                       time.Time
	Size                          int64
	Mode                          uint32
	Metadata                      map[string]string
	DeleteMetadataKeys            []string
	Parts                         []ObjectPartInfo
	Erasure                       ErasureInfo
	MarkDeleted                   bool
	DeleteMarkerReplicationStatus string
	VersionPurgeStatus            VersionPurgeStatusType
	Data                          []byte
	NumVersions                   int
	SuccessorModTime              time.Time
}

// VersionPurgeStatusKey denotes purge status in metadata.
const VersionPurgeStatusKey = "purgestatus"

// VersionPurgeStatusType represents status of a versioned delete or permanent delete w.r.t bucket replication.
type VersionPurgeStatusType string

const (
	Pending  VersionPurgeStatusType = "PENDING"
	Complete VersionPurgeStatusType = "COMPLETE"
	Failed   VersionPurgeStatusType = "FAILED"
)

// Empty returns true if purge status was not set.
func (v VersionPurgeStatusType) Empty() bool {
	return string(v) == ""
}

// Pending returns true if the version is pending purge.
func (v VersionPurgeStatusType) Pending() bool {
	return v == Pending || v == Failed
}

// NewFileInfo initializes new FileInfo with a fresh erasure info layout.
func NewFileInfo(object string, dataBlocks, parityBlocks int) (fi FileInfo) {
	fi.Erasure = ErasureInfo{
		Algorithm:    ErasureAlgorithm,
		DataBlocks:   dataBlocks,
		ParityBlocks: parityBlocks,
		BlockSize:    BlockSizeV2,
		Distribution: HashOrder(object, dataBlocks+parityBlocks),
	}
	return fi
}
