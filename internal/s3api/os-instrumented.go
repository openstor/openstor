/*
 * MinIO Cloud Storage, (C) 2021 MinIO, Inc.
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

package s3api

import (
	"os"
	"strings"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/disk"
)

//go:generate stringer -type=osMetric -trimprefix=osMetric $GOFILE

type osMetric uint8

const (
	osMetricRemoveAll osMetric = iota
	osMetricMkdirAll
	osMetricRename
	osMetricOpenFile
	osMetricOpen
	osMetricOpenFileDirectIO
	osMetricLstat
	osMetricRemove
	osMetricStat
	osMetricAccess
	// .... add more

	osMetricLast
)

func (s3 *Handler) osTrace(s osMetric, startTime time.Time, duration time.Duration, path string) admin.TraceInfo {
	return admin.TraceInfo{
		TraceType: admin.TraceOS,
		Time:      startTime,
		NodeName:  s3.Config.LocalNodeName,
		FuncName:  "os." + s.String(),
		OSStats: admin.TraceOSStats{
			Duration: duration,
			Path:     path,
		},
	}
}

func (s3 *Handler) updateOSMetrics(s osMetric, paths ...string) func() {
	if s3.TraceBus.NumSubscribers() == 0 {
		return func() {}
	}

	startTime := time.Now()
	return func() {
		duration := time.Since(startTime)

		s3.TraceBus.Publish(s3.osTrace(s, startTime, duration, strings.Join(paths, " -> ")))
	}
}

// RemoveAll captures time taken to call the underlying os.RemoveAll
func (s3 *Handler) RemoveAll(dirPath string) error {
	defer s3.updateOSMetrics(osMetricRemoveAll, dirPath)()
	return os.RemoveAll(dirPath)
}

// MkdirAll captures time taken to call os.MkdirAll
func (s3 *Handler) MkdirAll(dirPath string, mode os.FileMode) error {
	defer s3.updateOSMetrics(osMetricMkdirAll, dirPath)()
	return os.MkdirAll(dirPath, mode)
}

// Rename captures time taken to call os.Rename
func (s3 *Handler) Rename(src, dst string) error {
	defer s3.updateOSMetrics(osMetricRename, src, dst)()
	return os.Rename(src, dst)
}

// OpenFile captures time taken to call os.OpenFile
func (s3 *Handler) OpenFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	defer s3.updateOSMetrics(osMetricOpenFile, name)()
	return os.OpenFile(name, flag, perm)
}

// Access captures time taken to call syscall.Access()
// on windows, plan9 and solaris syscall.Access uses
// os.Lstat()
func (s3 *Handler) Access(name string) error {
	defer s3.updateOSMetrics(osMetricAccess, name)()
	return types.Access(name)
}

// Open captures time taken to call os.Open
func (s3 *Handler) Open(name string) (*os.File, error) {
	defer s3.updateOSMetrics(osMetricOpen, name)()
	return os.Open(name)
}

// OpenFileDirectIO captures time taken to call disk.OpenFileDirectIO
func (s3 *Handler) OpenFileDirectIO(name string, flag int, perm os.FileMode) (*os.File, error) {
	defer s3.updateOSMetrics(osMetricOpenFileDirectIO, name)()
	return disk.OpenFileDirectIO(name, flag, perm)
}

// Lstat captures time taken to call os.Lstat
func (s3 *Handler) Lstat(name string) (os.FileInfo, error) {
	defer s3.updateOSMetrics(osMetricLstat, name)()
	return os.Lstat(name)
}

// Remove captures time taken to call os.Remove
func (s3 *Handler) Remove(deletePath string) error {
	defer s3.updateOSMetrics(osMetricRemove, deletePath)()
	return os.Remove(deletePath)
}

// Stat captures time taken to call os.Stat
func (s3 *Handler) Stat(name string) (os.FileInfo, error) {
	defer s3.updateOSMetrics(osMetricStat, name)()
	return os.Stat(name)
}
