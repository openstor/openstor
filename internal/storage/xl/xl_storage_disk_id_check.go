/*
 * MinIO Cloud Storage, (C) 2019-2020 MinIO, Inc.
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
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ewma "github.com/VividCortex/ewma"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/storage/types"
)

//go:generate stringer -type=StorageMetric -trimprefix=StorageMetric $GOFILE

type StorageMetric uint8

const (
	StorageMetricMakeVolBulk StorageMetric = iota
	StorageMetricMakeVol
	StorageMetricListVols
	StorageMetricStatVol
	StorageMetricDeleteVol
	StorageMetricWalkDir
	StorageMetricListDir
	StorageMetricReadFile
	StorageMetricAppendFile
	StorageMetricCreateFile
	StorageMetricReadFileStream
	StorageMetricRenameFile
	StorageMetricRenameData
	StorageMetricCheckParts
	StorageMetricCheckFile
	StorageMetricDelete
	StorageMetricDeleteVersions
	StorageMetricVerifyFile
	StorageMetricWriteAll
	StorageMetricDeleteVersion
	StorageMetricWriteMetadata
	StorageMetricUpdateMetadata
	StorageMetricReadVersion
	StorageMetricReadAll

	// .... add more

	StorageMetricLast
)

// Detects change in underlying disk.
type XLStorageDiskIDCheck struct {
	rt *Runtime
	// fields position optimized for memory please
	// do not re-order them, if you add new fields
	// please use `fieldalignment ./...` to check
	// if your changes are not causing any problems.
	storage      types.StorageAPI
	apiLatencies [StorageMetricLast]ewma.MovingAverage
	diskID       string
	apiCalls     [StorageMetricLast]uint64
}

func (p *XLStorageDiskIDCheck) getMetrics() types.DiskMetrics {
	diskMetric := types.DiskMetrics{
		APILatencies: make(map[string]string),
		APICalls:     make(map[string]uint64),
	}
	for i, v := range p.apiLatencies {
		diskMetric.APILatencies[StorageMetric(i).String()] = time.Duration(v.Value()).String()
	}
	for i := range p.apiCalls {
		diskMetric.APICalls[StorageMetric(i).String()] = atomic.LoadUint64(&p.apiCalls[i])
	}
	return diskMetric
}

type lockedSimpleEWMA struct {
	sync.RWMutex
	*ewma.SimpleEWMA
}

func (e *lockedSimpleEWMA) Add(value float64) {
	e.Lock()
	defer e.Unlock()
	e.SimpleEWMA.Add(value)
}

func (e *lockedSimpleEWMA) Set(value float64) {
	e.Lock()
	defer e.Unlock()

	e.SimpleEWMA.Set(value)
}

func (e *lockedSimpleEWMA) Value() float64 {
	e.RLock()
	defer e.RUnlock()
	return e.SimpleEWMA.Value()
}

func NewXLStorageDiskIDCheck(storage *XLStorage, rt *Runtime) *XLStorageDiskIDCheck {
	xl := XLStorageDiskIDCheck{
		storage: storage,
		rt:      rt,
	}
	for i := range xl.apiLatencies[:] {
		xl.apiLatencies[i] = &lockedSimpleEWMA{
			SimpleEWMA: new(ewma.SimpleEWMA),
		}
	}
	return &xl
}

func (p *XLStorageDiskIDCheck) String() string {
	return p.storage.String()
}

func (p *XLStorageDiskIDCheck) IsOnline() bool {
	storedDiskID, err := p.storage.GetDiskID()
	if err != nil {
		return false
	}
	return storedDiskID == p.diskID
}

func (p *XLStorageDiskIDCheck) IsLocal() bool {
	return p.storage.IsLocal()
}

func (p *XLStorageDiskIDCheck) Endpoint() types.Endpoint {
	return p.storage.Endpoint()
}

func (p *XLStorageDiskIDCheck) Hostname() string {
	return p.storage.Hostname()
}

func (p *XLStorageDiskIDCheck) Healing() *types.HealingTracker {
	return p.storage.Healing()
}

func (p *XLStorageDiskIDCheck) NSScanner(ctx context.Context, cache types.DataUsageCache) (types.DataUsageCache, error) {
	select {
	case <-ctx.Done():
		return types.DataUsageCache{}, ctx.Err()
	default:
	}

	if err := p.checkDiskStale(); err != nil {
		return types.DataUsageCache{}, err
	}
	return p.storage.NSScanner(ctx, cache)
}

func (p *XLStorageDiskIDCheck) GetDiskLoc() (poolIdx, setIdx, diskIdx int) {
	return p.storage.GetDiskLoc()
}

func (p *XLStorageDiskIDCheck) SetDiskLoc(poolIdx, setIdx, diskIdx int) {
	p.storage.SetDiskLoc(poolIdx, setIdx, diskIdx)
}

func (p *XLStorageDiskIDCheck) Close() error {
	return p.storage.Close()
}

func (p *XLStorageDiskIDCheck) GetDiskID() (string, error) {
	return p.storage.GetDiskID()
}

func (p *XLStorageDiskIDCheck) SetDiskID(id string) {
	p.diskID = id
}

func (p *XLStorageDiskIDCheck) checkDiskStale() error {
	if p.diskID == "" {
		// For empty disk-id we allow the call as the server might be
		// coming up and trying to read format.json or create format.json
		return nil
	}
	storedDiskID, err := p.storage.GetDiskID()
	if err != nil {
		// return any error generated while reading `format.json`
		return err
	}
	if err == nil && p.diskID == storedDiskID {
		return nil
	}
	// not the same disk we remember, take it offline.
	return types.ErrDiskNotFound
}

func (p *XLStorageDiskIDCheck) DiskInfo(ctx context.Context) (info types.DiskInfo, err error) {
	select {
	case <-ctx.Done():
		return types.DiskInfo{}, ctx.Err()
	default:
	}

	info, err = p.storage.DiskInfo(ctx)
	if err != nil {
		return info, err
	}

	info.Metrics = p.getMetrics()
	// check cached diskID against backend
	// only if its non-empty.
	if p.diskID != "" {
		if p.diskID != info.ID {
			return info, types.ErrDiskNotFound
		}
	}
	return info, nil
}

func (p *XLStorageDiskIDCheck) MakeVolBulk(ctx context.Context, volumes ...string) (err error) {
	defer p.updateStorageMetrics(StorageMetricMakeVolBulk, volumes...)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}
	return p.storage.MakeVolBulk(ctx, volumes...)
}

func (p *XLStorageDiskIDCheck) MakeVol(ctx context.Context, volume string) (err error) {
	defer p.updateStorageMetrics(StorageMetricMakeVol, volume)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}
	return p.storage.MakeVol(ctx, volume)
}

func (p *XLStorageDiskIDCheck) ListVols(ctx context.Context) ([]types.VolInfo, error) {
	defer p.updateStorageMetrics(StorageMetricListVols, "/")()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	if err := p.checkDiskStale(); err != nil {
		return nil, err
	}
	return p.storage.ListVols(ctx)
}

func (p *XLStorageDiskIDCheck) StatVol(ctx context.Context, volume string) (vol types.VolInfo, err error) {
	defer p.updateStorageMetrics(StorageMetricStatVol, volume)()

	select {
	case <-ctx.Done():
		return types.VolInfo{}, ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return vol, err
	}
	return p.storage.StatVol(ctx, volume)
}

func (p *XLStorageDiskIDCheck) DeleteVol(ctx context.Context, volume string, forceDelete bool) (err error) {
	defer p.updateStorageMetrics(StorageMetricDeleteVol, volume)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}
	return p.storage.DeleteVol(ctx, volume, forceDelete)
}

func (p *XLStorageDiskIDCheck) ListDir(ctx context.Context, volume, dirPath string, count int) ([]string, error) {
	defer p.updateStorageMetrics(StorageMetricListDir, volume, dirPath)()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	if err := p.checkDiskStale(); err != nil {
		return nil, err
	}

	return p.storage.ListDir(ctx, volume, dirPath, count)
}

func (p *XLStorageDiskIDCheck) ReadFile(ctx context.Context, volume string, path string, offset int64, buf []byte, verifier *types.BitrotVerifier) (n int64, err error) {
	defer p.updateStorageMetrics(StorageMetricReadFile, volume, path)()

	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	default:
	}

	if err := p.checkDiskStale(); err != nil {
		return 0, err
	}

	return p.storage.ReadFile(ctx, volume, path, offset, buf, verifier)
}

func (p *XLStorageDiskIDCheck) AppendFile(ctx context.Context, volume string, path string, buf []byte) (err error) {
	defer p.updateStorageMetrics(StorageMetricAppendFile, volume, path)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.AppendFile(ctx, volume, path, buf)
}

func (p *XLStorageDiskIDCheck) CreateFile(ctx context.Context, volume, path string, size int64, reader io.Reader) error {
	defer p.updateStorageMetrics(StorageMetricCreateFile, volume, path)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err := p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.CreateFile(ctx, volume, path, size, reader)
}

func (p *XLStorageDiskIDCheck) ReadFileStream(ctx context.Context, volume, path string, offset, length int64) (io.ReadCloser, error) {
	defer p.updateStorageMetrics(StorageMetricReadFileStream, volume, path)()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	if err := p.checkDiskStale(); err != nil {
		return nil, err
	}

	return p.storage.ReadFileStream(ctx, volume, path, offset, length)
}

func (p *XLStorageDiskIDCheck) RenameFile(ctx context.Context, srcVolume, srcPath, dstVolume, dstPath string) error {
	defer p.updateStorageMetrics(StorageMetricRenameFile, srcVolume, srcPath, dstVolume, dstPath)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err := p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.RenameFile(ctx, srcVolume, srcPath, dstVolume, dstPath)
}

func (p *XLStorageDiskIDCheck) RenameData(ctx context.Context, srcVolume, srcPath string, fi types.FileInfo, dstVolume, dstPath string) error {
	defer p.updateStorageMetrics(StorageMetricRenameData, srcPath, fi.DataDir, dstVolume, dstPath)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err := p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.RenameData(ctx, srcVolume, srcPath, fi, dstVolume, dstPath)
}

func (p *XLStorageDiskIDCheck) CheckParts(ctx context.Context, volume string, path string, fi types.FileInfo) (err error) {
	defer p.updateStorageMetrics(StorageMetricCheckParts, volume, path)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.CheckParts(ctx, volume, path, fi)
}

func (p *XLStorageDiskIDCheck) CheckFile(ctx context.Context, volume string, path string) (err error) {
	defer p.updateStorageMetrics(StorageMetricCheckFile, volume, path)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.CheckFile(ctx, volume, path)
}

func (p *XLStorageDiskIDCheck) Delete(ctx context.Context, volume string, path string, recursive bool) (err error) {
	defer p.updateStorageMetrics(StorageMetricDelete, volume, path)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.Delete(ctx, volume, path, recursive)
}

// DeleteVersions deletes slice of versions, it can be same object
// or multiple objects.
func (p *XLStorageDiskIDCheck) DeleteVersions(ctx context.Context, volume string, versions []types.FileInfo) (errs []error) {
	// Mererly for tracing storage
	path := ""
	if len(versions) > 0 {
		path = versions[0].Name
	}

	defer p.updateStorageMetrics(StorageMetricDeleteVersions, volume, path)()

	errs = make([]error, len(versions))

	select {
	case <-ctx.Done():
		for i := range errs {
			errs[i] = ctx.Err()
		}
		return errs
	default:
	}

	if err := p.checkDiskStale(); err != nil {
		for i := range errs {
			errs[i] = err
		}
		return errs
	}

	return p.storage.DeleteVersions(ctx, volume, versions)
}

func (p *XLStorageDiskIDCheck) VerifyFile(ctx context.Context, volume, path string, fi types.FileInfo) error {
	defer p.updateStorageMetrics(StorageMetricVerifyFile, volume, path)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err := p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.VerifyFile(ctx, volume, path, fi)
}

func (p *XLStorageDiskIDCheck) WriteAll(ctx context.Context, volume string, path string, b []byte) (err error) {
	defer p.updateStorageMetrics(StorageMetricWriteAll, volume, path)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.WriteAll(ctx, volume, path, b)
}

func (p *XLStorageDiskIDCheck) DeleteVersion(ctx context.Context, volume, path string, fi types.FileInfo, forceDelMarker bool) (err error) {
	defer p.updateStorageMetrics(StorageMetricDeleteVersion, volume, path)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.DeleteVersion(ctx, volume, path, fi, forceDelMarker)
}

func (p *XLStorageDiskIDCheck) UpdateMetadata(ctx context.Context, volume, path string, patch types.MetadataPatch) (err error) {
	defer p.updateStorageMetrics(StorageMetricUpdateMetadata, volume, path)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.UpdateMetadata(ctx, volume, path, patch)
}

func (p *XLStorageDiskIDCheck) WriteMetadata(ctx context.Context, volume, path string, fi types.FileInfo) (err error) {
	defer p.updateStorageMetrics(StorageMetricWriteMetadata, volume, path)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.WriteMetadata(ctx, volume, path, fi)
}

func (p *XLStorageDiskIDCheck) RepairMetadata(ctx context.Context, volume, path string, fi types.FileInfo) (err error) {
	defer p.updateStorageMetrics(StorageMetricWriteMetadata, volume, path)()

	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return err
	}

	return p.storage.RepairMetadata(ctx, volume, path, fi)
}

func (p *XLStorageDiskIDCheck) ReadVersion(ctx context.Context, volume, path, versionID string, readData bool) (fi types.FileInfo, err error) {
	defer p.updateStorageMetrics(StorageMetricReadVersion, volume, path)()

	select {
	case <-ctx.Done():
		return fi, ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return fi, err
	}

	return p.storage.ReadVersion(ctx, volume, path, versionID, readData)
}

func (p *XLStorageDiskIDCheck) ReadAll(ctx context.Context, volume string, path string) (buf []byte, err error) {
	defer p.updateStorageMetrics(StorageMetricReadAll, volume, path)()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	if err = p.checkDiskStale(); err != nil {
		return nil, err
	}

	return p.storage.ReadAll(ctx, volume, path)
}

func (p *XLStorageDiskIDCheck) storageTrace(s StorageMetric, startTime time.Time, duration time.Duration, path string) admin.TraceInfo {
	return admin.TraceInfo{
		TraceType: admin.TraceStorage,
		Time:      startTime,
		NodeName:  p.rt.localNodeName(),
		FuncName:  "storage." + s.String(),
		StorageStats: admin.TraceStorageStats{
			Duration: duration,
			Path:     path,
		},
	}
}

// Update storage metrics
func (p *XLStorageDiskIDCheck) updateStorageMetrics(s StorageMetric, paths ...string) func() {
	startTime := time.Now()
	traceEnabled := p.rt.traceEnabled()
	return func() {
		duration := time.Since(startTime)

		atomic.AddUint64(&p.apiCalls[s], 1)
		p.apiLatencies[s].Add(float64(duration))

		if traceEnabled {
			p.rt.publishTrace(p.storageTrace(s, startTime, duration, strings.Join(paths, " ")))
		}
	}
}
