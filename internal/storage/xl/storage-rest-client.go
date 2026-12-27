/*
 * MinIO Cloud Storage, (C) 2018-2020 MinIO, Inc.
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
	"bytes"
	"context"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"io"
	stdhttp "net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/rest"
	"github.com/openstor/openstor/internal/storage/types"
	http "github.com/openstor/openstor/internal/xhttp"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	xnet "github.com/openstor/openstor/pkg/net"
	xbufio "github.com/philhofer/fwd"
	"github.com/tinylib/msgp/msgp"
)

func IsNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if nerr, ok := err.(*rest.NetworkError); ok {
		return xnet.IsNetworkOrHostDown(nerr.Err, false)
	}
	return false
}

// Converts network error to storageErr. This function is
// written so that the storageAPI errors are consistent
// across network disks.
func ToStorageErr(err error) error {
	if err == nil {
		return nil
	}

	if IsNetworkError(err) {
		return types.ErrDiskNotFound
	}

	switch err.Error() {
	case types.ErrFaultyDisk.Error():
		return types.ErrFaultyDisk
	case types.ErrFileCorrupt.Error():
		return types.ErrFileCorrupt
	case types.ErrUnexpected.Error():
		return types.ErrUnexpected
	case types.ErrDiskFull.Error():
		return types.ErrDiskFull
	case types.ErrVolumeNotFound.Error():
		return types.ErrVolumeNotFound
	case types.ErrVolumeExists.Error():
		return types.ErrVolumeExists
	case types.ErrFileNotFound.Error():
		return types.ErrFileNotFound
	case types.ErrFileVersionNotFound.Error():
		return types.ErrFileVersionNotFound
	case types.ErrFileNameTooLong.Error():
		return types.ErrFileNameTooLong
	case types.ErrFileAccessDenied.Error():
		return types.ErrFileAccessDenied
	case types.ErrPathNotFound.Error():
		return types.ErrPathNotFound
	case types.ErrIsNotRegular.Error():
		return types.ErrIsNotRegular
	case types.ErrVolumeNotEmpty.Error():
		return types.ErrVolumeNotEmpty
	case types.ErrVolumeAccessDenied.Error():
		return types.ErrVolumeAccessDenied
	case types.ErrCorruptedFormat.Error():
		return types.ErrCorruptedFormat
	case types.ErrUnformattedDisk.Error():
		return types.ErrUnformattedDisk
	case ErrInvalidAccessKeyID.Error():
		return ErrInvalidAccessKeyID
	case ErrAuthentication.Error():
		return ErrAuthentication
	case types.ErrRPCAPIVersionUnsupported.Error():
		return types.ErrRPCAPIVersionUnsupported
	case types.ErrServerTimeMismatch.Error():
		return types.ErrServerTimeMismatch
	case io.EOF.Error():
		return io.EOF
	case io.ErrUnexpectedEOF.Error():
		return io.ErrUnexpectedEOF
	case ErrDiskStale.Error():
		return types.ErrDiskNotFound
	case types.ErrDiskNotFound.Error():
		return types.ErrDiskNotFound
	}
	return err
}

// Abstracts a remote disk.
type StorageRESTClient struct {
	endpoint   types.Endpoint
	restClient *rest.Client
	rt         *Runtime
	diskID     string

	// Indexes, will be -1 until assigned a set.
	poolIndex, setIndex, diskIndex int

	diskInfoCache types.TimedValue
	diskHealCache types.TimedValue
}

// Retrieve location indexes.
func (client *StorageRESTClient) GetDiskLoc() (poolIdx, setIdx, diskIdx int) {
	return client.poolIndex, client.setIndex, client.diskIndex
}

// Set location indexes.
func (client *StorageRESTClient) SetDiskLoc(poolIdx, setIdx, diskIdx int) {
	client.poolIndex = poolIdx
	client.setIndex = setIdx
	client.diskIndex = diskIdx
}

// Wrapper to restClient.Call to handle network errors, in case of network error the connection is makred disconnected
// permanently. The only way to restore the storage connection is at the xl-sets layer by xlsets.monitorAndConnectEndpoints()
// after verifying format.json
func (client *StorageRESTClient) call(ctx context.Context, method string, values url.Values, body io.Reader, length int64) (io.ReadCloser, error) {
	if values == nil {
		values = make(url.Values)
	}
	values.Set(StorageRESTDiskID, client.diskID)
	respBody, err := client.restClient.Call(ctx, method, values, body, length)
	if err == nil {
		return respBody, nil
	}

	err = ToStorageErr(err)
	return nil, err
}

// Stringer provides a canonicalized representation of network device.
func (client *StorageRESTClient) String() string {
	return client.endpoint.String()
}

// IsOnline - returns whether RPC client failed to connect or not.
func (client *StorageRESTClient) IsOnline() bool {
	return client.restClient.IsOnline()
}

func (client *StorageRESTClient) IsLocal() bool {
	return false
}

func (client *StorageRESTClient) Hostname() string {
	return client.endpoint.Host
}

func (client *StorageRESTClient) Endpoint() types.Endpoint {
	return client.endpoint
}

func (client *StorageRESTClient) Healing() *types.HealingTracker {
	client.diskHealCache.Once.Do(func() {
		// Update at least every second.
		client.diskHealCache.TTL = time.Second
		client.diskHealCache.Update = func() (interface{}, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			b, err := client.ReadAll(ctx, types.OpenStorMetaBucket, types.PathJoin(types.BucketMetaPrefix, types.HealingTrackerFilename))
			if err != nil {
				// If error, likely not healing.
				return (*types.HealingTracker)(nil), nil
			}
			var h types.HealingTracker
			_, err = h.UnmarshalMsg(b)
			return &h, err
		}
	})
	val, _ := client.diskHealCache.Get()
	return val.(*types.HealingTracker)
}

func (client *StorageRESTClient) NSScanner(ctx context.Context, cache types.DataUsageCache) (types.DataUsageCache, error) {
	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(cache.SerializeTo(pw))
	}()
	respBody, err := client.call(ctx, StorageRESTMethodNSScanner, url.Values{}, pr, -1)
	defer http.DrainBody(respBody)
	if err != nil {
		pr.Close()
		return cache, err
	}
	pr.Close()

	var newCache types.DataUsageCache
	pr, pw = io.Pipe()
	go func() {
		pw.CloseWithError(waitForHTTPStream(respBody, pw))
	}()
	err = newCache.Deserialize(pr)
	pr.CloseWithError(err)
	return newCache, err
}

func (client *StorageRESTClient) GetDiskID() (string, error) {
	// This call should never be over the network, this is always
	// a cached value - caller should make sure to use this
	// function on a fresh disk or make sure to look at the error
	// from a different networked call to validate the GetDiskID()
	return client.diskID, nil
}

func (client *StorageRESTClient) SetDiskID(id string) {
	client.diskID = id
}

// DiskInfo - fetch disk information for a remote disk.
func (client *StorageRESTClient) DiskInfo(_ context.Context) (info types.DiskInfo, err error) {
	client.diskInfoCache.Once.Do(func() {
		client.diskInfoCache.TTL = time.Second
		client.diskInfoCache.Update = func() (interface{}, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			respBody, err := client.call(ctx, StorageRESTMethodDiskInfo, nil, nil, -1)
			if err != nil {
				return info, err
			}
			defer http.DrainBody(respBody)
			if err = msgp.Decode(respBody, &info); err != nil {
				return info, err
			}
			if info.Error != "" {
				return info, ToStorageErr(errors.New(info.Error))
			}
			return info, nil
		}
	})
	val, err := client.diskInfoCache.Get()
	if err == nil {
		info = val.(types.DiskInfo)
	}

	return info, err
}

// MakeVolBulk - create multiple volumes in a bulk operation.
func (client *StorageRESTClient) MakeVolBulk(ctx context.Context, volumes ...string) (err error) {
	values := make(url.Values)
	values.Set(StorageRESTVolumes, strings.Join(volumes, ","))
	respBody, err := client.call(ctx, StorageRESTMethodMakeVolBulk, values, nil, -1)
	defer http.DrainBody(respBody)
	return err
}

// MakeVol - create a volume on a remote disk.
func (client *StorageRESTClient) MakeVol(ctx context.Context, volume string) (err error) {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	respBody, err := client.call(ctx, StorageRESTMethodMakeVol, values, nil, -1)
	defer http.DrainBody(respBody)
	return err
}

// ListVols - List all volumes on a remote disk.
func (client *StorageRESTClient) ListVols(ctx context.Context) (vols []types.VolInfo, err error) {
	respBody, err := client.call(ctx, StorageRESTMethodListVols, nil, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	vinfos := types.VolsInfo(vols)
	err = msgp.Decode(respBody, &vinfos)
	return vinfos, err
}

// StatVol - get volume info over the network.
func (client *StorageRESTClient) StatVol(ctx context.Context, volume string) (vol types.VolInfo, err error) {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	respBody, err := client.call(ctx, StorageRESTMethodStatVol, values, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	err = msgp.Decode(respBody, &vol)
	return vol, err
}

// DeleteVol - Deletes a volume over the network.
func (client *StorageRESTClient) DeleteVol(ctx context.Context, volume string, forceDelete bool) (err error) {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	if forceDelete {
		values.Set(StorageRESTForceDelete, "true")
	}
	respBody, err := client.call(ctx, StorageRESTMethodDeleteVol, values, nil, -1)
	defer http.DrainBody(respBody)
	return err
}

// AppendFile - append to a file.
func (client *StorageRESTClient) AppendFile(ctx context.Context, volume string, path string, buf []byte) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)
	reader := bytes.NewReader(buf)
	respBody, err := client.call(ctx, StorageRESTMethodAppendFile, values, reader, -1)
	defer http.DrainBody(respBody)
	return err
}

func (client *StorageRESTClient) CreateFile(ctx context.Context, volume, path string, size int64, reader io.Reader) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)
	values.Set(StorageRESTLength, strconv.Itoa(int(size)))
	respBody, err := client.call(ctx, StorageRESTMethodCreateFile, values, io.NopCloser(reader), size)
	if err != nil {
		return err
	}
	_, err = WaitForHTTPResponse(respBody)
	defer http.DrainBody(respBody)
	return err
}

func (client *StorageRESTClient) WriteMetadata(ctx context.Context, volume, path string, fi types.FileInfo) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)

	var reader bytes.Buffer
	if err := msgp.Encode(&reader, &fi); err != nil {
		return err
	}

	respBody, err := client.call(ctx, StorageRESTMethodWriteMetadata, values, &reader, -1)
	defer http.DrainBody(respBody)
	return err
}

func (client *StorageRESTClient) RepairMetadata(ctx context.Context, volume, path string, fi types.FileInfo) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)

	var reader bytes.Buffer
	if err := msgp.Encode(&reader, &fi); err != nil {
		return err
	}

	respBody, err := client.call(ctx, StorageRESTMethodRepairMetadata, values, &reader, -1)
	defer http.DrainBody(respBody)
	return err
}

func (client *StorageRESTClient) UpdateMetadata(ctx context.Context, volume, path string, patch types.MetadataPatch) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)

	var reader bytes.Buffer
	if err := msgp.Encode(&reader, &patch); err != nil {
		return err
	}

	respBody, err := client.call(ctx, StorageRESTMethodUpdateMetadata, values, &reader, -1)
	defer http.DrainBody(respBody)
	return err
}

func (client *StorageRESTClient) DeleteVersion(ctx context.Context, volume, path string, fi types.FileInfo, forceDelMarker bool) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)
	values.Set(StorageRESTForceDelMarker, strconv.FormatBool(forceDelMarker))

	var buffer bytes.Buffer
	if err := msgp.Encode(&buffer, &fi); err != nil {
		return err
	}

	respBody, err := client.call(ctx, StorageRESTMethodDeleteVersion, values, &buffer, -1)
	defer http.DrainBody(respBody)
	return err
}

// WriteAll - write all data to a file.
func (client *StorageRESTClient) WriteAll(ctx context.Context, volume string, path string, b []byte) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)
	respBody, err := client.call(ctx, StorageRESTMethodWriteAll, values, bytes.NewBuffer(b), int64(len(b)))
	defer http.DrainBody(respBody)
	return err
}

// CheckFile - stat a file metadata.
func (client *StorageRESTClient) CheckFile(ctx context.Context, volume string, path string) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)
	respBody, err := client.call(ctx, StorageRESTMethodCheckFile, values, nil, -1)
	defer http.DrainBody(respBody)
	return err
}

// CheckParts - stat all file parts.
func (client *StorageRESTClient) CheckParts(ctx context.Context, volume string, path string, fi types.FileInfo) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)

	var reader bytes.Buffer
	if err := msgp.Encode(&reader, &fi); err != nil {
		client.rt.logIf(context.Background(), err)
		return err
	}

	respBody, err := client.call(ctx, StorageRESTMethodCheckParts, values, &reader, -1)
	defer http.DrainBody(respBody)
	return err
}

// RenameData - rename source path to destination path atomically, metadata and data file.
func (client *StorageRESTClient) RenameData(ctx context.Context, srcVolume, srcPath string, fi types.FileInfo, dstVolume, dstPath string) (err error) {
	values := make(url.Values)
	values.Set(StorageRESTSrcVolume, srcVolume)
	values.Set(StorageRESTSrcPath, srcPath)
	values.Set(StorageRESTDstVolume, dstVolume)
	values.Set(StorageRESTDstPath, dstPath)

	var reader bytes.Buffer
	if err = msgp.Encode(&reader, &fi); err != nil {
		return err
	}

	respBody, err := client.call(ctx, StorageRESTMethodRenameData, values, &reader, -1)
	defer http.DrainBody(respBody)

	return err
}

// mspNewReader returns a *Reader that reads from the provided reader.
// The reader will be buffered.
func (client *StorageRESTClient) msgpNewReader(r io.Reader) *msgp.Reader {
	if client.rt == nil {
		reader := &msgp.Reader{}
		reader.R = xbufio.NewReaderSize(r, 8<<10)
		return reader
	}
	p := client.rt.msgpReaderPool.Get().(*msgp.Reader)
	if p.R == nil {
		p.R = xbufio.NewReaderSize(r, 8<<10)
	} else {
		p.R.Reset(r)
	}
	return p
}

func (client *StorageRESTClient) putMsgpReader(p *msgp.Reader) {
	if client.rt != nil {
		client.rt.msgpReaderPool.Put(p)
	}
}

func (client *StorageRESTClient) ReadVersion(ctx context.Context, volume, path, versionID string, readData bool) (fi types.FileInfo, err error) {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)
	values.Set(StorageRESTVersionID, versionID)
	values.Set(StorageRESTReadData, strconv.FormatBool(readData))

	respBody, err := client.call(ctx, StorageRESTMethodReadVersion, values, nil, -1)
	if err != nil {
		return fi, err
	}
	defer http.DrainBody(respBody)

	dec := client.msgpNewReader(respBody)
	defer client.putMsgpReader(dec)

	err = fi.DecodeMsg(dec)
	return fi, err
}

// ReadAll - reads all contents of a file.
func (client *StorageRESTClient) ReadAll(ctx context.Context, volume string, path string) ([]byte, error) {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)
	respBody, err := client.call(ctx, StorageRESTMethodReadAll, values, nil, -1)
	if err != nil {
		return nil, err
	}
	defer http.DrainBody(respBody)
	return io.ReadAll(respBody)
}

// ReadFileStream - returns a reader for the requested file.
func (client *StorageRESTClient) ReadFileStream(ctx context.Context, volume, path string, offset, length int64) (io.ReadCloser, error) {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)
	values.Set(StorageRESTOffset, strconv.Itoa(int(offset)))
	values.Set(StorageRESTLength, strconv.Itoa(int(length)))
	respBody, err := client.call(ctx, StorageRESTMethodReadFileStream, values, nil, -1)
	if err != nil {
		return nil, err
	}
	return respBody, nil
}

// ReadFile - reads section of a file.
func (client *StorageRESTClient) ReadFile(ctx context.Context, volume string, path string, offset int64, buf []byte, verifier *types.BitrotVerifier) (int64, error) {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)
	values.Set(StorageRESTOffset, strconv.Itoa(int(offset)))
	values.Set(StorageRESTLength, strconv.Itoa(len(buf)))
	if verifier != nil {
		values.Set(StorageRESTBitrotAlgo, verifier.Algorithm().String())
		values.Set(StorageRESTBitrotHash, hex.EncodeToString(verifier.Sum()))
	} else {
		values.Set(StorageRESTBitrotAlgo, "")
		values.Set(StorageRESTBitrotHash, "")
	}
	respBody, err := client.call(ctx, StorageRESTMethodReadFile, values, nil, -1)
	if err != nil {
		return 0, err
	}
	defer http.DrainBody(respBody)
	n, err := io.ReadFull(respBody, buf)
	return int64(n), err
}

// ListDir - lists a directory.
func (client *StorageRESTClient) ListDir(ctx context.Context, volume, dirPath string, count int) (entries []string, err error) {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTDirPath, dirPath)
	values.Set(StorageRESTCount, strconv.Itoa(count))
	respBody, err := client.call(ctx, StorageRESTMethodListDir, values, nil, -1)
	if err != nil {
		return nil, err
	}
	defer http.DrainBody(respBody)
	err = gob.NewDecoder(respBody).Decode(&entries)
	return entries, err
}

// DeleteFile - deletes a file.
func (client *StorageRESTClient) Delete(ctx context.Context, volume string, path string, recursive bool) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)
	values.Set(StorageRESTRecursive, strconv.FormatBool(recursive))

	respBody, err := client.call(ctx, StorageRESTMethodDeleteFile, values, nil, -1)
	defer http.DrainBody(respBody)
	return err
}

// DeleteVersions - deletes list of specified versions if present
func (client *StorageRESTClient) DeleteVersions(ctx context.Context, volume string, versions []types.FileInfo) (errs []error) {
	if len(versions) == 0 {
		return errs
	}

	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTTotalVersions, strconv.Itoa(len(versions)))

	var buffer bytes.Buffer
	encoder := msgp.NewWriter(&buffer)
	for _, version := range versions {
		version.EncodeMsg(encoder)
	}
	client.rt.logIf(ctx, encoder.Flush())

	errs = make([]error, len(versions))

	respBody, err := client.call(ctx, StorageRESTMethodDeleteVersions, values, &buffer, -1)
	defer http.DrainBody(respBody)
	if err != nil {
		for i := range errs {
			errs[i] = err
		}
		return errs
	}

	reader, err := WaitForHTTPResponse(respBody)
	if err != nil {
		for i := range errs {
			errs[i] = err
		}
		return errs
	}

	dErrResp := &DeleteVersionsErrsResp{}
	if err = gob.NewDecoder(reader).Decode(dErrResp); err != nil {
		for i := range errs {
			errs[i] = err
		}
		return errs
	}

	for i, dErr := range dErrResp.Errs {
		errs[i] = ToStorageErr(dErr)
	}

	return errs
}

// RenameFile - renames a file.
func (client *StorageRESTClient) RenameFile(ctx context.Context, srcVolume, srcPath, dstVolume, dstPath string) (err error) {
	values := make(url.Values)
	values.Set(StorageRESTSrcVolume, srcVolume)
	values.Set(StorageRESTSrcPath, srcPath)
	values.Set(StorageRESTDstVolume, dstVolume)
	values.Set(StorageRESTDstPath, dstPath)
	respBody, err := client.call(ctx, StorageRESTMethodRenameFile, values, nil, -1)
	defer http.DrainBody(respBody)
	return err
}

func (client *StorageRESTClient) VerifyFile(ctx context.Context, volume, path string, fi types.FileInfo) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, volume)
	values.Set(StorageRESTFilePath, path)

	var reader bytes.Buffer
	if err := msgp.Encode(&reader, &fi); err != nil {
		return err
	}

	respBody, err := client.call(ctx, StorageRESTMethodVerifyFile, values, &reader, -1)
	defer http.DrainBody(respBody)
	if err != nil {
		return err
	}

	respReader, err := WaitForHTTPResponse(respBody)
	if err != nil {
		return err
	}

	verifyResp := &VerifyFileResp{}
	if err = gob.NewDecoder(respReader).Decode(verifyResp); err != nil {
		return err
	}

	return ToStorageErr(verifyResp.Err)
}

// Close - marks the client as closed.
func (client *StorageRESTClient) Close() error {
	client.restClient.Close()
	return nil
}

// NewStorageRESTClient returns a storage REST client for a remote endpoint.
func NewStorageRESTClient(rt *Runtime, endpoint types.Endpoint, healthcheck bool) *StorageRESTClient {
	serverURL := &url.URL{
		Scheme: endpoint.Scheme,
		Host:   endpoint.Host,
		Path:   path.Join(StorageRESTPrefix, endpoint.Path, StorageRESTVersion),
	}
	var (
		transport stdhttp.RoundTripper
		tokenFn   = func(string) string { return "" }
		logger    = (*logger.Runtime)(nil)
		metrics   *rest.Metrics
	)
	if rt != nil {
		transport = rt.InternodeTransport
		if rt.NewAuthToken != nil {
			tokenFn = rt.NewAuthToken
		}
		logger = rt.logger()
		metrics = rt.RESTMetrics
	}

	restClient := rest.NewClient(serverURL, transport, tokenFn, logger, metrics)

	if healthcheck {
		// Use a separate client to avoid recursive calls.
		healthClient := rest.NewClient(serverURL, transport, tokenFn, logger, metrics)
		healthClient.ExpectTimeouts = true
		restClient.HealthCheckFn = func() bool {
			ctx, cancel := context.WithTimeout(context.Background(), restClient.HealthCheckTimeout)
			defer cancel()
			respBody, err := healthClient.Call(ctx, StorageRESTMethodHealth, nil, nil, -1)
			xhttp.DrainBody(respBody)
			return ToStorageErr(err) != types.ErrDiskNotFound
		}
	}

	return &StorageRESTClient{endpoint: endpoint, restClient: restClient, rt: rt, poolIndex: -1, setIndex: -1, diskIndex: -1}
}
