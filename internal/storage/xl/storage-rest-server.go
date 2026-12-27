/*
 * MinIO Cloud Storage, (C) 2018 MinIO, Inc.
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

package xl

import (
	"bufio"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/user"
	"strconv"
	"strings"
	"time"

	"github.com/tinylib/msgp/msgp"

	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	xnet "github.com/openstor/openstor/pkg/net"
)

// To abstract a disk over network.
type StorageRESTServer struct {
	storage *XLStorage
	rt      *Runtime
}

// NewStorageRESTServer creates a storage REST handler for a local disk.
func NewStorageRESTServer(storage *XLStorage, rt *Runtime) *StorageRESTServer {
	return &StorageRESTServer{storage: storage, rt: rt}
}

func (s *StorageRESTServer) writeErrorResponse(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrDiskStale) {
		w.WriteHeader(http.StatusPreconditionFailed)
	} else {
		w.WriteHeader(http.StatusForbidden)
	}
	w.Write([]byte(err.Error()))
	w.(http.Flusher).Flush()
}

// IsValid - To authenticate and verify the time difference.
func (s *StorageRESTServer) IsValid(w http.ResponseWriter, r *http.Request) bool {
	if s.storage == nil {
		s.writeErrorResponse(w, types.ErrDiskNotFound)
		return false
	}

	if err := s.rt.ValidateInternalRequest(r); err != nil {
		s.writeErrorResponse(w, err)
		return false
	}

	diskID := r.URL.Query().Get(StorageRESTDiskID)
	if diskID == "" {
		// Request sent empty disk-id, we allow the request
		// as the peer might be coming up and trying to read format.json
		// or create format.json
		return true
	}

	storedDiskID, err := s.storage.GetDiskID()
	if err != nil {
		s.writeErrorResponse(w, err)
		return false
	}

	if diskID != storedDiskID {
		s.writeErrorResponse(w, ErrDiskStale)
		return false
	}

	// If format.json is available and request sent the right disk-id, we allow the request
	return true
}

// HealthHandler handler checks if disk is stale
func (s *StorageRESTServer) HealthHandler(w http.ResponseWriter, r *http.Request) {
	s.IsValid(w, r)
}

// DiskInfoHandler - returns disk info.
func (s *StorageRESTServer) DiskInfoHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	info, err := s.storage.DiskInfo(r.Context())
	if err != nil {
		info.Error = err.Error()
	}
	defer w.(http.Flusher).Flush()
	s.rt.logIf(r.Context(), msgp.Encode(w, &info))
}

func (s *StorageRESTServer) NSScannerHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}

	SetEventStreamHeaders(w)

	var cache types.DataUsageCache
	err := cache.Deserialize(r.Body)
	if err != nil {
		s.rt.logIf(r.Context(), err)
		s.writeErrorResponse(w, err)
		return
	}

	resp := streamHTTPResponse(w)
	usageInfo, err := s.storage.NSScanner(r.Context(), cache)
	if err != nil {
		resp.CloseWithError(err)
		return
	}
	resp.CloseWithError(usageInfo.SerializeTo(resp))
}

// MakeVolHandler - make a volume.
func (s *StorageRESTServer) MakeVolHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	err := s.storage.MakeVol(r.Context(), volume)
	if err != nil {
		s.writeErrorResponse(w, err)
	}
}

// MakeVolBulkHandler - create multiple volumes as a bulk operation.
func (s *StorageRESTServer) MakeVolBulkHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volumes := strings.Split(r.URL.Query().Get(StorageRESTVolumes), ",")
	err := s.storage.MakeVolBulk(r.Context(), volumes...)
	if err != nil {
		s.writeErrorResponse(w, err)
	}
}

// ListVolsHandler - list volumes.
func (s *StorageRESTServer) ListVolsHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	infos, err := s.storage.ListVols(r.Context())
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	defer w.(http.Flusher).Flush()
	s.rt.logIf(r.Context(), msgp.Encode(w, types.VolsInfo(infos)))
}

// StatVolHandler - stat a volume.
func (s *StorageRESTServer) StatVolHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	info, err := s.storage.StatVol(r.Context(), volume)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	defer w.(http.Flusher).Flush()
	s.rt.logIf(r.Context(), msgp.Encode(w, &info))
}

// DeleteVolumeHandler - delete a volume.
func (s *StorageRESTServer) DeleteVolHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	forceDelete := r.URL.Query().Get(StorageRESTForceDelete) == "true"
	err := s.storage.DeleteVol(r.Context(), volume, forceDelete)
	if err != nil {
		s.writeErrorResponse(w, err)
	}
}

// AppendFileHandler - append data from the request to the file specified.
func (s *StorageRESTServer) AppendFileHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)

	if !validStorageRESTBufferSize(r.ContentLength) {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}
	buf := make([]byte, r.ContentLength)
	_, err := io.ReadFull(r.Body, buf)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	err = s.storage.AppendFile(r.Context(), volume, filePath, buf)
	if err != nil {
		s.writeErrorResponse(w, err)
	}
}

// CreateFileHandler - fallocate() space for a file and copy the contents from the request.
func (s *StorageRESTServer) CreateFileHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)

	fileSizeStr := r.URL.Query().Get(StorageRESTLength)
	fileSize, err := strconv.Atoi(fileSizeStr)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	done := KeepHTTPResponseAlive(w)
	done(s.storage.CreateFile(r.Context(), volume, filePath, int64(fileSize), r.Body))
}

// DeleteVersion delete updated metadata.
func (s *StorageRESTServer) DeleteVersionHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)
	forceDelMarker, err := strconv.ParseBool(r.URL.Query().Get(StorageRESTForceDelMarker))
	if err != nil {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}

	if r.ContentLength < 0 {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}

	var fi types.FileInfo
	if err := decodeStorageFileInfo(r, &fi); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	err = s.storage.DeleteVersion(r.Context(), volume, filePath, fi, forceDelMarker)
	if err != nil {
		s.writeErrorResponse(w, err)
	}
}

// ReadVersion read metadata of versionID
func (s *StorageRESTServer) ReadVersionHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)
	versionID := r.URL.Query().Get(StorageRESTVersionID)
	readData, err := strconv.ParseBool(r.URL.Query().Get(StorageRESTReadData))
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	fi, err := s.storage.ReadVersion(r.Context(), volume, filePath, versionID, readData)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	s.rt.logIf(r.Context(), msgp.Encode(w, &fi))
}

// WriteMetadata write new updated metadata.
func (s *StorageRESTServer) WriteMetadataHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)

	if r.ContentLength < 0 {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}

	var fi types.FileInfo
	if err := decodeStorageFileInfo(r, &fi); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	err := s.storage.WriteMetadata(r.Context(), volume, filePath, fi)
	if err != nil {
		s.writeErrorResponse(w, err)
	}
}

// RepairMetadata is the authenticated healing-only metadata repair route.
func (s *StorageRESTServer) RepairMetadataHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)
	if r.ContentLength < 0 {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}
	var fi types.FileInfo
	if err := decodeStorageFileInfo(r, &fi); err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	if err := s.storage.RepairMetadata(r.Context(), volume, filePath, fi); err != nil {
		s.writeErrorResponse(w, err)
	}
}

// UpdateMetadata update new updated metadata.
func (s *StorageRESTServer) UpdateMetadataHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)

	if r.ContentLength < 0 {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}

	var patch types.MetadataPatch
	if err := decodeStorageMetadataPatch(r, &patch); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	err := s.storage.UpdateMetadata(r.Context(), volume, filePath, patch)
	if err != nil {
		s.writeErrorResponse(w, err)
	}
}

// WriteAllHandler - write to file all content.
func (s *StorageRESTServer) WriteAllHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)

	if r.ContentLength < 0 {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}
	if !validStorageRESTBufferSize(r.ContentLength) {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}
	tmp := make([]byte, r.ContentLength)
	_, err := io.ReadFull(r.Body, tmp)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	err = s.storage.WriteAll(r.Context(), volume, filePath, tmp)
	if err != nil {
		s.writeErrorResponse(w, err)
	}
}

// CheckPartsHandler - check if a file metadata exists.
func (s *StorageRESTServer) CheckPartsHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)

	if r.ContentLength < 0 {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}

	var fi types.FileInfo
	if err := decodeStorageFileInfo(r, &fi); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	if err := s.storage.CheckParts(r.Context(), volume, filePath, fi); err != nil {
		s.writeErrorResponse(w, err)
	}
}

// CheckFileHandler - check if a file metadata exists.
func (s *StorageRESTServer) CheckFileHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)

	if err := s.storage.CheckFile(r.Context(), volume, filePath); err != nil {
		s.writeErrorResponse(w, err)
	}
}

// ReadAllHandler - read all the contents of a file.
func (s *StorageRESTServer) ReadAllHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)

	buf, err := s.storage.ReadAll(r.Context(), volume, filePath)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	w.Header().Set(xhttp.ContentLength, strconv.Itoa(len(buf)))
	w.Write(buf)
	w.(http.Flusher).Flush()
}

// ReadFileHandler - read section of a file.
func (s *StorageRESTServer) ReadFileHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)
	offset, err := strconv.Atoi(r.URL.Query().Get(StorageRESTOffset))
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	length, err := strconv.Atoi(r.URL.Query().Get(StorageRESTLength))
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	if length < 0 || length > int(maxStorageRESTBuffer) {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}
	if offset < 0 || int64(offset) > int64(^uint64(0)>>1)-int64(length) {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}
	var verifier *types.BitrotVerifier
	if r.URL.Query().Get(StorageRESTBitrotAlgo) != "" {
		hashStr := r.URL.Query().Get(StorageRESTBitrotHash)
		var hash []byte
		hash, err = hex.DecodeString(hashStr)
		if err != nil {
			s.writeErrorResponse(w, err)
			return
		}
		if !types.BitrotAlgorithmFromString(r.URL.Query().Get(StorageRESTBitrotAlgo)).Available() {
			s.writeErrorResponse(w, types.ErrFileCorrupt)
			return
		}
		verifier = types.NewBitrotVerifier(types.BitrotAlgorithmFromString(r.URL.Query().Get(StorageRESTBitrotAlgo)), hash)
	}
	buf := make([]byte, length)
	_, err = s.storage.ReadFile(r.Context(), volume, filePath, int64(offset), buf, verifier)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	w.Header().Set(xhttp.ContentLength, strconv.Itoa(len(buf)))
	w.Write(buf)
	w.(http.Flusher).Flush()
}

// ReadFileHandler - read section of a file.
func (s *StorageRESTServer) ReadFileStreamHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)
	offset, err := strconv.Atoi(r.URL.Query().Get(StorageRESTOffset))
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	length, err := strconv.Atoi(r.URL.Query().Get(StorageRESTLength))
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	rc, err := s.storage.ReadFileStream(r.Context(), volume, filePath, int64(offset), int64(length))
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	defer rc.Close()

	w.Header().Set(xhttp.ContentLength, strconv.Itoa(length))
	if _, err = io.Copy(w, rc); err != nil {
		if !xnet.IsNetworkOrHostDown(err, true) { // do not need to log disconnected clients
			s.rt.logIf(r.Context(), err)
		}
		return
	}
	w.(http.Flusher).Flush()
}

// ListDirHandler - list a directory.
func (s *StorageRESTServer) ListDirHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	dirPath := r.URL.Query().Get(StorageRESTDirPath)
	count, err := strconv.Atoi(r.URL.Query().Get(StorageRESTCount))
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	entries, err := s.storage.ListDir(r.Context(), volume, dirPath, count)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	gob.NewEncoder(w).Encode(&entries)
	w.(http.Flusher).Flush()
}

// DeleteFileHandler - delete a file.
func (s *StorageRESTServer) DeleteFileHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)
	recursive, err := strconv.ParseBool(r.URL.Query().Get(StorageRESTRecursive))
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	err = s.storage.Delete(r.Context(), volume, filePath, recursive)
	if err != nil {
		s.writeErrorResponse(w, err)
	}
}

// DeleteVersionsErrsResp - collection of delete errors
// for bulk version deletes
type DeleteVersionsErrsResp struct {
	Errs []error
}

// DeleteVersionsHandler - delete a set of a versions.
func (s *StorageRESTServer) DeleteVersionsHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}

	vars := r.URL.Query()
	volume := vars.Get(StorageRESTVolume)

	totalVersions, err := strconv.Atoi(vars.Get(StorageRESTTotalVersions))
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	if !validStorageRESTVersionCount(totalVersions) {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}
	versions, err := decodeStorageFileInfos(r, totalVersions)
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	if _, err = s.storage.GetVolDir(volume); err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	if err = types.ValidateStorageVersions(versions); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	dErrsResp := &DeleteVersionsErrsResp{Errs: make([]error, totalVersions)}

	SetEventStreamHeaders(w)
	encoder := gob.NewEncoder(w)
	done := KeepHTTPResponseAlive(w)
	errs := s.storage.DeleteVersions(r.Context(), volume, versions)
	done(nil)
	for idx := range versions {
		if errs[idx] != nil {
			dErrsResp.Errs[idx] = types.StorageErr(errs[idx].Error())
		}
	}
	encoder.Encode(dErrsResp)
	w.(http.Flusher).Flush()
}

// RenameDataHandler - renames a meta object and data dir to destination.
func (s *StorageRESTServer) RenameDataHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}

	srcVolume := r.URL.Query().Get(StorageRESTSrcVolume)
	srcFilePath := r.URL.Query().Get(StorageRESTSrcPath)
	dstVolume := r.URL.Query().Get(StorageRESTDstVolume)
	dstFilePath := r.URL.Query().Get(StorageRESTDstPath)

	if r.ContentLength < 0 {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}

	var fi types.FileInfo
	if err := decodeStorageFileInfo(r, &fi); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	err := s.storage.RenameData(r.Context(), srcVolume, srcFilePath, fi, dstVolume, dstFilePath)
	if err != nil {
		s.writeErrorResponse(w, err)
	}
}

// RenameFileHandler - rename a file.
func (s *StorageRESTServer) RenameFileHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	srcVolume := r.URL.Query().Get(StorageRESTSrcVolume)
	srcFilePath := r.URL.Query().Get(StorageRESTSrcPath)
	dstVolume := r.URL.Query().Get(StorageRESTDstVolume)
	dstFilePath := r.URL.Query().Get(StorageRESTDstPath)
	err := s.storage.RenameFile(r.Context(), srcVolume, srcFilePath, dstVolume, dstFilePath)
	if err != nil {
		s.writeErrorResponse(w, err)
	}
}

// keepHTTPResponseAlive can be used to avoid timeouts with long storage
// operations, such as bitrot verification or data usage scanning.
// Every 10 seconds a space character is sent.
// The returned function should always be called to release resources.
// An optional error can be sent which will be picked as text only error,
// without its original type by the receiver.
// waitForHTTPResponse should be used to the receiving side.
func KeepHTTPResponseAlive(w http.ResponseWriter) func(error) {
	doneCh := make(chan error)
	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(time.Second * 10)
		for {
			select {
			case <-ticker.C:
				// Response not ready, write a filler byte.
				w.Write([]byte{32})
				w.(http.Flusher).Flush()
			case err := <-doneCh:
				if err != nil {
					w.Write([]byte{1})
					w.Write([]byte(err.Error()))
				} else {
					w.Write([]byte{0})
				}
				ticker.Stop()
				return
			}
		}
	}()
	return func(err error) {
		if doneCh == nil {
			return
		}
		// Indicate we are ready to write.
		doneCh <- err

		// Wait for channel to be closed so we don't race on writes.
		<-doneCh

		// Clear so we can be called multiple times without crashing.
		doneCh = nil
	}
}

// waitForHTTPResponse will wait for responses where keepHTTPResponseAlive
// has been used.
// The returned reader contains the payload.
func WaitForHTTPResponse(respBody io.Reader) (io.Reader, error) {
	reader := bufio.NewReader(respBody)
	for {
		b, err := reader.ReadByte()
		if err != nil {
			return nil, err
		}
		// Check if we have a response ready or a filler byte.
		switch b {
		case 0:
			return reader, nil
		case 1:
			errorText, err := io.ReadAll(reader)
			if err != nil {
				return nil, err
			}
			return nil, errors.New(string(errorText))
		case 32:
			continue
		default:
			return nil, fmt.Errorf("unexpected filler byte: %d", b)
		}
	}
}

// drainCloser can be used for wrapping an http response.
// It will drain the body before closing.
//
//nolint:unused
type drainCloser struct {
	rc io.ReadCloser
}

// Read forwards the read operation.
//
//nolint:unused
func (f drainCloser) Read(p []byte) (n int, err error) {
	return f.rc.Read(p)
}

// Close drains the body and closes the upstream.
//
//nolint:unused
func (f drainCloser) Close() error {
	xhttp.DrainBody(f.rc)
	return nil
}

// httpStreamResponse allows streaming a response, but still send an error.
type httpStreamResponse struct {
	done  chan error
	block chan []byte
	err   error
}

// Write part of the the streaming response.
// Note that upstream errors are currently not forwarded, but may be in the future.
func (h *httpStreamResponse) Write(b []byte) (int, error) {
	if len(b) == 0 || h.err != nil {
		// Ignore 0 length blocks
		return 0, h.err
	}
	tmp := make([]byte, len(b))
	copy(tmp, b)
	h.block <- tmp
	return len(b), h.err
}

// CloseWithError will close the stream and return the specified error.
// This can be done several times, but only the first error will be sent.
// After calling this the stream should not be written to.
func (h *httpStreamResponse) CloseWithError(err error) {
	if h.done == nil {
		return
	}
	h.done <- err
	h.err = err
	// Indicates that the response is done.
	<-h.done
	h.done = nil
}

// streamHTTPResponse can be used to avoid timeouts with long storage
// operations, such as bitrot verification or data usage scanning.
// Every 10 seconds a space character is sent.
// The returned function should always be called to release resources.
// An optional error can be sent which will be picked as text only error,
// without its original type by the receiver.
// waitForHTTPStream should be used to the receiving side.
func streamHTTPResponse(w http.ResponseWriter) *httpStreamResponse {
	doneCh := make(chan error)
	blockCh := make(chan []byte)
	h := httpStreamResponse{done: doneCh, block: blockCh}
	go func() {
		ticker := time.NewTicker(time.Second * 10)
		for {
			select {
			case <-ticker.C:
				// Response not ready, write a filler byte.
				w.Write([]byte{32})
				w.(http.Flusher).Flush()
			case err := <-doneCh:
				ticker.Stop()
				defer close(doneCh)
				if err != nil {
					w.Write([]byte{1})
					w.Write([]byte(err.Error()))
				} else {
					w.Write([]byte{0})
				}
				return
			case block := <-blockCh:
				var tmp [5]byte
				tmp[0] = 2
				binary.LittleEndian.PutUint32(tmp[1:], uint32(len(block)))
				w.Write(tmp[:])
				w.Write(block)
				w.(http.Flusher).Flush()
			}
		}
	}()
	return &h
}

// waitForHTTPStream will wait for responses where
// streamHTTPResponse has been used.
// The returned reader contains the payload and must be closed if no error is returned.
func waitForHTTPStream(respBody io.ReadCloser, w io.Writer) error {
	var tmp [1]byte
	for {
		_, err := io.ReadFull(respBody, tmp[:])
		if err != nil {
			return err
		}
		// Check if we have a response ready or a filler byte.
		switch tmp[0] {
		case 0:
			// 0 is unbuffered, copy the rest.
			_, err := io.Copy(w, respBody)
			respBody.Close()
			if err == io.EOF {
				return nil
			}
			return err
		case 1:
			errorText, err := io.ReadAll(respBody)
			if err != nil {
				return err
			}
			respBody.Close()
			return errors.New(string(errorText))
		case 3:
			// gob style is already deprecated, we can remove this when
			// storage API version will be greater or equal to 23.
			defer respBody.Close()
			dec := gob.NewDecoder(respBody)
			var err error
			if de := dec.Decode(&err); de == nil {
				return err
			}
			return errors.New("rpc error")
		case 2:
			// Block of data
			var tmp [4]byte
			_, err := io.ReadFull(respBody, tmp[:])
			if err != nil {
				return err
			}
			length := binary.LittleEndian.Uint32(tmp[:])
			_, err = io.CopyN(w, respBody, int64(length))
			if err != nil {
				return err
			}
			continue
		case 32:
			continue
		default:
			go xhttp.DrainBody(respBody)
			return fmt.Errorf("unexpected filler byte: %d", tmp[0])
		}
	}
}

// VerifyFileResp - VerifyFile()'s response.
type VerifyFileResp struct {
	Err error
}

// VerifyFileHandler - Verify all part of file for bitrot errors.
func (s *StorageRESTServer) VerifyFileHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	filePath := r.URL.Query().Get(StorageRESTFilePath)

	if r.ContentLength < 0 {
		s.writeErrorResponse(w, types.ErrInvalidArgument)
		return
	}

	var fi types.FileInfo
	if err := decodeStorageFileInfo(r, &fi); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	if !types.ValidStoragePath(filePath) {
		s.writeErrorResponse(w, types.ErrFileAccessDenied)
		return
	}
	if _, err := s.storage.GetVolDir(volume); err != nil {
		s.writeErrorResponse(w, err)
		return
	}
	if err := types.ValidateStorageVerifyInfo(fi); err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	SetEventStreamHeaders(w)
	encoder := gob.NewEncoder(w)
	done := KeepHTTPResponseAlive(w)
	err := s.storage.VerifyFile(r.Context(), volume, filePath, fi)
	done(nil)
	vresp := &VerifyFileResp{}
	if err != nil {
		vresp.Err = types.StorageErr(err.Error())
	}
	encoder.Encode(vresp)
	w.(http.Flusher).Flush()
}

// A single function to write certain errors to be fatal
// or informative based on the `exit` flag, please look
// at each implementation of error for added hints.
//
// FIXME: This is an unusual function but serves its purpose for
// now, need to revisit the overall erroring structure here.
// Do not like it :-(
func LogFatalErrs(rt *Runtime, err error, endpoint types.Endpoint, exit bool) {
	if errors.Is(err, types.ErrMinDiskSize) {
		rt.fatal(config.ErrUnableToWriteInBackend(err).Hint("%s", err.Error()), "Unable to initialize backend")
	} else if errors.Is(err, types.ErrUnsupportedDisk) {
		var hint string
		if endpoint.URL != nil {
			hint = fmt.Sprintf("Disk '%s' does not support O_DIRECT flags, OpenStor erasure coding requires filesystems with O_DIRECT support", endpoint.Path)
		} else {
			hint = "Disks do not support O_DIRECT flags, OpenStor erasure coding requires filesystems with O_DIRECT support"
		}
		rt.fatal(config.ErrUnsupportedBackend(err).Hint("%s", hint), "Unable to initialize backend")
	} else if errors.Is(err, types.ErrDiskNotDir) {
		var hint string
		if endpoint.URL != nil {
			hint = fmt.Sprintf("Disk '%s' is not a directory, OpenStor erasure coding needs a directory", endpoint.Path)
		} else {
			hint = "Disks are not directories, OpenStor erasure coding needs directories"
		}
		rt.fatal(config.ErrUnableToWriteInBackend(err).Hint("%s", hint), "Unable to initialize backend")
	} else if errors.Is(err, types.ErrFileAccessDenied) {
		// Show a descriptive error with a hint about how to fix it.
		var username string
		if u, err := user.Current(); err == nil {
			username = u.Username
		} else {
			username = "<your-username>"
		}
		var hint string
		if endpoint.URL != nil {
			hint = fmt.Sprintf("Run the following command to add write permissions: `sudo chown -R %s %s && sudo chmod u+rxw %s`",
				username, endpoint.Path, endpoint.Path)
		} else {
			hint = fmt.Sprintf("Run the following command to add write permissions: `sudo chown -R %s. <path> && sudo chmod u+rxw <path>`", username)
		}
		rt.fatal(config.ErrUnableToWriteInBackend(err).Hint("%s", hint), "Unable to initialize backend")
	} else if errors.Is(err, types.ErrFaultyDisk) {
		if !exit {
			rt.logIf(rt.context(), fmt.Errorf("disk is faulty at %s, please replace the drive - disk will be offline", endpoint))
		} else {
			rt.fatal(err, "Unable to initialize backend")
		}
	} else if errors.Is(err, types.ErrDiskFull) {
		if !exit {
			rt.logIf(rt.context(), fmt.Errorf("disk is already full at %s, incoming I/O will fail - disk will be offline", endpoint))
		} else {
			rt.fatal(err, "Unable to initialize backend")
		}
	} else {
		if !exit {
			rt.logIf(rt.context(), fmt.Errorf("disk returned an unexpected error at %s, please investigate - disk will be offline", endpoint))
		} else {
			rt.fatal(err, "Unable to initialize backend")
		}
	}
}
