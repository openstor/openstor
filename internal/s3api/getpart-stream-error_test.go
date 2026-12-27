// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type scriptedGetPartStep struct {
	data []byte
	err  error
}

type scriptedGetPartReader struct {
	steps []scriptedGetPartStep
	done  bool
}

func (r *scriptedGetPartReader) Read(p []byte) (int, error) {
	if r.done || len(r.steps) == 0 {
		return 0, io.EOF
	}
	step := &r.steps[0]
	if len(step.data) > 0 {
		n := copy(p, step.data)
		step.data = step.data[n:]
		if len(step.data) > 0 {
			return n, nil
		}
		err := step.err
		r.steps = r.steps[1:]
		if len(r.steps) == 0 {
			r.done = true
		}
		if err == nil && len(r.steps) == 0 {
			return n, io.EOF
		}
		return n, err
	}
	err := step.err
	r.steps = r.steps[1:]
	if len(r.steps) == 0 {
		r.done = true
	}
	if err == nil && len(r.steps) == 0 {
		return 0, io.EOF
	}
	return 0, err
}

type faultGetPartObjectLayer struct {
	types.ObjectLayer
	steps        []scriptedGetPartStep
	payload      int64
	customReader io.Reader
	cleanup      func()
}

func (l *faultGetPartObjectLayer) GetObjectPart(_ context.Context, bucket, object, uploadID string, _ int, _ *types.HTTPRangeSpec, opts types.ObjectOptions) (*types.GetObjectReader, error) {
	state := checksum.PartState{
		Algorithm: checksum.CRC64NVME,
		Type:      checksum.FULL_OBJECT,
		Parts: []checksum.PartChecksum{{
			Number: 1,
			Size:   l.payload,
			Digest: make([]byte, checksum.CRC64NVME.RawSize()),
		}},
	}
	partState, err := checksum.EncodePartState(state)
	if err != nil {
		return nil, err
	}
	finalChecksum, _, err := state.Finalize([]int{1})
	if err != nil {
		return nil, err
	}
	encodedChecksum, err := checksum.EncodeChecksumMetadata(finalChecksum)
	if err != nil {
		return nil, err
	}
	identity, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
		UploadID: uploadID, Bucket: bucket, Object: object,
		VersionID: "00000000-0000-0000-0000-000000000099",
		Initiated: time.Now().UTC(), Completed: true,
	})
	if err != nil {
		return nil, err
	}
	oi := types.ObjectInfo{
		Bucket:    bucket,
		Name:      object,
		ETag:      "part-etag",
		VersionID: "00000000-0000-0000-0000-000000000099",
		ModTime:   time.Now().UTC(),
		Size:      l.payload,
		UserDefined: map[string]string{
			checksum.UploadIdentityMetadataKey:           identity,
			checksum.ChecksumMetadataKey:                 encodedChecksum,
			checksum.PartStateMetadataKey:                partState,
			types.ReservedMetadataPrefix + "actual-size": strings.TrimSpace(strings.ReplaceAll(time.Duration(l.payload).String(), "ns", "")),
		},
	}
	if opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(oi) {
		return nil, types.PreConditionFailed{}
	}
	if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(oi) {
		return nil, types.PreConditionFailed{}
	}
	var reader io.Reader
	if l.customReader != nil {
		reader = l.customReader
	} else {
		steps := make([]scriptedGetPartStep, len(l.steps))
		for i := range l.steps {
			steps[i] = scriptedGetPartStep{data: append([]byte(nil), l.steps[i].data...), err: l.steps[i].err}
		}
		reader = &scriptedGetPartReader{steps: steps}
	}
	cleanup := l.cleanup
	if cleanup == nil {
		cleanup = func() {}
	}
	return &types.GetObjectReader{
		ObjInfo:    oi,
		PReader:    reader,
		CleanUpFns: []func(){cleanup},
		Opts:       opts,
	}, nil
}

func (l *faultGetPartObjectLayer) IsEncryptionSupported() bool  { return false }
func (l *faultGetPartObjectLayer) IsCompressionSupported() bool { return false }
func (l *faultGetPartObjectLayer) IsTaggingSupported() bool     { return false }

func itoa64(value int64) string {
	if value == 0 {
		return "0"
	}
	negative := value < 0
	if negative {
		value = -value
	}
	var buf [20]byte
	i := len(buf)
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	if negative {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func serveFaultGetPart(t *testing.T, steps []scriptedGetPartStep, payload int64, rangeHeader string, checksumMode bool) *httptest.ResponseRecorder {
	t.Helper()
	layer := &faultGetPartObjectLayer{steps: steps, payload: payload}
	app, _ := newModernRouteApp(t, layer)
	cred := serverState.activeCred
	req, err := newTestRequest(http.MethodGet, "http://openstor.test/bucket/key?part=&partNumber=1&uploadId=upload-1", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rangeHeader != "" {
		req.Header.Set("Range", rangeHeader)
	}
	if checksumMode {
		req.Header.Set("x-amz-checksum-mode", "ENABLED")
	}
	if err = signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	fiberHTTPTestHandler(app).ServeHTTP(rec, req)
	return rec
}

func assertGetPartErrorNoSuccessHeaders(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	var apiErr APIErrorResponse
	if err := xml.Unmarshal(response.Body.Bytes(), &apiErr); err != nil || apiErr.Code == "" {
		t.Fatalf("expected error XML, got %d %q: %v", response.Code, response.Body.String(), err)
	}
	for _, header := range []string{"ETag", "x-amz-version-id", "x-amz-multipart-upload-status", "Content-Range", checksum.CRC64NVME.Header(), "x-amz-checksum-type", "x-amz-checksum-algorithm"} {
		if got := getPartWireHeader(response.Header(), header); got != "" {
			t.Fatalf("error response leaked success header %s=%q", header, got)
		}
	}
	if response.Code == http.StatusPartialContent {
		t.Fatalf("pre-body range error committed 206: %s", response.Body.String())
	}
}

func TestGetPartPreBodyReaderErrorsFullAndRange(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps []scriptedGetPartStep
	}{
		{name: "zero-bytes-error", steps: []scriptedGetPartStep{{err: errors.New("corrupt first read")}}},
		{name: "bytes-with-error", steps: []scriptedGetPartStep{{data: []byte("partial"), err: errors.New("corrupt first read with data")}}},
	} {
		t.Run("full/"+tc.name, func(t *testing.T) {
			response := serveFaultGetPart(t, tc.steps, 100, "", true)
			if response.Code == http.StatusOK || response.Code == http.StatusPartialContent {
				t.Fatalf("full pre-body error status = %d: %s", response.Code, response.Body.String())
			}
			assertGetPartErrorNoSuccessHeaders(t, response)
			if strings.Contains(response.Body.String(), "partial") {
				t.Fatalf("full pre-body error leaked pending data: %q", response.Body.String())
			}
		})
		t.Run("range/"+tc.name, func(t *testing.T) {
			response := serveFaultGetPart(t, tc.steps, 100, "bytes=10-19", true)
			if response.Code == http.StatusOK || response.Code == http.StatusPartialContent {
				t.Fatalf("range pre-body error status = %d: %s", response.Code, response.Body.String())
			}
			assertGetPartErrorNoSuccessHeaders(t, response)
			if strings.Contains(response.Body.String(), "partial") {
				t.Fatalf("range pre-body error leaked pending data: %q", response.Body.String())
			}
		})
	}
}

func TestGetPartPreBodyFirstChunkWithEOF(t *testing.T) {
	t.Run("full", func(t *testing.T) {
		response := serveFaultGetPart(t, []scriptedGetPartStep{{data: []byte("partial"), err: io.EOF}}, 7, "", true)
		if response.Code != http.StatusOK || response.Body.String() != "partial" {
			t.Fatalf("full first chunk EOF status = %d body=%q", response.Code, response.Body.String())
		}
		if got := getPartWireHeader(response.Header(), "Content-Length"); got != "7" {
			t.Fatalf("full first chunk EOF Content-Length = %q", got)
		}
		if got := getPartWireHeader(response.Header(), "ETag"); got != `"part-etag"` {
			t.Fatalf("full first chunk EOF ETag = %q", got)
		}
	})
	t.Run("range", func(t *testing.T) {
		response := serveFaultGetPart(t, []scriptedGetPartStep{{data: []byte("0123456789"), err: io.EOF}}, 100, "bytes=0-9", true)
		if response.Code != http.StatusPartialContent || response.Body.String() != "0123456789" {
			t.Fatalf("range first chunk EOF status = %d body=%q", response.Code, response.Body.String())
		}
		if got := getPartWireHeader(response.Header(), "Content-Range"); got != "bytes 0-9/100" {
			t.Fatalf("range first chunk EOF Content-Range = %q", got)
		}
		if got := getPartWireHeader(response.Header(), "Content-Length"); got != "10" {
			t.Fatalf("range first chunk EOF Content-Length = %q", got)
		}
	})
}

func TestGetPartLaterStreamErrorsKeepCommittedStatus(t *testing.T) {
	streamErr := errors.New("later disk read failure")
	for _, tc := range []struct {
		name        string
		rangeHeader string
		wantStatus  int
		first       string
	}{
		{name: "full", wantStatus: http.StatusOK, first: "first-chunk"},
		{name: "range", rangeHeader: "bytes=0-9", wantStatus: http.StatusPartialContent, first: "first"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := serveFaultGetPart(t, []scriptedGetPartStep{
				{data: []byte(tc.first)},
				{err: streamErr},
			}, 100, tc.rangeHeader, true)
			if response.Code != tc.wantStatus {
				t.Fatalf("later stream error status = %d, want %d: %s", response.Code, tc.wantStatus, response.Body.String())
			}
			if response.Body.String() != tc.first {
				t.Fatalf("later stream body = %q, want %q", response.Body.String(), tc.first)
			}
			if strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("later stream error appended XML: %q", response.Body.String())
			}
			if got := getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"); got != "COMPLETED" {
				t.Fatalf("later stream upload status = %q", got)
			}
			if tc.rangeHeader != "" {
				if got := getPartWireHeader(response.Header(), "Content-Range"); got == "" {
					t.Fatal("later range stream lost Content-Range")
				}
			}
		})
	}
}

func TestGetPartPreBodyZeroLengthSuccess(t *testing.T) {
	response := serveFaultGetPart(t, []scriptedGetPartStep{{err: io.EOF}}, 0, "", true)
	if response.Code != http.StatusOK || response.Body.Len() != 0 {
		t.Fatalf("zero-length pre-body status = %d body=%q", response.Code, response.Body.String())
	}
	if got := getPartWireHeader(response.Header(), "Content-Length"); got != "0" {
		t.Fatalf("zero-length Content-Length = %q", got)
	}
}

type blockingGetPartReader struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *blockingGetPartReader) Read([]byte) (int, error) {
	r.once.Do(func() { close(r.started) })
	<-r.release
	return 0, errors.New("read canceled")
}

func TestGetPartSlowClientCancellationClosesReader(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseReader := func() { releaseOnce.Do(func() { close(release) }) }
	cleanupCalled := make(chan struct{})
	var cleanupOnce sync.Once
	layer := &faultGetPartObjectLayer{
		payload:      100,
		customReader: &blockingGetPartReader{started: started, release: release},
		cleanup: func() {
			cleanupOnce.Do(func() {
				close(cleanupCalled)
				releaseReader()
			})
		},
	}
	_, handler := newModernRouteApp(t, layer)
	ctx, cancel := context.WithCancel(context.Background())
	req, err := newTestRequest(http.MethodGet, "http://openstor.test/bucket/key?part=&partNumber=1&uploadId=upload-1", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	req = req.WithContext(ctx)
	req = setURLVarsOnRequest(req, map[string]string{"bucket": "bucket", "object": "key"})
	cred := serverState.activeCred
	if err = signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handler.GetPartHandler(rec, req)
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		releaseReader()
		<-done
		t.Fatal("handler never started reading")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		releaseReader()
		<-done
		t.Fatal("handler did not stop after client cancellation")
	}
	select {
	case <-cleanupCalled:
	default:
		t.Fatal("reader cleanup did not run on client cancellation")
	}
}

type zeroProgressGetPartReader struct {
	started  chan struct{}
	once     sync.Once
	reads    atomic.Int64
	stop     chan struct{}
	stopOnce sync.Once
}

func (r *zeroProgressGetPartReader) Stop() {
	r.stopOnce.Do(func() { close(r.stop) })
}

func (r *zeroProgressGetPartReader) Read([]byte) (int, error) {
	r.reads.Add(1)
	if r.started != nil {
		r.once.Do(func() { close(r.started) })
	}
	select {
	case <-r.stop:
		return 0, errors.New("zero-progress reader stopped")
	default:
	}
	return 0, nil
}

func startFaultGetPartHandler(t *testing.T, ctx context.Context, reader io.Reader, payload int64, rangeHeader string) (*httptest.ResponseRecorder, chan struct{}) {
	t.Helper()
	layer := &faultGetPartObjectLayer{payload: payload, customReader: reader}
	_, handler := newModernRouteApp(t, layer)
	req, err := newTestRequest(http.MethodGet, "http://openstor.test/bucket/key?part=&partNumber=1&uploadId=upload-1", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	req = req.WithContext(ctx)
	if rangeHeader != "" {
		req.Header.Set("Range", rangeHeader)
	}
	req = setURLVarsOnRequest(req, map[string]string{"bucket": "bucket", "object": "key"})
	cred := serverState.activeCred
	if err = signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handler.GetPartHandler(rec, req)
		close(done)
	}()
	return rec, done
}

func TestGetPartPreflightNoProgressAndCancellation(t *testing.T) {
	t.Run("bounded-no-progress-full", func(t *testing.T) {
		reader := &zeroProgressGetPartReader{stop: make(chan struct{})}
		defer reader.Stop()
		rec, done := startFaultGetPartHandler(t, context.Background(), reader, 100, "")
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			reader.Stop()
			t.Fatal("GetPart preflight spun on repeated (0,nil) reads")
		}
		if rec.Code == http.StatusOK || rec.Code == http.StatusPartialContent {
			t.Fatalf("zero-progress full status = %d: %s", rec.Code, rec.Body.String())
		}
		assertGetPartErrorNoSuccessHeaders(t, rec)
		if got := reader.reads.Load(); got == 0 || got > 1024 {
			t.Fatalf("zero-progress full read attempts = %d, want bounded nonzero", got)
		}
	})

	t.Run("bounded-no-progress-range", func(t *testing.T) {
		reader := &zeroProgressGetPartReader{stop: make(chan struct{})}
		defer reader.Stop()
		rec, done := startFaultGetPartHandler(t, context.Background(), reader, 100, "bytes=0-9")
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			reader.Stop()
			t.Fatal("GetPart ranged preflight spun on repeated (0,nil) reads")
		}
		if rec.Code == http.StatusOK || rec.Code == http.StatusPartialContent {
			t.Fatalf("zero-progress range status = %d: %s", rec.Code, rec.Body.String())
		}
		assertGetPartErrorNoSuccessHeaders(t, rec)
		if got := reader.reads.Load(); got == 0 || got > 1024 {
			t.Fatalf("zero-progress range read attempts = %d, want bounded nonzero", got)
		}
	})

	t.Run("context-cancellation-stops-preflight", func(t *testing.T) {
		reader := &zeroProgressGetPartReader{started: make(chan struct{}), stop: make(chan struct{})}
		defer reader.Stop()
		ctx, cancel := context.WithCancel(context.Background())
		rec, done := startFaultGetPartHandler(t, ctx, reader, 100, "")
		select {
		case <-reader.started:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatal("GetPart preflight never read")
		}
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			reader.Stop()
			t.Fatal("GetPart preflight ignored context cancellation")
		}
		if rec.Code == http.StatusOK || rec.Code == http.StatusPartialContent {
			t.Fatalf("canceled preflight status = %d: %s", rec.Code, rec.Body.String())
		}
		assertGetPartErrorNoSuccessHeaders(t, rec)
	})
}
