// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func enableCompletedPartCompression(t *testing.T, enabled bool) {
	t.Helper()
	globalCompressConfigMu.Lock()
	saved := globalCompressConfig
	globalCompressConfig.Enabled = enabled
	globalCompressConfig.AllowEncrypted = true
	globalCompressConfig.Extensions = nil
	globalCompressConfig.MimeTypes = nil
	globalCompressConfigMu.Unlock()
	t.Cleanup(func() {
		globalCompressConfigMu.Lock()
		globalCompressConfig = saved
		globalCompressConfigMu.Unlock()
	})
}

func TestGetPartCompletedLogicalMarkerSelfCopyRanges(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		partOne := bytes.Repeat([]byte("0123456789abcdef"), 5*1024*1024/16)
		partTwo := []byte("logical-marker-second-part-payload")
		payload := append(append([]byte(nil), partOne...), partTwo...)

		run := func(t *testing.T, encrypted bool) {
			if encrypted {
				oldKMS := GlobalKMS
				oldTLS := globalIsTLS
				GlobalKMS = conditionalMatchTestKMS(t)
				globalIsTLS = true
				defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()
			}
			key := "marker-" + backend + "-" + strconv.FormatBool(encrypted)
			client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
			if backend != FSTestStr {
				client.versioning("Enabled")
			}
			initiation, _ := client.create(key, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
			first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, partOne)
			second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC32C, checksum.FULL_OBJECT, partTwo)
			if response := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil); response.Code != http.StatusOK || responseContainsError(response) {
				t.Fatalf("%s completion = %d: %s", backend, response.Code, response.Body.String())
			}
			headers := map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				amzChecksumAlgorithm:       "CRC64NVME",
				xhttp.AmzStorageClass:      "REDUCED_REDUNDANCY",
				"X-Amz-Meta-MarkerCopy":    "yes",
			}
			if encrypted {
				headers[xhttp.AmzServerSideEncryption] = xhttp.AmzEncryptionAES
			}
			if response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, headers); response.Code != http.StatusOK || responseContainsError(response) {
				t.Fatalf("%s self-copy = %d: %s", backend, response.Code, response.Body.String())
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			marker := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey)
			if marker == "" {
				t.Fatalf("%s self-copy did not produce logical marker: %#v", backend, after.UserDefined)
			}
			if encrypted && after.UserDefined[types.ReservedMetadataPrefix+"compression"] != "" {
				t.Fatalf("%s encrypted marker unexpectedly compressed", backend)
			}
			if backend != FSTestStr && len(after.Parts) != 1 {
				t.Fatalf("%s compacted self-copy physical parts = %d, want 1", backend, len(after.Parts))
			}
			versionID := after.VersionID
			if backend == FSTestStr {
				versionID = ""
			}

			for _, part := range []struct {
				number  int
				payload []byte
			}{{1, partOne}, {2, partTwo}} {
				extra := url.Values{}
				if versionID != "" {
					extra.Set("versionId", versionID)
				}
				req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, part.number, extra), credentials, http.Header{"x-amz-checksum-mode": {"ENABLED"}})
				response := serveGetPartWireRequest(t, router, req)
				if response.Code != http.StatusOK {
					t.Fatalf("%s encrypted=%v part %d status = %d: %s", backend, encrypted, part.number, response.Code, response.Body.String())
				}
				if !bytes.Equal(response.Body.Bytes(), part.payload) {
					t.Fatalf("%s encrypted=%v part %d body len=%d want=%d", backend, encrypted, part.number, response.Body.Len(), len(part.payload))
				}
				if got := getPartWireHeader(response.Header(), xhttp.ContentLength); got != strconv.Itoa(len(part.payload)) {
					t.Fatalf("%s encrypted=%v part %d Content-Length = %q, want %d", backend, encrypted, part.number, got, len(part.payload))
				}
				if got := getPartWireHeader(response.Header(), xhttp.ContentRange); got != "" {
					t.Fatalf("%s encrypted=%v part %d unexpected Content-Range %q", backend, encrypted, part.number, got)
				}
				if got := getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"); got != "COMPLETED" {
					t.Fatalf("%s encrypted=%v part %d upload status = %q", backend, encrypted, part.number, got)
				}
				if encrypted {
					if got := getPartWireHeader(response.Header(), xhttp.AmzServerSideEncryption); got != xhttp.AmzEncryptionAES {
						t.Fatalf("%s encrypted=%v part %d SSE header = %q", backend, encrypted, part.number, got)
					}
				}
				if got := getPartWireHeader(response.Header(), checksum.CRC64NVME.Header()); got == "" {
					t.Fatalf("%s encrypted=%v part %d missing part checksum header", backend, encrypted, part.number)
				}
				if len(part.payload) < 15 {
					continue
				}
				rangeHeaders := http.Header{xhttp.Range: {"bytes=5-14"}}
				rangeReq := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, part.number, extra), credentials, rangeHeaders)
				rangeResponse := serveGetPartWireRequest(t, router, rangeReq)
				if rangeResponse.Code != http.StatusPartialContent {
					t.Fatalf("%s encrypted=%v part %d range status = %d: %s", backend, encrypted, part.number, rangeResponse.Code, rangeResponse.Body.String())
				}
				if !bytes.Equal(rangeResponse.Body.Bytes(), part.payload[5:15]) {
					t.Fatalf("%s encrypted=%v part %d range body len=%d", backend, encrypted, part.number, rangeResponse.Body.Len())
				}
				wantRange := "bytes 5-14/" + strconv.Itoa(len(part.payload))
				if got := getPartWireHeader(rangeResponse.Header(), xhttp.ContentRange); got != wantRange {
					t.Fatalf("%s encrypted=%v part %d Content-Range = %q, want %q", backend, encrypted, part.number, got, wantRange)
				}
				if got := getPartWireHeader(rangeResponse.Header(), xhttp.ContentLength); got != "10" {
					t.Fatalf("%s encrypted=%v part %d range Content-Length = %q", backend, encrypted, part.number, got)
				}
			}
			_ = payload
		}

		t.Run(backend+"/plain", func(t *testing.T) { run(t, false) })
		t.Run(backend+"/encrypted", func(t *testing.T) { run(t, true) })
	}, nil)
}

func TestGetPartCompletedCompressedAndEncryptedMultipartRanges(t *testing.T) {
	enableCompletedPartCompression(t, true)
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		partOne := bytes.Repeat([]byte("compressible-part-one-payload-"), 5*1024*1024/30+1)[:5*1024*1024]
		partTwo := []byte("compressible-tail-part-two-payload")
		run := func(t *testing.T, encrypted bool) {
			if encrypted {
				oldKMS := GlobalKMS
				oldTLS := globalIsTLS
				GlobalKMS = conditionalMatchTestKMS(t)
				globalIsTLS = true
				defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()
			}
			key := "compressed-" + backend + "-" + strconv.FormatBool(encrypted) + ".txt"
			extra := map[string]string{xhttp.ContentType: "text/plain"}
			if encrypted {
				extra[xhttp.AmzServerSideEncryption] = xhttp.AmzEncryptionAES
			}
			client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket, extraHeaders: extra}
			initiation, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
			first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, partOne)
			second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC64NVME, checksum.FULL_OBJECT, partTwo)
			if response := client.complete(key, initiation.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil); response.Code != http.StatusOK || responseContainsError(response) {
				t.Fatalf("%s compressed encrypted=%v completion = %d: %s", backend, encrypted, response.Code, response.Body.String())
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.UserDefined[types.ReservedMetadataPrefix+"compression"] == "" {
				t.Fatalf("%s compressed encrypted=%v metadata lost compression: %#v", backend, encrypted, after.UserDefined)
			}
			if after.Size >= int64(len(partOne)+len(partTwo)) {
				t.Fatalf("%s compressed encrypted=%v object was not compressed: size=%d logical=%d", backend, encrypted, after.Size, len(partOne)+len(partTwo))
			}
			for _, part := range []struct {
				number  int
				payload []byte
			}{{1, partOne}, {2, partTwo}} {
				req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, part.number, nil), credentials, nil)
				response := serveGetPartWireRequest(t, router, req)
				if response.Code != http.StatusOK {
					t.Fatalf("%s compressed encrypted=%v part %d status = %d: %s", backend, encrypted, part.number, response.Code, response.Body.String())
				}
				if !bytes.Equal(response.Body.Bytes(), part.payload) {
					t.Fatalf("%s compressed encrypted=%v part %d body len=%d want=%d", backend, encrypted, part.number, response.Body.Len(), len(part.payload))
				}
				if got := getPartWireHeader(response.Header(), xhttp.ContentLength); got != strconv.Itoa(len(part.payload)) {
					t.Fatalf("%s compressed encrypted=%v part %d Content-Length = %q, want %d", backend, encrypted, part.number, got, len(part.payload))
				}
				rangeHeaders := http.Header{xhttp.Range: {"bytes=7-16"}}
				rangeReq := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, part.number, nil), credentials, rangeHeaders)
				rangeResponse := serveGetPartWireRequest(t, router, rangeReq)
				if rangeResponse.Code != http.StatusPartialContent {
					t.Fatalf("%s compressed encrypted=%v part %d range status = %d: %s", backend, encrypted, part.number, rangeResponse.Code, rangeResponse.Body.String())
				}
				if !bytes.Equal(rangeResponse.Body.Bytes(), part.payload[7:17]) {
					t.Fatalf("%s compressed encrypted=%v part %d range body mismatch", backend, encrypted, part.number)
				}
				wantRange := "bytes 7-16/" + strconv.Itoa(len(part.payload))
				if got := getPartWireHeader(rangeResponse.Header(), xhttp.ContentRange); got != wantRange {
					t.Fatalf("%s compressed encrypted=%v part %d Content-Range = %q, want %q", backend, encrypted, part.number, got, wantRange)
				}
				if got := getPartWireHeader(rangeResponse.Header(), xhttp.ContentLength); got != "10" {
					t.Fatalf("%s compressed encrypted=%v part %d range Content-Length = %q", backend, encrypted, part.number, got)
				}
			}
		}
		t.Run(backend+"/compressed", func(t *testing.T) { run(t, false) })
		t.Run(backend+"/compressed-encrypted", func(t *testing.T) { run(t, true) })
	}, nil)
	_ = strings.TrimSpace
}

func TestGetPartCompletedCompressedLogicalMarkerSelfCopyRanges(t *testing.T) {
	enableCompletedPartCompression(t, true)
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		partOne := bytes.Repeat([]byte("compressible-part-one-payload-"), 5*1024*1024/30+1)[:5*1024*1024]
		partTwo := []byte("compressed-marker-tail-part-two")
		key := "compressed-marker-" + backend + ".txt"
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket, extraHeaders: map[string]string{xhttp.ContentType: "text/plain"}}
		if backend != FSTestStr {
			client.versioning("Enabled")
		}
		initiation, _ := client.create(key, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
		first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, partOne)
		second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC32C, checksum.FULL_OBJECT, partTwo)
		if response := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil); response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s compressed marker source completion = %d: %s", backend, response.Code, response.Body.String())
		}
		source := requireCopyObjectMetadata(t, obj, bucket, key)
		if source.UserDefined[types.ReservedMetadataPrefix+"compression"] == "" {
			t.Fatalf("%s compressed marker source missing compression", backend)
		}
		response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
			xhttp.AmzCopySource:        "/" + bucket + "/" + key,
			xhttp.AmzMetadataDirective: "REPLACE",
			amzChecksumAlgorithm:       "CRC64NVME",
			"X-Amz-Meta-MarkerCopy":    "compressed",
		})
		if response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s compressed marker self-copy = %d: %s", backend, response.Code, response.Body.String())
		}
		after := requireCopyObjectMetadata(t, obj, bucket, key)
		if after.UserDefined[types.ReservedMetadataPrefix+"compression"] == "" ||
			types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey) == "" {
			t.Fatalf("%s compressed marker self-copy lost state: %#v", backend, after.UserDefined)
		}
		versionID := after.VersionID
		if backend == FSTestStr {
			versionID = ""
		}
		for _, part := range []struct {
			number  int
			payload []byte
		}{{1, partOne}, {2, partTwo}} {
			extra := url.Values{}
			if versionID != "" {
				extra.Set("versionId", versionID)
			}
			req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, part.number, extra), credentials, http.Header{"x-amz-checksum-mode": {"ENABLED"}})
			got := serveGetPartWireRequest(t, router, req)
			if got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), part.payload) {
				t.Fatalf("%s compressed marker part %d = %d len=%d: %s", backend, part.number, got.Code, got.Body.Len(), got.Body.String())
			}
			if value := getPartWireHeader(got.Header(), xhttp.ContentLength); value != strconv.Itoa(len(part.payload)) {
				t.Fatalf("%s compressed marker part %d Content-Length = %q, want %d", backend, part.number, value, len(part.payload))
			}
			rangeHeaders := http.Header{xhttp.Range: {"bytes=3-12"}}
			rangeReq := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, part.number, extra), credentials, rangeHeaders)
			rangeGot := serveGetPartWireRequest(t, router, rangeReq)
			if rangeGot.Code != http.StatusPartialContent || !bytes.Equal(rangeGot.Body.Bytes(), part.payload[3:13]) {
				t.Fatalf("%s compressed marker part %d range = %d %q", backend, part.number, rangeGot.Code, rangeGot.Body.String())
			}
			wantRange := "bytes 3-12/" + strconv.Itoa(len(part.payload))
			if value := getPartWireHeader(rangeGot.Header(), xhttp.ContentRange); value != wantRange {
				t.Fatalf("%s compressed marker part %d Content-Range = %q, want %q", backend, part.number, value, wantRange)
			}
		}
	}, nil)
}
