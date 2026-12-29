// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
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

func getPartTarget(bucket, object, uploadID string, partNumber int, extra url.Values) string {
	values := url.Values{}
	values.Set("part", "")
	values.Set("partNumber", strconv.Itoa(partNumber))
	values.Set("uploadId", uploadID)
	for key, list := range extra {
		for _, value := range list {
			values.Add(key, value)
		}
	}
	return "http://openstor.test/" + bucket + "/" + object + "?" + values.Encode()
}

func getPartWireHeader(header http.Header, name string) string {
	for key, values := range header {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return strings.Join(values, ",")
		}
	}
	return ""
}

func getPartWireRequest(t *testing.T, signature, method, target string, credentials auth.Credentials, headers http.Header) *http.Request {
	t.Helper()
	req := conditionalMatchRequest(t, signature, method, target, "", credentials, headers)
	return req
}

func serveGetPartWireRequest(t *testing.T, router http.Handler, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	return response
}

func getPartWireErrorCode(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	var apiError APIErrorResponse
	if err := xml.Unmarshal(response.Body.Bytes(), &apiError); err != nil {
		t.Fatalf("decode error body %q: %v", response.Body.String(), err)
	}
	return apiError.Code
}

func initGetPartWireUpload(t *testing.T, obj types.ObjectLayer, bucket, key string, opts types.ObjectOptions) (string, string, types.PartInfo) {
	t.Helper()
	initiation, err := obj.NewMultipartUpload(context.Background(), bucket, key, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("part-payload-" + key)
	part, err := obj.PutObjectPart(context.Background(), bucket, key, initiation.UploadID, 1,
		mustGetMultipartPutObjReader(t, 1, strings.NewReader(string(payload)), int64(len(payload)), "", "", nil), types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return initiation.UploadID, string(payload), part
}

func completeGetPartWireUpload(t *testing.T, obj types.ObjectLayer, bucket, key, uploadID string, part types.PartInfo, opts types.ObjectOptions) {
	t.Helper()
	_, err := obj.CompleteMultipartUpload(context.Background(), bucket, key, uploadID, []types.CompletePart{{
		PartNumber: 1, ETag: part.ETag, ChecksumCRC64NVME: part.Checksum,
	}}, opts)
	if err != nil {
		t.Fatal(err)
	}
}

func TestGetPartWireInProgressRangesHeadersAndErrors(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		const versionID = "00000000-0000-0000-0000-000000000051"
		uploadID, payload, part := initGetPartWireUpload(t, obj, bucket, "in-progress",
			types.ObjectOptions{Versioned: true, VersionID: versionID})

		req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "in-progress", uploadID, 1, url.Values{"versionId": {versionID}}), credentials, nil)
		response := serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusOK {
			t.Fatalf("%s in-progress status = %d: %s", backend, response.Code, response.Body.String())
		}
		if body := response.Body.String(); body != payload {
			t.Fatalf("%s body = %q, want %q", backend, body, payload)
		}
		if got := getPartWireHeader(response.Header(), xhttp.ETag); got != `"`+part.ETag+`"` {
			t.Fatalf("%s ETag = %q, want %q", backend, got, part.ETag)
		}
		if got := getPartWireHeader(response.Header(), xhttp.AmzVersionID); got != versionID {
			t.Fatalf("%s version = %q, want %q", backend, got, versionID)
		}
		if got := getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"); got != "IN_PROGRESS" {
			t.Fatalf("%s upload status = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), xhttp.AmzStorageClass); got == "" {
			t.Fatalf("%s missing storage-class header", backend)
		}
		if got := getPartWireHeader(response.Header(), xhttp.ContentLength); got != strconv.Itoa(len(payload)) {
			t.Fatalf("%s content-length = %q", backend, got)
		}

		rangeHeaders := http.Header{xhttp.Range: {"bytes=2-6"}}
		req = getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "in-progress", uploadID, 1, url.Values{"versionId": {versionID}}), credentials, rangeHeaders)
		response = serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusPartialContent {
			t.Fatalf("%s range status = %d: %s", backend, response.Code, response.Body.String())
		}
		if body := response.Body.String(); body != payload[2:7] {
			t.Fatalf("%s range body = %q, want %q", backend, body, payload[2:7])
		}
		if got := getPartWireHeader(response.Header(), xhttp.ContentRange); got != "bytes 2-6/"+strconv.Itoa(len(payload)) {
			t.Fatalf("%s Content-Range = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), xhttp.ContentLength); got != "5" {
			t.Fatalf("%s range content-length = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"); got != "IN_PROGRESS" {
			t.Fatalf("%s range upload status = %q", backend, got)
		}

		checksumHeaders := http.Header{"x-amz-checksum-mode": {"ENABLED"}}
		req = getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "in-progress", uploadID, 1, url.Values{"versionId": {versionID}}), credentials, checksumHeaders)
		response = serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusOK {
			t.Fatalf("%s checksum status = %d: %s", backend, response.Code, response.Body.String())
		}
		if got := getPartWireHeader(response.Header(), checksum.CRC64NVME.Header()); got != part.Checksum {
			t.Fatalf("%s part checksum = %q, want %q", backend, got, part.Checksum)
		}
		if got := getPartWireHeader(response.Header(), amzChecksumType); got != "FULL_OBJECT" {
			t.Fatalf("%s checksum type = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), amzChecksumAlgorithm); got != "CRC64NVME" {
			t.Fatalf("%s checksum algorithm = %q", backend, got)
		}

		// Unknown upload and unknown part are typed S3 errors.
		req = getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "in-progress", "00000000-0000-0000-0000-000000000099", 1, nil), credentials, nil)
		response = serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusNotFound || getPartWireErrorCode(t, response) != "NoSuchUpload" {
			t.Fatalf("%s unknown upload = %d %s", backend, response.Code, response.Body.String())
		}
		req = getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "in-progress", uploadID, 9, nil), credentials, nil)
		response = serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusNotFound || getPartWireErrorCode(t, response) != "NoSuchPart" {
			t.Fatalf("%s unknown part = %d %s", backend, response.Code, response.Body.String())
		}

		// Upload/query version conflict is rejected explicitly before data/headers.
		conflict := url.Values{"versionId": {"00000000-0000-0000-0000-000000000052"}}
		req = getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "in-progress", uploadID, 1, conflict), credentials, nil)
		response = serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusBadRequest || getPartWireErrorCode(t, response) != "InvalidArgument" {
			t.Fatalf("%s version conflict = %d %s", backend, response.Code, response.Body.String())
		}
		if getPartWireHeader(response.Header(), "x-amz-multipart-upload-status") != "" || getPartWireHeader(response.Header(), xhttp.ETag) != "" {
			t.Fatalf("%s conflict leaked part headers: %v", backend, response.Header())
		}

		// SSE-C GetPart must be rejected explicitly.
		rawKey := make([]byte, 32)
		md5sum := md5.Sum(rawKey)
		ssecHeaders := http.Header{
			xhttp.AmzServerSideEncryptionCustomerAlgorithm: {"AES256"},
			xhttp.AmzServerSideEncryptionCustomerKey:       {base64.StdEncoding.EncodeToString(rawKey)},
			xhttp.AmzServerSideEncryptionCustomerKeyMD5:    {base64.StdEncoding.EncodeToString(md5sum[:])},
		}
		req = getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "in-progress", uploadID, 1, nil), credentials, ssecHeaders)
		response = serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("%s SSE-C status = %d: %s", backend, response.Code, response.Body.String())
		}
		if strings.Contains(response.Body.String(), payload) {
			t.Fatalf("%s SSE-C leaked payload", backend)
		}
	}, nil)
}

func TestGetPartWireZeroLengthCompletedPart(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		key := "zero-length-" + backend
		initiation, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
		part, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, []byte{})

		req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, 1, nil), credentials, http.Header{"x-amz-checksum-mode": {"ENABLED"}})
		response := serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusOK || response.Body.Len() != 0 {
			t.Fatalf("%s in-progress zero part = %d %q: %s", backend, response.Code, response.Body.String(), response.Body.String())
		}
		if got := getPartWireHeader(response.Header(), xhttp.ContentLength); got != "0" {
			t.Fatalf("%s in-progress zero part Content-Length = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"); got != "IN_PROGRESS" {
			t.Fatalf("%s in-progress zero part status = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), xhttp.ETag); got != `"`+part.ETag+`"` {
			t.Fatalf("%s in-progress zero part ETag = %q, want %q", backend, got, part.ETag)
		}
		for _, rangeHeader := range []string{"bytes=0-0", "bytes=-5"} {
			rangeReq := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, 1, nil), credentials, http.Header{xhttp.Range: {rangeHeader}})
			rangeResponse := serveGetPartWireRequest(t, router, rangeReq)
			if rangeResponse.Code != http.StatusRequestedRangeNotSatisfiable || getPartWireErrorCode(t, rangeResponse) != "InvalidRange" {
				t.Fatalf("%s in-progress zero part range %q = %d %s", backend, rangeHeader, rangeResponse.Code, rangeResponse.Body.String())
			}
			if getPartWireHeader(rangeResponse.Header(), xhttp.ContentRange) != "" {
				t.Fatalf("%s in-progress zero part range %q leaked Content-Range %q", backend, rangeHeader, getPartWireHeader(rangeResponse.Header(), xhttp.ContentRange))
			}
		}

		if response := client.complete(key, initiation.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{part}, nil); response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s zero part completion = %d: %s", backend, response.Code, response.Body.String())
		}
		req = getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, 1, nil), credentials, http.Header{"x-amz-checksum-mode": {"ENABLED"}})
		response = serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusOK || response.Body.Len() != 0 {
			t.Fatalf("%s completed zero part = %d %q: %s", backend, response.Code, response.Body.String(), response.Body.String())
		}
		if got := getPartWireHeader(response.Header(), xhttp.ContentLength); got != "0" {
			t.Fatalf("%s completed zero part Content-Length = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"); got != "COMPLETED" {
			t.Fatalf("%s completed zero part status = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), xhttp.ETag); got != `"`+part.ETag+`"` {
			t.Fatalf("%s completed zero part ETag = %q, want %q", backend, got, part.ETag)
		}
		if got := getPartWireHeader(response.Header(), checksum.CRC64NVME.Header()); got != part.Checksum {
			t.Fatalf("%s completed zero part checksum = %q, want %q", backend, got, part.Checksum)
		}
		for _, rangeHeader := range []string{"bytes=0-0", "bytes=-5"} {
			rangeReq := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, 1, nil), credentials, http.Header{xhttp.Range: {rangeHeader}})
			rangeResponse := serveGetPartWireRequest(t, router, rangeReq)
			if rangeResponse.Code != http.StatusRequestedRangeNotSatisfiable || getPartWireErrorCode(t, rangeResponse) != "InvalidRange" {
				t.Fatalf("%s completed zero part range %q = %d %s", backend, rangeHeader, rangeResponse.Code, rangeResponse.Body.String())
			}
			if getPartWireHeader(rangeResponse.Header(), xhttp.ContentRange) != "" {
				t.Fatalf("%s completed zero part range %q leaked Content-Range %q", backend, rangeHeader, getPartWireHeader(rangeResponse.Header(), xhttp.ContentRange))
			}
		}
	}, nil)
}

func TestGetPartWireCompletedRead(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		const versionID = "00000000-0000-0000-0000-000000000061"
		opts := types.ObjectOptions{Versioned: true, VersionID: versionID}
		uploadID, payload, part := initGetPartWireUpload(t, obj, bucket, "completed", opts)
		completeGetPartWireUpload(t, obj, bucket, "completed", uploadID, part, opts)

		req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "completed", uploadID, 1, url.Values{"versionId": {versionID}}), credentials, http.Header{"x-amz-checksum-mode": {"ENABLED"}})
		response := serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusOK {
			t.Fatalf("%s completed status = %d: %s", backend, response.Code, response.Body.String())
		}
		if body := response.Body.String(); body != payload {
			t.Fatalf("%s completed body = %q", backend, body)
		}
		if got := getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"); got != "COMPLETED" {
			t.Fatalf("%s completed upload status = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), xhttp.ETag); got != `"`+part.ETag+`"` {
			t.Fatalf("%s completed ETag = %q, want %q", backend, got, part.ETag)
		}
		if got := getPartWireHeader(response.Header(), xhttp.AmzVersionID); got != versionID {
			t.Fatalf("%s completed version = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), checksum.CRC64NVME.Header()); got != part.Checksum {
			t.Fatalf("%s completed part checksum = %q, want %q", backend, got, part.Checksum)
		}
	}, nil)
}

func TestGetPartWireUnknownAndSSECNoLeak(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		// Missing upload returns NoSuchUpload without a part body.
		req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "missing", "missing-upload", 1, nil), credentials, nil)
		response := serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusNotFound || getPartWireErrorCode(t, response) != "NoSuchUpload" {
			t.Fatalf("%s missing upload = %d %s", backend, response.Code, response.Body.String())
		}
		if getPartWireHeader(response.Header(), xhttp.ETag) != "" || getPartWireHeader(response.Header(), xhttp.AmzVersionID) != "" {
			t.Fatalf("%s missing upload leaked headers: %v", backend, response.Header())
		}
	}, nil)
}

func TestGetPartWireSSES3(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if !obj.IsEncryptionSupported() {
			t.Skip("encryption unsupported")
		}
		oldKMS := GlobalKMS
		oldTLS := globalIsTLS
		GlobalKMS = conditionalMatchTestKMS(t)
		globalIsTLS = true
		defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()

		key := "sse-s3-part"
		url := "http://openstor.test/" + bucket + "/" + key
		headers := http.Header{xhttp.AmzServerSideEncryption: {xhttp.AmzEncryptionAES}}
		initResponse := httptest.NewRecorder()
		router.ServeHTTP(initResponse, conditionalMatchRequest(t, "v4", http.MethodPost, url+"?uploads=", "", credentials, headers))
		if initResponse.Code != http.StatusOK {
			t.Fatalf("%s init = %d %s", backend, initResponse.Code, initResponse.Body.String())
		}
		var created struct {
			UploadID string `xml:"UploadId"`
		}
		if err := xml.Unmarshal(initResponse.Body.Bytes(), &created); err != nil || created.UploadID == "" {
			t.Fatalf("%s decode init: %v %s", backend, err, initResponse.Body.String())
		}
		payload := "encrypted-part-payload"
		partURL := getPutObjectPartURL("http://openstor.test", bucket, key, created.UploadID, "1")
		partResponse := httptest.NewRecorder()
		router.ServeHTTP(partResponse, conditionalMatchRequest(t, "v4", http.MethodPut, partURL, payload, credentials, headers))
		if partResponse.Code != http.StatusOK {
			t.Fatalf("%s upload part = %d %s", backend, partResponse.Code, partResponse.Body.String())
		}
		partETag := conditionalMatchResponseHeader(partResponse.Header(), xhttp.ETag)

		req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, created.UploadID, 1, nil), credentials, nil)
		response := serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusOK {
			t.Fatalf("%s SSE-S3 GetPart = %d %s", backend, response.Code, response.Body.String())
		}
		if response.Body.String() != payload {
			t.Fatalf("%s SSE-S3 body = %q, want %q", backend, response.Body.String(), payload)
		}
		if got := getPartWireHeader(response.Header(), xhttp.ETag); got != partETag {
			t.Fatalf("%s SSE-S3 ETag = %q, want %q", backend, got, partETag)
		}
		if got := getPartWireHeader(response.Header(), xhttp.AmzServerSideEncryption); got != xhttp.AmzEncryptionAES {
			t.Fatalf("%s SSE-S3 response header = %q", backend, got)
		}

		rangeReq := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, created.UploadID, 1, nil), credentials, http.Header{xhttp.Range: {"bytes=2-6"}})
		rangeResponse := serveGetPartWireRequest(t, router, rangeReq)
		if rangeResponse.Code != http.StatusPartialContent || rangeResponse.Body.String() != payload[2:7] {
			t.Fatalf("%s SSE-S3 range = %d %q", backend, rangeResponse.Code, rangeResponse.Body.String())
		}

		completePayload := `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>` + partETag +
			`</ETag><ChecksumCRC64NVME>` + conditionalMatchResponseHeader(partResponse.Header(), checksum.CRC64NVME.Header()) +
			`</ChecksumCRC64NVME></Part></CompleteMultipartUpload>`
		completeResponse := httptest.NewRecorder()
		router.ServeHTTP(completeResponse, conditionalMatchRequest(t, "v4", http.MethodPost,
			getCompleteMultipartUploadURL("http://openstor.test", bucket, key, created.UploadID), completePayload, credentials, headers))
		if completeResponse.Code != http.StatusOK || strings.Contains(completeResponse.Body.String(), "<Error>") {
			t.Fatalf("%s SSE-S3 complete = %d %s", backend, completeResponse.Code, completeResponse.Body.String())
		}
		req = getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, created.UploadID, 1, nil), credentials, http.Header{"x-amz-checksum-mode": {"ENABLED"}})
		response = serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusOK || response.Body.String() != payload {
			t.Fatalf("%s SSE-S3 completed = %d %q", backend, response.Code, response.Body.String())
		}
		if got := getPartWireHeader(response.Header(), xhttp.ETag); got != partETag {
			t.Fatalf("%s SSE-S3 completed ETag = %q, want %q", backend, got, partETag)
		}
		if got := getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"); got != "COMPLETED" {
			t.Fatalf("%s SSE-S3 completed status = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), checksum.CRC64NVME.Header()); got != conditionalMatchResponseHeader(partResponse.Header(), checksum.CRC64NVME.Header()) {
			t.Fatalf("%s SSE-S3 completed checksum = %q", backend, got)
		}
	}, nil)
}
