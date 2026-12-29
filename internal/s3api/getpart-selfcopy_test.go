// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestGetPartCompletedSelfCopyFSAndXL(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		key := "getpart-selfcopy-unversioned-" + backend
		payload := []byte("completed-self-copy-payload")
		initiation, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
		part, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, payload)
		if response := client.complete(key, initiation.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{part}, nil); response.Code != http.StatusOK {
			t.Fatalf("%s completion = %d: %s", backend, response.Code, response.Body.String())
		}
		response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
			xhttp.AmzCopySource:        "/" + bucket + "/" + key,
			xhttp.AmzMetadataDirective: "REPLACE",
			"X-Amz-Meta-SelfCopy":      "getpart",
		})
		if response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s self-copy = %d: %s", backend, response.Code, response.Body.String())
		}
		req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, 1, nil), credentials, nil)
		got := serveGetPartWireRequest(t, router, req)
		if got.Code != http.StatusOK || got.Body.String() != string(payload) {
			t.Fatalf("%s unversioned self-copy GetPart = %d %q: %s", backend, got.Code, got.Body.String(), got.Body.String())
		}
		if status := getPartWireHeader(got.Header(), "x-amz-multipart-upload-status"); status != "COMPLETED" {
			t.Fatalf("%s unversioned self-copy upload status = %q", backend, status)
		}
		if backend == FSTestStr {
			return
		}

		client.versioning("Enabled")
		versionedKey := "getpart-selfcopy-versioned-" + backend
		versionedPayload := []byte("versioned-self-copy-getpart-payload")
		vInitiation, _ := client.create(versionedKey, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
		vPart, _ := client.putPart(versionedKey, vInitiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, versionedPayload)
		if response := client.complete(versionedKey, vInitiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{vPart}, nil); response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s versioned completion = %d: %s", backend, response.Code, response.Body.String())
		}
		before := requireCopyObjectMetadata(t, obj, bucket, versionedKey)
		beforeIdentity := selfCopyDecodeIdentity(t, before.UserDefined)
		if beforeIdentity.UploadID != vInitiation.UploadID || before.VersionID == "" || before.VersionID == types.NullVersionID {
			t.Fatalf("%s source identity = %+v version=%q", backend, beforeIdentity, before.VersionID)
		}
		copyResponse := copyTestRequest(t, router, credentials, "/"+bucket+"/"+versionedKey, map[string]string{
			xhttp.AmzCopySource:        "/" + bucket + "/" + versionedKey,
			xhttp.AmzMetadataDirective: "REPLACE",
			"X-Amz-Meta-SelfCopy":      "versioned-getpart",
		})
		if copyResponse.Code != http.StatusOK || responseContainsError(copyResponse) {
			t.Fatalf("%s versioned self-copy = %d: %s", backend, copyResponse.Code, copyResponse.Body.String())
		}
		after := requireCopyObjectMetadata(t, obj, bucket, versionedKey)
		afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
		if afterIdentity.UploadID != beforeIdentity.UploadID || after.VersionID == before.VersionID || after.VersionID == "" || after.VersionID == types.NullVersionID {
			t.Fatalf("%s self-copy destination identity = %+v version=%q sourceVersion=%q", backend, afterIdentity, after.VersionID, before.VersionID)
		}
		oldInfo, err := obj.GetObjectInfo(ctx, bucket, versionedKey, types.ObjectOptions{Versioned: true, VersionID: before.VersionID})
		if err != nil {
			t.Fatal(err)
		}
		oldIdentity := selfCopyDecodeIdentity(t, oldInfo.UserDefined)
		if oldIdentity.UploadID != beforeIdentity.UploadID || oldIdentity.VersionID != before.VersionID {
			t.Fatalf("%s old version identity = %+v, want upload %q version %q", backend, oldIdentity, beforeIdentity.UploadID, before.VersionID)
		}

		for _, tc := range []struct {
			name       string
			queryVer   string
			wantVer    string
			wantStatus int
		}{
			{name: "default-current", wantVer: after.VersionID, wantStatus: http.StatusOK},
			{name: "explicit-new", queryVer: after.VersionID, wantVer: after.VersionID, wantStatus: http.StatusOK},
			{name: "explicit-old", queryVer: before.VersionID, wantVer: before.VersionID, wantStatus: http.StatusOK},
			{name: "unknown-version", queryVer: "00000000-0000-0000-0000-0000000000ff", wantStatus: http.StatusBadRequest},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				extra := url.Values{}
				if tc.queryVer != "" {
					extra.Set("versionId", tc.queryVer)
				}
				req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, versionedKey, vInitiation.UploadID, 1, extra), credentials, http.Header{"x-amz-checksum-mode": {"ENABLED"}})
				got := serveGetPartWireRequest(t, router, req)
				if got.Code != tc.wantStatus {
					t.Fatalf("%s %s GetPart = %d: %s", backend, tc.name, got.Code, got.Body.String())
				}
				if tc.wantStatus != http.StatusOK {
					if code := getPartWireErrorCode(t, got); code != "InvalidArgument" {
						t.Fatalf("%s %s error code = %q, want InvalidArgument", backend, tc.name, code)
					}
					return
				}
				if got.Body.String() != string(versionedPayload) {
					t.Fatalf("%s %s body = %q, want %q", backend, tc.name, got.Body.String(), versionedPayload)
				}
				if status := getPartWireHeader(got.Header(), "x-amz-multipart-upload-status"); status != "COMPLETED" {
					t.Fatalf("%s %s upload status = %q", backend, tc.name, status)
				}
				if ver := getPartWireHeader(got.Header(), xhttp.AmzVersionID); ver != tc.wantVer {
					t.Fatalf("%s %s version = %q, want %q", backend, tc.name, ver, tc.wantVer)
				}
				if checksumValue := getPartWireHeader(got.Header(), checksum.CRC32C.Header()); checksumValue != vPart.Checksum {
					t.Fatalf("%s %s part checksum = %q, want %q", backend, tc.name, checksumValue, vPart.Checksum)
				}
			})
		}

		// Once an unrelated version becomes current, two historical versions
		// still carry the same upload ID. GetPart must fail with a defined S3
		// error instead of a generic internal error.
		client.putObject(versionedKey, []byte("new-unrelated-current-version"))
		ambReq := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, versionedKey, vInitiation.UploadID, 1, nil), credentials, nil)
		ambGot := serveGetPartWireRequest(t, router, ambReq)
		if ambGot.Code != http.StatusNotFound || getPartWireErrorCode(t, ambGot) != "NoSuchUpload" {
			t.Fatalf("%s ambiguous upload = %d %s, want NoSuchUpload", backend, ambGot.Code, ambGot.Body.String())
		}
	}, nil)
}

func responseContainsError(response *httptest.ResponseRecorder) bool {
	return response.Code >= http.StatusBadRequest || len(response.Body.Bytes()) > 0 && containsErrorXML(response.Body.Bytes())
}

func containsErrorXML(body []byte) bool {
	for i := 0; i+7 <= len(body); i++ {
		if string(body[i:i+7]) == "<Error>" {
			return true
		}
	}
	return false
}
