// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
)

func TestGetPartAuthorizationDoesNotDiscloseStoredSSECOrProgress(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		progressKey := "auth-progress-" + backend
		progressID, progressPayload, _ := initGetPartWireUpload(t, obj, bucket, progressKey, types.ObjectOptions{})

		versionedKey := "auth-version-progress-" + backend
		versionedInit := types.MultipartInitiation{}
		var err error
		versionedInit, err = obj.NewMultipartUpload(ctx, bucket, versionedKey, types.ObjectOptions{Versioned: true, VersionID: "00000000-0000-0000-0000-0000000000aa"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = obj.PutObjectPart(ctx, bucket, versionedKey, versionedInit.UploadID, 1,
			mustGetMultipartPutObjReader(t, 1, strings.NewReader("versioned-progress"), int64(len("versioned-progress")), "", "", nil), types.ObjectOptions{}); err != nil {
			t.Fatal(err)
		}

		ssecKey := "auth-ssec-" + backend
		ssec, err := obj.NewMultipartUpload(ctx, bucket, ssecKey, types.ObjectOptions{UserDefined: map[string]string{crypto.MetaSealedKeySSEC: "sealed"}})
		if err != nil {
			t.Fatal(err)
		}

		sseCProbeUser := consoleReviewUser(t, obj, "getpart-ssec-probe-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::`+bucket+`/*"]}]}`)
		ssecResp := serveGetPartWireRequest(t, router, getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, ssecKey, ssec.UploadID, 1, nil), sseCProbeUser, nil))
		if ssecResp.Code != http.StatusForbidden || getPartWireErrorCode(t, ssecResp) != "AccessDenied" {
			t.Fatalf("%s unauthorized stored SSE-C probe = %d %s, want 403 AccessDenied", backend, ssecResp.Code, ssecResp.Body.String())
		}
		if strings.Contains(ssecResp.Body.String(), "SSE-C") || getPartWireHeader(ssecResp.Header(), "x-amz-multipart-upload-status") != "" || getPartWireHeader(ssecResp.Header(), "ETag") != "" {
			t.Fatalf("%s unauthorized stored SSE-C probe leaked state: %v %s", backend, ssecResp.Header(), ssecResp.Body.String())
		}
		unknownResp := serveGetPartWireRequest(t, router, getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "missing-ssec-"+backend, "missing-upload", 1, nil), sseCProbeUser, nil))
		if unknownResp.Code != ssecResp.Code || getPartWireErrorCode(t, unknownResp) != getPartWireErrorCode(t, ssecResp) {
			t.Fatalf("%s unauthorized SSE-C vs unknown responses differ: ssec=%d/%s unknown=%d/%s", backend,
				ssecResp.Code, getPartWireErrorCode(t, ssecResp), unknownResp.Code, getPartWireErrorCode(t, unknownResp))
		}

		readOnlyUser := consoleReviewUser(t, obj, "getpart-progress-probe-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::`+bucket+`/*"]}]}`)
		progressResp := serveGetPartWireRequest(t, router, getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, progressKey, progressID, 1, nil), readOnlyUser, nil))
		if progressResp.Code != http.StatusForbidden || getPartWireErrorCode(t, progressResp) != "AccessDenied" {
			t.Fatalf("%s read-only progress probe = %d %s", backend, progressResp.Code, progressResp.Body.String())
		}
		if strings.Contains(progressResp.Body.String(), progressPayload) || getPartWireHeader(progressResp.Header(), "ETag") != "" {
			t.Fatalf("%s read-only progress probe leaked upload data/headers: %v %s", backend, progressResp.Header(), progressResp.Body.String())
		}
		readOnlyMissing := serveGetPartWireRequest(t, router, getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "missing-progress-"+backend, "missing-upload", 1, nil), readOnlyUser, nil))
		if readOnlyMissing.Code != progressResp.Code || getPartWireErrorCode(t, readOnlyMissing) != getPartWireErrorCode(t, progressResp) {
			t.Fatalf("%s read-only missing vs in-progress responses differ: progress=%d/%s missing=%d/%s", backend,
				progressResp.Code, getPartWireErrorCode(t, progressResp), readOnlyMissing.Code, getPartWireErrorCode(t, readOnlyMissing))
		}

		versionedIncompleteUser := consoleReviewUser(t, obj, "getpart-version-progress-probe-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetIncompleteUpload"],"Resource":["arn:aws:s3:::`+bucket+`/*"]}]}`)
		versionedProgress := serveGetPartWireRequest(t, router, getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, versionedKey, versionedInit.UploadID, 1, nil), versionedIncompleteUser, nil))
		if versionedProgress.Code != http.StatusForbidden || getPartWireErrorCode(t, versionedProgress) != "AccessDenied" {
			t.Fatalf("%s versioned progress probe = %d %s", backend, versionedProgress.Code, versionedProgress.Body.String())
		}
		versionedMissing := serveGetPartWireRequest(t, router, getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "missing-version-progress-"+backend, "missing-upload", 1, nil), versionedIncompleteUser, nil))
		if versionedMissing.Code != versionedProgress.Code || getPartWireErrorCode(t, versionedMissing) != getPartWireErrorCode(t, versionedProgress) {
			t.Fatalf("%s versioned missing vs progress responses differ: progress=%d/%s missing=%d/%s", backend,
				versionedProgress.Code, getPartWireErrorCode(t, versionedProgress), versionedMissing.Code, getPartWireErrorCode(t, versionedMissing))
		}

		allPermsUser := consoleReviewUser(t, obj, "getpart-all-perms-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectVersion","s3:GetIncompleteUpload"],"Resource":["arn:aws:s3:::`+bucket+`/*"]}]}`)
		authorizedMissing := serveGetPartWireRequest(t, router, getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "missing-authorized-"+backend, "missing-upload", 1, nil), allPermsUser, nil))
		if authorizedMissing.Code != http.StatusNotFound || getPartWireErrorCode(t, authorizedMissing) != "NoSuchUpload" {
			t.Fatalf("%s authorized missing upload = %d %s, want NoSuchUpload", backend, authorizedMissing.Code, authorizedMissing.Body.String())
		}
		authorizedSSEC := serveGetPartWireRequest(t, router, getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, ssecKey, ssec.UploadID, 1, nil), allPermsUser, nil))
		if authorizedSSEC.Code != http.StatusBadRequest || getPartWireErrorCode(t, authorizedSSEC) != "InvalidArgument" {
			t.Fatalf("%s authorized stored SSE-C = %d %s, want explicit 400 InvalidArgument", backend, authorizedSSEC.Code, authorizedSSEC.Body.String())
		}
		if credentials.AccessKey == "" {
			t.Fatal("test fixture missing root credentials")
		}
	}, nil)
}
