// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestGetPartNullVersionAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		_ = context.Background()
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		client.versioning("Suspended")
		key := "null-version-getpart-" + backend
		initiation, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
		payload := []byte("null-version-part-payload")
		part, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, payload)

		versionIncomplete := consoleReviewUser(t, obj, "getpart-null-vi-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObjectVersion","s3:GetIncompleteUpload"],"Resource":["arn:aws:s3:::`+bucket+`/*"]}]}`)
		currentIncomplete := consoleReviewUser(t, obj, "getpart-null-ci-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetIncompleteUpload"],"Resource":["arn:aws:s3:::`+bucket+`/*"]}]}`)
		conditionNull := consoleReviewUser(t, obj, "getpart-null-cond-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObjectVersion","s3:GetIncompleteUpload"],"Resource":["arn:aws:s3:::`+bucket+`/*"],"Condition":{"StringEquals":{"s3:versionid":"null"}}}]}`)
		conditionWrong := consoleReviewUser(t, obj, "getpart-null-wrong-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObjectVersion","s3:GetIncompleteUpload"],"Resource":["arn:aws:s3:::`+bucket+`/*"],"Condition":{"StringEquals":{"s3:versionid":"00000000-0000-0000-0000-0000000000bb"}}}]}`)
		versionOnly := consoleReviewUser(t, obj, "getpart-null-versiononly-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObjectVersion"],"Resource":["arn:aws:s3:::`+bucket+`/*"]}]}`)
		currentOnly := consoleReviewUser(t, obj, "getpart-null-currentonly-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::`+bucket+`/*"]}]}`)

		for _, tc := range []struct {
			name        string
			user        auth.Credentials
			queryVer    string
			wantStatus  int
			wantBody    string
			wantStatusH string
		}{
			{name: "progress-version-incomplete", user: versionIncomplete, wantStatus: 200, wantBody: string(payload), wantStatusH: "IN_PROGRESS"},
			{name: "progress-version-incomplete-query-null", user: versionIncomplete, queryVer: types.NullVersionID, wantStatus: 200, wantBody: string(payload), wantStatusH: "IN_PROGRESS"},
			{name: "progress-current-denied", user: currentIncomplete, wantStatus: 403},
			{name: "progress-condition-null", user: conditionNull, wantStatus: 200, wantBody: string(payload), wantStatusH: "IN_PROGRESS"},
			{name: "progress-condition-wrong", user: conditionWrong, wantStatus: 403},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				extra := map[string][]string{}
				if tc.queryVer != "" {
					extra["versionId"] = []string{tc.queryVer}
				}
				req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, 1, extra), tc.user, nil)
				response := serveGetPartWireRequest(t, router, req)
				if response.Code != tc.wantStatus {
					t.Fatalf("%s %s status = %d, want %d: %s", backend, tc.name, response.Code, tc.wantStatus, response.Body.String())
				}
				if tc.wantStatus == 200 {
					if response.Body.String() != tc.wantBody || getPartWireHeader(response.Header(), "x-amz-multipart-upload-status") != tc.wantStatusH {
						t.Fatalf("%s %s body=%q status=%q", backend, tc.name, response.Body.String(), getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"))
					}
					if got := getPartWireHeader(response.Header(), "x-amz-version-id"); got != types.NullVersionID {
						t.Fatalf("%s %s version header = %q, want null", backend, tc.name, got)
					}
				}
			})
		}

		if response := client.complete(key, initiation.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{part}, nil); response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s null completion = %d: %s", backend, response.Code, response.Body.String())
		}
		for _, tc := range []struct {
			name       string
			user       auth.Credentials
			queryVer   string
			wantStatus int
		}{
			{name: "completed-version", user: versionOnly, wantStatus: 200},
			{name: "completed-version-query-null", user: versionOnly, queryVer: types.NullVersionID, wantStatus: 200},
			{name: "completed-condition-null", user: conditionNull, wantStatus: 200},
			{name: "completed-condition-wrong", user: conditionWrong, wantStatus: 403},
			{name: "completed-current-denied", user: currentOnly, wantStatus: 403},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				extra := map[string][]string{}
				if tc.queryVer != "" {
					extra["versionId"] = []string{tc.queryVer}
				}
				req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, initiation.UploadID, 1, extra), tc.user, nil)
				response := serveGetPartWireRequest(t, router, req)
				if response.Code != tc.wantStatus {
					t.Fatalf("%s %s status = %d, want %d: %s", backend, tc.name, response.Code, tc.wantStatus, response.Body.String())
				}
				if tc.wantStatus == 200 {
					if response.Body.String() != string(payload) || getPartWireHeader(response.Header(), "x-amz-multipart-upload-status") != "COMPLETED" {
						t.Fatalf("%s %s completed body=%q status=%q", backend, tc.name, response.Body.String(), getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"))
					}
					if got := getPartWireHeader(response.Header(), "x-amz-version-id"); got != types.NullVersionID {
						t.Fatalf("%s %s completed version = %q, want null", backend, tc.name, got)
					}
				}
			})
		}
	}, nil)
}

func TestGetPartAnonymousBucketPolicy(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		progressKey := "anon-progress-" + backend
		progressID, progressPayload, _ := initGetPartWireUpload(t, obj, bucket, progressKey, types.ObjectOptions{})
		completedKey := "anon-completed-" + backend
		completedID, completedPayload, completedPart := initGetPartWireUpload(t, obj, bucket, completedKey, types.ObjectOptions{})
		completeGetPartWireUpload(t, obj, bucket, completedKey, completedID, completedPart, types.ObjectOptions{})

		anonymousGET := func(t *testing.T, target string) *httptest.ResponseRecorder {
			t.Helper()
			req, err := newTestRequest(http.MethodGet, target, 0, nil)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			return rec
		}
		setPolicy := func(t *testing.T, allow ...string) {
			t.Helper()
			document := modernDeleteItemDocument(t, bucket, allow, nil, "", true)
			if err := globalBucketMetadataSys.Update(bucket, bucketPolicyConfig, []byte(document)); err != nil {
				t.Fatal(err)
			}
		}

		// Default deny before any anonymous policy.
		response := anonymousGET(t, getPartTarget(bucket, completedKey, completedID, 1, nil))
		if response.Code != http.StatusForbidden {
			t.Fatalf("%s anonymous no-policy GetPart = %d: %s", backend, response.Code, response.Body.String())
		}

		setPolicy(t, "s3:GetObject")
		response = anonymousGET(t, getPartTarget(bucket, completedKey, completedID, 1, nil))
		if response.Code != http.StatusOK || response.Body.String() != completedPayload {
			t.Fatalf("%s anonymous completed GetPart = %d %q: %s", backend, response.Code, response.Body.String(), response.Body.String())
		}
		if got := getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"); got != "COMPLETED" {
			t.Fatalf("%s anonymous completed upload status = %q", backend, got)
		}
		response = anonymousGET(t, getPartTarget(bucket, progressKey, progressID, 1, nil))
		if response.Code != http.StatusForbidden {
			t.Fatalf("%s anonymous in-progress GetObject-only = %d: %s", backend, response.Code, response.Body.String())
		}
		response = anonymousGET(t, getPartTarget(bucket, "missing-anon-"+backend, "missing-upload", 1, nil))
		if response.Code != http.StatusForbidden {
			t.Fatalf("%s anonymous missing GetObject-only = %d: %s", backend, response.Code, response.Body.String())
		}

		setPolicy(t, "s3:GetObject", "s3:GetIncompleteUpload")
		response = anonymousGET(t, getPartTarget(bucket, progressKey, progressID, 1, nil))
		if response.Code != http.StatusOK || response.Body.String() != progressPayload {
			t.Fatalf("%s anonymous in-progress GetPart = %d %q: %s", backend, response.Code, response.Body.String(), response.Body.String())
		}
		if got := getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"); got != "IN_PROGRESS" {
			t.Fatalf("%s anonymous in-progress upload status = %q", backend, got)
		}
		response = anonymousGET(t, getPartTarget(bucket, "missing-anon-"+backend, "missing-upload", 1, nil))
		if response.Code != http.StatusForbidden {
			t.Fatalf("%s anonymous missing without version permission = %d: %s", backend, response.Code, response.Body.String())
		}

		setPolicy(t, "s3:GetObject", "s3:GetObjectVersion", "s3:GetIncompleteUpload")
		response = anonymousGET(t, getPartTarget(bucket, "missing-anon-"+backend, "missing-upload", 1, nil))
		if response.Code != http.StatusNotFound || getPartWireErrorCode(t, response) != "NoSuchUpload" {
			t.Fatalf("%s anonymous authorized missing = %d %s, want NoSuchUpload", backend, response.Code, response.Body.String())
		}
		_ = credentials
	}, nil)
}
