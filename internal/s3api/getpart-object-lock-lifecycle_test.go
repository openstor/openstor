// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

func TestGetPartObjectLockMetadataFiltering(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		retainUntil := time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339)
		lockMeta := map[string]string{
			strings.ToLower(xhttp.AmzObjectLockMode):            "GOVERNANCE",
			strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): retainUntil,
			strings.ToLower(xhttp.AmzObjectLockLegalHold):       "ON",
		}
		key := "lock-getpart-" + backend
		uploadID, payload, part := initGetPartWireUpload(t, obj, bucket, key, types.ObjectOptions{UserDefined: lockMeta})
		completeGetPartWireUpload(t, obj, bucket, key, uploadID, part, types.ObjectOptions{UserDefined: lockMeta})

		plainUser := consoleReviewUser(t, obj, "getpart-lock-plain-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::`+bucket+`/*"]}]}`)
		req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, uploadID, 1, nil), plainUser, nil)
		response := serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusOK || response.Body.String() != payload {
			t.Fatalf("%s plain GetPart = %d %q: %s", backend, response.Code, response.Body.String(), response.Body.String())
		}
		for _, header := range []string{xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate, xhttp.AmzObjectLockLegalHold} {
			if got := getPartWireHeader(response.Header(), header); got != "" {
				t.Fatalf("%s plain GetPart leaked %s=%q", backend, header, got)
			}
		}

		retentionUser := consoleReviewUser(t, obj, "getpart-lock-retention-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectRetention"],"Resource":["arn:aws:s3:::`+bucket+`/*"]}]}`)
		req = getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, uploadID, 1, nil), retentionUser, nil)
		response = serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusOK || response.Body.String() != payload {
			t.Fatalf("%s retention GetPart = %d: %s", backend, response.Code, response.Body.String())
		}
		if got := getPartWireHeader(response.Header(), xhttp.AmzObjectLockMode); got != "GOVERNANCE" {
			t.Fatalf("%s retention GetPart mode = %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), xhttp.AmzObjectLockRetainUntilDate); got != retainUntil {
			t.Fatalf("%s retention GetPart retain-until = %q, want %q", backend, got, retainUntil)
		}
		if got := getPartWireHeader(response.Header(), xhttp.AmzObjectLockLegalHold); got != "" {
			t.Fatalf("%s retention-only GetPart leaked legal hold %q", backend, got)
		}

		holdUser := consoleReviewUser(t, obj, "getpart-lock-hold-"+backend,
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectLegalHold"],"Resource":["arn:aws:s3:::`+bucket+`/*"]}]}`)
		req = getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, uploadID, 1, nil), holdUser, nil)
		response = serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusOK {
			t.Fatalf("%s hold GetPart = %d: %s", backend, response.Code, response.Body.String())
		}
		if got := getPartWireHeader(response.Header(), xhttp.AmzObjectLockMode); got != "" {
			t.Fatalf("%s hold-only GetPart leaked retention mode %q", backend, got)
		}
		if got := getPartWireHeader(response.Header(), xhttp.AmzObjectLockLegalHold); got != "ON" {
			t.Fatalf("%s hold GetPart legal-hold = %q", backend, got)
		}
		_ = credentials
	}, nil)
}

func TestGetPartLifecycleExpiryCompletedReads(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		lifecycleDoc := `<LifecycleConfiguration><Rule><ID>expire-getpart</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`
		if err := globalBucketMetadataSys.Update(bucket, bucketLifecycleConfig, []byte(lifecycleDoc)); err != nil {
			t.Fatal(err)
		}
		oldTime := time.Now().UTC().Add(-72 * time.Hour)
		expiredKey := "expired-getpart-" + backend
		expiredID, expiredPayload, expiredPart := initGetPartWireUpload(t, obj, bucket, expiredKey, types.ObjectOptions{MTime: oldTime})
		completeGetPartWireUpload(t, obj, bucket, expiredKey, expiredID, expiredPart, types.ObjectOptions{MTime: oldTime})

		req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, expiredKey, expiredID, 1, url.Values{}), credentials, http.Header{"x-amz-checksum-mode": {"ENABLED"}})
		response := serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusNotFound {
			t.Fatalf("%s expired completed GetPart = %d %s", backend, response.Code, response.Body.String())
		}
		if strings.Contains(response.Body.String(), expiredPayload) {
			t.Fatalf("%s expired completed GetPart leaked payload", backend)
		}
		for _, header := range []string{xhttp.ETag, xhttp.AmzVersionID, xhttp.ContentRange, "x-amz-multipart-upload-status"} {
			if got := getPartWireHeader(response.Header(), header); got != "" {
				t.Fatalf("%s expired completed GetPart leaked %s=%q", backend, header, got)
			}
		}

		freshKey := "fresh-getpart-" + backend
		freshTime := time.Now().UTC()
		freshID, freshPayload, freshPart := initGetPartWireUpload(t, obj, bucket, freshKey, types.ObjectOptions{MTime: freshTime})
		completeGetPartWireUpload(t, obj, bucket, freshKey, freshID, freshPart, types.ObjectOptions{MTime: freshTime})
		req = getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, freshKey, freshID, 1, nil), credentials, nil)
		response = serveGetPartWireRequest(t, router, req)
		if response.Code != http.StatusOK || response.Body.String() != freshPayload {
			t.Fatalf("%s fresh completed GetPart = %d %q", backend, response.Code, response.Body.String())
		}
		_ = context.Background
	}, nil)
}
