// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestGetPartSignedNonRootIAMMatrix(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		const v1 = "00000000-0000-0000-0000-000000000071"
		const v2 = "00000000-0000-0000-0000-000000000072"
		unversionedID, unversionedPayload, _ := initGetPartWireUpload(t, obj, bucket, "iam-unversioned", types.ObjectOptions{})
		progressID, progressPayload, progressPart := initGetPartWireUpload(t, obj, bucket, "iam-progress", types.ObjectOptions{Versioned: true, VersionID: v1})
		completeID, completePayload, completePart := initGetPartWireUpload(t, obj, bucket, "iam-complete", types.ObjectOptions{Versioned: true, VersionID: v2})
		completeGetPartWireUpload(t, obj, bucket, "iam-complete", completeID, completePart, types.ObjectOptions{Versioned: true, VersionID: v2})
		_ = progressPart

		tests := []struct {
			name        string
			key         string
			uploadID    string
			queryVer    string
			allow, deny []string
			condition   string
			wantStatus  int
			wantBody    string
			wantStatusH string
		}{
			{name: "unversioned-progress-allow", key: "iam-unversioned", uploadID: unversionedID, allow: []string{"s3:GetObject", "s3:GetIncompleteUpload"}, wantStatus: 200, wantBody: unversionedPayload, wantStatusH: "IN_PROGRESS"},
			{name: "unversioned-progress-missing-read", key: "iam-unversioned", uploadID: unversionedID, allow: []string{"s3:GetIncompleteUpload"}, wantStatus: 403},
			{name: "unversioned-progress-missing-incomplete", key: "iam-unversioned", uploadID: unversionedID, allow: []string{"s3:GetObject"}, wantStatus: 403},
			{name: "unversioned-progress-version-action-denied", key: "iam-unversioned", uploadID: unversionedID, allow: []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}, wantStatus: 403},
			{name: "unversioned-progress-explicit-deny", key: "iam-unversioned", uploadID: unversionedID, allow: []string{"s3:GetObject", "s3:GetIncompleteUpload"}, deny: []string{"s3:GetIncompleteUpload"}, wantStatus: 403},

			{name: "versioned-progress-allow-resolved", key: "iam-progress", uploadID: progressID, allow: []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}, wantStatus: 200, wantBody: progressPayload, wantStatusH: "IN_PROGRESS"},
			{name: "versioned-progress-current-action-denied", key: "iam-progress", uploadID: progressID, allow: []string{"s3:GetObject", "s3:GetIncompleteUpload"}, wantStatus: 403},
			{name: "versioned-progress-missing-incomplete", key: "iam-progress", uploadID: progressID, allow: []string{"s3:GetObjectVersion"}, wantStatus: 403},
			{name: "versioned-progress-condition-match", key: "iam-progress", uploadID: progressID, allow: []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}, condition: `"StringEquals":{"s3:versionid":"` + v1 + `"}`, wantStatus: 200, wantBody: progressPayload, wantStatusH: "IN_PROGRESS"},
			{name: "versioned-progress-condition-mismatch", key: "iam-progress", uploadID: progressID, allow: []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}, condition: `"StringEquals":{"s3:versionid":"` + v2 + `"}`, wantStatus: 403},
			{name: "versioned-progress-query-match", key: "iam-progress", uploadID: progressID, queryVer: v1, allow: []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}, condition: `"StringEquals":{"s3:versionid":"` + v1 + `"}`, wantStatus: 200, wantBody: progressPayload, wantStatusH: "IN_PROGRESS"},

			{name: "completed-version-allow", key: "iam-complete", uploadID: completeID, allow: []string{"s3:GetObjectVersion"}, wantStatus: 200, wantBody: completePayload, wantStatusH: "COMPLETED"},
			{name: "completed-version-no-incomplete-needed", key: "iam-complete", uploadID: completeID, allow: []string{"s3:GetObjectVersion"}, condition: `"StringEquals":{"s3:versionid":"` + v2 + `"}`, wantStatus: 200, wantBody: completePayload, wantStatusH: "COMPLETED"},
			{name: "completed-version-current-denied", key: "iam-complete", uploadID: completeID, allow: []string{"s3:GetObject"}, wantStatus: 403},
			{name: "completed-version-incomplete-only-denied", key: "iam-complete", uploadID: completeID, allow: []string{"s3:GetIncompleteUpload"}, wantStatus: 403},
			{name: "completed-version-explicit-deny", key: "iam-complete", uploadID: completeID, allow: []string{"s3:GetObjectVersion"}, deny: []string{"s3:GetObjectVersion"}, wantStatus: 403},
			{name: "completed-version-condition-mismatch", key: "iam-complete", uploadID: completeID, allow: []string{"s3:GetObjectVersion"}, condition: `"StringEquals":{"s3:versionid":"` + v1 + `"}`, wantStatus: 403},
		}
		_ = ctx
		for index, test := range tests {
			name := backend + "/" + test.name
			t.Run(name, func(t *testing.T) {
				document := modernDeleteItemDocument(t, bucket, test.allow, test.deny, test.condition, false)
				user := consoleReviewUser(t, obj, "getpart-iam-"+backend+"-"+test.name+"-"+string(rune('a'+index%26)), document)
				extra := url.Values{}
				if test.queryVer != "" {
					extra.Set("versionId", test.queryVer)
				}
				req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, test.key, test.uploadID, 1, extra), user, nil)
				response := serveGetPartWireRequest(t, router, req)
				if response.Code != test.wantStatus {
					t.Fatalf("status = %d, want %d: %s", response.Code, test.wantStatus, response.Body.String())
				}
				payload := unversionedPayload
				switch test.key {
				case "iam-progress":
					payload = progressPayload
				case "iam-complete":
					payload = completePayload
				}
				if test.wantStatus == 200 {
					if response.Body.String() != test.wantBody {
						t.Fatalf("body = %q, want %q", response.Body.String(), test.wantBody)
					}
					if getPartWireHeader(response.Header(), "x-amz-multipart-upload-status") != test.wantStatusH {
						t.Fatalf("upload status header = %q, want %q", getPartWireHeader(response.Header(), "x-amz-multipart-upload-status"), test.wantStatusH)
					}
					return
				}
				if strings.Contains(response.Body.String(), payload) {
					t.Fatal("denied response leaked part data")
				}
				if code := getPartWireErrorCode(t, response); code != "AccessDenied" {
					t.Fatalf("error code = %q, want AccessDenied", code)
				}
				if getPartWireHeader(response.Header(), "x-amz-multipart-upload-status") != "" || getPartWireHeader(response.Header(), "ETag") != "" || getPartWireHeader(response.Header(), "x-amz-version-id") != "" {
					t.Fatalf("denied response leaked headers: %v", response.Header())
				}
			})
		}

		// Upload/query VersionId conflict is rejected before authorization and data.
		t.Run(backend+"/conflict-before-authorization", func(t *testing.T) {
			document := modernDeleteItemDocument(t, bucket, []string{"s3:GetObject", "s3:GetIncompleteUpload"}, nil, "", false)
			user := consoleReviewUser(t, obj, "getpart-iam-conflict-"+backend, document)
			extra := url.Values{"versionId": {"00000000-0000-0000-0000-000000000099"}}
			req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "iam-progress", progressID, 1, extra), user, nil)
			response := serveGetPartWireRequest(t, router, req)
			if response.Code != http.StatusBadRequest || getPartWireErrorCode(t, response) != "InvalidArgument" {
				t.Fatalf("conflict response = %d %s", response.Code, response.Body.String())
			}
			if strings.Contains(response.Body.String(), progressPayload) {
				t.Fatal("conflict leaked part data")
			}
		})

		// Unauthorized unknown upload must not disclose data or part headers.
		t.Run(backend+"/unknown-upload-denied", func(t *testing.T) {
			document := modernDeleteItemDocument(t, bucket, []string{"s3:GetIncompleteUpload"}, nil, "", false)
			user := consoleReviewUser(t, obj, "getpart-iam-unknown-"+backend, document)
			req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "missing", "missing-upload", 1, nil), user, nil)
			response := serveGetPartWireRequest(t, router, req)
			if response.Code != http.StatusForbidden || getPartWireErrorCode(t, response) != "AccessDenied" {
				t.Fatalf("unknown denied response = %d %s", response.Code, response.Body.String())
			}
		})
	}, nil)
}

func TestGetPartCompletedOnlyAuthorizationPreResolutionErrors(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		t.Run(backend+"/pre-resolution", func(t *testing.T) {
			ctx := context.Background()
			assertCompletedError := func(t *testing.T, user auth.Credentials, key, uploadID string) {
				t.Helper()
				req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, uploadID, 1, nil), user, nil)
				response := serveGetPartWireRequest(t, router, req)
				if response.Code != http.StatusNotFound || getPartWireErrorCode(t, response) != "NoSuchUpload" {
					t.Fatalf("%s completed-only pre-resolution error = %d %s, want 404 NoSuchUpload", backend, response.Code, response.Body.String())
				}
				if getPartWireHeader(response.Header(), "x-amz-multipart-upload-status") != "" || getPartWireHeader(response.Header(), "ETag") != "" || getPartWireHeader(response.Header(), "x-amz-version-id") != "" {
					t.Fatalf("%s completed-only error leaked headers: %v", backend, response.Header())
				}
			}
			assertDenied := func(t *testing.T, user auth.Credentials, key, uploadID string) {
				t.Helper()
				req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, uploadID, 1, nil), user, nil)
				response := serveGetPartWireRequest(t, router, req)
				if response.Code != http.StatusForbidden || getPartWireErrorCode(t, response) != "AccessDenied" {
					t.Fatalf("%s pre-resolution denial = %d %s, want 403 AccessDenied", backend, response.Code, response.Body.String())
				}
				if getPartWireHeader(response.Header(), "x-amz-multipart-upload-status") != "" || getPartWireHeader(response.Header(), "ETag") != "" || getPartWireHeader(response.Header(), "x-amz-version-id") != "" {
					t.Fatalf("%s denied response leaked headers: %v", backend, response.Header())
				}
			}
			completedDoc := func(name string, allow, deny []string, condition string) auth.Credentials {
				doc := modernDeleteItemDocument(t, bucket, allow, deny, condition, false)
				return consoleReviewUser(t, obj, "getpart-pre-"+backend+"-"+name, doc)
			}

			if backend == FSTestStr {
				key := "iam-pre-resolution-fs"
				uploadID, _, part := initGetPartWireUpload(t, obj, bucket, key, types.ObjectOptions{})
				completeGetPartWireUpload(t, obj, bucket, key, uploadID, part, types.ObjectOptions{})

				info, errs := obj.LocalStorageInfo(ctx)
				if len(errs) > 0 || len(info.Disks) == 0 || info.Disks[0].DrivePath == "" {
					t.Fatalf("FS storage info = %+v errs=%v", info, errs)
				}
				root := info.Disks[0].DrivePath
				metaPath := types.PathJoin(root, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, key, "fs.json")
				raw, err := os.ReadFile(metaPath)
				if err != nil {
					t.Fatalf("read completed object metadata: %v", err)
				}
				if _, err = obj.DeleteObject(ctx, bucket, key, types.ObjectOptions{}); err != nil {
					t.Fatalf("delete completed object: %v", err)
				}
				// Keep a completed residual upload marker for the authorization
				// class without relying on a ledger entry that cleanup removes
				// with the deleted object version.
				uploadDir := types.PathJoin(root, types.OpenStorMetaMultipartBucket, types.SHA256Hash([]byte(types.PathJoin(bucket, key))), uploadID)
				if err = os.MkdirAll(uploadDir, 0755); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(types.PathJoin(uploadDir, "fs.json"), raw, 0644); err != nil {
					t.Fatal(err)
				}

				completedOnly := completedDoc("fs-completed", []string{"s3:GetObject"}, nil, "")
				assertCompletedError(t, completedOnly, key, uploadID)
				assertDenied(t, completedDoc("fs-incomplete", []string{"s3:GetIncompleteUpload"}, nil, ""), key, uploadID)
				assertDenied(t, completedDoc("fs-version-only", []string{"s3:GetObjectVersion"}, nil, ""), key, uploadID)
				assertDenied(t, completedDoc("fs-explicit-deny", []string{"s3:GetObject"}, []string{"s3:GetObject"}, ""), key, uploadID)
				assertDenied(t, completedOnly, "missing-pre-fs", "missing-upload")
				return
			}

			key := "iam-pre-resolution-xl"
			client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
			client.versioning("Enabled")
			initiation, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
			part, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, []byte("iam-ambiguous-completed"))
			if response := client.complete(key, initiation.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{part}, nil); response.Code != http.StatusOK || responseContainsError(response) {
				t.Fatalf("%s completion = %d: %s", backend, response.Code, response.Body.String())
			}
			copyResponse := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-SelfCopy":      "iam-pre-resolution",
			})
			if copyResponse.Code != http.StatusOK || responseContainsError(copyResponse) {
				t.Fatalf("%s self-copy = %d: %s", backend, copyResponse.Code, copyResponse.Body.String())
			}
			client.putObject(key, []byte("new-unrelated-current-version"))

			completedOnly := completedDoc("xl-completed", []string{"s3:GetObjectVersion"}, nil, "")
			assertCompletedError(t, completedOnly, key, initiation.UploadID)
			assertDenied(t, completedDoc("xl-current-only", []string{"s3:GetObject"}, nil, ""), key, initiation.UploadID)
			assertDenied(t, completedDoc("xl-incomplete-only", []string{"s3:GetIncompleteUpload"}, nil, ""), key, initiation.UploadID)
			assertDenied(t, completedDoc("xl-explicit-deny", []string{"s3:GetObjectVersion"}, []string{"s3:GetObjectVersion"}, ""), key, initiation.UploadID)
			assertDenied(t, completedDoc("xl-condition-mismatch", []string{"s3:GetObjectVersion"}, nil,
				`"StringEquals":{"s3:versionid":"00000000-0000-0000-0000-0000000000ff"}`), key, initiation.UploadID)
			assertDenied(t, completedOnly, "missing-pre-xl", "missing-upload")
		})
	}, nil)
}

func copyGetPartIAMDir(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0755); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		srcPath := types.PathJoin(src, entry.Name())
		dstPath := types.PathJoin(dst, entry.Name())
		if entry.IsDir() {
			copyGetPartIAMDir(t, srcPath, dstPath)
			continue
		}
		in, err := os.Open(srcPath)
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.Create(dstPath)
		if err != nil {
			in.Close()
			t.Fatal(err)
		}
		if _, err = io.Copy(out, in); err != nil {
			in.Close()
			out.Close()
			t.Fatal(err)
		}
		if err = out.Close(); err != nil {
			in.Close()
			t.Fatal(err)
		}
		if err = in.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGetPartPublishingCrashAuthorizationFS(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend != FSTestStr {
			return
		}
		t.Run(backend+"/publishing-crash-overwrite", func(t *testing.T) {
			ctx := context.Background()
			const key = "iam-publishing-crash-fs"
			uploadID, payload, part := initGetPartWireUpload(t, obj, bucket, key, types.ObjectOptions{})
			info, errs := obj.LocalStorageInfo(ctx)
			if len(errs) > 0 || len(info.Disks) == 0 || info.Disks[0].DrivePath == "" {
				t.Fatalf("FS storage info = %+v errs=%v", info, errs)
			}
			root := info.Disks[0].DrivePath
			uploadDir := types.PathJoin(root, types.OpenStorMetaMultipartBucket, types.SHA256Hash([]byte(types.PathJoin(bucket, key))), uploadID)
			snapshot := t.TempDir()
			copyGetPartIAMDir(t, uploadDir, snapshot)
			completeGetPartWireUpload(t, obj, bucket, key, uploadID, part, types.ObjectOptions{})

			// Remove the completed ledger so this probes the publishing-state
			// hint branch rather than the completed-ledger branch.
			ledgerPath := types.PathJoin(root, types.OpenStorMetaBucket, "completed-multipart", types.SHA256Hash([]byte(types.PathJoin(bucket, key))), uploadID+".json")
			if err := os.Remove(ledgerPath); err != nil {
				t.Fatal(err)
			}

			// Simulate a crash after publication began, before the final
			// COMPLETED upload marker, then overwrite the object.
			if err := os.RemoveAll(uploadDir); err != nil {
				t.Fatal(err)
			}
			copyGetPartIAMDir(t, snapshot, uploadDir)
			metadataPath := types.PathJoin(uploadDir, "fs.json")
			raw, err := os.ReadFile(metadataPath)
			if err != nil {
				t.Fatal(err)
			}
			var document map[string]json.RawMessage
			if err := json.Unmarshal(raw, &document); err != nil {
				t.Fatal(err)
			}
			completion, err := json.Marshal(map[string]any{"version": 1, "state": "publishing"})
			if err != nil {
				t.Fatal(err)
			}
			document["completion"] = completion
			updated, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(metadataPath, updated, 0644); err != nil {
				t.Fatal(err)
			}
			newerPayload := []byte("newer-current-object")
			if _, err := obj.PutObject(ctx, bucket, key,
				mustGetPutObjReader(t, bytes.NewReader(newerPayload), int64(len(newerPayload)), "", ""), types.ObjectOptions{}); err != nil {
				t.Fatal(err)
			}

			policyUser := func(name string, allow, deny []string, condition string) auth.Credentials {
				document := modernDeleteItemDocument(t, bucket, allow, deny, condition, false)
				return consoleReviewUser(t, obj, "getpart-publishing-"+name, document)
			}
			probes := []struct {
				name       string
				user       auth.Credentials
				wantStatus int
				wantCode   string
			}{
				{
					name:       "completed-only",
					user:       policyUser("completed", []string{"s3:GetObject"}, nil, ""),
					wantStatus: http.StatusNotFound,
					wantCode:   "NoSuchUpload",
				},
				{
					name:       "completed-and-incomplete",
					user:       policyUser("both", []string{"s3:GetObject", "s3:GetIncompleteUpload"}, nil, ""),
					wantStatus: http.StatusNotFound,
					wantCode:   "NoSuchUpload",
				},
				{
					name:       "incomplete-only",
					user:       policyUser("incomplete", []string{"s3:GetIncompleteUpload"}, nil, ""),
					wantStatus: http.StatusForbidden,
					wantCode:   "AccessDenied",
				},
			}
			for _, probe := range probes {
				t.Run(probe.name, func(t *testing.T) {
					req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, uploadID, 1, nil), probe.user, nil)
					response := serveGetPartWireRequest(t, router, req)
					if response.Code != probe.wantStatus {
						t.Fatalf("status = %d, want %d: %s", response.Code, probe.wantStatus, response.Body.String())
					}
					if strings.Contains(response.Body.String(), payload) || strings.Contains(response.Body.String(), string(newerPayload)) {
						t.Fatalf("response leaked object payload: %s", response.Body.String())
					}
					if code := getPartWireErrorCode(t, response); code != probe.wantCode {
						t.Fatalf("error code = %q, want %q: %s", code, probe.wantCode, response.Body.String())
					}
					if getPartWireHeader(response.Header(), "x-amz-multipart-upload-status") != "" || getPartWireHeader(response.Header(), "ETag") != "" || getPartWireHeader(response.Header(), "x-amz-version-id") != "" {
						t.Fatalf("error response leaked headers: %v", response.Header())
					}
				})
			}
		})
	}, nil)
}
