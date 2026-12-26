// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/auth"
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
