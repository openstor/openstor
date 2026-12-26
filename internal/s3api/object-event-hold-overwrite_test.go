// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
)

type tarEntry struct {
	name string
	body string
}

func makeTarArchive(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Mode: 0600, Size: int64(len(entry.body)), ModTime: time.Now().UTC(), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func setupLockBucketTopology(t *testing.T, obj types.ObjectLayer, bucket, versioning string) {
	t.Helper()
	ctx := context.Background()
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	if versioning != "" {
		if err := globalBucketMetadataSys.Update(bucket, bucketVersioningConfig, []byte(versioning)); err != nil {
			t.Fatal(err)
		}
	}
	lockConfig := `<?xml version="1.0" encoding="UTF-8"?>` + eventHoldEnabledConfig
	if err := globalBucketMetadataSys.Update(bucket, objectLockConfig, []byte(lockConfig)); err != nil {
		t.Fatal(err)
	}
}

func objectBodyString(t *testing.T, obj types.ObjectLayer, bucket, key string) string {
	t.Helper()
	gr, err := obj.GetObjectNInfo(context.Background(), bucket, key, nil, nil, types.NoLock, types.ObjectOptions{})
	if err != nil {
		t.Fatalf("read %s/%s: %v", bucket, key, err)
	}
	defer gr.Close()
	body, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func putProtectedOverwriteTarget(t *testing.T, obj types.ObjectLayer, bucket, key, mode string, legalHold bool) {
	t.Helper()
	metadata := map[string]string{
		"x-amz-object-lock-mode":               mode,
		"x-amz-object-lock-retain-until-date":  types.UTCNow().Add(48 * time.Hour).Format(time.RFC3339),
		"X-OpenStor-Internal-s3-event-hold-v1": `{"Mode":"` + mode + `","State":"ON","Duration":{"Days":5},"ExplicitMin":"0001-01-01T00:00:00Z","HighWater":"` + types.UTCNow().Add(5*24*time.Hour).Format(time.RFC3339) + `","ReleasedAt":"0001-01-01T00:00:00Z"}`,
	}
	if legalHold {
		metadata["x-amz-object-lock-legal-hold"] = "ON"
	}
	_, err := obj.PutObject(context.Background(), bucket, key,
		mustGetPutObjReader(t, strings.NewReader("original-body"), int64(len("original-body")), "", ""),
		types.ObjectOptions{UserDefined: metadata, Versioned: false, VersionSuspended: strings.Contains(bucket, "suspended")})
	if err != nil {
		t.Fatal(err)
	}
}

func extractArchiveRequest(t *testing.T, router http.Handler, bucket, key, archiveKey string, payload []byte, cred auth.Credentials, bypass bool) *httptest.ResponseRecorder {
	t.Helper()
	headers := map[string]string{xhttp.AmzSnowballExtract: "true"}
	if bypass {
		headers[xhttp.AmzObjectLockBypassGovernance] = "true"
	}
	request, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, archiveKey), int64(len(payload)), bytes.NewReader(payload), cred.AccessKey, cred.SecretKey, headers)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestEventHoldPutObjectExtractOverwriteProtection(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		for _, topology := range []struct {
			name       string
			versioning string
		}{
			{name: "unversioned", versioning: ""},
			{name: "suspended", versioning: `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>`},
		} {
			t.Run(topology.name, func(t *testing.T) {
				lockBucket := "extract-overwrite-" + topology.name + "-" + strings.ToLower(backend)
				setupLockBucketTopology(t, obj, lockBucket, topology.versioning)
				ctx := context.Background()
				_ = ctx
				archiveKey := "archive.tar"

				for _, protected := range []struct {
					name      string
					mode      string
					legalHold bool
					canBypass bool
				}{
					{name: "governance", mode: "GOVERNANCE", canBypass: true},
					{name: "compliance", mode: "COMPLIANCE"},
					{name: "legal-hold", mode: "GOVERNANCE", legalHold: true},
				} {
					t.Run(protected.name, func(t *testing.T) {
						key := "locked-" + protected.name + ".txt"
						putProtectedOverwriteTarget(t, obj, lockBucket, key, protected.mode, protected.legalHold)
						archive := makeTarArchive(t, []tarEntry{
							{name: key, body: "overwritten-by-extract"},
							{name: "after-" + protected.name + ".txt", body: "must-not-be-written"},
						})

						denied := extractArchiveRequest(t, router, lockBucket, archiveKey, archiveKey, archive, credentials, false)
						want := currentHandler().errorCodes().ToAPIErr(ErrObjectLocked)
						if denied.Code != want.HTTPStatusCode || objectLockSecurityErrorCode(t, denied) != want.Code {
							t.Fatalf("protected extract = %d: %s, want %s", denied.Code, denied.Body.String(), want.Code)
						}
						if got := objectBodyString(t, obj, lockBucket, key); got != "original-body" {
							t.Fatalf("denied extract overwrote protected target: %q", got)
						}
						if _, err := obj.GetObjectInfo(ctx, lockBucket, "after-"+protected.name+".txt", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
							t.Fatalf("extract continued writing after protected target: %v", err)
						}

						if !protected.canBypass {
							bypassed := extractArchiveRequest(t, router, lockBucket, archiveKey, archiveKey, archive, credentials, true)
							if bypassed.Code != want.HTTPStatusCode || objectLockSecurityErrorCode(t, bypassed) != want.Code {
								t.Fatalf("unbypassable extract = %d: %s, want %s", bypassed.Code, bypassed.Body.String(), want.Code)
							}
							if got := objectBodyString(t, obj, lockBucket, key); got != "original-body" {
								t.Fatalf("unbypassable extract overwrote target: %q", got)
							}
							if _, err := obj.GetObjectInfo(ctx, lockBucket, "after-"+protected.name+".txt", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
								t.Fatalf("unbypassable extract continued writing: %v", err)
							}
							return
						}

						allowed := extractArchiveRequest(t, router, lockBucket, archiveKey, archiveKey, archive, credentials, true)
						if allowed.Code != http.StatusOK {
							t.Fatalf("authorized governance bypass extract = %d: %s", allowed.Code, allowed.Body.String())
						}
						if got := objectBodyString(t, obj, lockBucket, key); got != "overwritten-by-extract" {
							t.Fatalf("authorized bypass extract body = %q", got)
						}
						if got := objectBodyString(t, obj, lockBucket, "after-"+protected.name+".txt"); got != "must-not-be-written" {
							t.Fatalf("authorized extract did not write following entry: %q", got)
						}
					})
				}
			})
		}
		_ = bucket
	}, nil)
}
