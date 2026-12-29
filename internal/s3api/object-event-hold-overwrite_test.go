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

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/s3/checksum"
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
						beforeKey := "before-" + protected.name + ".txt"
						afterKey := "after-" + protected.name + ".txt"
						putProtectedOverwriteTarget(t, obj, lockBucket, key, protected.mode, protected.legalHold)
						archive := makeTarArchive(t, []tarEntry{
							{name: beforeKey, body: "committed-before-error"},
							{name: key, body: "overwritten-by-extract"},
							{name: afterKey, body: "must-not-be-written"},
						})

						denied := extractArchiveRequest(t, router, lockBucket, archiveKey, archiveKey, archive, credentials, false)
						want := currentHandler().errorCodes().ToAPIErr(ErrObjectLocked)
						if denied.Code != want.HTTPStatusCode || objectLockSecurityErrorCode(t, denied) != want.Code {
							t.Fatalf("protected extract = %d: %s, want %s", denied.Code, denied.Body.String(), want.Code)
						}
						if got := objectBodyString(t, obj, lockBucket, key); got != "original-body" {
							t.Fatalf("denied extract overwrote protected target: %q", got)
						}
						if got := objectBodyString(t, obj, lockBucket, beforeKey); got != "committed-before-error" {
							t.Fatalf("streaming extract did not leave earlier committed entry: %q", got)
						}
						if _, err := obj.GetObjectInfo(ctx, lockBucket, afterKey, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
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
							if got := objectBodyString(t, obj, lockBucket, beforeKey); got != "committed-before-error" {
								t.Fatalf("unbypassable extract changed earlier committed entry: %q", got)
							}
							if _, err := obj.GetObjectInfo(ctx, lockBucket, afterKey, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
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
						if got := objectBodyString(t, obj, lockBucket, beforeKey); got != "committed-before-error" {
							t.Fatalf("authorized extract changed earlier entry: %q", got)
						}
						if got := objectBodyString(t, obj, lockBucket, afterKey); got != "must-not-be-written" {
							t.Fatalf("authorized extract did not write following entry: %q", got)
						}
					})
				}
			})
		}
		_ = bucket
	}, nil)
}

func TestEventHoldOverwriteProtectionPaths(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		for _, topology := range []struct {
			name       string
			versioning string
		}{
			{name: "unversioned", versioning: ""},
			{name: "suspended", versioning: `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>`},
		} {
			t.Run(topology.name, func(t *testing.T) {
				bucket := "overwrite-paths-" + topology.name + "-" + strings.ToLower(backend)
				setupLockBucketTopology(t, obj, bucket, topology.versioning)
				if _, err := obj.PutObject(ctx, bucket, "copy-source", mustGetPutObjReader(t, strings.NewReader("copied-body"), int64(len("copied-body")), "", ""), types.ObjectOptions{VersionSuspended: topology.versioning != ""}); err != nil {
					t.Fatal(err)
				}
				putUser := eventHoldConditionUser(t, obj, "overwrite-put-"+topology.name+"-"+backend, bucket, []string{"s3:PutObject"}, "")
				copyUser := eventHoldConditionUser(t, obj, "overwrite-copy-"+topology.name+"-"+backend, bucket, []string{"s3:PutObject", "s3:GetObject"}, "")

				putRequest := func(key, body string, user auth.Credentials, bypass bool) *httptest.ResponseRecorder {
					headers := map[string]string{}
					if bypass {
						headers[xhttp.AmzObjectLockBypassGovernance] = "true"
					}
					req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, key), int64(len(body)), strings.NewReader(body), user.AccessKey, user.SecretKey, headers)
					if err != nil {
						t.Fatal(err)
					}
					resp := httptest.NewRecorder()
					router.ServeHTTP(resp, req)
					return resp
				}
				copyRequest := func(key string, user auth.Credentials, bypass bool) *httptest.ResponseRecorder {
					headers := map[string]string{xhttp.AmzCopySource: "/" + bucket + "/copy-source"}
					if bypass {
						headers[xhttp.AmzObjectLockBypassGovernance] = "true"
					}
					req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, key), 0, nil, user.AccessKey, user.SecretKey, headers)
					if err != nil {
						t.Fatal(err)
					}
					resp := httptest.NewRecorder()
					router.ServeHTTP(resp, req)
					return resp
				}
				completeRequest := func(key string, bypass bool) *httptest.ResponseRecorder {
					client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
					initiation, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
					part, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, []byte("multipart-replacement"))
					headers := map[string]string{}
					if bypass {
						headers[xhttp.AmzObjectLockBypassGovernance] = "true"
					}
					return client.complete(key, initiation.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{part}, headers)
				}
				_ = putUser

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
						want := currentHandler().errorCodes().ToAPIErr(ErrObjectLocked)
						checkDenied := func(name string, resp *httptest.ResponseRecorder, key string) {
							t.Helper()
							if strings.Contains(name, "unauthorized-bypass") {
								if resp.Code != http.StatusForbidden || objectLockSecurityErrorCode(t, resp) != "AccessDenied" {
									t.Fatalf("%s = %d: %s, want AccessDenied", name, resp.Code, resp.Body.String())
								}
							} else if resp.Code != want.HTTPStatusCode || objectLockSecurityErrorCode(t, resp) != want.Code {
								t.Fatalf("%s = %d: %s, want %s", name, resp.Code, resp.Body.String(), want.Code)
							}
							if got := objectBodyString(t, obj, bucket, key); got != "original-body" {
								t.Fatalf("%s overwrote protected object: %q", name, got)
							}
						}

						// PutObject overwrite.
						putKey := "put-" + protected.name + ".txt"
						putProtectedOverwriteTarget(t, obj, bucket, putKey, protected.mode, protected.legalHold)
						if protected.name == "governance" {
							checkDenied("put-unauthorized-bypass", putRequest(putKey, "replacement", putUser, true), putKey)
						}
						checkDenied("put-no-bypass", putRequest(putKey, "replacement", credentials, false), putKey)
						bypass := putRequest(putKey, "replacement", credentials, true)
						if protected.canBypass {
							if bypass.Code != http.StatusOK {
								t.Fatalf("put allowed bypass = %d: %s", bypass.Code, bypass.Body.String())
							}
							if got := objectBodyString(t, obj, bucket, putKey); got != "replacement" {
								t.Fatalf("put allowed bypass body = %q", got)
							}
						} else {
							checkDenied("put-bypass-denied", bypass, putKey)
						}

						// CopyObject overwrite.
						copyKey := "copy-" + protected.name + ".txt"
						putProtectedOverwriteTarget(t, obj, bucket, copyKey, protected.mode, protected.legalHold)
						if protected.name == "governance" {
							checkDenied("copy-unauthorized-bypass", copyRequest(copyKey, copyUser, true), copyKey)
						}
						checkDenied("copy-no-bypass", copyRequest(copyKey, credentials, false), copyKey)
						copyBypass := copyRequest(copyKey, credentials, true)
						if protected.canBypass {
							if copyBypass.Code != http.StatusOK {
								t.Fatalf("copy allowed bypass = %d: %s", copyBypass.Code, copyBypass.Body.String())
							}
							if got := objectBodyString(t, obj, bucket, copyKey); got != "copied-body" {
								t.Fatalf("copy allowed bypass body = %q", got)
							}
						} else {
							checkDenied("copy-bypass-denied", copyBypass, copyKey)
						}

						// CompleteMultipartUpload overwrite.
						completeKey := "complete-" + protected.name + ".txt"
						putProtectedOverwriteTarget(t, obj, bucket, completeKey, protected.mode, protected.legalHold)
						completeDenied := completeRequest(completeKey, false)
						if completeDenied.Code == http.StatusOK {
							t.Fatalf("complete without bypass succeeded: %s", completeDenied.Body.String())
						}
						if got := objectBodyString(t, obj, bucket, completeKey); got != "original-body" {
							t.Fatalf("complete without bypass overwrote protected object: %q", got)
						}
						// CompleteMultipartUpload rejects Object Lock bypass headers by
						// contract, so protected overwrites remain blocked even when the
						// caller is otherwise authorized to bypass governance retention.
						completeBypass := completeRequest(completeKey, true)
						if completeBypass.Code != want.HTTPStatusCode || objectLockSecurityErrorCode(t, completeBypass) != want.Code {
							t.Fatalf("complete with bypass header = %d: %s, want %s", completeBypass.Code, completeBypass.Body.String(), want.Code)
						}
						if got := objectBodyString(t, obj, bucket, completeKey); got != "original-body" {
							t.Fatalf("complete bypass overwrote %s: %q", protected.name, got)
						}
					})
				}
			})
		}
	}, nil)
}
