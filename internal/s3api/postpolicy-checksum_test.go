// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

func postPolicyChecksumRequest(t *testing.T, bucket, key string, payload []byte, fields map[string]string) *http.Request {
	t.Helper()
	return postPolicyChecksumRequestWithCredentials(t, bucket, key, payload, fields, serverState.activeCred)
}

func postPolicyChecksumRequestWithCredentials(t *testing.T, bucket, key string, payload []byte, fields map[string]string, credentials auth.Credentials) *http.Request {
	t.Helper()
	now := types.UTCNow()
	policy := buildGenericPolicy(now, credentials.AccessKey, globalOpenStorDefaultRegion, bucket, key, false)
	req, err := newPostRequestV4Generic("", bucket, key, payload, credentials.AccessKey, credentials.SecretKey, globalOpenStorDefaultRegion, now, policy, fields, false, false)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestPostPolicyChecksumWrite(t *testing.T) {
	ExecObjectLayerTest(t, func(obj types.ObjectLayer, backend string, t TestErrHandler) {
		tt := t.(*testing.T)
		if err := newTestConfig(globalOpenStorDefaultRegion, obj); err != nil {
			t.Fatal(err)
		}
		bucket := "post-policy-checksum-" + strings.ToLower(backend)
		if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		router := initTestAPIEndPoints(obj, []string{"PostPolicy"})
		for _, tc := range []struct {
			name      string
			fields    map[string]string
			headers   map[string]string
			algorithm string
			header    string
			digest    string
			wantCode  string
		}{
			{name: "default", algorithm: "CRC64NVME", header: "x-amz-checksum-crc64nvme", digest: "rosUhgp5mIg="},
			{name: "selected-form", fields: map[string]string{"x-amz-sdk-checksum-algorithm": "CRC32C", "x-amz-checksum-crc32c": "4waSgw=="}, algorithm: "CRC32C", header: "x-amz-checksum-crc32c", digest: "4waSgw=="},
			{name: "selected-header", headers: map[string]string{"x-amz-sdk-checksum-algorithm": "CRC32C", "x-amz-checksum-crc32c": "4waSgw=="}, algorithm: "CRC32C", header: "x-amz-checksum-crc32c", digest: "4waSgw=="},
			{name: "same-valued-dual-selectors-form", fields: map[string]string{"x-amz-sdk-checksum-algorithm": "CRC32C", "x-amz-checksum-algorithm": "CRC32C", "x-amz-checksum-crc32c": "4waSgw=="}, wantCode: "InvalidRequest"},
			{name: "same-valued-dual-selectors-header", headers: map[string]string{"x-amz-sdk-checksum-algorithm": "CRC32C", "x-amz-checksum-algorithm": "CRC32C", "x-amz-checksum-crc32c": "4waSgw=="}, wantCode: "InvalidRequest"},
			{name: "mismatch-form", fields: map[string]string{"x-amz-sdk-checksum-algorithm": "CRC32C", "x-amz-checksum-crc32c": trailerTestCRC32C([]byte("wrong"))}, wantCode: "BadDigest"},
			{name: "mismatch-header", headers: map[string]string{"x-amz-sdk-checksum-algorithm": "CRC32C", "x-amz-checksum-crc32c": trailerTestCRC32C([]byte("wrong"))}, wantCode: "BadDigest"},
			{name: "malformed-form", fields: map[string]string{"x-amz-sdk-checksum-algorithm": "SHA256", "x-amz-checksum-sha256": "not-base64!"}, wantCode: "InvalidDigest"},
			{name: "malformed-header", headers: map[string]string{"x-amz-sdk-checksum-algorithm": "SHA256", "x-amz-checksum-sha256": "not-base64!"}, wantCode: "InvalidDigest"},
			{name: "header-form-duplicate-selector", headers: map[string]string{"x-amz-sdk-checksum-algorithm": "CRC32C"}, fields: map[string]string{"x-amz-sdk-checksum-algorithm": "CRC32C", "x-amz-checksum-crc32c": "4waSgw=="}, wantCode: "InvalidRequest"},
			{name: "header-form-conflicting-selector", headers: map[string]string{"x-amz-sdk-checksum-algorithm": "SHA256"}, fields: map[string]string{"x-amz-sdk-checksum-algorithm": "CRC32C", "x-amz-checksum-crc32c": "4waSgw=="}, wantCode: "InvalidRequest"},
			{name: "header-form-duplicate-digest", headers: map[string]string{"x-amz-checksum-crc32c": "4waSgw=="}, fields: map[string]string{"x-amz-checksum-crc32c": "4waSgw=="}, wantCode: "InvalidRequest"},
		} {
			tt.Run(backend+"/"+tc.name, func(t *testing.T) {
				key := "post-" + tc.name
				req := postPolicyChecksumRequest(t, bucket, key, []byte("123456789"), tc.fields)
				for name, value := range tc.headers {
					req.Header.Set(name, value)
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				objectName := key + "/upload.txt"
				if tc.wantCode != "" {
					if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != tc.wantCode {
						t.Fatalf("response = %d %s, want %s", response.Code, response.Body.String(), tc.wantCode)
					}
					assertTrailerObjectAbsent(t, obj, bucket, objectName)
					return
				}
				if response.Code != http.StatusNoContent {
					t.Fatalf("POST status = %d: %s", response.Code, response.Body.String())
				}
				if got := response.Header().Get(tc.header); got != tc.digest {
					t.Fatalf("response %s = %q, want %q", tc.header, got, tc.digest)
				}
				info, err := obj.GetObjectInfo(context.Background(), bucket, objectName, types.ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				assertObjectChecksumWriteMetadata(t, info.UserDefined, tc.algorithm, tc.digest)
			})
		}
	})
}

func TestPostPolicyChecksumObjectLockInheritance(t *testing.T) {
	ExecObjectLayerTest(t, func(obj types.ObjectLayer, backend string, t TestErrHandler) {
		tt := t.(*testing.T)
		if err := newTestConfig(globalOpenStorDefaultRegion, obj); err != nil {
			t.Fatal(err)
		}
		bucket := "post-policy-checksum-lock-" + strings.ToLower(backend)
		if backend == FSTestStr {
			if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		objectLockReviewEnableLock(tt, obj, backend, bucket)
		router := initTestAPIEndPoints(obj, []string{"PostPolicy"})
		defaultConfig := []byte(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`)
		if backend == FSTestStr {
			meta := bucketpkg.NewBucketMetadata(bucket)
			meta.ObjectLockConfigXML = defaultConfig
			meta.VersioningConfigXML = bucketpkg.EnabledBucketVersioningConfig()
			if err := meta.Save(context.Background(), obj); err != nil {
				t.Fatal(err)
			}
			globalBucketMetadataSys.Set(bucket, meta)
		} else if err := globalBucketMetadataSys.Update(bucket, objectLockConfig, defaultConfig); err != nil {
			t.Fatal(err)
		}

		tt.Run(backend+"/default", func(t *testing.T) {
			req := postPolicyChecksumRequest(t, bucket, "inherited", []byte("123456789"), nil)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			if backend == FSTestStr {
				if response.Code != http.StatusNotImplemented || objectLockSecurityErrorCode(t, response) != "NotImplemented" {
					t.Fatalf("FS POST lock status = %d: %s", response.Code, response.Body.String())
				}
				assertTrailerObjectAbsent(t, obj, bucket, "inherited/upload.txt")
				return
			}
			if response.Code != http.StatusNoContent {
				t.Fatalf("POST status = %d: %s", response.Code, response.Body.String())
			}
			info, err := obj.GetObjectInfo(context.Background(), bucket, "inherited/upload.txt", types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got := info.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)]; got != "GOVERNANCE" {
				t.Fatalf("inherited retention mode = %q, metadata %#v", got, info.UserDefined)
			}
			if got := info.UserDefined[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)]; got == "" {
				t.Fatalf("inherited retain-until date is absent: %#v", info.UserDefined)
			}
		})

		tt.Run(backend+"/legal-hold-suppresses-default", func(t *testing.T) {
			if backend == FSTestStr {
				t.Skip("object lock is unsupported on FS")
			}
			user := objectLockSecurityUser(t, obj, "post-legal-hold-only", bucket, "s3:PutObject", "s3:PutObjectLegalHold")
			fields := map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}
			req := postPolicyChecksumRequestWithCredentials(t, bucket, "legal-hold-only", []byte("123456789"), fields, user)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			if response.Code != http.StatusNoContent {
				t.Fatalf("POST status = %d: %s", response.Code, response.Body.String())
			}
			info, err := obj.GetObjectInfo(context.Background(), bucket, "legal-hold-only/upload.txt", types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got := info.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)]; got != "ON" {
				t.Fatalf("legal hold = %q, metadata %#v", got, info.UserDefined)
			}
			if got := info.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)]; got != "" {
				t.Fatalf("legal-hold-only request inherited retention mode %q", got)
			}
		})

		tt.Run(backend+"/explicit", func(t *testing.T) {
			date := time.Date(2045, 3, 4, 5, 6, 7, 0, time.UTC).Format(time.RFC3339)
			fields := map[string]string{
				xhttp.AmzObjectLockMode:            "COMPLIANCE",
				xhttp.AmzObjectLockRetainUntilDate: date,
				xhttp.AmzObjectLockLegalHold:       "ON",
			}
			req := postPolicyChecksumRequest(t, bucket, "explicit", []byte("123456789"), fields)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			if backend == FSTestStr {
				if response.Code != http.StatusNotImplemented || objectLockSecurityErrorCode(t, response) != "NotImplemented" {
					t.Fatalf("FS POST lock status = %d: %s", response.Code, response.Body.String())
				}
				assertTrailerObjectAbsent(t, obj, bucket, "explicit/upload.txt")
				return
			}
			if response.Code != http.StatusNoContent {
				t.Fatalf("POST status = %d: %s", response.Code, response.Body.String())
			}
			info, err := obj.GetObjectInfo(context.Background(), bucket, "explicit/upload.txt", types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got := info.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)]; got != "COMPLIANCE" {
				t.Fatalf("explicit retention mode = %q, metadata %#v", got, info.UserDefined)
			}
			if got := info.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)]; got != "ON" {
				t.Fatalf("explicit legal hold = %q, metadata %#v", got, info.UserDefined)
			}
		})
	})
}

func TestPostPolicyChecksumPreservesSizeAndQuota(t *testing.T) {
	t.Run("size", TestPostPolicyObjectSizeWithoutContentRange)
	t.Run("quota", TestPostPolicyAlwaysEnforcesQuotaWithoutContentRange)
}
