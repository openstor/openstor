// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
)

type configurationChecksumFixture struct {
	target      string
	body        string
	successCode int
	snapshot    func() any
}

type configurationChecksumEndpoint struct {
	name      string
	newTarget func(*testing.T, types.ObjectLayer, string, string) configurationChecksumFixture
}

func configurationChecksumCRC32(payload []byte) string {
	digest := crc32.NewIEEE()
	_, _ = digest.Write(payload)
	return base64.StdEncoding.EncodeToString(digest.Sum(nil))
}

func configurationChecksumRequest(t *testing.T, method, target, body, integrity string, credentials auth.Credentials) *http.Request {
	t.Helper()
	req, err := newTestRequest(method, target, int64(len(body)), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	switch integrity {
	case "content-md5":
	case "missing":
		req.Header.Del(xhttp.ContentMD5)
	case "multiple":
		req.Header.Set("x-amz-checksum-crc32c", trailerTestCRC32C([]byte(body)))
	case "unknown":
		req.Header.Del(xhttp.ContentMD5)
		req.Header.Set("x-amz-checksum-rot13", "AAAA")
	case "malformed":
		req.Header.Del(xhttp.ContentMD5)
		req.Header.Set("x-amz-checksum-crc32c", "not-base64!")
	case "mismatch":
		req.Header.Del(xhttp.ContentMD5)
		req.Header.Set("x-amz-checksum-crc32c", trailerTestCRC32C([]byte("different body")))
	case "multiple-checksums":
		req.Header.Del(xhttp.ContentMD5)
		req.Header.Set("x-amz-checksum-crc32", configurationChecksumCRC32([]byte(body)))
		req.Header.Set("x-amz-checksum-crc32c", trailerTestCRC32C([]byte(body)))
	case "unknown-selector":
		req.Header.Del(xhttp.ContentMD5)
		req.Header.Set("x-amz-sdk-checksum-algorithm", "ROT13")
	case "conflicting-selector":
		req.Header.Del(xhttp.ContentMD5)
		req.Header.Set("x-amz-sdk-checksum-algorithm", "SHA256")
		req.Header.Set("x-amz-checksum-crc32c", trailerTestCRC32C([]byte(body)))
	case "multiple-selectors":
		req.Header.Del(xhttp.ContentMD5)
		req.Header.Set("x-amz-sdk-checksum-algorithm", "SHA256")
		req.Header.Set("x-amz-checksum-algorithm", "CRC32C")
		req.Header.Set("x-amz-checksum-crc32c", trailerTestCRC32C([]byte(body)))
	default:
		req.Header.Del(xhttp.ContentMD5)
		req.Header.Set("x-amz-checksum-crc32c", trailerTestCRC32C([]byte(body)))
	}
	if err := signRequestV4(req, credentials.AccessKey, credentials.SecretKey); err != nil {
		t.Fatal(err)
	}
	return req
}

func configurationChecksumObjectSnapshot(t *testing.T, obj types.ObjectLayer, bucket, key, versionID string) func() any {
	t.Helper()
	return func() any {
		info := objectLockSecurityGet(t, obj, bucket, key, versionID)
		return maps.Clone(info.UserDefined)
	}
}

func TestConfigurationChecksumEndpoints(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		retentionBucket := "configuration-checksum-retention"
		holdBucket := "configuration-checksum-hold"
		if backend == FSTestStr {
			for _, lockBucket := range []string{retentionBucket, holdBucket} {
				if err := obj.MakeBucketWithLocation(ctx, lockBucket, types.BucketOptions{}); err != nil {
					t.Fatal(err)
				}
			}
		}
		objectLockReviewEnableLock(t, obj, backend, retentionBucket)
		objectLockReviewEnableLock(t, obj, backend, holdBucket)

		endpoints := []configurationChecksumEndpoint{
			{
				name: "DeleteObjects",
				newTarget: func(t *testing.T, obj types.ObjectLayer, bucket, integrity string) configurationChecksumFixture {
					key := "delete-" + integrity
					if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("delete me"), 9, "", ""), types.ObjectOptions{}); err != nil {
						t.Fatal(err)
					}
					body := `<Delete><Object><Key>` + key + `</Key></Object></Delete>`
					return configurationChecksumFixture{
						target: getDeleteMultipleObjectsURL("", bucket), body: body, successCode: http.StatusOK,
						snapshot: func() any {
							_, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
							return err == nil
						},
					}
				},
			},
			{
				name: "PutObjectRetention",
				newTarget: func(t *testing.T, obj types.ObjectLayer, _ string, integrity string) configurationChecksumFixture {
					key := "retention-" + integrity
					info := objectLockSecurityPut(t, obj, retentionBucket, key, map[string]string{"x-amz-meta-preserve": "unchanged"})
					return configurationChecksumFixture{
						target:      "/" + retentionBucket + "/" + key + "?retention=",
						body:        `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2045-03-04T05:06:07.123Z</RetainUntilDate></Retention>`,
						successCode: http.StatusNoContent,
						snapshot:    configurationChecksumObjectSnapshot(t, obj, retentionBucket, key, info.VersionID),
					}
				},
			},
			{
				name: "PutObjectLegalHold",
				newTarget: func(t *testing.T, obj types.ObjectLayer, _ string, integrity string) configurationChecksumFixture {
					key := "hold-" + integrity
					info := objectLockSecurityPut(t, obj, holdBucket, key, map[string]string{"x-amz-meta-preserve": "unchanged"})
					return configurationChecksumFixture{
						target: "/" + holdBucket + "/" + key + "?legal-hold=",
						body:   `<LegalHold><Status>ON</Status></LegalHold>`, successCode: http.StatusOK,
						snapshot: configurationChecksumObjectSnapshot(t, obj, holdBucket, key, info.VersionID),
					}
				},
			},
			{
				name: "PutBucketLifecycle",
				newTarget: func(t *testing.T, obj types.ObjectLayer, bucket, integrity string) configurationChecksumFixture {
					return configurationChecksumFixture{
						target:      "/" + bucket + "?lifecycle",
						body:        `<LifecycleConfiguration><Rule><ID>checksum-` + integrity + `</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><Expiration><Days>2</Days></Expiration></Rule></LifecycleConfiguration>`,
						successCode: http.StatusOK,
						snapshot: func() any {
							raw, revision, err := globalBucketMetadataSys.ReadConfigWithRevision(ctx, bucket, bucketLifecycleConfig)
							return fmt.Sprintf("%s/%s/%v", raw, revision, err)
						},
					}
				},
			},
		}

		cases := []struct {
			integrity string
			wantCode  string
		}{
			{integrity: "content-md5"},
			{integrity: "crc32c"},
			{integrity: "missing", wantCode: "MissingContentMD5"},
			{integrity: "multiple", wantCode: "InvalidRequest"},
			{integrity: "multiple-checksums", wantCode: "InvalidRequest"},
			{integrity: "unknown-selector", wantCode: "InvalidDigest"},
			{integrity: "conflicting-selector", wantCode: "InvalidRequest"},
			{integrity: "multiple-selectors", wantCode: "InvalidRequest"},
			{integrity: "unknown", wantCode: "InvalidDigest"},
			{integrity: "malformed", wantCode: "InvalidDigest"},
			{integrity: "mismatch", wantCode: "BadDigest"},
		}
		for _, endpoint := range endpoints {
			for _, tc := range cases {
				t.Run(backend+"/"+endpoint.name+"/"+tc.integrity, func(t *testing.T) {
					fixture := endpoint.newTarget(t, obj, bucket, tc.integrity)
					before := fixture.snapshot()
					method := http.MethodPut
					if endpoint.name == "DeleteObjects" {
						method = http.MethodPost
					}
					req := configurationChecksumRequest(t, method, fixture.target, fixture.body, tc.integrity, credentials)
					response := httptest.NewRecorder()
					router.ServeHTTP(response, req)
					if tc.wantCode == "" {
						if response.Code != fixture.successCode {
							t.Fatalf("valid integrity response = %d %s, want %d", response.Code, response.Body.String(), fixture.successCode)
						}
						return
					}
					if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != tc.wantCode {
						t.Fatalf("invalid integrity response = %d %s, want %s", response.Code, response.Body.String(), tc.wantCode)
					}
					if after := fixture.snapshot(); !reflect.DeepEqual(after, before) {
						t.Fatalf("invalid integrity mutated state: before=%#v after=%#v", before, after)
					}
				})
			}
		}
	}, nil)
}

func TestConfigurationChecksumDeleteObjectsAuthenticatesBeforeXML(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		key := "authentication-before-xml"
		if _, err := obj.PutObject(context.Background(), bucket, key, mustGetPutObjReader(t, strings.NewReader("keep"), 4, "", ""), types.ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		body := `<Delete><Object><Key>` + key + `</Key>`
		req, err := newTestRequest(http.MethodPost, getDeleteMultipleObjectsURL("", bucket), int64(len(body)), strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if err := signRequestV4(req, credentials.AccessKey, "incorrect-secret-for-authentication-ordering"); err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != http.StatusForbidden || objectLockSecurityErrorCode(t, response) != "SignatureDoesNotMatch" {
			t.Fatalf("%s response = %d %s, want authentication failure before XML decoding", backend, response.Code, response.Body.String())
		}
		if _, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{}); err != nil {
			t.Fatalf("authentication failure deleted object: %v", err)
		}
	}, nil)
}
