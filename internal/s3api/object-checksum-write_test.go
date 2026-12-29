// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type objectChecksumWriteVector struct {
	name   string
	header string
	digest string
}

// Published Task 4 vectors for the independent payload "123456789".
var objectChecksumWriteVectors = []objectChecksumWriteVector{
	{name: "CRC32", header: "x-amz-checksum-crc32", digest: "y/Q5Jg=="},
	{name: "CRC32C", header: "x-amz-checksum-crc32c", digest: "4waSgw=="},
	{name: "CRC64NVME", header: "x-amz-checksum-crc64nvme", digest: "rosUhgp5mIg="},
	{name: "SHA1", header: "x-amz-checksum-sha1", digest: "98O8HYCOBHMq32eZZczDTKeuNEE="},
	{name: "SHA256", header: "x-amz-checksum-sha256", digest: "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU="},
	{name: "SHA512", header: "x-amz-checksum-sha512", digest: "2eZ2LdHI6vbWGzxhkvxAjU1tXxF20MKRabwk5xw/J0rSf81YEbMT1oH35V7ALXPUmclUVba1u1A6z1dPuo/+hQ=="},
	{name: "MD5", header: "x-amz-checksum-md5", digest: "JfnnlDI7RTiF9RgfG2JNCw=="},
	{name: "XXHASH3", header: "x-amz-checksum-xxhash3", digest: "ctyxi2ehff8="},
	{name: "XXHASH64", header: "x-amz-checksum-xxhash64", digest: "jLhB20DmroM="},
	{name: "XXHASH128", header: "x-amz-checksum-xxhash128", digest: "MxGUd+3l3NXpcWQnaB1YYA=="},
}

func objectChecksumWriteRequest(t *testing.T, target string, payload []byte, credentials auth.Credentials, headers map[string]string) *http.Request {
	t.Helper()
	headerValues := make(http.Header, len(headers))
	for name, value := range headers {
		headerValues.Set(name, value)
	}
	return objectChecksumWriteRequestHeaderValues(t, target, payload, credentials, headerValues)
}

func objectChecksumWriteRequestHeaderValues(t *testing.T, target string, payload []byte, credentials auth.Credentials, headers http.Header) *http.Request {
	t.Helper()
	req, err := newTestRequest(http.MethodPut, target, int64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	if err := signRequestV4(req, credentials.AccessKey, credentials.SecretKey); err != nil {
		t.Fatal(err)
	}
	return req
}

func assertObjectChecksumWriteMetadata(t *testing.T, metadata map[string]string, algorithm, digest string) {
	t.Helper()
	encoded, ok := metadata[checksum.ChecksumMetadataKey]
	if !ok {
		t.Fatalf("persistent checksum metadata is absent: %#v", metadata)
	}
	state, err := checksum.DecodeChecksumMetadata(encoded)
	if err != nil {
		t.Fatalf("decode persistent checksum metadata: %v", err)
	}
	if state.Algorithm.String() != algorithm || state.Type != checksum.FULL_OBJECT || state.Digest != digest {
		t.Fatalf("persistent checksum = %s/%s %q, want %s/FULL_OBJECT %q", state.Algorithm, state.Type, state.Digest, algorithm, digest)
	}
}

func multipartChecksumWriteOptions(t *testing.T, algorithmName string) types.ObjectOptions {
	t.Helper()
	algorithm, err := checksum.ParseAlgorithm(algorithmName)
	if err != nil {
		t.Fatal(err)
	}
	kind := checksum.COMPOSITE
	switch algorithm {
	case checksum.CRC32, checksum.CRC32C, checksum.CRC64NVME:
		kind = checksum.FULL_OBJECT
	}
	encoded, err := checksum.EncodePartState(checksum.PartState{Algorithm: algorithm, Type: kind})
	if err != nil {
		t.Fatal(err)
	}
	return types.ObjectOptions{UserDefined: map[string]string{checksum.PartStateMetadataKey: encoded}}
}

func assertMultipartChecksumWriteMetadata(t *testing.T, metadata map[string]string, algorithm, digest string) {
	t.Helper()
	state, err := checksum.DecodePartState(metadata[checksum.PartStateMetadataKey])
	if err != nil {
		t.Fatalf("decode multipart checksum state: %v", err)
	}
	if state.Algorithm.String() != algorithm || len(state.Parts) != 1 {
		t.Fatalf("multipart checksum state = %+v, want one %s part", state, algorithm)
	}
	if got := base64.StdEncoding.EncodeToString(state.Parts[0].Digest); got != digest {
		t.Fatalf("part checksum = %q, want %q", got, digest)
	}
}

func TestPutObjectChecksumWriteAlgorithms(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		payload := []byte("123456789")
		for _, vector := range objectChecksumWriteVectors {
			t.Run(backend+"/"+vector.name, func(t *testing.T) {
				key := "put-" + strings.ToLower(vector.name)
				req := objectChecksumWriteRequest(t, getPutObjectURL("", bucket, key), payload, credentials, map[string]string{
					"x-amz-sdk-checksum-algorithm": vector.name,
					vector.header:                  vector.digest,
				})
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				if response.Code != http.StatusOK {
					t.Fatalf("PutObject status = %d: %s", response.Code, response.Body.String())
				}
				if got := response.Header().Get(vector.header); got != vector.digest {
					t.Fatalf("response %s = %q, want %q", vector.header, got, vector.digest)
				}
				if got := response.Header().Get("x-amz-checksum-type"); got != "FULL_OBJECT" {
					t.Fatalf("response checksum type = %q, want FULL_OBJECT", got)
				}
				info, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				assertObjectChecksumWriteMetadata(t, info.UserDefined, vector.name, vector.digest)
			})
		}
	}, []string{"PutObject"})
}

func TestUploadPartChecksumWriteAlgorithms(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		payload := []byte("123456789")
		for _, vector := range objectChecksumWriteVectors {
			t.Run(backend+"/"+vector.name, func(t *testing.T) {
				key := "part-" + strings.ToLower(vector.name)
				initiation, err := obj.NewMultipartUpload(ctx, bucket, key, multipartChecksumWriteOptions(t, vector.name))
				uploadID := initiation.UploadID
				if err != nil {
					t.Fatal(err)
				}
				target := getPutObjectPartURL("", bucket, key, uploadID, "1")
				req := objectChecksumWriteRequest(t, target, payload, credentials, map[string]string{
					"x-amz-sdk-checksum-algorithm": vector.name,
					vector.header:                  vector.digest,
				})
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				if response.Code != http.StatusOK {
					t.Fatalf("UploadPart status = %d: %s", response.Code, response.Body.String())
				}
				if got := response.Header().Get(vector.header); got != vector.digest {
					t.Fatalf("response %s = %q, want %q", vector.header, got, vector.digest)
				}
				info, err := obj.GetMultipartInfo(ctx, bucket, key, uploadID, types.ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				assertMultipartChecksumWriteMetadata(t, info.UserDefined, vector.name, vector.digest)
			})
		}
	}, []string{"PutObjectPart"})
}

func TestObjectChecksumWriteContentMD5OnlyDefault(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		for _, multipart := range []bool{false, true} {
			operation := "PutObject"
			if multipart {
				operation = "UploadPart"
			}
			t.Run(backend+"/"+operation, func(t *testing.T) {
				key := "content-md5-only-" + operation
				target := getPutObjectURL("", bucket, key)
				uploadID := ""
				if multipart {
					var err error
					initiation, err := obj.NewMultipartUpload(context.Background(), bucket, key, types.ObjectOptions{})
					uploadID = initiation.UploadID
					if err != nil {
						t.Fatal(err)
					}
					target = getPutObjectPartURL("", bucket, key, uploadID, "1")
				}
				// The helper deliberately supplies Content-MD5 and no additional
				// checksum selector. Content-MD5 must not become persistent MD5 state.
				req := objectChecksumWriteRequest(t, target, []byte("123456789"), credentials, nil)
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				if response.Code != http.StatusOK {
					t.Fatalf("status = %d: %s", response.Code, response.Body.String())
				}
				if got := response.Header().Get("x-amz-checksum-crc64nvme"); got != "rosUhgp5mIg=" {
					t.Fatalf("default CRC64NVME response = %q", got)
				}
				if got := response.Header().Get("x-amz-checksum-md5"); got != "" {
					t.Fatalf("Content-MD5 selected persistent MD5 response %q", got)
				}
				if multipart {
					info, err := obj.GetMultipartInfo(context.Background(), bucket, key, uploadID, types.ObjectOptions{})
					if err != nil {
						t.Fatal(err)
					}
					assertMultipartChecksumWriteMetadata(t, info.UserDefined, "CRC64NVME", "rosUhgp5mIg=")
					return
				}
				info, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				assertObjectChecksumWriteMetadata(t, info.UserDefined, "CRC64NVME", "rosUhgp5mIg=")
			})
		}
	}, nil)
}

func assertObjectChecksumWriteNoCommit(t *testing.T, obj types.ObjectLayer, bucket, key, uploadID string) {
	t.Helper()
	ctx := context.Background()
	if uploadID == "" {
		assertTrailerObjectAbsent(t, obj, bucket, key)
		return
	}
	parts, err := obj.ListObjectParts(ctx, bucket, key, uploadID, 0, types.MaxPartsList, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(parts.Parts) != 0 {
		t.Fatalf("rejected request committed parts: %+v", parts.Parts)
	}
	info, err := obj.GetMultipartInfo(ctx, bucket, key, uploadID, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := info.UserDefined[checksum.ChecksumMetadataKey]; ok {
		t.Fatalf("rejected request persisted checksum metadata: %#v", info.UserDefined)
	}
}

func TestObjectChecksumWriteDuplicateHeadersNoCommit(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		for _, tc := range []struct {
			name    string
			headers http.Header
		}{
			{name: "repeated-selector", headers: http.Header{"x-amz-sdk-checksum-algorithm": {"CRC32C", "CRC32C"}}},
			{name: "comma-selector", headers: http.Header{"x-amz-sdk-checksum-algorithm": {"CRC32C,CRC32C"}}},
			{name: "repeated-digest", headers: http.Header{"x-amz-checksum-crc32c": {"4waSgw==", "4waSgw=="}}},
			{name: "comma-digest", headers: http.Header{"x-amz-checksum-crc32c": {"4waSgw==,4waSgw=="}}},
			{name: "same-valued-dual-selectors", headers: http.Header{"x-amz-sdk-checksum-algorithm": {"CRC32C"}, "x-amz-checksum-algorithm": {"CRC32C"}, "x-amz-checksum-crc32c": {"4waSgw=="}}},
		} {
			for _, multipart := range []bool{false, true} {
				operation := "PutObject"
				if multipart {
					operation = "UploadPart"
				}
				t.Run(backend+"/"+operation+"/"+tc.name, func(t *testing.T) {
					key := "duplicate-" + operation + "-" + tc.name
					target := getPutObjectURL("", bucket, key)
					uploadID := ""
					if multipart {
						var err error
						initiation, err := obj.NewMultipartUpload(context.Background(), bucket, key, types.ObjectOptions{})
						uploadID = initiation.UploadID
						if err != nil {
							t.Fatal(err)
						}
						target = getPutObjectPartURL("", bucket, key, uploadID, "1")
					}
					req := objectChecksumWriteRequestHeaderValues(t, target, []byte("123456789"), credentials, tc.headers)
					response := httptest.NewRecorder()
					router.ServeHTTP(response, req)
					if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != "InvalidRequest" {
						t.Fatalf("response = %d %s, want duplicate-selection InvalidRequest", response.Code, response.Body.String())
					}
					assertObjectChecksumWriteNoCommit(t, obj, bucket, key, uploadID)
				})
			}
		}
	}, nil)
}

func TestObjectChecksumWriteMismatchNoCommit(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		for _, multipart := range []bool{false, true} {
			for _, form := range []string{"header", trailerTestUnsignedMarker, trailerTestSignedMarker} {
				operation := "PutObject"
				if multipart {
					operation = "UploadPart"
				}
				t.Run(fmt.Sprintf("%s/%s/%s", backend, operation, form), func(t *testing.T) {
					ctx := context.Background()
					key := fmt.Sprintf("mismatch-%s-%s", operation, strings.ToLower(form))
					target := getPutObjectURL("", bucket, key)
					uploadID := ""
					if multipart {
						var err error
						initiation, err := obj.NewMultipartUpload(ctx, bucket, key, multipartChecksumWriteOptions(t, "CRC32C"))
						uploadID = initiation.UploadID
						if err != nil {
							t.Fatal(err)
						}
						target = getPutObjectPartURL("", bucket, key, uploadID, "1")
					}
					var req *http.Request
					if form == "header" {
						req = objectChecksumWriteRequest(t, target, []byte("abc"), credentials, map[string]string{
							"x-amz-sdk-checksum-algorithm": "CRC32C",
							trailerTestChecksumHeader:      trailerTestCRC32C([]byte("wrong")),
						})
					} else {
						req, _ = newStreamingTrailerRequest(t, form, []byte("abc"), streamingTrailerFixtureOptions{
							trailerValue: trailerTestCRC32C([]byte("wrong")), requestTime: types.UTCNow(), credentials: credentials, requestURL: target,
						})
					}
					response := httptest.NewRecorder()
					router.ServeHTTP(response, req)
					if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != "BadDigest" {
						t.Fatalf("mismatch response = %d %s, want BadDigest", response.Code, response.Body.String())
					}
					assertObjectChecksumWriteNoCommit(t, obj, bucket, key, uploadID)
				})
			}
		}
	}, nil)
}

func TestObjectChecksumWriteMalformedSelectionNoCommit(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		cases := []struct {
			name    string
			headers map[string]string
			code    string
		}{
			{name: "unknown algorithm", headers: map[string]string{"x-amz-sdk-checksum-algorithm": "ROT13"}, code: "InvalidDigest"},
			{name: "unknown checksum header", headers: map[string]string{"x-amz-checksum-rot13": "AAAA"}, code: "InvalidDigest"},
			{name: "malformed digest", headers: map[string]string{"x-amz-sdk-checksum-algorithm": "SHA256", "x-amz-checksum-sha256": "not-base64!"}, code: "InvalidDigest"},
			{name: "multiple digests", headers: map[string]string{"x-amz-checksum-crc32": "y/Q5Jg==", "x-amz-checksum-crc32c": "4waSgw=="}, code: "InvalidRequest"},
			{name: "conflicting selector", headers: map[string]string{"x-amz-sdk-checksum-algorithm": "SHA256", "x-amz-checksum-crc32": "y/Q5Jg=="}, code: "InvalidRequest"},
			{name: "missing final trailer", headers: map[string]string{"X-Amz-Trailer": "x-amz-checksum-crc32c"}, code: "InvalidRequest"},
		}
		for _, multipart := range []bool{false, true} {
			for _, tc := range cases {
				operation := "PutObject"
				if multipart {
					operation = "UploadPart"
				}
				t.Run(backend+"/"+operation+"/"+tc.name, func(t *testing.T) {
					key := "malformed-" + operation + "-" + strings.ReplaceAll(tc.name, " ", "-")
					target := getPutObjectURL("", bucket, key)
					uploadID := ""
					if multipart {
						var err error
						initiation, err := obj.NewMultipartUpload(context.Background(), bucket, key, types.ObjectOptions{})
						uploadID = initiation.UploadID
						if err != nil {
							t.Fatal(err)
						}
						target = getPutObjectPartURL("", bucket, key, uploadID, "1")
					}
					req := objectChecksumWriteRequest(t, target, []byte("123456789"), credentials, tc.headers)
					response := httptest.NewRecorder()
					router.ServeHTTP(response, req)
					if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != tc.code {
						t.Fatalf("response = %d %s, want %s", response.Code, response.Body.String(), tc.code)
					}
					assertObjectChecksumWriteNoCommit(t, obj, bucket, key, uploadID)
				})
			}
		}
	}, nil)
}
