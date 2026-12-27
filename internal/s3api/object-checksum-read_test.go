// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func checksumReadDigest(algorithm checksum.Algorithm, payload []byte) string {
	h := algorithm.New()
	_, _ = h.Write(payload)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func checksumReadRequest(t *testing.T, method, target string, credentials auth.Credentials, headers http.Header) *http.Request {
	t.Helper()
	req, err := newTestRequest(method, target, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	if credentials.AccessKey != "" {
		if err := signRequestV4(req, credentials.AccessKey, credentials.SecretKey); err != nil {
			t.Fatal(err)
		}
	}
	return req
}

func serveChecksumRead(t *testing.T, router http.Handler, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	return response
}

func checksumReadHeader(header http.Header, name string) string {
	for key, values := range header {
		if strings.EqualFold(key, name) && len(values) > 0 {
			return strings.Join(values, ",")
		}
	}
	return ""
}

func checksumReadModeHeader(mode string) http.Header {
	return http.Header{"x-amz-checksum-mode": {mode}}
}

func checksumReadTarget(bucket, key string, extra url.Values) string {
	return makeTestTargetURL("", bucket, key, extra)
}

func checksumReadPut(t *testing.T, router http.Handler, bucket string, credentials auth.Credentials, key string, payload []byte, algorithm checksum.Algorithm, extra map[string]string) string {
	t.Helper()
	digest := checksumReadDigest(algorithm, payload)
	headers := map[string]string{
		amzChecksumAlgorithm: algorithm.String(),
		algorithm.Header():   digest,
	}
	for name, value := range extra {
		headers[name] = value
	}
	response := serveChecksumRead(t, router, objectChecksumWriteRequest(t, getPutObjectURL("", bucket, key), payload, credentials, headers))
	if response.Code != http.StatusOK {
		t.Fatalf("PutObject %s = %d: %s", key, response.Code, response.Body.String())
	}
	return digest
}

func assertChecksumReadHeaders(t *testing.T, header http.Header, algorithm checksum.Algorithm, digest, checksumType string) {
	t.Helper()
	if got := checksumReadHeader(header, algorithm.Header()); got != digest {
		t.Fatalf("%s header = %q, want %q", algorithm.Header(), got, digest)
	}
	if got := checksumReadHeader(header, amzChecksumType); got != checksumType {
		t.Fatalf("checksum type header = %q, want %q", got, checksumType)
	}
	if got := checksumReadHeader(header, amzChecksumAlgorithm); got != algorithm.String() {
		t.Fatalf("checksum algorithm header = %q, want %q", got, algorithm.String())
	}
}

func assertNoChecksumReadHeaders(t *testing.T, header http.Header) {
	t.Helper()
	for _, algorithm := range []checksum.Algorithm{
		checksum.CRC32, checksum.CRC32C, checksum.CRC64NVME, checksum.SHA1, checksum.SHA256,
		checksum.SHA512, checksum.MD5, checksum.XXHASH3, checksum.XXHASH64, checksum.XXHASH128,
	} {
		if got := checksumReadHeader(header, algorithm.Header()); got != "" {
			t.Fatalf("unexpected %s header %q", algorithm.Header(), got)
		}
	}
	for _, name := range []string{amzChecksumAlgorithm, amzChecksumType} {
		if got := checksumReadHeader(header, name); got != "" {
			t.Fatalf("unexpected %s header %q", name, got)
		}
	}
}

func assertNoChecksumReadInternalLeak(t *testing.T, header http.Header, secrets ...string) {
	t.Helper()
	for name, values := range header {
		lower := strings.ToLower(name)
		for _, marker := range []string{"x-openstor-internal", "x-minio-internal"} {
			if strings.Contains(lower, marker) {
				t.Fatalf("response leaked internal header %s", name)
			}
		}
		for _, value := range values {
			for _, secret := range secrets {
				if secret != "" && strings.Contains(value, secret) {
					t.Fatalf("response header %s leaked internal value %q", name, value)
				}
			}
		}
	}
}

func TestChecksumReadSingleRangesPartsErrorsAndLegacy(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		key := "single-read"
		payload := []byte("checksum-read-single-payload")
		digest := checksumReadPut(t, router, bucket, credentials, key, payload, checksum.SHA256, nil)
		target := checksumReadTarget(bucket, key, nil)

		full := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, checksumReadModeHeader("ENABLED")))
		if full.Code != http.StatusOK || !bytes.Equal(full.Body.Bytes(), payload) {
			t.Fatalf("%s full GET = %d %q", backend, full.Code, full.Body.Bytes())
		}
		assertChecksumReadHeaders(t, full.Header(), checksum.SHA256, digest, "FULL_OBJECT")
		assertNoChecksumReadInternalLeak(t, full.Header())

		head := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodHead, target, credentials, checksumReadModeHeader("ENABLED")))
		if head.Code != http.StatusOK || head.Body.Len() != 0 {
			t.Fatalf("%s full HEAD = %d body=%q", backend, head.Code, head.Body.String())
		}
		assertChecksumReadHeaders(t, head.Header(), checksum.SHA256, digest, "FULL_OBJECT")
		assertNoChecksumReadInternalLeak(t, head.Header())

		lower := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, checksumReadModeHeader("enabled")))
		if lower.Code != http.StatusOK {
			t.Fatalf("%s lowercase mode GET = %d: %s", backend, lower.Code, lower.Body.String())
		}
		assertChecksumReadHeaders(t, lower.Header(), checksum.SHA256, digest, "FULL_OBJECT")

		noMode := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, nil))
		if noMode.Code != http.StatusOK || !bytes.Equal(noMode.Body.Bytes(), payload) {
			t.Fatalf("%s no-mode GET = %d", backend, noMode.Code)
		}
		assertNoChecksumReadHeaders(t, noMode.Header())

		partial := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, http.Header{
			"x-amz-checksum-mode": {"ENABLED"},
			xhttp.Range:           {"bytes=2-9"},
		}))
		if partial.Code != http.StatusPartialContent || !bytes.Equal(partial.Body.Bytes(), payload[2:10]) {
			t.Fatalf("%s partial range = %d %q", backend, partial.Code, partial.Body.Bytes())
		}
		assertNoChecksumReadHeaders(t, partial.Header())

		wholeRange := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, http.Header{
			"x-amz-checksum-mode": {"ENABLED"},
			xhttp.Range:           {"bytes=0-" + strconv.Itoa(len(payload)-1)},
		}))
		if wholeRange.Code != http.StatusPartialContent || !bytes.Equal(wholeRange.Body.Bytes(), payload) {
			t.Fatalf("%s whole range = %d %q", backend, wholeRange.Code, wholeRange.Body.Bytes())
		}
		assertChecksumReadHeaders(t, wholeRange.Header(), checksum.SHA256, digest, "FULL_OBJECT")

		partQuery := url.Values{"partNumber": {"1"}}
		partResponse := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, checksumReadTarget(bucket, key, partQuery), credentials, checksumReadModeHeader("ENABLED")))
		if partResponse.Code != http.StatusPartialContent || !bytes.Equal(partResponse.Body.Bytes(), payload) {
			t.Fatalf("%s partNumber GET = %d %q", backend, partResponse.Code, partResponse.Body.Bytes())
		}
		assertChecksumReadHeaders(t, partResponse.Header(), checksum.SHA256, digest, "FULL_OBJECT")

		partHead := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodHead, checksumReadTarget(bucket, key, partQuery), credentials, checksumReadModeHeader("ENABLED")))
		if partHead.Code != http.StatusPartialContent || partHead.Body.Len() != 0 {
			t.Fatalf("%s partNumber HEAD = %d", backend, partHead.Code)
		}
		assertChecksumReadHeaders(t, partHead.Header(), checksum.SHA256, digest, "FULL_OBJECT")

		legacyPayload := []byte("legacy-without-checksum-state")
		if _, err := obj.PutObject(ctx, bucket, "legacy-read", mustGetPutObjReader(t, bytes.NewReader(legacyPayload), int64(len(legacyPayload)), "", ""), types.ObjectOptions{}); err != nil {
			t.Fatalf("%s legacy PutObject: %v", backend, err)
		}
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			response := serveChecksumRead(t, router, checksumReadRequest(t, method, checksumReadTarget(bucket, "legacy-read", nil), credentials, checksumReadModeHeader("ENABLED")))
			if response.Code != http.StatusOK {
				t.Fatalf("%s legacy %s = %d: %s", backend, method, response.Code, response.Body.String())
			}
			assertNoChecksumReadHeaders(t, response.Header())
			assertNoChecksumReadInternalLeak(t, response.Header())
			if method == http.MethodGet && !bytes.Equal(response.Body.Bytes(), legacyPayload) {
				t.Fatalf("%s legacy body = %q", backend, response.Body.Bytes())
			}
		}

		for _, values := range [][]string{{"DISABLED"}, {"BOGUS"}, {""}, {"ENABLED", "ENABLED"}, {"ENABLED,ENABLED"}} {
			headers := http.Header{"x-amz-checksum-mode": values}
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				response := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, headers))
				if response.Code != http.StatusBadRequest {
					t.Fatalf("%s %s mode=%q status = %d: %s", backend, method, values, response.Code, response.Body.String())
				}
				assertNoChecksumReadHeaders(t, response.Header())
				if method == http.MethodGet && objectLockSecurityErrorCode(t, response) != "InvalidArgument" {
					t.Fatalf("%s mode=%q code = %q, want InvalidArgument", backend, values, objectLockSecurityErrorCode(t, response))
				}
				if bytes.Contains(response.Body.Bytes(), payload) {
					t.Fatalf("%s malformed mode leaked payload", backend)
				}
			}
		}

		unsigned := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, auth.Credentials{}, checksumReadModeHeader("ENABLED")))
		if unsigned.Code != http.StatusForbidden {
			t.Fatalf("%s unsigned GET = %d: %s", backend, unsigned.Code, unsigned.Body.String())
		}
		assertNoChecksumReadHeaders(t, unsigned.Header())
		assertNoChecksumReadInternalLeak(t, unsigned.Header())
		if bytes.Contains(unsigned.Body.Bytes(), payload) {
			t.Fatalf("%s unsigned GET leaked payload", backend)
		}
	}, nil)
}

func TestChecksumReadMultipartCompositePartRangesAndFullObject(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		_ = obj
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		partOne := bytes.Repeat([]byte("1"), 5*1024*1024+37)
		partTwo := []byte("second-part-checksum-read-payload")
		total := append(append([]byte(nil), partOne...), partTwo...)

		key := "multipart-composite"
		initiation, _ := client.create(key, checksum.SHA256, checksum.COMPOSITE, time.Time{})
		first, _ := client.putPart(key, initiation.UploadID, 1, checksum.SHA256, checksum.COMPOSITE, partOne)
		second, _ := client.putPart(key, initiation.UploadID, 2, checksum.SHA256, checksum.COMPOSITE, partTwo)
		if response := client.complete(key, initiation.UploadID, checksum.SHA256, checksum.COMPOSITE, []types.PartInfo{first, second}, nil); response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s composite completion = %d: %s", backend, response.Code, response.Body.String())
		}
		partOneDigest := checksumReadDigest(checksum.SHA256, partOne)
		partTwoDigest := checksumReadDigest(checksum.SHA256, partTwo)
		rawOne, _ := base64.StdEncoding.DecodeString(partOneDigest)
		rawTwo, _ := base64.StdEncoding.DecodeString(partTwoDigest)
		composite, err := checksum.SHA256.Composite([]checksum.PartChecksum{
			{Number: 1, Size: int64(len(partOne)), Digest: rawOne},
			{Number: 2, Size: int64(len(partTwo)), Digest: rawTwo},
		})
		if err != nil {
			t.Fatal(err)
		}
		target := checksumReadTarget(bucket, key, nil)

		full := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, checksumReadModeHeader("ENABLED")))
		if full.Code != http.StatusOK || !bytes.Equal(full.Body.Bytes(), total) {
			t.Fatalf("%s composite full GET = %d len=%d", backend, full.Code, full.Body.Len())
		}
		assertChecksumReadHeaders(t, full.Header(), checksum.SHA256, composite, "COMPOSITE")
		if !strings.HasSuffix(checksumReadHeader(full.Header(), checksum.SHA256.Header()), "-2") {
			t.Fatalf("%s composite digest lacks part count: %q", backend, checksumReadHeader(full.Header(), checksum.SHA256.Header()))
		}

		head := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodHead, target, credentials, checksumReadModeHeader("ENABLED")))
		if head.Code != http.StatusOK || head.Body.Len() != 0 {
			t.Fatalf("%s composite full HEAD = %d", backend, head.Code)
		}
		assertChecksumReadHeaders(t, head.Header(), checksum.SHA256, composite, "COMPOSITE")

		wholeRange := "bytes=0-" + strconv.Itoa(len(total)-1)
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			whole := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, http.Header{
				"x-amz-checksum-mode": {"ENABLED"},
				xhttp.Range:           {wholeRange},
			}))
			if whole.Code != http.StatusPartialContent {
				t.Fatalf("%s composite whole range %s = %d", backend, method, whole.Code)
			}
			assertChecksumReadHeaders(t, whole.Header(), checksum.SHA256, composite, "COMPOSITE")
		}

		noMode := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, nil))
		if noMode.Code != http.StatusOK {
			t.Fatalf("%s composite no-mode GET = %d", backend, noMode.Code)
		}
		assertNoChecksumReadHeaders(t, noMode.Header())

		withinPart := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, http.Header{
			"x-amz-checksum-mode": {"ENABLED"},
			xhttp.Range:           {"bytes=10-19"},
		}))
		if withinPart.Code != http.StatusPartialContent || !bytes.Equal(withinPart.Body.Bytes(), partOne[10:20]) {
			t.Fatalf("%s within-part range = %d", backend, withinPart.Code)
		}
		assertNoChecksumReadHeaders(t, withinPart.Header())

		partOneRange := "bytes=0-" + strconv.Itoa(len(partOne)-1)
		partOneResponse := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, http.Header{
			"x-amz-checksum-mode": {"ENABLED"},
			xhttp.Range:           {partOneRange},
		}))
		if partOneResponse.Code != http.StatusPartialContent || !bytes.Equal(partOneResponse.Body.Bytes(), partOne) {
			t.Fatalf("%s part-one aligned range = %d len=%d", backend, partOneResponse.Code, partOneResponse.Body.Len())
		}
		assertChecksumReadHeaders(t, partOneResponse.Header(), checksum.SHA256, partOneDigest, "COMPOSITE")

		partTwoRange := "bytes=" + strconv.Itoa(len(partOne)) + "-" + strconv.Itoa(len(total)-1)
		partTwoResponse := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, http.Header{
			"x-amz-checksum-mode": {"ENABLED"},
			xhttp.Range:           {partTwoRange},
		}))
		if partTwoResponse.Code != http.StatusPartialContent || !bytes.Equal(partTwoResponse.Body.Bytes(), partTwo) {
			t.Fatalf("%s part-two aligned range = %d %q", backend, partTwoResponse.Code, partTwoResponse.Body.Bytes())
		}
		assertChecksumReadHeaders(t, partTwoResponse.Header(), checksum.SHA256, partTwoDigest, "COMPOSITE")

		crossingRange := "bytes=" + strconv.Itoa(len(partOne)-5) + "-" + strconv.Itoa(len(partOne)+4)
		crossing := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, http.Header{
			"x-amz-checksum-mode": {"ENABLED"},
			xhttp.Range:           {crossingRange},
		}))
		if crossing.Code != http.StatusPartialContent || !bytes.Equal(crossing.Body.Bytes(), total[len(partOne)-5:len(partOne)+5]) {
			t.Fatalf("%s crossing range = %d", backend, crossing.Code)
		}
		assertNoChecksumReadHeaders(t, crossing.Header())

		for _, tc := range []struct {
			number int
			body   []byte
			digest string
		}{{1, partOne, partOneDigest}, {2, partTwo, partTwoDigest}} {
			query := url.Values{"partNumber": {strconv.Itoa(tc.number)}}
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				response := serveChecksumRead(t, router, checksumReadRequest(t, method, checksumReadTarget(bucket, key, query), credentials, checksumReadModeHeader("ENABLED")))
				if response.Code != http.StatusPartialContent {
					t.Fatalf("%s part %d %s = %d: %s", backend, tc.number, method, response.Code, response.Body.String())
				}
				if method == http.MethodGet && !bytes.Equal(response.Body.Bytes(), tc.body) {
					t.Fatalf("%s part %d body mismatch len=%d want=%d", backend, tc.number, response.Body.Len(), len(tc.body))
				}
				if method == http.MethodHead && response.Body.Len() != 0 {
					t.Fatalf("%s part %d HEAD returned body", backend, tc.number)
				}
				assertChecksumReadHeaders(t, response.Header(), checksum.SHA256, tc.digest, "COMPOSITE")
			}
		}

		// A multipart FULL_OBJECT checksum stores the combined object value and
		// each part's raw digest independently.
		fullKey := "multipart-full-object"
		fullPayload := []byte("multipart-full-object-payload")
		fullInitiation, _ := client.create(fullKey, checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
		fullPart, _ := client.putPart(fullKey, fullInitiation.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, fullPayload)
		if response := client.complete(fullKey, fullInitiation.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{fullPart}, nil); response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s full-object completion = %d: %s", backend, response.Code, response.Body.String())
		}
		fullDigest := checksumReadDigest(checksum.CRC64NVME, fullPayload)
		fullResponse := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, checksumReadTarget(bucket, fullKey, nil), credentials, checksumReadModeHeader("ENABLED")))
		if fullResponse.Code != http.StatusOK || !bytes.Equal(fullResponse.Body.Bytes(), fullPayload) {
			t.Fatalf("%s full-object full GET = %d", backend, fullResponse.Code)
		}
		assertChecksumReadHeaders(t, fullResponse.Header(), checksum.CRC64NVME, fullDigest, "FULL_OBJECT")
		fullPartResponse := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, checksumReadTarget(bucket, fullKey, nil), credentials, http.Header{
			"x-amz-checksum-mode": {"ENABLED"},
			xhttp.Range:           {"bytes=0-" + strconv.Itoa(len(fullPayload)-1)},
		}))
		if fullPartResponse.Code != http.StatusPartialContent {
			t.Fatalf("%s full-object whole range = %d", backend, fullPartResponse.Code)
		}
		assertChecksumReadHeaders(t, fullPartResponse.Header(), checksum.CRC64NVME, fullDigest, "FULL_OBJECT")
	}, nil)
}

func TestChecksumReadCompactedSelfCopyLogicalParts(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		partOne := bytes.Repeat([]byte("logical-part-one-"), 5*1024*1024/16+1)[:5*1024*1024]
		partTwo := []byte("logical-part-two-payload")
		total := append(append([]byte(nil), partOne...), partTwo...)
		key := "read-logical-marker"

		initiation, _ := client.create(key, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
		first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, partOne)
		second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC32C, checksum.FULL_OBJECT, partTwo)
		if response := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil); response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s initial completion = %d: %s", backend, response.Code, response.Body.String())
		}
		copyResponse := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
			xhttp.AmzCopySource:        "/" + bucket + "/" + key,
			xhttp.AmzMetadataDirective: "REPLACE",
			amzChecksumAlgorithm:       "CRC64NVME",
		})
		if copyResponse.Code != http.StatusOK || responseContainsError(copyResponse) {
			t.Fatalf("%s selected-algorithm self-copy = %d: %s", backend, copyResponse.Code, copyResponse.Body.String())
		}
		after := requireCopyObjectMetadata(t, obj, bucket, key)
		if types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey) == "" {
			t.Fatalf("%s self-copy did not persist logical part marker: %#v", backend, after.UserDefined)
		}

		partOneDigest := checksumReadDigest(checksum.CRC64NVME, partOne)
		partTwoDigest := checksumReadDigest(checksum.CRC64NVME, partTwo)
		fullDigest := checksumReadDigest(checksum.CRC64NVME, total)
		target := checksumReadTarget(bucket, key, nil)

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			full := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, checksumReadModeHeader("ENABLED")))
			if full.Code != http.StatusOK {
				t.Fatalf("%s compacted full %s = %d len=%d", backend, method, full.Code, full.Body.Len())
			}
			if method == http.MethodGet && !bytes.Equal(full.Body.Bytes(), total) {
				t.Fatalf("%s compacted full GET body mismatch", backend)
			}
			assertChecksumReadHeaders(t, full.Header(), checksum.CRC64NVME, fullDigest, "FULL_OBJECT")
			whole := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, http.Header{
				"x-amz-checksum-mode": {"ENABLED"},
				xhttp.Range:           {"bytes=0-" + strconv.Itoa(len(total)-1)},
			}))
			if whole.Code != http.StatusPartialContent {
				t.Fatalf("%s compacted whole range %s = %d", backend, method, whole.Code)
			}
			assertChecksumReadHeaders(t, whole.Header(), checksum.CRC64NVME, fullDigest, "FULL_OBJECT")
		}

		_ = partOneDigest
		_ = partTwoDigest
		for _, tc := range []struct {
			name, rangeHeader string
			body              []byte
		}{
			{"part1", "bytes=0-" + strconv.Itoa(len(partOne)-1), partOne},
			{"part2", "bytes=" + strconv.Itoa(len(partOne)) + "-" + strconv.Itoa(len(total)-1), partTwo},
		} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				response := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, http.Header{
					"x-amz-checksum-mode": {"ENABLED"},
					xhttp.Range:           {tc.rangeHeader},
				}))
				if response.Code != http.StatusPartialContent {
					t.Fatalf("%s compacted %s range %s = %d len=%d want=%d", backend, tc.name, method, response.Code, response.Body.Len(), len(tc.body))
				}
				if method == http.MethodGet && !bytes.Equal(response.Body.Bytes(), tc.body) {
					t.Fatalf("%s compacted %s range body mismatch", backend, tc.name)
				}
				assertNoChecksumReadHeaders(t, response.Header())
			}
		}
		for _, tc := range []struct {
			number int
			body   []byte
		}{{1, partOne}, {2, partTwo}} {
			partQuery := url.Values{"partNumber": {strconv.Itoa(tc.number)}}
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				partResponse := serveChecksumRead(t, router, checksumReadRequest(t, method, checksumReadTarget(bucket, key, partQuery), credentials, checksumReadModeHeader("ENABLED")))
				if partResponse.Code != http.StatusPartialContent {
					t.Fatalf("%s compacted logical part %d %s = %d", backend, tc.number, method, partResponse.Code)
				}
				if method == http.MethodGet && !bytes.Equal(partResponse.Body.Bytes(), tc.body) {
					t.Fatalf("%s compacted logical part %d GET body mismatch", backend, tc.number)
				}
				assertNoChecksumReadHeaders(t, partResponse.Header())
			}
		}
	}, nil)
}

func TestChecksumReadEncryptedSSES3SingleAndMultipart(t *testing.T) {
	ExecObjectLayerAPITest(t, func(_ types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		oldKMS, oldTLS := GlobalKMS, globalIsTLS
		GlobalKMS, globalIsTLS = conditionalMatchTestKMS(t), true
		defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()

		payload := []byte("encrypted-checksum-read-payload")
		key := "encrypted-single"
		digest := checksumReadPut(t, router, bucket, credentials, key, payload, checksum.SHA256, map[string]string{
			xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES,
		})
		target := checksumReadTarget(bucket, key, nil)

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			response := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, checksumReadModeHeader("ENABLED")))
			if response.Code != http.StatusOK {
				t.Fatalf("%s SSE-S3 %s = %d: %s", backend, method, response.Code, response.Body.String())
			}
			if method == http.MethodGet && !bytes.Equal(response.Body.Bytes(), payload) {
				t.Fatalf("%s SSE-S3 GET body = %q, want plaintext", backend, response.Body.Bytes())
			}
			if got := checksumReadHeader(response.Header(), xhttp.AmzServerSideEncryption); got != xhttp.AmzEncryptionAES {
				t.Fatalf("%s SSE-S3 %s header = %q", backend, method, got)
			}
			assertChecksumReadHeaders(t, response.Header(), checksum.SHA256, digest, "FULL_OBJECT")
		}
		partial := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, target, credentials, http.Header{
			"x-amz-checksum-mode": {"ENABLED"},
			xhttp.Range:           {"bytes=3-11"},
		}))
		if partial.Code != http.StatusPartialContent || !bytes.Equal(partial.Body.Bytes(), payload[3:12]) {
			t.Fatalf("%s SSE-S3 range = %d %q", backend, partial.Code, partial.Body.Bytes())
		}
		assertNoChecksumReadHeaders(t, partial.Header())

		encryptedClient := multipartVersionClient{
			t: t, router: router, credentials: credentials, bucket: bucket,
			extraHeaders: map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES},
		}
		multiPayload := []byte("encrypted-multipart-payload")
		multiKey := "encrypted-multipart"
		initiation, _ := encryptedClient.create(multiKey, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
		part, _ := encryptedClient.putPart(multiKey, initiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, multiPayload)
		if response := encryptedClient.complete(multiKey, initiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{part}, nil); response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s encrypted multipart completion = %d: %s", backend, response.Code, response.Body.String())
		}
		multiDigest := checksumReadDigest(checksum.CRC32C, multiPayload)
		multiTarget := checksumReadTarget(bucket, multiKey, nil)
		multiFull := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, multiTarget, credentials, checksumReadModeHeader("ENABLED")))
		if multiFull.Code != http.StatusOK || !bytes.Equal(multiFull.Body.Bytes(), multiPayload) {
			t.Fatalf("%s encrypted multipart full GET = %d %q", backend, multiFull.Code, multiFull.Body.Bytes())
		}
		assertChecksumReadHeaders(t, multiFull.Header(), checksum.CRC32C, multiDigest, "FULL_OBJECT")
		multiPart := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, checksumReadTarget(bucket, multiKey, url.Values{"partNumber": {"1"}}), credentials, checksumReadModeHeader("ENABLED")))
		if multiPart.Code != http.StatusPartialContent || !bytes.Equal(multiPart.Body.Bytes(), multiPayload) {
			t.Fatalf("%s encrypted multipart part GET = %d %q", backend, multiPart.Code, multiPart.Body.Bytes())
		}
		assertChecksumReadHeaders(t, multiPart.Header(), checksum.CRC32C, multiDigest, "FULL_OBJECT")
	}, nil)
}

func TestChecksumReadInternalMetadataFiltering(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		payload := []byte("internal-metadata-filtering-payload")
		digest := checksumReadDigest(checksum.CRC64NVME, payload)
		metadata := checksumFixValidPreservedMetadata(t, "upload-internal-secret", bucket, "filtered-read", payload)
		metadata[objectlock.EventHoldMetadataKey] = "event-hold-secret-value"
		metadata[types.ReservedMetadataPrefix+"secret"] = "reserved-secret-value"
		metadata["X-Amz-Meta-X-OpenStor-Internal-Wrapped-Secret"] = "wrapped-secret-value"
		metadata["x-minio-internal-secret"] = "legacy-minio-secret-value"
		metadata["X-Amz-Meta-ChecksumReadLegitimateUserMetadata"] = "visible-value"
		secrets := []string{
			"upload-internal-secret", "event-hold-secret-value",
			metadata[checksum.PartStateMetadataKey], metadata[checksum.UploadIdentityMetadataKey],
			metadata[checksum.LogicalPartStateMetadataKey], "reserved-secret-value",
			"wrapped-secret-value", "legacy-minio-secret-value",
		}
		if _, err := obj.PutObject(ctx, bucket, "filtered-read", mustGetPutObjReader(t, bytes.NewReader(payload), int64(len(payload)), "", ""), types.ObjectOptions{UserDefined: metadata}); err != nil {
			t.Fatalf("%s seeded PutObject: %v", backend, err)
		}
		target := checksumReadTarget(bucket, "filtered-read", nil)
		for _, mode := range []bool{false, true} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				headers := http.Header{}
				if mode {
					headers = checksumReadModeHeader("ENABLED")
				}
				response := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, headers))
				if response.Code != http.StatusOK {
					t.Fatalf("%s filtered %s mode=%v = %d: %s", backend, method, mode, response.Code, response.Body.String())
				}
				assertNoChecksumReadInternalLeak(t, response.Header(), secrets...)
				if mode {
					assertChecksumReadHeaders(t, response.Header(), checksum.CRC64NVME, digest, "FULL_OBJECT")
				} else {
					assertNoChecksumReadHeaders(t, response.Header())
				}
				if method == http.MethodGet && !bytes.Equal(response.Body.Bytes(), payload) {
					t.Fatalf("%s filtered GET body = %q", backend, response.Body.Bytes())
				}
			}
		}
	}, nil)
}
