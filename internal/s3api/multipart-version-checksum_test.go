// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/versioning"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type multipartVersionClient struct {
	t            *testing.T
	router       http.Handler
	credentials  auth.Credentials
	bucket       string
	extraHeaders map[string]string
}

func (c multipartVersionClient) serve(req *http.Request) *httptest.ResponseRecorder {
	c.t.Helper()
	response := httptest.NewRecorder()
	c.router.ServeHTTP(response, req)
	return response
}

func (c multipartVersionClient) versioning(status string) {
	c.t.Helper()
	configuration := []byte(`<VersioningConfiguration><Status>` + status + `</Status></VersioningConfiguration>`)
	if err := globalBucketMetadataSys.Update(c.bucket, bucketVersioningConfig, configuration); err != nil {
		var notImplemented types.NotImplemented
		if !errors.As(err, &notImplemented) {
			c.t.Fatalf("versioning update for bucket %q: %T %v", c.bucket, err, err)
		}
		// FS cannot persist bucket versioning configuration. Exercise its real
		// storage/HTTP path with the same in-memory bucket fixture used by the
		// existing S3 tests; XL uses the durable update above.
		metadata := bucketpkg.NewBucketMetadata(c.bucket)
		metadata.VersioningConfigXML = configuration
		parsed, parseErr := versioning.ParseConfig(bytes.NewReader(configuration))
		if parseErr != nil {
			c.t.Fatal(parseErr)
		}
		*testBucketField[*versioning.Versioning](&metadata, "versioningConfig") = parsed
		testBucketMetadataMap(globalBucketMetadataSys)[c.bucket] = metadata
	}
}

func (c multipartVersionClient) create(key string, algorithm checksum.Algorithm, kind checksum.ChecksumType, initiated time.Time) (types.MultipartInitiation, *httptest.ResponseRecorder) {
	c.t.Helper()
	headers := make(map[string]string, len(c.extraHeaders)+2)
	for name, value := range c.extraHeaders {
		headers[name] = value
	}
	if algorithm != checksum.AlgorithmNone {
		headers[amzChecksumAlgorithm] = algorithm.String()
		headers[amzChecksumType] = kind.String()
	}
	if !initiated.IsZero() {
		headers[xhttp.OpenStorSourceMTime] = initiated.UTC().Format(time.RFC3339Nano)
	}
	req, err := newTestSignedRequestV4(http.MethodPost, getNewMultipartURL("", c.bucket, key), 0, nil, c.credentials.AccessKey, c.credentials.SecretKey, headers)
	if err != nil {
		c.t.Fatal(err)
	}
	response := c.serve(req)
	if response.Code != http.StatusOK {
		c.t.Fatalf("CreateMultipartUpload status = %d: %s", response.Code, response.Body.String())
	}
	var body InitiateMultipartUploadResponse
	if err := xml.Unmarshal(response.Body.Bytes(), &body); err != nil {
		c.t.Fatal(err)
	}
	return types.MultipartInitiation{
		UploadID: body.UploadID, VersionID: conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID),
	}, response
}

func (c multipartVersionClient) putPart(key, uploadID string, number int, algorithm checksum.Algorithm, kind checksum.ChecksumType, payload []byte) (types.PartInfo, *httptest.ResponseRecorder) {
	c.t.Helper()
	h := algorithm.New()
	_, _ = h.Write(payload)
	digest := base64.StdEncoding.EncodeToString(h.Sum(nil))
	headers := make(map[string]string, len(c.extraHeaders)+3)
	for name, value := range c.extraHeaders {
		headers[name] = value
	}
	headers[amzChecksumAlgorithm] = algorithm.String()
	headers[amzChecksumType] = kind.String()
	headers[algorithm.Header()] = digest
	req := objectChecksumWriteRequest(c.t, getPutObjectPartURL("", c.bucket, key, uploadID, strconv.Itoa(number)), payload, c.credentials, headers)
	response := c.serve(req)
	if response.Code != http.StatusOK {
		c.t.Fatalf("UploadPart status = %d: %s", response.Code, response.Body.String())
	}
	return types.PartInfo{
		PartNumber: number, ETag: strings.Trim(conditionalMatchResponseHeader(response.Header(), xhttp.ETag), `"`), Size: int64(len(payload)), ActualSize: int64(len(payload)),
		Checksum: response.Header().Get(algorithm.Header()), VersionID: conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID),
	}, response
}

func (c multipartVersionClient) putObject(key string, payload []byte) {
	c.t.Helper()
	h := checksum.SHA256.New()
	_, _ = h.Write(payload)
	req := objectChecksumWriteRequest(c.t, getPutObjectURL("", c.bucket, key), payload, c.credentials, map[string]string{
		amzChecksumAlgorithm: checksum.SHA256.String(), checksum.SHA256.Header(): base64.StdEncoding.EncodeToString(h.Sum(nil)),
	})
	if response := c.serve(req); response.Code != http.StatusOK {
		c.t.Fatalf("PutObject status = %d: %s", response.Code, response.Body.String())
	}
}

func (c multipartVersionClient) completePart(part types.PartInfo, algorithm checksum.Algorithm) types.CompletePart {
	c.t.Helper()
	completed := types.CompletePart{PartNumber: part.PartNumber, ETag: part.ETag}
	switch algorithm {
	case checksum.CRC32:
		completed.ChecksumCRC32 = part.Checksum
	case checksum.CRC32C:
		completed.ChecksumCRC32C = part.Checksum
	case checksum.CRC64NVME:
		completed.ChecksumCRC64NVME = part.Checksum
	case checksum.SHA1:
		completed.ChecksumSHA1 = part.Checksum
	case checksum.SHA256:
		completed.ChecksumSHA256 = part.Checksum
	case checksum.SHA512:
		completed.ChecksumSHA512 = part.Checksum
	case checksum.MD5:
		completed.ChecksumMD5 = part.Checksum
	case checksum.XXHASH3:
		completed.ChecksumXXHASH3 = part.Checksum
	case checksum.XXHASH64:
		completed.ChecksumXXHASH64 = part.Checksum
	case checksum.XXHASH128:
		completed.ChecksumXXHASH128 = part.Checksum
	}
	return completed
}

func (c multipartVersionClient) complete(key, uploadID string, algorithm checksum.Algorithm, kind checksum.ChecksumType, parts []types.PartInfo, headers map[string]string) *httptest.ResponseRecorder {
	c.t.Helper()
	completeParts := make([]types.CompletePart, len(parts))
	checksumParts := make([]checksum.PartChecksum, len(parts))
	completeDigests := true
	for i, part := range parts {
		completeParts[i] = c.completePart(part, algorithm)
		if part.Checksum == "" {
			completeDigests = false
			continue
		}
		digest, err := algorithm.Decode(part.Checksum)
		if err != nil {
			c.t.Fatal(err)
		}
		checksumParts[i] = checksum.PartChecksum{Number: part.PartNumber, Size: part.ActualSize, Digest: digest}
	}
	if headers == nil {
		headers = make(map[string]string)
	}
	if _, ok := headers[algorithm.Header()]; !ok {
		if !completeDigests {
			headers[algorithm.Header()] = "AAAA-1"
		} else {
			var digest string
			var err error
			if kind == checksum.COMPOSITE {
				digest, err = algorithm.Composite(checksumParts)
			} else {
				digest, err = algorithm.FullObject(checksumParts)
			}
			if err != nil {
				c.t.Fatal(err)
			}
			if kind == checksum.COMPOSITE {
				digest = strings.TrimSuffix(digest, "-"+strconv.Itoa(len(parts)))
			}
			headers[algorithm.Header()] = digest
		}
	}
	body, err := xml.Marshal(types.CompleteMultipartUpload{Parts: completeParts})
	if err != nil {
		c.t.Fatal(err)
	}
	req, err := newTestSignedRequestV4(http.MethodPost, getCompleteMultipartUploadURL("", c.bucket, key, uploadID), int64(len(body)), bytes.NewReader(body), c.credentials.AccessKey, c.credentials.SecretKey, headers)
	if err != nil {
		c.t.Fatal(err)
	}
	return c.serve(req)
}

func TestMultipartVersionResponseSurfaces(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		client.versioning("Enabled")
		key := "version-surfaces-" + backend
		initiation, createResponse := client.create(key, checksum.SHA256, checksum.COMPOSITE, time.Time{})
		versionID := initiation.VersionID
		if initiation.UploadID == "" || versionID == "" || versionID == types.NullVersionID {
			t.Fatalf("create identity = %+v", initiation)
		}
		if got := createResponse.Header().Get(amzChecksumAlgorithm); got != "SHA256" {
			t.Fatalf("create checksum algorithm = %q", got)
		}
		if got := createResponse.Header().Get(amzChecksumType); got != "COMPOSITE" {
			t.Fatalf("create checksum type = %q", got)
		}
		stored, err := obj.GetMultipartInfo(context.Background(), bucket, key, initiation.UploadID, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if stored.VersionID != versionID || stored.Initiated.IsZero() {
			t.Fatalf("stored initiation = %+v", stored)
		}
		// Bucket state changes after initiation must not alter any upload response.
		client.versioning("Suspended")
		payload := []byte("123456789")
		part1, partResponse := client.putPart(key, initiation.UploadID, 1, checksum.SHA256, checksum.COMPOSITE, payload)
		if part1.VersionID != versionID || part1.Checksum != "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU=" || partResponse.Header().Get(amzChecksumType) != "COMPOSITE" {
			t.Fatalf("UploadPart response = part %+v headers %v", part1, partResponse.Header())
		}

		client.putObject("copy-source-"+backend, payload)
		copyReq, err := newTestSignedRequestV4(http.MethodPut, getCopyObjectPartURL("", bucket, key, initiation.UploadID, "2"), 0, nil, credentials.AccessKey, credentials.SecretKey, map[string]string{
			xhttp.AmzCopySource:  "/" + bucket + "/copy-source-" + backend,
			amzChecksumAlgorithm: "SHA256", amzChecksumType: "COMPOSITE",
		})
		if err != nil {
			t.Fatal(err)
		}
		copyResponse := client.serve(copyReq)
		if copyResponse.Code != http.StatusOK {
			t.Fatalf("UploadPartCopy status = %d: %s", copyResponse.Code, copyResponse.Body.String())
		}
		if got := conditionalMatchResponseHeader(copyResponse.Header(), xhttp.AmzVersionID); got != versionID {
			t.Fatalf("UploadPartCopy VersionId = %q, want %q", got, versionID)
		}
		if !strings.Contains(copyResponse.Body.String(), "<ChecksumSHA256>FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU=</ChecksumSHA256>") {
			t.Fatalf("UploadPartCopy checksum response = %s", copyResponse.Body.String())
		}

		listReq, err := newTestSignedRequestV4(http.MethodGet, getListMultipartURLWithParams("", bucket, key, initiation.UploadID, "1000", "", ""), 0, nil, credentials.AccessKey, credentials.SecretKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		listResponse := client.serve(listReq)
		if listResponse.Code != http.StatusOK || conditionalMatchResponseHeader(listResponse.Header(), xhttp.AmzVersionID) != versionID {
			t.Fatalf("ListParts response = %d version %q: %s", listResponse.Code, listResponse.Header().Get(xhttp.AmzVersionID), listResponse.Body.String())
		}
		if strings.Count(listResponse.Body.String(), "<ChecksumSHA256>") != 2 || !strings.Contains(listResponse.Body.String(), "<Size>9</Size>") {
			t.Fatalf("ListParts checksum/logical-size response = %s", listResponse.Body.String())
		}

		uploadsReq, err := newTestSignedRequestV4(http.MethodGet, getListMultipartUploadsURLWithParams("", bucket, key, "", "", "", "1000"), 0, nil, credentials.AccessKey, credentials.SecretKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		uploadsResponse := client.serve(uploadsReq)
		if uploadsResponse.Code != http.StatusOK || !strings.Contains(uploadsResponse.Body.String(), "<VersionId>"+versionID+"</VersionId>") {
			t.Fatalf("ListMultipartUploads response = %d: %s", uploadsResponse.Code, uploadsResponse.Body.String())
		}
		if !strings.Contains(uploadsResponse.Body.String(), "<Initiated>"+stored.Initiated.UTC().Format(time.RFC3339Nano)+"</Initiated>") {
			t.Fatalf("ListMultipartUploads lost RFC3339Nano initiation %s: %s", stored.Initiated.Format(time.RFC3339Nano), uploadsResponse.Body.String())
		}

		abortReq, err := newTestSignedRequestV4(http.MethodDelete, getAbortMultipartUploadURL("", bucket, key, initiation.UploadID), 0, nil, credentials.AccessKey, credentials.SecretKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		abortResponse := client.serve(abortReq)
		if abortResponse.Code != http.StatusNoContent || conditionalMatchResponseHeader(abortResponse.Header(), xhttp.AmzVersionID) != versionID {
			t.Fatalf("AbortMultipartUpload response = %d version %q: %s", abortResponse.Code, abortResponse.Header().Get(xhttp.AmzVersionID), abortResponse.Body.String())
		}
	}, []string{"NewMultipart", "CopyObjectPart", "PutObjectPart", "ListObjectParts", "ListMultipartUploads", "AbortMultipart", "PutObject"})
}

func TestMultipartVersionCompositeCompletion(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		client.versioning("Enabled")
		key := "composite-completion-" + backend
		initiation, _ := client.create(key, checksum.SHA256, checksum.COMPOSITE, time.Time{})
		part, _ := client.putPart(key, initiation.UploadID, 1, checksum.SHA256, checksum.COMPOSITE, []byte("123456789"))
		response := client.complete(key, initiation.UploadID, checksum.SHA256, checksum.COMPOSITE, []types.PartInfo{part}, map[string]string{"x-amz-mp-object-size": "9"})
		if response.Code != http.StatusOK {
			t.Fatalf("CompleteMultipartUpload status = %d: %s", response.Code, response.Body.String())
		}
		if got := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID); got != initiation.VersionID {
			t.Fatalf("completion VersionId = %q, want %q", got, initiation.VersionID)
		}
		object, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		final, err := checksum.DecodeChecksumMetadata(object.UserDefined[checksum.ChecksumMetadataKey])
		if err != nil || final.Type != checksum.COMPOSITE || !strings.HasSuffix(final.Digest, "-1") {
			t.Fatalf("final composite metadata = %+v, %v", final, err)
		}
	}, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"})
}

func TestMultipartVersionRejectsInvalidCompletion(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		for _, tc := range []struct {
			name          string
			partNumbers   []int
			missingDigest bool
			headers       map[string]string
			wantCode      string
		}{
			{name: "missing-part-digest", partNumbers: []int{1}, missingDigest: true, wantCode: "InvalidRequest"},
			{name: "non-consecutive-parts", partNumbers: []int{1, 3}, wantCode: "InvalidPartOrder"},
			{name: "bad-final-digest", partNumbers: []int{1}, headers: map[string]string{checksum.SHA256.Header(): "AAAA-1"}, wantCode: "BadDigest"},
			{name: "bad-logical-size", partNumbers: []int{1}, headers: map[string]string{"x-amz-mp-object-size": "10"}, wantCode: "InvalidRequest"},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				key := "invalid-completion-" + tc.name
				initiation, _ := client.create(key, checksum.SHA256, checksum.COMPOSITE, time.Time{})
				parts := make([]types.PartInfo, len(tc.partNumbers))
				for i, number := range tc.partNumbers {
					payload := []byte("123456789")
					parts[i], _ = client.putPart(key, initiation.UploadID, number, checksum.SHA256, checksum.COMPOSITE, payload)
				}
				if tc.missingDigest {
					parts[0].Checksum = ""
				}
				response := client.complete(key, initiation.UploadID, checksum.SHA256, checksum.COMPOSITE, parts, tc.headers)
				if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != tc.wantCode {
					t.Fatalf("completion response = %d %s, want %s", response.Code, response.Body.String(), tc.wantCode)
				}
				assertTrailerObjectAbsent(t, obj, bucket, key)
				if _, err := obj.GetMultipartInfo(context.Background(), bucket, key, initiation.UploadID, types.ObjectOptions{}); err != nil {
					t.Fatalf("failed completion mutated upload: %v", err)
				}
			})
		}
	}, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"})
}

func TestSuspendedNullMultipartVersionConflict(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		client.versioning("Suspended")
		key := "suspended-conflict-" + backend
		olderTime := time.Date(2026, 12, 25, 1, 0, 0, 123456789, time.UTC)
		newerTime := olderTime.Add(time.Second)
		older, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, olderTime)
		newer, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, newerTime)
		if older.VersionID != types.NullVersionID || newer.VersionID != types.NullVersionID {
			t.Fatalf("suspended versions = older %q newer %q", older.VersionID, newer.VersionID)
		}
		olderPart, _ := client.putPart(key, older.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, []byte("older"))
		newerPart, _ := client.putPart(key, newer.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, []byte("newer"))
		newerResponse := client.complete(key, newer.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{newerPart}, nil)
		if newerResponse.Code != http.StatusOK {
			t.Fatalf("newer completion = %d: %s", newerResponse.Code, newerResponse.Body.String())
		}
		newerObject, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		olderResponse := client.complete(key, older.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{olderPart}, nil)
		if olderResponse.Code != http.StatusConflict || objectLockSecurityErrorCode(t, olderResponse) != "ConditionalRequestConflict" {
			t.Fatalf("older completion = %d %s, want ConditionalRequestConflict 409", olderResponse.Code, olderResponse.Body.String())
		}
		current, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if current.ETag != newerObject.ETag || !current.ModTime.Equal(newerObject.ModTime) {
			t.Fatalf("stale completion changed newer object: before %+v after %+v", newerObject, current)
		}
		if _, err := obj.GetMultipartInfo(context.Background(), bucket, key, older.UploadID, types.ObjectOptions{}); err != nil {
			t.Fatalf("stale completion removed older upload: %v", err)
		}
	}, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"})
}
