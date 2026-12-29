// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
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

type selfCopyExpectedPart struct {
	number int
	size   int64
	digest string
}

func selfCopyDigest(algorithm checksum.Algorithm, body []byte) string {
	hasher := algorithm.New()
	_, _ = hasher.Write(body)
	return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
}

func selfCopyDecodeIdentity(t *testing.T, metadata map[string]string) checksum.UploadIdentity {
	t.Helper()
	identity, err := checksum.DecodeUploadIdentity(metadata[checksum.UploadIdentityMetadataKey])
	if err != nil {
		t.Fatalf("decode upload identity: %v (%q)", err, metadata[checksum.UploadIdentityMetadataKey])
	}
	if !identity.Completed {
		t.Fatalf("upload identity is not completed: %+v", identity)
	}
	return identity
}

func selfCopyReadCurrent(t *testing.T, router http.Handler, bucket, key string, credentials auth.Credentials) ([]byte, string, string) {
	t.Helper()
	response := httptest.NewRecorder()
	router.ServeHTTP(response, conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/"+key, "", credentials, nil))
	if response.Code != http.StatusOK {
		t.Fatalf("fresh GET %s = %d: %s", key, response.Code, response.Body.String())
	}
	return append([]byte(nil), response.Body.Bytes()...),
		conditionalMatchResponseHeader(response.Header(), xhttp.ETag),
		conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID)
}

func selfCopyReadVersionBytes(t *testing.T, obj types.ObjectLayer, bucket, key, versionID string) []byte {
	t.Helper()
	reader, err := obj.GetObjectNInfo(context.Background(), bucket, key, nil, http.Header{}, types.NoLock, types.ObjectOptions{VersionID: versionID})
	if err != nil {
		t.Fatalf("open version %q of %s: %v", versionID, key, err)
	}
	defer reader.Close()
	body, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read version %q of %s: %v", versionID, key, err)
	}
	return body
}

func selfCopyAssertChecksum(t *testing.T, metadata map[string]string, algorithm checksum.Algorithm, wantDigest string) checksum.PartState {
	t.Helper()
	final, err := checksum.DecodeChecksumMetadata(metadata[checksum.ChecksumMetadataKey])
	if err != nil {
		t.Fatalf("decode checksum metadata: %v", err)
	}
	if final.Algorithm != algorithm || final.Type != checksum.FULL_OBJECT || final.Digest != wantDigest {
		t.Fatalf("checksum metadata = %+v, want %s FULL_OBJECT %q", final, algorithm, wantDigest)
	}
	state, err := checksum.DecodePartState(metadata[checksum.PartStateMetadataKey])
	if err != nil {
		t.Fatalf("decode part state: %v (%q)", err, metadata[checksum.PartStateMetadataKey])
	}
	if state.Algorithm != algorithm || state.Type != checksum.FULL_OBJECT {
		t.Fatalf("part state = %+v, want %s FULL_OBJECT", state, algorithm)
	}
	return state
}

func selfCopyAssertAttributes(t *testing.T, router http.Handler, bucket, key string, credentials auth.Credentials, algorithm checksum.Algorithm, wantRoot string, wantParts []selfCopyExpectedPart, wantSize int64) {
	t.Helper()
	response := serveObjectAttributes(t, router, objectAttributesRequest(t,
		objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
		credentials, objectAttributesHeaders("Checksum,ObjectParts,ObjectSize")))
	wire := decodeObjectAttributesWire(t, response)
	if wire.Checksum == nil || wire.Checksum.ChecksumType != "FULL_OBJECT" {
		t.Fatalf("attributes checksum = %+v, want FULL_OBJECT", wire.Checksum)
	}
	gotRoot := ""
	switch algorithm {
	case checksum.CRC64NVME:
		gotRoot = wire.Checksum.ChecksumCRC64NVME
	case checksum.SHA256:
		gotRoot = wire.Checksum.ChecksumSHA256
	default:
		t.Fatalf("unsupported expected algorithm %s", algorithm)
	}
	if gotRoot != wantRoot {
		t.Fatalf("attributes root checksum = %q, want %q", gotRoot, wantRoot)
	}
	if wire.ObjectSize == nil || *wire.ObjectSize != wantSize {
		t.Fatalf("attributes ObjectSize = %v, want %d", wire.ObjectSize, wantSize)
	}
	summary := wire.ObjectParts
	if summary == nil || len(summary.Parts) != len(wantParts) || summary.PartsCount != len(wantParts) {
		t.Fatalf("attributes ObjectParts = %+v, want %d logical parts", summary, len(wantParts))
	}
	for index, want := range wantParts {
		part := summary.Parts[index]
		if part.PartNumber != want.number || part.Size != want.size {
			t.Fatalf("attributes part %d = number %d size %d, want number %d size %d",
				index, part.PartNumber, part.Size, want.number, want.size)
		}
		switch algorithm {
		case checksum.CRC64NVME:
			if part.ChecksumCRC64NVME != want.digest {
				t.Fatalf("attributes part %d CRC64NVME = %q, want %q", index, part.ChecksumCRC64NVME, want.digest)
			}
		case checksum.SHA256:
			if part.ChecksumSHA256 != want.digest {
				t.Fatalf("attributes part %d SHA256 = %q, want %q", index, part.ChecksumSHA256, want.digest)
			}
		}
	}
}

func selfCopyOrdinaryPut(t *testing.T, router http.Handler, bucket, key string, credentials auth.Credentials, payload []byte) {
	t.Helper()
	request := objectChecksumWriteRequest(t, getPutObjectURL("", bucket, key), payload, credentials, map[string]string{
		amzChecksumAlgorithm:     "CRC32C",
		checksum.CRC32C.Header(): selfCopyDigest(checksum.CRC32C, payload),
	})
	response := serveObjectAttributes(t, router, request)
	if response.Code != http.StatusOK {
		t.Fatalf("ordinary PutObject %s = %d: %s", key, response.Code, response.Body.String())
	}
}

func TestGetObjectAttributesRealSelfCopyChecksumRecomputeVersioning(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}

		if backend == FSTestStr {
			t.Run(backend+"/unversioned-ordinary-control", func(t *testing.T) {
				key := "fs-recompute-ordinary-control"
				payload := []byte("FS ordinary checksum recompute control payload")
				selfCopyOrdinaryPut(t, router, bucket, key, credentials, payload)
				before := requireCopyObjectMetadata(t, obj, bucket, key)
				beforeBytes, beforeETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
				if !bytes.Equal(beforeBytes, payload) || beforeETag == "" {
					t.Fatalf("FS ordinary control bytes=%d validator=%q", len(beforeBytes), beforeETag)
				}
				wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
				response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
					xhttp.AmzCopySource:        "/" + bucket + "/" + key,
					xhttp.AmzMetadataDirective: "REPLACE",
					"X-Amz-Meta-Recomputed":    "fs-ordinary",
					amzChecksumAlgorithm:       "CRC64NVME",
				})
				if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
					t.Fatalf("FS ordinary self-copy recompute = %d: %s", response.Code, response.Body.String())
				}
				after := requireCopyObjectMetadata(t, obj, bucket, key)
				if after.ETag != before.ETag {
					t.Fatalf("FS ordinary validator changed: %q -> %q", before.ETag, after.ETag)
				}
				state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
				if len(state.Parts) != 1 || state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(payload)) ||
					base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantDigest {
					t.Fatalf("FS ordinary recomputed state = %+v", state)
				}
				if marker := after.UserDefined[checksum.LogicalPartStateMetadataKey]; marker != "" {
					t.Fatalf("FS ordinary single-part recompute wrote logical marker %q", marker)
				}
				freshBytes, freshETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
				if !bytes.Equal(freshBytes, payload) || freshETag != beforeETag {
					t.Fatalf("FS ordinary fresh GET bytes=%d validator=%q", len(freshBytes), freshETag)
				}
				var wantParts []selfCopyExpectedPart
				if len(after.Parts) == 1 {
					wantParts = []selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}
				}
				selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantDigest, wantParts, int64(len(payload)))
			})

			t.Run(backend+"/unversioned-multipart-control", func(t *testing.T) {
				key := "fs-recompute-multipart-control"
				partOne := bytes.Repeat([]byte("f"), 5*1024*1024+13)
				partTwo := []byte("FS multipart control second part")
				payload := append(append([]byte(nil), partOne...), partTwo...)
				initiation, _ := client.create(key, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
				first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, partOne)
				second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC32C, checksum.FULL_OBJECT, partTwo)
				complete := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil)
				if complete.Code != http.StatusOK || strings.Contains(complete.Body.String(), "<Error>") {
					t.Fatalf("FS multipart completion = %d: %s", complete.Code, complete.Body.String())
				}
				before := requireCopyObjectMetadata(t, obj, bucket, key)
				beforeBytes, beforeETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
				if !bytes.Equal(beforeBytes, payload) || beforeETag == "" {
					t.Fatalf("FS multipart control bytes=%d validator=%q", len(beforeBytes), beforeETag)
				}
				wantRoot := selfCopyDigest(checksum.CRC64NVME, payload)
				wantFirst := selfCopyDigest(checksum.CRC64NVME, partOne)
				wantSecond := selfCopyDigest(checksum.CRC64NVME, partTwo)
				response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
					xhttp.AmzCopySource:        "/" + bucket + "/" + key,
					xhttp.AmzMetadataDirective: "REPLACE",
					"X-Amz-Meta-Recomputed":    "fs-multipart",
					amzChecksumAlgorithm:       "CRC64NVME",
				})
				if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
					t.Fatalf("FS multipart self-copy recompute = %d: %s", response.Code, response.Body.String())
				}
				after := requireCopyObjectMetadata(t, obj, bucket, key)
				if after.ETag != before.ETag {
					t.Fatalf("FS multipart validator changed: %q -> %q", before.ETag, after.ETag)
				}
				state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantRoot)
				if len(state.Parts) != 2 ||
					state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(partOne)) || base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantFirst ||
					state.Parts[1].Number != 2 || state.Parts[1].Size != int64(len(partTwo)) || base64.StdEncoding.EncodeToString(state.Parts[1].Digest) != wantSecond {
					t.Fatalf("FS multipart recomputed state = %+v", state)
				}
				if marker := after.UserDefined[checksum.LogicalPartStateMetadataKey]; marker == "" ||
					marker != checksum.LogicalPartStateMarker(after.UserDefined[checksum.PartStateMetadataKey]) {
					t.Fatalf("FS multipart recomputed marker = %q", marker)
				}
				freshBytes, freshETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
				if !bytes.Equal(freshBytes, payload) || freshETag != beforeETag {
					t.Fatalf("FS multipart fresh GET bytes=%d validator=%q", len(freshBytes), freshETag)
				}
				selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantRoot, []selfCopyExpectedPart{
					{number: 1, size: int64(len(partOne)), digest: wantFirst},
					{number: 2, size: int64(len(partTwo)), digest: wantSecond},
				}, int64(len(payload)))
			})
			return
		}

		t.Run(backend+"/versioned-ordinary-full-object", func(t *testing.T) {
			client.versioning("Enabled")
			key := "versioned-recompute-ordinary-" + backend
			payload := []byte("versioned ordinary self-copy checksum recompute payload")
			selfCopyOrdinaryPut(t, router, bucket, key, credentials, payload)
			before := requireCopyObjectMetadata(t, obj, bucket, key)
			if before.VersionID == "" || before.VersionID == types.NullVersionID {
				t.Fatalf("versioned ordinary source = %+v, want concrete version", before)
			}
			beforeBytes, beforeVisibleETag, beforeReadVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(beforeBytes, payload) || beforeVisibleETag == "" || beforeReadVersion != before.VersionID {
				t.Fatalf("versioned ordinary source GET bytes=%d validator=%q version=%q, want %q",
					len(beforeBytes), beforeVisibleETag, beforeReadVersion, before.VersionID)
			}
			wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Recomputed":    "versioned-ordinary",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("versioned ordinary self-copy recompute = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), checksum.CRC64NVME.Header()); got != wantDigest {
				t.Fatalf("versioned ordinary response CRC64NVME = %q, want %q", got, wantDigest)
			}
			responseVersion := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID)
			if responseVersion == "" || responseVersion == before.VersionID || responseVersion == types.NullVersionID {
				t.Fatalf("versioned ordinary response version = %q, source=%q", responseVersion, before.VersionID)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != responseVersion {
				t.Fatalf("versioned ordinary new current version = %q, response=%q", after.VersionID, responseVersion)
			}
			if after.ETag != before.ETag {
				t.Fatalf("versioned ordinary validator changed: %q -> %q", before.ETag, after.ETag)
			}
			if after.UserDefined["X-Amz-Meta-Recomputed"] != "versioned-ordinary" {
				t.Fatalf("versioned ordinary replacement metadata = %#v", after.UserDefined)
			}
			state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
			if len(state.Parts) != 1 || state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(payload)) ||
				base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantDigest {
				t.Fatalf("versioned ordinary recomputed state = %+v", state)
			}
			if marker := after.UserDefined[checksum.LogicalPartStateMetadataKey]; marker != "" {
				t.Fatalf("versioned ordinary single-part recompute wrote logical marker %q", marker)
			}
			if len(after.Parts) != len(before.Parts) {
				t.Fatalf("versioned ordinary physical representation changed: before=%d after=%d", len(before.Parts), len(after.Parts))
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag || freshVersion != responseVersion {
				t.Fatalf("versioned ordinary fresh GET bytes=%d validator=%q version=%q, want validator=%q version=%q",
					len(freshBytes), freshVisibleETag, freshVersion, beforeVisibleETag, responseVersion)
			}
			if oldBytes := selfCopyReadVersionBytes(t, obj, bucket, key, before.VersionID); !bytes.Equal(oldBytes, payload) {
				t.Fatalf("versioned ordinary old version bytes=%d, want %d", len(oldBytes), len(payload))
			}
			var wantParts []selfCopyExpectedPart
			if len(after.Parts) == 1 {
				wantParts = []selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}
			}
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantDigest, wantParts, int64(len(payload)))
		})

		t.Run(backend+"/versioned-ordinary-identity-binding", func(t *testing.T) {
			client.versioning("Enabled")
			sourceKey := "versioned-identity-source-" + backend
			crossKey := "versioned-identity-target-" + backend
			payload := []byte("versioned identity binding recompute payload")
			selfCopyOrdinaryPut(t, router, bucket, sourceKey, credentials, payload)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+crossKey, map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/" + sourceKey,
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("versioned identity cross-copy = %d: %s", response.Code, response.Body.String())
			}
			before := requireCopyObjectMetadata(t, obj, bucket, crossKey)
			beforeIdentity := selfCopyDecodeIdentity(t, before.UserDefined)
			if beforeIdentity.Bucket != bucket || beforeIdentity.Object != crossKey ||
				beforeIdentity.VersionID != before.VersionID || beforeIdentity.VersionID == "" || beforeIdentity.NullVersion {
				t.Fatalf("versioned identity source identity = %+v, version=%q", beforeIdentity, before.VersionID)
			}
			_, beforeVisibleETag, _ := selfCopyReadCurrent(t, router, bucket, crossKey, credentials)
			wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
			response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+crossKey, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + crossKey,
				xhttp.AmzMetadataDirective: "REPLACE",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("versioned identity self-copy recompute = %d: %s", response.Code, response.Body.String())
			}
			responseVersion := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID)
			if responseVersion == "" || responseVersion == before.VersionID || responseVersion == types.NullVersionID {
				t.Fatalf("versioned identity response version = %q, source=%q", responseVersion, before.VersionID)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, crossKey)
			if after.VersionID != responseVersion {
				t.Fatalf("versioned identity current version = %q, response=%q", after.VersionID, responseVersion)
			}
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			if afterIdentity.UploadID != beforeIdentity.UploadID || afterIdentity.Bucket != bucket || afterIdentity.Object != crossKey ||
				afterIdentity.VersionID != responseVersion || afterIdentity.NullVersion || !afterIdentity.Initiated.Equal(beforeIdentity.Initiated) {
				t.Fatalf("versioned identity destination identity = %+v, want upload %q rebound to version %q",
					afterIdentity, beforeIdentity.UploadID, responseVersion)
			}
			selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, crossKey, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag || freshVersion != responseVersion {
				t.Fatalf("versioned identity fresh GET bytes=%d validator=%q version=%q, want validator=%q version=%q",
					len(freshBytes), freshVisibleETag, freshVersion, beforeVisibleETag, responseVersion)
			}
			if oldBytes := selfCopyReadVersionBytes(t, obj, bucket, crossKey, before.VersionID); !bytes.Equal(oldBytes, payload) {
				t.Fatalf("versioned identity old version bytes=%d, want %d", len(oldBytes), len(payload))
			}
		})

		t.Run(backend+"/versioned-multipart-full-object", func(t *testing.T) {
			client.versioning("Enabled")
			key := "versioned-recompute-multipart-" + backend
			partOne := bytes.Repeat([]byte("v"), 5*1024*1024+17)
			partTwo := []byte("versioned multipart second logical part payload")
			payload := append(append([]byte(nil), partOne...), partTwo...)
			initiation, _ := client.create(key, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
			first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, partOne)
			second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC32C, checksum.FULL_OBJECT, partTwo)
			complete := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil)
			if complete.Code != http.StatusOK || strings.Contains(complete.Body.String(), "<Error>") {
				t.Fatalf("versioned multipart completion = %d: %s", complete.Code, complete.Body.String())
			}
			before := requireCopyObjectMetadata(t, obj, bucket, key)
			beforeIdentity := selfCopyDecodeIdentity(t, before.UserDefined)
			if beforeIdentity.VersionID != before.VersionID || before.VersionID == "" || before.VersionID == types.NullVersionID {
				t.Fatalf("versioned multipart source identity = %+v, version=%q", beforeIdentity, before.VersionID)
			}
			if len(before.Parts) != 2 {
				t.Fatalf("versioned multipart source physical parts = %d, want 2", len(before.Parts))
			}
			beforeBytes, beforeVisibleETag, beforeReadVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(beforeBytes, payload) || beforeVisibleETag == "" || beforeReadVersion != before.VersionID {
				t.Fatalf("versioned multipart source GET bytes=%d validator=%q version=%q", len(beforeBytes), beforeVisibleETag, beforeReadVersion)
			}
			wantRoot := selfCopyDigest(checksum.CRC64NVME, payload)
			wantFirst := selfCopyDigest(checksum.CRC64NVME, partOne)
			wantSecond := selfCopyDigest(checksum.CRC64NVME, partTwo)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Recomputed":    "versioned-multipart",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("versioned multipart self-copy recompute = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), checksum.CRC64NVME.Header()); got != wantRoot {
				t.Fatalf("versioned multipart response CRC64NVME = %q, want %q", got, wantRoot)
			}
			responseVersion := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID)
			if responseVersion == "" || responseVersion == before.VersionID || responseVersion == types.NullVersionID {
				t.Fatalf("versioned multipart response version = %q, source=%q", responseVersion, before.VersionID)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != responseVersion {
				t.Fatalf("versioned multipart new current version = %q, response=%q", after.VersionID, responseVersion)
			}
			if after.ETag != before.ETag {
				t.Fatalf("versioned multipart validator changed: %q -> %q", before.ETag, after.ETag)
			}
			state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantRoot)
			if len(state.Parts) != 2 ||
				state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(partOne)) || base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantFirst ||
				state.Parts[1].Number != 2 || state.Parts[1].Size != int64(len(partTwo)) || base64.StdEncoding.EncodeToString(state.Parts[1].Digest) != wantSecond {
				t.Fatalf("versioned multipart recomputed state = %+v", state)
			}
			if marker := after.UserDefined[checksum.LogicalPartStateMetadataKey]; marker == "" ||
				marker != checksum.LogicalPartStateMarker(after.UserDefined[checksum.PartStateMetadataKey]) {
				t.Fatalf("versioned multipart logical marker = %q, want binding to recomputed state", marker)
			}
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			if afterIdentity.UploadID != beforeIdentity.UploadID || afterIdentity.Bucket != bucket || afterIdentity.Object != key ||
				afterIdentity.VersionID != responseVersion || afterIdentity.NullVersion || !afterIdentity.Initiated.Equal(beforeIdentity.Initiated) {
				t.Fatalf("versioned multipart destination identity = %+v, want upload %q rebound to version %q",
					afterIdentity, beforeIdentity.UploadID, responseVersion)
			}
			if len(after.Parts) != len(before.Parts) {
				t.Fatalf("versioned multipart physical representation changed: before=%d after=%d", len(before.Parts), len(after.Parts))
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag || freshVersion != responseVersion {
				t.Fatalf("versioned multipart fresh GET bytes=%d validator=%q version=%q, want validator=%q version=%q",
					len(freshBytes), freshVisibleETag, freshVersion, beforeVisibleETag, responseVersion)
			}
			if oldBytes := selfCopyReadVersionBytes(t, obj, bucket, key, before.VersionID); !bytes.Equal(oldBytes, payload) {
				t.Fatalf("versioned multipart old version bytes=%d, want %d", len(oldBytes), len(payload))
			}
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantRoot, []selfCopyExpectedPart{
				{number: 1, size: int64(len(partOne)), digest: wantFirst},
				{number: 2, size: int64(len(partTwo)), digest: wantSecond},
			}, int64(len(payload)))
		})

		t.Run(backend+"/versioned-non-full-object-control", func(t *testing.T) {
			client.versioning("Enabled")
			key := "versioned-recompute-sha256-" + backend
			partOne := bytes.Repeat([]byte("s"), 5*1024*1024+9)
			partTwo := []byte("versioned non-full-object second part")
			payload := append(append([]byte(nil), partOne...), partTwo...)
			initiation, _ := client.create(key, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
			first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, partOne)
			second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC32C, checksum.FULL_OBJECT, partTwo)
			complete := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil)
			if complete.Code != http.StatusOK || strings.Contains(complete.Body.String(), "<Error>") {
				t.Fatalf("non-full control multipart completion = %d: %s", complete.Code, complete.Body.String())
			}
			before := requireCopyObjectMetadata(t, obj, bucket, key)
			beforeIdentity := selfCopyDecodeIdentity(t, before.UserDefined)
			_, beforeVisibleETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
			digest := sha256.Sum256(payload)
			wantDigest := base64.StdEncoding.EncodeToString(digest[:])
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				amzChecksumAlgorithm:       "SHA256",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("versioned non-full-object self-copy recompute = %d: %s", response.Code, response.Body.String())
			}
			responseVersion := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID)
			if responseVersion == "" || responseVersion == before.VersionID || responseVersion == types.NullVersionID {
				t.Fatalf("versioned non-full-object response version = %q, source=%q", responseVersion, before.VersionID)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != responseVersion {
				t.Fatalf("versioned non-full-object current version = %q, response=%q", after.VersionID, responseVersion)
			}
			if after.ETag != before.ETag {
				t.Fatalf("versioned non-full-object validator changed: %q -> %q", before.ETag, after.ETag)
			}
			final, err := checksum.DecodeChecksumMetadata(after.UserDefined[checksum.ChecksumMetadataKey])
			if err != nil || final.Algorithm != checksum.SHA256 || final.Type != checksum.FULL_OBJECT || final.Digest != wantDigest {
				t.Fatalf("versioned non-full-object checksum = %+v / %v, want SHA256 FULL_OBJECT %q", final, err, wantDigest)
			}
			if state := types.MetadataValueFold(after.UserDefined, checksum.PartStateMetadataKey); state != "" {
				t.Fatalf("versioned non-full-object retained part state: %q", state)
			}
			if marker := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey); marker != "" {
				t.Fatalf("versioned non-full-object retained logical marker: %q", marker)
			}
			if len(after.Parts) != 1 {
				t.Fatalf("versioned non-full-object physical parts = %d, want compacted single part", len(after.Parts))
			}
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			if afterIdentity.UploadID != beforeIdentity.UploadID || afterIdentity.Bucket != bucket || afterIdentity.Object != key ||
				afterIdentity.VersionID != responseVersion || afterIdentity.NullVersion || !afterIdentity.Initiated.Equal(beforeIdentity.Initiated) {
				t.Fatalf("versioned non-full-object identity = %+v, want upload %q rebound to version %q",
					afterIdentity, beforeIdentity.UploadID, responseVersion)
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag || freshVersion != responseVersion {
				t.Fatalf("versioned non-full-object fresh GET bytes=%d validator=%q version=%q",
					len(freshBytes), freshVisibleETag, freshVersion)
			}
			if oldBytes := selfCopyReadVersionBytes(t, obj, bucket, key, before.VersionID); !bytes.Equal(oldBytes, payload) {
				t.Fatalf("versioned non-full-object old version bytes=%d, want %d", len(oldBytes), len(payload))
			}
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.SHA256, wantDigest,
				[]selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}, int64(len(payload)))
		})
	}, nil)
}
