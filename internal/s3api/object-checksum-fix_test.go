// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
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
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func checksumFixRawDigest(t *testing.T, algorithm checksum.Algorithm, payload []byte) []byte {
	t.Helper()
	h := algorithm.New()
	if h == nil {
		t.Fatalf("algorithm %s has no hasher", algorithm)
	}
	if _, err := h.Write(payload); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), h.Sum(nil)...)
}

func checksumFixMetadata(t *testing.T, metadata checksum.ChecksumMetadata) string {
	t.Helper()
	encoded, err := checksum.EncodeChecksumMetadata(metadata)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func checksumFixState(t *testing.T, state checksum.PartState) string {
	t.Helper()
	encoded, err := checksum.EncodePartState(state)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func checksumFixIdentity(t *testing.T, uploadID, bucket, key string, completed bool) string {
	t.Helper()
	encoded, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
		UploadID: uploadID, Bucket: bucket, Object: key,
		Initiated: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), Completed: completed,
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func checksumFixSplitParts(t *testing.T, algorithm checksum.Algorithm, payload []byte) []checksum.PartChecksum {
	t.Helper()
	split := len(payload) / 2
	if split == 0 {
		split = 1
	}
	if split >= len(payload) {
		split = len(payload) - 1
	}
	if split <= 0 {
		t.Fatalf("payload too small to split: %d", len(payload))
	}
	return []checksum.PartChecksum{
		{Number: 1, Size: int64(split), Digest: checksumFixRawDigest(t, algorithm, payload[:split])},
		{Number: 2, Size: int64(len(payload) - split), Digest: checksumFixRawDigest(t, algorithm, payload[split:])},
	}
}

func checksumFixValidSingleMetadata(t *testing.T, uploadID, bucket, key string, payload []byte) map[string]string {
	t.Helper()
	const algorithm = checksum.CRC64NVME
	raw := checksumFixRawDigest(t, algorithm, payload)
	digest := base64.StdEncoding.EncodeToString(raw)
	stateRaw := checksumFixState(t, checksum.PartState{
		Algorithm: algorithm, Type: checksum.FULL_OBJECT,
		Parts: []checksum.PartChecksum{{Number: 1, Size: int64(len(payload)), Digest: raw}},
	})
	return map[string]string{
		checksum.ChecksumMetadataKey:       checksumFixMetadata(t, checksum.ChecksumMetadata{Algorithm: algorithm, Type: checksum.FULL_OBJECT, Digest: digest}),
		checksum.PartStateMetadataKey:      stateRaw,
		checksum.UploadIdentityMetadataKey: checksumFixIdentity(t, uploadID, bucket, key, true),
	}
}

func checksumFixValidPreservedMetadata(t *testing.T, uploadID, bucket, key string, payload []byte) map[string]string {
	t.Helper()
	const algorithm = checksum.CRC64NVME
	parts := checksumFixSplitParts(t, algorithm, payload)
	digest, err := algorithm.FullObject(parts)
	if err != nil {
		t.Fatal(err)
	}
	stateRaw := checksumFixState(t, checksum.PartState{Algorithm: algorithm, Type: checksum.FULL_OBJECT, Parts: parts})
	return map[string]string{
		checksum.ChecksumMetadataKey:         checksumFixMetadata(t, checksum.ChecksumMetadata{Algorithm: algorithm, Type: checksum.FULL_OBJECT, Digest: digest}),
		checksum.PartStateMetadataKey:        stateRaw,
		checksum.UploadIdentityMetadataKey:   checksumFixIdentity(t, uploadID, bucket, key, true),
		checksum.LogicalPartStateMetadataKey: checksum.LogicalPartStateMarker(stateRaw),
	}
}

func checksumFixCompositeMetadata(t *testing.T, bucket, key string, payload []byte) map[string]string {
	t.Helper()
	const algorithm = checksum.SHA256
	parts := checksumFixSplitParts(t, algorithm, payload)
	digest, err := algorithm.Composite(parts)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		checksum.ChecksumMetadataKey:  checksumFixMetadata(t, checksum.ChecksumMetadata{Algorithm: algorithm, Type: checksum.COMPOSITE, Digest: digest}),
		checksum.PartStateMetadataKey: checksumFixState(t, checksum.PartState{Algorithm: algorithm, Type: checksum.COMPOSITE, Parts: parts}),
	}
}

func checksumFixCorruptMetadata(t *testing.T, caseName, uploadID, bucket, key string, payload []byte) map[string]string {
	t.Helper()
	switch caseName {
	case "corrupt-checksum-metadata":
		metadata := checksumFixValidSingleMetadata(t, uploadID, bucket, key, payload)
		metadata[checksum.ChecksumMetadataKey] = `{"version":1,"algorithm":"CRC64NVME","type":"FULL_OBJECT","digest":"not-base64"}`
		return metadata
	case "malformed-part-state":
		metadata := checksumFixValidSingleMetadata(t, uploadID, bucket, key, payload)
		metadata[checksum.PartStateMetadataKey] = `{"version":1,"algorithm":"CRC64NVME"`
		return metadata
	case "stale-part-state":
		metadata := checksumFixValidSingleMetadata(t, uploadID, bucket, key, payload)
		raw := checksumFixRawDigest(t, checksum.CRC64NVME, payload)
		metadata[checksum.PartStateMetadataKey] = checksumFixState(t, checksum.PartState{
			Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT,
			Parts: []checksum.PartChecksum{{Number: 2, Size: int64(len(payload)), Digest: raw}},
		})
		return metadata
	case "stale-part-size":
		metadata := checksumFixValidSingleMetadata(t, uploadID, bucket, key, payload)
		raw := checksumFixRawDigest(t, checksum.CRC64NVME, payload)
		metadata[checksum.PartStateMetadataKey] = checksumFixState(t, checksum.PartState{
			Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT,
			Parts: []checksum.PartChecksum{{Number: 1, Size: int64(len(payload)) + 1, Digest: raw}},
		})
		return metadata
	case "digest-state-mismatch":
		raw := checksumFixRawDigest(t, checksum.CRC64NVME, payload)
		other := checksumFixRawDigest(t, checksum.CRC64NVME, bytes.Repeat([]byte{0x7f}, len(payload)))
		metadata := checksumFixValidSingleMetadata(t, uploadID, bucket, key, payload)
		metadata[checksum.PartStateMetadataKey] = checksumFixState(t, checksum.PartState{
			Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT,
			Parts: []checksum.PartChecksum{{Number: 1, Size: int64(len(payload)), Digest: other}},
		})
		// Keep the metadata digest format valid but different from the state.
		metadata[checksum.ChecksumMetadataKey] = checksumFixMetadata(t, checksum.ChecksumMetadata{
			Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT, Digest: base64.StdEncoding.EncodeToString(raw),
		})
		return metadata
	case "stale-marker":
		metadata := checksumFixValidPreservedMetadata(t, uploadID, bucket, key, payload)
		metadata[checksum.LogicalPartStateMetadataKey] = checksum.LogicalPartStateMarker(metadata[checksum.PartStateMetadataKey] + "-other")
		return metadata
	case "stale-identity":
		metadata := checksumFixValidPreservedMetadata(t, uploadID, bucket, key, payload)
		metadata[checksum.UploadIdentityMetadataKey] = checksumFixIdentity(t, uploadID, bucket, key+"-other", true)
		return metadata
	case "missing-identity":
		metadata := checksumFixValidPreservedMetadata(t, uploadID, bucket, key, payload)
		delete(metadata, checksum.UploadIdentityMetadataKey)
		return metadata
	case "incomplete-identity":
		metadata := checksumFixValidPreservedMetadata(t, uploadID, bucket, key, payload)
		metadata[checksum.UploadIdentityMetadataKey] = checksumFixIdentity(t, uploadID, bucket, key, false)
		return metadata
	case "orphan-part-state":
		metadata := checksumFixValidSingleMetadata(t, uploadID, bucket, key, payload)
		delete(metadata, checksum.ChecksumMetadataKey)
		return metadata
	case "orphan-marker":
		metadata := checksumFixValidPreservedMetadata(t, uploadID, bucket, key, payload)
		delete(metadata, checksum.ChecksumMetadataKey)
		return metadata
	default:
		t.Fatalf("unknown corrupt checksum fixture %q", caseName)
		return nil
	}
}

var checksumFixCorruptCases = []string{
	"corrupt-checksum-metadata",
	"malformed-part-state",
	"stale-part-state",
	"stale-part-size",
	"digest-state-mismatch",
	"stale-marker",
	"stale-identity",
	"missing-identity",
	"incomplete-identity",
	"orphan-part-state",
	"orphan-marker",
}

func checksumFixSeedCorruptObject(t *testing.T, obj types.ObjectLayer, bucket, key, caseName string, payload []byte) {
	t.Helper()
	ctx := context.Background()
	valid := checksumFixValidSingleMetadata(t, "upload-1", bucket, key, payload)
	if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, bytes.NewReader(payload), int64(len(payload)), "", ""), types.ObjectOptions{UserDefined: valid}); err != nil {
		t.Fatalf("seed valid object %s/%s: %v", bucket, key, err)
	}
	corrupt := checksumFixCorruptMetadata(t, caseName, "upload-1", bucket, key, payload)
	patch := make(map[string]string, 4)
	for _, metadataKey := range []string{
		checksum.ChecksumMetadataKey,
		checksum.PartStateMetadataKey,
		checksum.UploadIdentityMetadataKey,
		checksum.LogicalPartStateMetadataKey,
	} {
		patch[metadataKey] = corrupt[metadataKey]
	}
	if _, err := obj.PutObjectMetadata(ctx, bucket, key, types.ObjectOptions{UserDefined: patch}); err != nil {
		t.Fatalf("patch corrupt metadata %s: %v", caseName, err)
	}
}

func checksumFixAssertNoSuccessHeaders(t *testing.T, header http.Header) {
	t.Helper()
	assertNoChecksumReadHeaders(t, header)
	for _, name := range []string{xhttp.ETag, xhttp.ContentRange, xhttp.AmzVersionID, "x-amz-multipart-upload-status"} {
		if got := checksumReadHeader(header, name); got != "" {
			t.Fatalf("error response leaked success header %s=%q", name, got)
		}
	}
	assertNoChecksumReadInternalLeak(t, header, "not-base64", "CRC64NVME", "{")
}

func checksumFixErrorCode(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	var apiError APIErrorResponse
	if err := xml.Unmarshal(response.Body.Bytes(), &apiError); err != nil {
		t.Fatalf("decode error body %q: %v", response.Body.String(), err)
	}
	return apiError.Code
}

func TestChecksumReadCorruptStateFailsClosed(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		payload := []byte("checksum-corrupt-state-payload-0123456789")
		for _, caseName := range checksumFixCorruptCases {
			key := "corrupt-" + caseName
			checksumFixSeedCorruptObject(t, obj, bucket, key, caseName, payload)
			target := checksumReadTarget(bucket, key, nil)
			partTarget := checksumReadTarget(bucket, key, url.Values{"partNumber": {"1"}})
			requests := []struct {
				name    string
				method  string
				target  string
				headers http.Header
				body    bool
			}{
				{"full-get", http.MethodGet, target, checksumReadModeHeader("ENABLED"), true},
				{"full-head", http.MethodHead, target, checksumReadModeHeader("ENABLED"), false},
				{"range-get", http.MethodGet, target, http.Header{"x-amz-checksum-mode": {"ENABLED"}, xhttp.Range: {"bytes=2-12"}}, true},
				{"range-head", http.MethodHead, target, http.Header{"x-amz-checksum-mode": {"ENABLED"}, xhttp.Range: {"bytes=2-12"}}, false},
				{"part-get", http.MethodGet, partTarget, checksumReadModeHeader("ENABLED"), true},
				{"part-head", http.MethodHead, partTarget, checksumReadModeHeader("ENABLED"), false},
			}
			for _, request := range requests {
				t.Run(backend+"/"+caseName+"/"+request.name, func(t *testing.T) {
					response := serveChecksumRead(t, router, checksumReadRequest(t, request.method, request.target, credentials, request.headers))
					if response.Code != http.StatusInternalServerError {
						t.Fatalf("status = %d, want 500: %s", response.Code, response.Body.String())
					}
					if request.body {
						if code := checksumFixErrorCode(t, response); code != "InternalError" {
							t.Fatalf("error code = %q, want InternalError", code)
						}
						if bytes.Contains(response.Body.Bytes(), payload) {
							t.Fatalf("error response leaked object payload")
						}
					}
					checksumFixAssertNoSuccessHeaders(t, response.Header())
				})
			}
		}
	}, nil)
}

func TestListChecksumCorruptStateFailsClosed(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		payload := []byte("listing-corrupt-state-payload-0123456789")
		targets := []struct {
			name     string
			query    url.Values
			versions bool
		}{
			{"v1", url.Values{}, false},
			{"v2", url.Values{"list-type": {"2"}}, false},
			{"v2m", url.Values{"list-type": {"2"}, "metadata": {"true"}}, false},
			{"versions", url.Values{"versions": {""}}, true},
		}
		for _, caseName := range checksumFixCorruptCases {
			key := "list-corrupt-" + caseName
			checksumFixSeedCorruptObject(t, obj, bucket, key, caseName, payload)
			for _, target := range targets {
				if target.versions && backend == FSTestStr {
					continue
				}
				t.Run(backend+"/"+caseName+"/"+target.name, func(t *testing.T) {
					response := serveChecksumList(t, router, bucket, target.query, credentials)
					if response.Code != http.StatusInternalServerError {
						t.Fatalf("listing status = %d, want 500: %s", response.Code, response.Body.String())
					}
					if code := checksumFixErrorCode(t, response); code != "InternalError" {
						t.Fatalf("listing error code = %q, want InternalError", code)
					}
					body := response.Body.String()
					for _, leaked := range []string{"<ChecksumAlgorithm>", "<ChecksumType>", "not-base64", "{not-json", checksum.ChecksumMetadataKey, checksum.PartStateMetadataKey} {
						if strings.Contains(body, leaked) {
							t.Fatalf("listing error leaked %q: %s", leaked, body)
						}
					}
				})
			}
			if _, err := obj.DeleteObject(ctx, bucket, key, types.ObjectOptions{}); err != nil {
				t.Fatalf("%s delete %s: %v", backend, caseName, err)
			}
		}
	}, nil)
}

type checksumListProjectionLayer struct {
	types.ObjectLayer
	objects []types.ObjectInfo
}

func (l *checksumListProjectionLayer) ListObjects(context.Context, string, string, string, string, int) (types.ListObjectsInfo, error) {
	return types.ListObjectsInfo{Objects: append([]types.ObjectInfo(nil), l.objects...)}, nil
}

func (l *checksumListProjectionLayer) ListObjectsV2(ctx context.Context, bucket, prefix, continuationToken, delimiter string, maxKeys int, fetchOwner bool, startAfter string) (types.ListObjectsV2Info, error) {
	loi, err := l.ListObjects(ctx, bucket, prefix, "", delimiter, maxKeys)
	if err != nil {
		return types.ListObjectsV2Info{}, err
	}
	return types.ListObjectsV2Info{Objects: loi.Objects, Prefixes: loi.Prefixes}, nil
}

func (l *checksumListProjectionLayer) ListObjectVersions(context.Context, string, string, string, string, string, int) (types.ListObjectVersionsInfo, error) {
	return types.ListObjectVersionsInfo{Objects: append([]types.ObjectInfo(nil), l.objects...)}, nil
}

func TestListChecksumDifferingValidPartsProjection(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		payload := []byte("listing-projection-payload-0123456789")
		key := "projected-checksum"
		metadata := checksumFixValidPreservedMetadata(t, "upload-projection", bucket, key, payload)
		// Deliberately present a listing Parts projection that differs from the
		// authoritative logical state. Listing must validate the stored state
		// without falsely rejecting the supported projection.
		info := types.ObjectInfo{
			Bucket: bucket, Name: key, Size: int64(len(payload)), ETag: "projected-etag", ModTime: time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC),
			StorageClass: "STANDARD", UserDefined: metadata,
			Parts: []types.ObjectPartInfo{{Number: 1, Size: 1, ActualSize: 0}},
		}
		layer := &checksumListProjectionLayer{ObjectLayer: obj, objects: []types.ObjectInfo{info}}
		useObjectAttributesLayer(t, layer)
		for _, tc := range []struct {
			name     string
			query    url.Values
			versions bool
		}{
			{"v1", url.Values{}, false},
			{"v2", url.Values{"list-type": {"2"}}, false},
			{"v2m", url.Values{"list-type": {"2"}, "metadata": {"true"}}, false},
			{"versions", url.Values{"versions": {""}}, true},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				response := serveChecksumList(t, router, bucket, tc.query, credentials)
				if response.Code != http.StatusOK {
					t.Fatalf("listing status = %d: %s", response.Code, response.Body.String())
				}
				body := response.Body.String()
				if !strings.Contains(body, "<ChecksumAlgorithm>CRC64NVME</ChecksumAlgorithm>") || !strings.Contains(body, "<ChecksumType>FULL_OBJECT</ChecksumType>") {
					t.Fatalf("listing omitted valid checksum fields: %s", body)
				}
			})
		}
	}, nil)
}

func TestListChecksumValidEncryptedSingleAndMultipart(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		oldKMS, oldTLS := GlobalKMS, globalIsTLS
		GlobalKMS, globalIsTLS = conditionalMatchTestKMS(t), true
		defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()

		singlePayload := []byte("encrypted-single-listing-payload")
		checksumReadPut(t, router, bucket, credentials, "encrypted-single-list", singlePayload, checksum.SHA256, map[string]string{
			xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES,
		})
		client := multipartVersionClient{
			t: t, router: router, credentials: credentials, bucket: bucket,
			extraHeaders: map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES},
		}
		partOne := bytes.Repeat([]byte("encrypted-list-part-one-"), (5*1024*1024+11)/23+2)[:5*1024*1024+11]
		partTwo := []byte("encrypted-list-part-two")
		initiation, _ := client.create("encrypted-multipart-list", checksum.SHA256, checksum.COMPOSITE, time.Time{})
		first, _ := client.putPart("encrypted-multipart-list", initiation.UploadID, 1, checksum.SHA256, checksum.COMPOSITE, partOne)
		second, _ := client.putPart("encrypted-multipart-list", initiation.UploadID, 2, checksum.SHA256, checksum.COMPOSITE, partTwo)
		if response := client.complete("encrypted-multipart-list", initiation.UploadID, checksum.SHA256, checksum.COMPOSITE, []types.PartInfo{first, second}, nil); response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s encrypted multipart completion = %d: %s", backend, response.Code, response.Body.String())
		}
		for _, tc := range []struct {
			name  string
			query url.Values
		}{
			{"v1", url.Values{}},
			{"v2", url.Values{"list-type": {"2"}}},
			{"v2m", url.Values{"list-type": {"2"}, "metadata": {"true"}}},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				response := serveChecksumList(t, router, bucket, tc.query, credentials)
				objects := checksumListObjects(t, response)
				if got := objects["encrypted-single-list"]; got.ChecksumAlgorithm != "SHA256" || got.ChecksumType != "FULL_OBJECT" {
					t.Fatalf("encrypted single listing = %+v", got)
				}
				if got := objects["encrypted-multipart-list"]; got.ChecksumAlgorithm != "SHA256" || got.ChecksumType != "COMPOSITE" {
					t.Fatalf("encrypted multipart listing = %+v", got)
				}
			})
		}
	}, nil)
}

func TestChecksumReadMultipartFullObjectSuppressesPartialParts(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		_ = obj
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		partOne := bytes.Repeat([]byte("foo-bar-full-object-"), (5*1024*1024+37)/20+2)[:5*1024*1024+37]
		partTwo := []byte("multipart-full-object-part-two-payload")
		total := append(append([]byte(nil), partOne...), partTwo...)
		key := "multipart-full-object-parts"
		initiation, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
		first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, partOne)
		second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC64NVME, checksum.FULL_OBJECT, partTwo)
		if response := client.complete(key, initiation.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil); response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s completion = %d: %s", backend, response.Code, response.Body.String())
		}
		fullDigest := checksumReadDigest(checksum.CRC64NVME, total)
		target := checksumReadTarget(bucket, key, nil)
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			full := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, checksumReadModeHeader("ENABLED")))
			if full.Code != http.StatusOK {
				t.Fatalf("%s full %s = %d: %s", backend, method, full.Code, full.Body.String())
			}
			assertChecksumReadHeaders(t, full.Header(), checksum.CRC64NVME, fullDigest, "FULL_OBJECT")

			whole := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, http.Header{
				"x-amz-checksum-mode": {"ENABLED"},
				xhttp.Range:           {"bytes=0-" + fmt.Sprint(len(total)-1)},
			}))
			if whole.Code != http.StatusPartialContent {
				t.Fatalf("%s whole range %s = %d", backend, method, whole.Code)
			}
			assertChecksumReadHeaders(t, whole.Header(), checksum.CRC64NVME, fullDigest, "FULL_OBJECT")

			for _, rc := range []struct {
				name        string
				rangeHeader string
			}{
				{"aligned-part-1", "bytes=0-" + fmt.Sprint(len(partOne)-1)},
				{"aligned-part-2", "bytes=" + fmt.Sprint(len(partOne)) + "-" + fmt.Sprint(len(total)-1)},
			} {
				response := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, http.Header{
					"x-amz-checksum-mode": {"ENABLED"},
					xhttp.Range:           {rc.rangeHeader},
				}))
				if response.Code != http.StatusPartialContent {
					t.Fatalf("%s %s %s = %d: %s", backend, method, rc.name, response.Code, response.Body.String())
				}
				assertNoChecksumReadHeaders(t, response.Header())
			}
			for _, number := range []int{1, 2} {
				response := serveChecksumRead(t, router, checksumReadRequest(t, method, checksumReadTarget(bucket, key, url.Values{"partNumber": {fmt.Sprint(number)}}), credentials, checksumReadModeHeader("ENABLED")))
				if response.Code != http.StatusPartialContent {
					t.Fatalf("%s partNumber=%d %s = %d: %s", backend, number, method, response.Code, response.Body.String())
				}
				assertNoChecksumReadHeaders(t, response.Header())
			}
		}
	}, nil)
}

func checksumFixSSECHeaders(key []byte) (http.Header, map[string]string) {
	sum := md5.Sum(key)
	header := http.Header{
		xhttp.AmzServerSideEncryptionCustomerAlgorithm: {xhttp.AmzEncryptionAES},
		xhttp.AmzServerSideEncryptionCustomerKey:       {base64.StdEncoding.EncodeToString(key)},
		xhttp.AmzServerSideEncryptionCustomerKeyMD5:    {base64.StdEncoding.EncodeToString(sum[:])},
	}
	values := map[string]string{
		xhttp.AmzServerSideEncryptionCustomerAlgorithm: xhttp.AmzEncryptionAES,
		xhttp.AmzServerSideEncryptionCustomerKey:       base64.StdEncoding.EncodeToString(key),
		xhttp.AmzServerSideEncryptionCustomerKeyMD5:    base64.StdEncoding.EncodeToString(sum[:]),
	}
	return header, values
}

func TestChecksumReadSSECAndFailureOrdering(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		payload := []byte("ssec-checksum-read-payload")
		key := "ssec-checksum-read"
		customerKey := bytes.Repeat([]byte{0x5a}, 32)
		ssecHeader, ssecValues := checksumFixSSECHeaders(customerKey)
		digest := checksumReadPut(t, router, bucket, credentials, key, payload, checksum.SHA256, ssecValues)
		target := checksumReadTarget(bucket, key, nil)

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			headers := ssecHeader.Clone()
			headers.Set("x-amz-checksum-mode", "ENABLED")
			response := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, headers))
			if response.Code != http.StatusOK {
				t.Fatalf("%s SSE-C %s = %d: %s", backend, method, response.Code, response.Body.String())
			}
			if method == http.MethodGet && !bytes.Equal(response.Body.Bytes(), payload) {
				t.Fatalf("%s SSE-C GET body = %q", backend, response.Body.Bytes())
			}
			assertChecksumReadHeaders(t, response.Header(), checksum.SHA256, digest, "FULL_OBJECT")
			if got := checksumReadHeader(response.Header(), xhttp.AmzServerSideEncryptionCustomerAlgorithm); got != xhttp.AmzEncryptionAES {
				t.Fatalf("%s SSE-C algorithm header = %q", backend, got)
			}
			assertNoChecksumReadInternalLeak(t, response.Header())
		}

		// Missing, malformed and wrong keys must fail before any checksum
		// headers or object bytes are exposed.
		wrongKey := bytes.Repeat([]byte{0x6b}, 32)
		wrongHeader, _ := checksumFixSSECHeaders(wrongKey)
		malformed := ssecHeader.Clone()
		malformed.Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, base64.StdEncoding.EncodeToString(make([]byte, 16)))
		failures := []struct {
			name       string
			headers    http.Header
			wantStatus int
		}{
			{"missing-key", checksumReadModeHeader("ENABLED"), http.StatusBadRequest},
			{"wrong-key", func() http.Header { h := wrongHeader.Clone(); h.Set("x-amz-checksum-mode", "ENABLED"); return h }(), http.StatusForbidden},
			{"malformed-key", func() http.Header { h := malformed.Clone(); h.Set("x-amz-checksum-mode", "ENABLED"); return h }(), http.StatusBadRequest},
		}
		for _, tc := range failures {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				t.Run(backend+"/"+tc.name+"/"+method, func(t *testing.T) {
					response := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, tc.headers))
					if response.Code != tc.wantStatus {
						t.Fatalf("%s %s status = %d, want %d: %s", backend, tc.name, response.Code, tc.wantStatus, response.Body.String())
					}
					checksumFixAssertNoSuccessHeaders(t, response.Header())
					if bytes.Contains(response.Body.Bytes(), payload) {
						t.Fatalf("%s leaked payload", tc.name)
					}
				})
			}
		}

		// Corrupt stored checksum state must not precede SSE-C key validation.
		if _, err := obj.PutObjectMetadata(ctx, bucket, key, types.ObjectOptions{UserDefined: map[string]string{
			checksum.ChecksumMetadataKey: `{"version":1,"algorithm":"SHA256","type":"FULL_OBJECT","digest":"bad"}`,
		}}); err != nil {
			t.Fatalf("%s corrupt SSE-C metadata: %v", backend, err)
		}
		for _, tc := range []struct {
			name       string
			headers    http.Header
			wantStatus int
		}{
			{"wrong-key-before-state", func() http.Header { h := wrongHeader.Clone(); h.Set("x-amz-checksum-mode", "ENABLED"); return h }(), http.StatusForbidden},
			{"missing-key-before-state", checksumReadModeHeader("ENABLED"), http.StatusBadRequest},
			{"right-key-fails-state", func() http.Header { h := ssecHeader.Clone(); h.Set("x-amz-checksum-mode", "ENABLED"); return h }(), http.StatusInternalServerError},
		} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				t.Run(backend+"/ordering/"+tc.name+"/"+method, func(t *testing.T) {
					response := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, tc.headers))
					if response.Code != tc.wantStatus {
						t.Fatalf("%s %s ordering status = %d, want %d: %s", backend, tc.name, response.Code, tc.wantStatus, response.Body.String())
					}
					checksumFixAssertNoSuccessHeaders(t, response.Header())
					if bytes.Contains(response.Body.Bytes(), payload) {
						t.Fatalf("%s leaked payload", tc.name)
					}
				})
			}
		}
	}, nil)
}

func TestChecksumReadEncryptedSSES3MultipartAlignedRanges(t *testing.T) {
	ExecObjectLayerAPITest(t, func(_ types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		oldKMS, oldTLS := GlobalKMS, globalIsTLS
		GlobalKMS, globalIsTLS = conditionalMatchTestKMS(t), true
		defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()
		client := multipartVersionClient{
			t: t, router: router, credentials: credentials, bucket: bucket,
			extraHeaders: map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES},
		}
		partOne := bytes.Repeat([]byte("sse-s3-multipart-one-"), (5*1024*1024+17)/20+2)[:5*1024*1024+17]
		partTwo := []byte("sse-s3-multipart-part-two")
		total := append(append([]byte(nil), partOne...), partTwo...)
		key := "sse-s3-multipart-aligned"
		initiation, _ := client.create(key, checksum.SHA256, checksum.COMPOSITE, time.Time{})
		first, _ := client.putPart(key, initiation.UploadID, 1, checksum.SHA256, checksum.COMPOSITE, partOne)
		second, _ := client.putPart(key, initiation.UploadID, 2, checksum.SHA256, checksum.COMPOSITE, partTwo)
		if response := client.complete(key, initiation.UploadID, checksum.SHA256, checksum.COMPOSITE, []types.PartInfo{first, second}, nil); response.Code != http.StatusOK || responseContainsError(response) {
			t.Fatalf("%s encrypted composite completion = %d: %s", backend, response.Code, response.Body.String())
		}
		partOneRaw, err := base64.StdEncoding.DecodeString(checksumReadDigest(checksum.SHA256, partOne))
		if err != nil {
			t.Fatal(err)
		}
		partTwoRaw, err := base64.StdEncoding.DecodeString(checksumReadDigest(checksum.SHA256, partTwo))
		if err != nil {
			t.Fatal(err)
		}
		composite, err := checksum.SHA256.Composite([]checksum.PartChecksum{
			{Number: 1, Size: int64(len(partOne)), Digest: partOneRaw},
			{Number: 2, Size: int64(len(partTwo)), Digest: partTwoRaw},
		})
		if err != nil {
			t.Fatal(err)
		}
		target := checksumReadTarget(bucket, key, nil)
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			full := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, checksumReadModeHeader("ENABLED")))
			if full.Code != http.StatusOK {
				t.Fatalf("%s full %s = %d: %s", backend, method, full.Code, full.Body.String())
			}
			assertChecksumReadHeaders(t, full.Header(), checksum.SHA256, composite, "COMPOSITE")

			whole := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, http.Header{
				"x-amz-checksum-mode": {"ENABLED"},
				xhttp.Range:           {"bytes=0-" + fmt.Sprint(len(total)-1)},
			}))
			if whole.Code != http.StatusPartialContent {
				t.Fatalf("%s whole range %s = %d", backend, method, whole.Code)
			}
			assertChecksumReadHeaders(t, whole.Header(), checksum.SHA256, composite, "COMPOSITE")

			for _, tc := range []struct {
				name, rangeHeader, digest string
			}{
				{"part-1", "bytes=0-" + fmt.Sprint(len(partOne)-1), checksumReadDigest(checksum.SHA256, partOne)},
				{"part-2", "bytes=" + fmt.Sprint(len(partOne)) + "-" + fmt.Sprint(len(total)-1), checksumReadDigest(checksum.SHA256, partTwo)},
			} {
				response := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, http.Header{
					"x-amz-checksum-mode": {"ENABLED"},
					xhttp.Range:           {tc.rangeHeader},
				}))
				if response.Code != http.StatusPartialContent {
					t.Fatalf("%s %s %s = %d: %s", backend, method, tc.name, response.Code, response.Body.String())
				}
				assertChecksumReadHeaders(t, response.Header(), checksum.SHA256, tc.digest, "COMPOSITE")
			}
			crossing := serveChecksumRead(t, router, checksumReadRequest(t, method, target, credentials, http.Header{
				"x-amz-checksum-mode": {"ENABLED"},
				xhttp.Range:           {"bytes=" + fmt.Sprint(len(partOne)-4) + "-" + fmt.Sprint(len(partOne)+4)},
			}))
			if crossing.Code != http.StatusPartialContent {
				t.Fatalf("%s crossing %s = %d", backend, method, crossing.Code)
			}
			assertNoChecksumReadHeaders(t, crossing.Header())
			for _, tc := range []struct {
				number int
				digest string
			}{
				{1, checksumReadDigest(checksum.SHA256, partOne)},
				{2, checksumReadDigest(checksum.SHA256, partTwo)},
			} {
				response := serveChecksumRead(t, router, checksumReadRequest(t, method, checksumReadTarget(bucket, key, url.Values{"partNumber": {fmt.Sprint(tc.number)}}), credentials, checksumReadModeHeader("ENABLED")))
				if response.Code != http.StatusPartialContent {
					t.Fatalf("%s partNumber=%d %s = %d: %s", backend, tc.number, method, response.Code, response.Body.String())
				}
				assertChecksumReadHeaders(t, response.Header(), checksum.SHA256, tc.digest, "COMPOSITE")
			}
		}
	}, nil)
}

type checksumFixGetPartLayer struct {
	types.ObjectLayer
	metadata map[string]string
	payload  []byte
}

func (l *checksumFixGetPartLayer) GetObjectPart(_ context.Context, bucket, object, _ string, _ int, _ *types.HTTPRangeSpec, opts types.ObjectOptions) (*types.GetObjectReader, error) {
	oi := types.ObjectInfo{
		Bucket: bucket, Name: object, ETag: "part-etag", ModTime: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC),
		Size:        int64(len(l.payload)),
		UserDefined: map[string]string{},
		Parts:       []types.ObjectPartInfo{{Number: 1, Size: int64(len(l.payload)), ActualSize: int64(len(l.payload))}},
	}
	for key, value := range l.metadata {
		oi.UserDefined[key] = value
	}
	oi.UserDefined[types.ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(int64(len(l.payload)), 10)
	if opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(oi) {
		return nil, types.PreConditionFailed{}
	}
	if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(oi) {
		return nil, types.PreConditionFailed{}
	}
	return &types.GetObjectReader{
		ObjInfo: oi, PReader: io.NopCloser(bytes.NewReader(l.payload)),
		CleanUpFns: []func(){func() {}}, Opts: opts,
	}, nil
}

func (l *checksumFixGetPartLayer) IsEncryptionSupported() bool  { return false }
func (l *checksumFixGetPartLayer) IsCompressionSupported() bool { return false }
func (l *checksumFixGetPartLayer) IsTaggingSupported() bool     { return false }

func serveChecksumFixGetPart(t *testing.T, layer types.ObjectLayer, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	app, _ := newModernRouteApp(t, layer)
	cred := serverState.activeCred
	req, err := newTestRequest(http.MethodGet, "http://openstor.test/bucket/key?part=&partNumber=1&uploadId=upload-1", 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	if err := signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	fiberHTTPTestHandler(app).ServeHTTP(rec, req)
	return rec
}

func TestGetPartCorruptChecksumStateAndChecksumMode(t *testing.T) {
	payload := []byte("get-part-corrupt-state-payload-0123456789")
	for _, caseName := range checksumFixCorruptCases {
		if caseName == "missing-identity" || caseName == "orphan-part-state" {
			continue
		}
		t.Run(caseName, func(t *testing.T) {
			layer := &checksumFixGetPartLayer{
				metadata: checksumFixCorruptMetadata(t, caseName, "upload-1", "bucket", "key", payload),
				payload:  payload,
			}
			response := serveChecksumFixGetPart(t, layer, checksumReadModeHeader("ENABLED"))
			if response.Code != http.StatusInternalServerError {
				t.Fatalf("GetPart status = %d, want 500: %s", response.Code, response.Body.String())
			}
			if code := checksumFixErrorCode(t, response); code != "InternalError" {
				t.Fatalf("GetPart error code = %q, want InternalError", code)
			}
			if bytes.Contains(response.Body.Bytes(), payload) {
				t.Fatalf("GetPart error leaked payload")
			}
			checksumFixAssertNoSuccessHeaders(t, response.Header())
		})
	}
	for _, tc := range []struct {
		name   string
		values []string
	}{
		{"disabled", []string{"DISABLED"}},
		{"bogus", []string{"BOGUS"}},
		{"empty", []string{""}},
		{"duplicate", []string{"ENABLED", "ENABLED"}},
		{"comma", []string{"ENABLED,ENABLED"}},
	} {
		t.Run("mode-"+tc.name, func(t *testing.T) {
			layer := &checksumFixGetPartLayer{
				metadata: checksumFixValidSingleMetadata(t, "upload-1", "bucket", "key", payload),
				payload:  payload,
			}
			response := serveChecksumFixGetPart(t, layer, http.Header{"x-amz-checksum-mode": tc.values})
			if response.Code != http.StatusBadRequest {
				t.Fatalf("GetPart mode=%q status = %d, want 400: %s", tc.values, response.Code, response.Body.String())
			}
			if code := checksumFixErrorCode(t, response); code != "InvalidArgument" {
				t.Fatalf("GetPart mode=%q error code = %q, want InvalidArgument", tc.values, code)
			}
			if bytes.Contains(response.Body.Bytes(), payload) {
				t.Fatalf("GetPart malformed mode leaked payload")
			}
			checksumFixAssertNoSuccessHeaders(t, response.Header())
		})
	}
}
