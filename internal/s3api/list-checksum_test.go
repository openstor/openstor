// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/auth"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type listChecksumObjectWire struct {
	Key               string `xml:"Key"`
	ChecksumAlgorithm string `xml:"ChecksumAlgorithm"`
	ChecksumType      string `xml:"ChecksumType"`
}

type listChecksumContentsWire struct {
	Contents []listChecksumObjectWire `xml:"Contents"`
}

type listChecksumVersionWire struct {
	Key               string `xml:"Key"`
	VersionID         string `xml:"VersionId"`
	ChecksumAlgorithm string `xml:"ChecksumAlgorithm"`
	ChecksumType      string `xml:"ChecksumType"`
}

type listChecksumVersionsWire struct {
	Versions []listChecksumVersionWire `xml:"Version"`
}

func checksumListRequest(t *testing.T, method, target string, credentials auth.Credentials) *http.Request {
	t.Helper()
	req, err := newTestRequest(method, target, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if credentials.AccessKey != "" {
		if err := signRequestV4(req, credentials.AccessKey, credentials.SecretKey); err != nil {
			t.Fatal(err)
		}
	}
	return req
}

func serveChecksumList(t *testing.T, router http.Handler, bucket string, query url.Values, credentials auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	req := checksumListRequest(t, http.MethodGet, makeTestTargetURL("", bucket, "", query), credentials)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	return response
}

func checksumListObjects(t *testing.T, response *httptest.ResponseRecorder) map[string]listChecksumObjectWire {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("list status = %d: %s", response.Code, response.Body.String())
	}
	var wire listChecksumContentsWire
	if err := xml.Unmarshal(response.Body.Bytes(), &wire); err != nil {
		t.Fatalf("decode list XML %q: %v", response.Body.String(), err)
	}
	objects := make(map[string]listChecksumObjectWire, len(wire.Contents))
	for _, object := range wire.Contents {
		objects[object.Key] = object
	}
	return objects
}

func assertListChecksumBodyHasNoSecrets(t *testing.T, body string, secrets []string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(body, secret) {
			t.Fatalf("listing leaked internal value %q: %s", secret, body)
		}
	}
	for _, forbidden := range []string{
		"X-OpenStor-Internal", "x-openstor-internal", "x-minio-internal",
		"<ChecksumSHA256>", "<ChecksumCRC32>", "<ChecksumCRC32C>", "<ChecksumCRC64NVME>",
		"<ChecksumSHA1>", "<ChecksumSHA512>", "<ChecksumMD5>",
	} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("listing exposed forbidden checksum/internal field %q: %s", forbidden, body)
		}
	}
}

func TestListChecksumObjectsV1V2V2MAndVersions(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		payload := []byte("listing-checksum-payload")
		digest := checksumReadPut(t, router, bucket, credentials, "checksummed", payload, checksum.SHA256, nil)
		legacyPayload := []byte("listing-legacy")
		if _, err := obj.PutObject(ctx, bucket, "legacy", mustGetPutObjReader(t, bytes.NewReader(legacyPayload), int64(len(legacyPayload)), "", ""), types.ObjectOptions{}); err != nil {
			t.Fatalf("%s legacy PutObject: %v", backend, err)
		}
		compositeRaw := checksumReadDigest(checksum.SHA256, payload)
		compositeDigest := compositeRaw + "-2"
		compositeEncoded, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
			Algorithm: checksum.SHA256, Type: checksum.COMPOSITE, Digest: compositeDigest,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := obj.PutObject(ctx, bucket, "composite", mustGetPutObjReader(t, bytes.NewReader(payload), int64(len(payload)), "", ""), types.ObjectOptions{
			UserDefined: map[string]string{checksum.ChecksumMetadataKey: compositeEncoded},
		}); err != nil {
			t.Fatalf("%s composite PutObject: %v", backend, err)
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
				if got := objects["checksummed"]; got.ChecksumAlgorithm != "SHA256" || got.ChecksumType != "FULL_OBJECT" {
					t.Fatalf("checksummed listing = %+v", got)
				}
				if got := objects["legacy"]; got.ChecksumAlgorithm != "" || got.ChecksumType != "" {
					t.Fatalf("legacy listing invented checksum = %+v", got)
				}
				if got := objects["composite"]; got.ChecksumAlgorithm != "SHA256" || got.ChecksumType != "COMPOSITE" {
					t.Fatalf("composite listing = %+v", got)
				}
				body := response.Body.String()
				assertListChecksumBodyHasNoSecrets(t, body, []string{digest, compositeRaw, compositeDigest})
			})
		}

		if backend == FSTestStr {
			return
		}
		if err := globalBucketMetadataSys.Update(bucket, bucketVersioningConfig, []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`)); err != nil {
			t.Fatalf("enable versioning: %v", err)
		}
		versionDigest := checksumReadPut(t, router, bucket, credentials, "versioned-checksummed", payload, checksum.SHA512, nil)
		legacyInfo, err := obj.PutObject(ctx, bucket, "versioned-legacy", mustGetPutObjReader(t, bytes.NewReader(legacyPayload), int64(len(legacyPayload)), "", ""), types.ObjectOptions{Versioned: true})
		if err != nil {
			t.Fatalf("versioned legacy PutObject: %v", err)
		}
		if legacyInfo.VersionID == "" {
			t.Fatal("versioned legacy object has no version id")
		}
		response := serveChecksumList(t, router, bucket, url.Values{"versions": {""}}, credentials)
		if response.Code != http.StatusOK {
			t.Fatalf("versions listing = %d: %s", response.Code, response.Body.String())
		}
		var wire listChecksumVersionsWire
		if err := xml.Unmarshal(response.Body.Bytes(), &wire); err != nil {
			t.Fatalf("decode versions XML %q: %v", response.Body.String(), err)
		}
		foundChecksummed, foundLegacy := false, false
		for _, version := range wire.Versions {
			switch version.Key {
			case "versioned-checksummed":
				foundChecksummed = true
				if version.ChecksumAlgorithm != "SHA512" || version.ChecksumType != "FULL_OBJECT" {
					t.Fatalf("versioned checksummed entry = %+v", version)
				}
			case "versioned-legacy":
				foundLegacy = true
				if version.ChecksumAlgorithm != "" || version.ChecksumType != "" {
					t.Fatalf("versioned legacy entry invented checksum = %+v", version)
				}
			}
		}
		if !foundChecksummed || !foundLegacy {
			t.Fatalf("versions listing missing entries: checksummed=%v legacy=%v body=%s", foundChecksummed, foundLegacy, response.Body.String())
		}
		body := response.Body.String()
		assertListChecksumBodyHasNoSecrets(t, body, []string{digest, versionDigest, compositeRaw, compositeDigest})
	}, nil)
}

func TestListChecksumAuthorizationAndNoOverexposure(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		payload := []byte("listing-auth-checksum-payload")
		digest := checksumReadPut(t, router, bucket, credentials, "authorized-checksum", payload, checksum.SHA256, nil)

		listDocument := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::` + bucket + `"]}]}`
		listOnly := consoleReviewUser(t, obj, "list-checksum-only-"+backend, listDocument)
		for _, tc := range []struct {
			name  string
			query url.Values
		}{
			{"v1", url.Values{}},
			{"v2", url.Values{"list-type": {"2"}}},
			{"v2m", url.Values{"list-type": {"2"}, "metadata": {"true"}}},
		} {
			t.Run(backend+"/list-only/"+tc.name, func(t *testing.T) {
				response := serveChecksumList(t, router, bucket, tc.query, listOnly)
				objects := checksumListObjects(t, response)
				if got := objects["authorized-checksum"]; got.ChecksumAlgorithm != "SHA256" || got.ChecksumType != "FULL_OBJECT" {
					t.Fatalf("list-only checksum fields = %+v", got)
				}
				assertListChecksumBodyHasNoSecrets(t, response.Body.String(), []string{digest})
			})
		}

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			for _, key := range []string{"authorized-checksum", "missing-authorized-key"} {
				t.Run(backend+"/list-only-read/"+method+"/"+key, func(t *testing.T) {
					response := serveChecksumRead(t, router, checksumReadRequest(t, method, checksumReadTarget(bucket, key, nil), listOnly, checksumReadModeHeader("ENABLED")))
					if key == "authorized-checksum" {
						if response.Code != http.StatusForbidden {
							t.Fatalf("list-only %s existing key = %d: %s", method, response.Code, response.Body.String())
						}
					} else if response.Code != http.StatusNotFound {
						t.Fatalf("list-only %s missing key = %d: %s", method, response.Code, response.Body.String())
					}
					assertNoChecksumReadHeaders(t, response.Header())
					assertNoChecksumReadInternalLeak(t, response.Header())
					if bytes.Contains(response.Body.Bytes(), payload) || bytes.Contains(response.Body.Bytes(), []byte(digest)) {
						t.Fatalf("list-only %s leaked object checksum/data: %s", method, response.Body.String())
					}
				})
			}
		}

		// Existing ListBucketVersions authorization remains required; a
		// ListBucket-only caller cannot obtain version checksum metadata.
		if backend != FSTestStr {
			versionResponse := serveChecksumList(t, router, bucket, url.Values{"versions": {""}}, listOnly)
			if versionResponse.Code != http.StatusForbidden {
				t.Fatalf("%s ListBucket-only versions = %d: %s", backend, versionResponse.Code, versionResponse.Body.String())
			}
			assertListChecksumBodyHasNoSecrets(t, versionResponse.Body.String(), []string{digest, "authorized-checksum"})

			versionsDocument := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucketVersions"],"Resource":["arn:aws:s3:::` + bucket + `"]}]}`
			versionsOnly := consoleReviewUser(t, obj, "list-checksum-versions-only-"+backend, versionsDocument)
			allowed := serveChecksumList(t, router, bucket, url.Values{"versions": {""}}, versionsOnly)
			if allowed.Code != http.StatusOK {
				t.Fatalf("%s versions-only listing = %d: %s", backend, allowed.Code, allowed.Body.String())
			}
			var wire listChecksumVersionsWire
			if err := xml.Unmarshal(allowed.Body.Bytes(), &wire); err != nil {
				t.Fatalf("decode versions-only XML: %v", err)
			}
			found := false
			for _, version := range wire.Versions {
				if version.Key == "authorized-checksum" {
					found = true
					if version.ChecksumAlgorithm != "SHA256" || version.ChecksumType != "FULL_OBJECT" {
						t.Fatalf("versions-only checksum fields = %+v", version)
					}
				}
			}
			if !found {
				t.Fatalf("versions-only listing missing object: %s", allowed.Body.String())
			}
			assertListChecksumBodyHasNoSecrets(t, allowed.Body.String(), []string{digest})
			readDenied := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, checksumReadTarget(bucket, "authorized-checksum", nil), versionsOnly, checksumReadModeHeader("ENABLED")))
			if readDenied.Code != http.StatusForbidden {
				t.Fatalf("%s versions-only read = %d: %s", backend, readDenied.Code, readDenied.Body.String())
			}
			assertNoChecksumReadHeaders(t, readDenied.Header())
		}

		readDocument := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::` + bucket + `/*"]}]}`
		readOnly := consoleReviewUser(t, obj, "list-checksum-read-only-"+backend, readDocument)
		readAllowed := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, checksumReadTarget(bucket, "authorized-checksum", nil), readOnly, checksumReadModeHeader("ENABLED")))
		if readAllowed.Code != http.StatusOK {
			t.Fatalf("%s read-only GET = %d: %s", backend, readAllowed.Code, readAllowed.Body.String())
		}
		assertChecksumReadHeaders(t, readAllowed.Header(), checksum.SHA256, digest, "FULL_OBJECT")
		listDenied := serveChecksumList(t, router, bucket, url.Values{"list-type": {"2"}}, readOnly)
		if listDenied.Code != http.StatusForbidden {
			t.Fatalf("%s read-only list = %d: %s", backend, listDenied.Code, listDenied.Body.String())
		}
		assertListChecksumBodyHasNoSecrets(t, listDenied.Body.String(), []string{digest})

		missingDocument := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::` + bucket + `/*"]}]}`
		readNoList := consoleReviewUser(t, obj, "list-checksum-missing-no-list-"+backend, missingDocument)
		missing := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, checksumReadTarget(bucket, "missing-no-list-key", nil), readNoList, checksumReadModeHeader("ENABLED")))
		if missing.Code != http.StatusForbidden || objectLockSecurityErrorCode(t, missing) != "AccessDenied" {
			t.Fatalf("%s missing key without ListBucket = %d: %s", backend, missing.Code, missing.Body.String())
		}
		assertNoChecksumReadHeaders(t, missing.Header())
		assertNoChecksumReadInternalLeak(t, missing.Header())
	}, nil)
}

func TestListChecksumInternalStateFiltering(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		payload := []byte("list-internal-filtering-payload")
		digest := checksumReadDigest(checksum.CRC64NVME, payload)
		encoded, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
			Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT, Digest: digest,
		})
		if err != nil {
			t.Fatal(err)
		}
		identity, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
			UploadID: "listing-upload-secret", Bucket: bucket, Object: "internal-list",
			Initiated: time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC), Completed: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		secrets := []string{
			"listing-upload-secret", "listing-event-hold-secret", "listing-part-state-secret",
			"listing-marker-secret", "listing-reserved-secret", "listing-wrapped-secret",
			"listing-legacy-secret", digest,
		}
		metadata := map[string]string{
			checksum.ChecksumMetadataKey:                    encoded,
			checksum.PartStateMetadataKey:                   "listing-part-state-secret",
			checksum.UploadIdentityMetadataKey:              identity,
			checksum.LogicalPartStateMetadataKey:            "listing-marker-secret",
			types.EventHoldMetadataKey:                      "listing-event-hold-secret",
			types.ReservedMetadataPrefix + "secret":         "listing-reserved-secret",
			"X-Amz-Meta-X-OpenStor-Internal-Wrapped-Secret": "listing-wrapped-secret",
			"x-minio-internal-secret":                       "listing-legacy-secret",
		}
		if _, err := obj.PutObject(ctx, bucket, "internal-list", mustGetPutObjReader(t, bytes.NewReader(payload), int64(len(payload)), "", ""), types.ObjectOptions{UserDefined: metadata}); err != nil {
			t.Fatalf("%s seeded PutObject: %v", backend, err)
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
				if got := objects["internal-list"]; got.ChecksumAlgorithm != "CRC64NVME" || got.ChecksumType != "FULL_OBJECT" {
					t.Fatalf("internal-list checksum fields = %+v", got)
				}
				assertListChecksumBodyHasNoSecrets(t, response.Body.String(), secrets)
			})
		}
		for _, version := range []bool{false, true} {
			headers := http.Header{}
			if version {
				headers = checksumReadModeHeader("ENABLED")
			}
			response := serveChecksumRead(t, router, checksumReadRequest(t, http.MethodGet, checksumReadTarget(bucket, "internal-list", nil), credentials, headers))
			if response.Code != http.StatusOK {
				t.Fatalf("%s filtered GET mode=%v = %d: %s", backend, version, response.Code, response.Body.String())
			}
			assertNoChecksumReadInternalLeak(t, response.Header(), secrets[:len(secrets)-1]...)
			if version {
				assertChecksumReadHeaders(t, response.Header(), checksum.CRC64NVME, digest, "FULL_OBJECT")
			}
		}
	}, nil)
}
