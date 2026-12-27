// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	openstor "github.com/openstor/openstor-sdk/v8"
	sdkcredentials "github.com/openstor/openstor-sdk/v8/pkg/credentials"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

const (
	attributesHeaderName = "X-Amz-Object-Attributes"
	maxPartsHeaderName   = "X-Amz-Max-Parts"
	partMarkerHeaderName = "X-Amz-Part-Number-Marker"
)

type objectAttributesWire struct {
	XMLName      xml.Name                      `xml:"GetObjectAttributesResponse"`
	ETag         string                        `xml:"ETag"`
	Checksum     *objectAttributesChecksumWire `xml:"Checksum"`
	ObjectParts  *objectAttributesPartsWire    `xml:"ObjectParts"`
	StorageClass string                        `xml:"StorageClass"`
	ObjectSize   *int64                        `xml:"ObjectSize"`
}

type objectAttributesChecksumWire struct {
	ChecksumCRC32     string `xml:"ChecksumCRC32"`
	ChecksumCRC32C    string `xml:"ChecksumCRC32C"`
	ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME"`
	ChecksumSHA1      string `xml:"ChecksumSHA1"`
	ChecksumSHA256    string `xml:"ChecksumSHA256"`
	ChecksumSHA512    string `xml:"ChecksumSHA512"`
	ChecksumMD5       string `xml:"ChecksumMD5"`
	ChecksumXXHASH3   string `xml:"ChecksumXXHASH3"`
	ChecksumXXHASH64  string `xml:"ChecksumXXHASH64"`
	ChecksumXXHASH128 string `xml:"ChecksumXXHASH128"`
	ChecksumType      string `xml:"ChecksumType"`
}

type objectAttributesPartsWire struct {
	PartsCount           int                        `xml:"PartsCount"`
	PartNumberMarker     int                        `xml:"PartNumberMarker"`
	NextPartNumberMarker int                        `xml:"NextPartNumberMarker"`
	MaxParts             int                        `xml:"MaxParts"`
	IsTruncated          bool                       `xml:"IsTruncated"`
	Parts                []objectAttributesPartWire `xml:"Part"`
}

type objectAttributesPartWire struct {
	PartNumber        int    `xml:"PartNumber"`
	Size              int64  `xml:"Size"`
	ChecksumCRC32     string `xml:"ChecksumCRC32"`
	ChecksumCRC32C    string `xml:"ChecksumCRC32C"`
	ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME"`
	ChecksumSHA1      string `xml:"ChecksumSHA1"`
	ChecksumSHA256    string `xml:"ChecksumSHA256"`
	ChecksumSHA512    string `xml:"ChecksumSHA512"`
	ChecksumMD5       string `xml:"ChecksumMD5"`
	ChecksumXXHASH3   string `xml:"ChecksumXXHASH3"`
	ChecksumXXHASH64  string `xml:"ChecksumXXHASH64"`
	ChecksumXXHASH128 string `xml:"ChecksumXXHASH128"`
}

func objectAttributesTarget(bucket, key string, query url.Values) string {
	return makeTestTargetURL("", bucket, key, query)
}

func objectAttributesQuery(key string, versionID string) url.Values {
	values := url.Values{}
	values.Set("attributes", "")
	if versionID != "" {
		values.Set("versionId", versionID)
	}
	return values
}

func objectAttributesRequest(t *testing.T, target string, credentials auth.Credentials, headers http.Header) *http.Request {
	t.Helper()
	req, err := newTestRequest(http.MethodGet, target, 0, nil)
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

func objectAttributesHeaders(attributes string) http.Header {
	return http.Header{attributesHeaderName: {attributes}}
}

func serveObjectAttributes(t *testing.T, router http.Handler, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	return response
}

func objectAttributesHeaderValue(header http.Header, name string) string {
	for key, values := range header {
		if strings.EqualFold(key, name) {
			return strings.Join(values, ",")
		}
	}
	return ""
}

func decodeObjectAttributesWire(t *testing.T, response *httptest.ResponseRecorder) objectAttributesWire {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	if got := objectAttributesHeaderValue(response.Header(), xhttp.ETag); got != "" {
		t.Fatalf("GetObjectAttributes emitted HTTP ETag %q", got)
	}
	var wire objectAttributesWire
	if err := xml.Unmarshal(response.Body.Bytes(), &wire); err != nil {
		t.Fatalf("decode attributes XML %q: %v", response.Body.String(), err)
	}
	if wire.XMLName.Local != "GetObjectAttributesResponse" {
		t.Fatalf("attributes root = %q", wire.XMLName.Local)
	}
	return wire
}

func objectAttributesErrorCode(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	var apiError APIErrorResponse
	if err := xml.Unmarshal(response.Body.Bytes(), &apiError); err != nil {
		t.Fatalf("decode error response %q: %v", response.Body.String(), err)
	}
	return apiError.Code
}

func assertObjectAttributesDeniedHeaders(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	for _, header := range []string{xhttp.LastModified, xhttp.ETag, xhttp.AmzVersionID, xhttp.AmzDeleteMarker} {
		if value := objectAttributesHeaderValue(response.Header(), header); value != "" {
			t.Fatalf("denied attributes response leaked %s=%q", header, value)
		}
	}
}

func putObjectAttributesFixture(t *testing.T, router http.Handler, bucket string, credentials auth.Credentials, key string, payload []byte) string {
	t.Helper()
	h := checksum.SHA256.New()
	_, _ = h.Write(payload)
	digest := base64.StdEncoding.EncodeToString(h.Sum(nil))
	req := objectChecksumWriteRequest(t, getPutObjectURL("", bucket, key), payload, credentials, map[string]string{
		"x-amz-sdk-checksum-algorithm": "SHA256",
		"x-amz-checksum-sha256":        digest,
	})
	response := serveObjectAttributes(t, router, req)
	if response.Code != http.StatusOK {
		t.Fatalf("PutObject status = %d: %s", response.Code, response.Body.String())
	}
	return digest
}

func TestGetObjectAttributesWireAndSDK(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		payload := []byte("attributes-payload")
		key := "attributes-wire"
		digest := putObjectAttributesFixture(t, router, bucket, credentials, key, payload)
		info, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}

		response := serveObjectAttributes(t, router, objectAttributesRequest(t,
			objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
			credentials, objectAttributesHeaders("ETag,Checksum,ObjectParts,StorageClass,ObjectSize")))
		wire := decodeObjectAttributesWire(t, response)
		if wire.ETag != info.ETag {
			t.Fatalf("XML ETag = %q, want %q", wire.ETag, info.ETag)
		}
		if wire.Checksum == nil || wire.Checksum.ChecksumSHA256 != digest || wire.Checksum.ChecksumType != "FULL_OBJECT" {
			t.Fatalf("Checksum = %+v, want SHA256 %q FULL_OBJECT", wire.Checksum, digest)
		}
		if wire.ObjectSize == nil || *wire.ObjectSize != int64(len(payload)) {
			t.Fatalf("ObjectSize = %v, want %d", wire.ObjectSize, len(payload))
		}
		if wire.StorageClass != "STANDARD" {
			t.Fatalf("StorageClass = %q, want STANDARD", wire.StorageClass)
		}
		if wire.ObjectParts == nil || wire.ObjectParts.PartsCount != len(info.Parts) {
			t.Fatalf("ObjectParts = %+v, want PartsCount %d", wire.ObjectParts, len(info.Parts))
		}
		if got, want := objectAttributesHeaderValue(response.Header(), xhttp.LastModified), info.ModTime.UTC().Format(http.TimeFormat); got != want {
			t.Fatalf("Last-Modified = %q, want %q", got, want)
		}
		if got := objectAttributesHeaderValue(response.Header(), xhttp.ETag); got != "" {
			t.Fatalf("HTTP ETag = %q, must be absent", got)
		}
		if got := objectAttributesHeaderValue(response.Header(), xhttp.AmzVersionID); got != "" {
			t.Fatalf("unversioned response returned VersionId %q", got)
		}
		if got := objectAttributesHeaderValue(response.Header(), xhttp.AmzDeleteMarker); got != "" {
			t.Fatalf("non-delete-marker response returned delete marker header %q", got)
		}
		if got := objectAttributesHeaderValue(response.Header(), xhttp.ContentType); got != string(MimeXML) {
			t.Fatalf("Content-Type = %q, want %q", got, MimeXML)
		}
		body := response.Body.String()
		for _, leaked := range []string{"X-OpenStor-Internal", "x-openstor-internal", checksum.ChecksumMetadataKey, checksum.PartStateMetadataKey, checksum.UploadIdentityMetadataKey} {
			if strings.Contains(body, leaked) {
				t.Fatalf("attributes XML leaked internal state %q: %s", leaked, body)
			}
		}

		for _, tc := range []struct {
			name      string
			selection string
			present   []string
			absent    []string
		}{
			{
				name: "etag-only", selection: "ETag",
				present: []string{"<ETag>"},
				absent:  []string{"<Checksum>", "<ObjectParts>", "<StorageClass>", "<ObjectSize>"},
			},
			{
				name: "size-only", selection: "ObjectSize",
				present: []string{"<ObjectSize>18</ObjectSize>"},
				absent:  []string{"<ETag>", "<Checksum>", "<ObjectParts>", "<StorageClass>"},
			},
			{
				name: "checksum-only", selection: "Checksum",
				present: []string{"<Checksum>"},
				absent:  []string{"<ETag>", "<ObjectParts>", "<StorageClass>", "<ObjectSize>"},
			},
			{
				name: "storage-class-only", selection: "StorageClass",
				present: []string{"<StorageClass>STANDARD</StorageClass>"},
				absent:  []string{"<ETag>", "<Checksum>", "<ObjectParts>", "<ObjectSize>"},
			},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				response := serveObjectAttributes(t, router, objectAttributesRequest(t,
					objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
					credentials, objectAttributesHeaders(tc.selection)))
				_ = decodeObjectAttributesWire(t, response)
				body := response.Body.String()
				for _, fragment := range tc.present {
					if !strings.Contains(body, fragment) {
						t.Fatalf("selection %q missing %q: %s", tc.selection, fragment, body)
					}
				}
				for _, fragment := range tc.absent {
					if strings.Contains(body, fragment) {
						t.Fatalf("selection %q returned unrequested %q: %s", tc.selection, fragment, body)
					}
				}
			})
		}

		t.Run(backend+"/sdk-decoder", func(t *testing.T) {
			server := httptest.NewServer(router)
			defer server.Close()
			client, err := openstor.New(strings.TrimPrefix(server.URL, "http://"), &openstor.Options{
				Creds:        sdkcredentials.NewStaticV4(credentials.AccessKey, credentials.SecretKey, ""),
				Secure:       false,
				Region:       "us-east-1",
				BucketLookup: openstor.BucketLookupPath,
				MaxRetries:   1,
			})
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.GetObjectAttributes(context.Background(), bucket, key, openstor.ObjectAttributesOptions{})
			if err != nil {
				t.Fatalf("SDK GetObjectAttributes failed: %v", err)
			}
			if got.ETag != info.ETag || got.ObjectSize != len(payload) || got.StorageClass != "STANDARD" {
				t.Fatalf("SDK attributes = %+v", got)
			}
			if !got.LastModified.UTC().Equal(info.ModTime.UTC().Truncate(time.Second)) {
				t.Fatalf("SDK LastModified = %s, want %s", got.LastModified, info.ModTime.UTC().Truncate(time.Second))
			}
			if got.Checksum.ChecksumSHA256 != digest || got.Checksum.ChecksumType != "FULL_OBJECT" {
				t.Fatalf("SDK checksum = %+v", got.Checksum)
			}
		})
	}, nil)
}

func TestGetObjectAttributesHeaderValidation(t *testing.T) {
	ExecObjectLayerAPITest(t, func(_ types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		key := "attributes-validation"
		putObjectAttributesFixture(t, router, bucket, credentials, key, []byte("validation-payload-value"))
		tests := []struct {
			name    string
			headers http.Header
		}{
			{name: "missing", headers: nil},
			{name: "empty", headers: http.Header{attributesHeaderName: {""}}},
			{name: "empty-token", headers: http.Header{attributesHeaderName: {"ETag,,ObjectSize"}}},
			{name: "trailing-empty-token", headers: http.Header{attributesHeaderName: {"ETag,"}}},
			{name: "unknown", headers: http.Header{attributesHeaderName: {"ETag,Bogus"}}},
			{name: "wrong-case", headers: http.Header{attributesHeaderName: {"etag"}}},
			{name: "duplicate-same-line", headers: http.Header{attributesHeaderName: {"ETag,ObjectSize,ETag"}}},
			{name: "duplicate-lines", headers: http.Header{attributesHeaderName: {"ETag", "ObjectSize", "ETag"}}},
			{name: "duplicate-empty-lines", headers: http.Header{attributesHeaderName: {"ETag", ""}}},
		}
		for _, tc := range tests {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				response := serveObjectAttributes(t, router, objectAttributesRequest(t,
					objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
					credentials, tc.headers))
				if response.Code != http.StatusBadRequest || objectAttributesErrorCode(t, response) != "InvalidArgument" {
					t.Fatalf("status/code = %d/%s, want 400/InvalidArgument: %s",
						response.Code, objectAttributesErrorCode(t, response), response.Body.String())
				}
				if got := objectAttributesHeaderValue(response.Header(), xhttp.ETag); got != "" {
					t.Fatalf("validation failure emitted HTTP ETag %q", got)
				}
				if strings.Contains(response.Body.String(), "validation-payload-value") {
					t.Fatalf("validation failure fell through to object content: %s", response.Body.String())
				}
			})
		}

		t.Run(backend+"/valid-list", func(t *testing.T) {
			response := serveObjectAttributes(t, router, objectAttributesRequest(t,
				objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
				credentials, objectAttributesHeaders("ETag,ObjectSize")))
			wire := decodeObjectAttributesWire(t, response)
			if wire.ETag == "" || wire.ObjectSize == nil || *wire.ObjectSize != int64(len("validation-payload-value")) {
				t.Fatalf("valid selection decoded = %+v", wire)
			}
		})
	}, nil)
}

func TestGetObjectAttributesNoAdditionalChecksum(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		key := "attributes-legacy"
		payload := []byte("legacy-without-checksum")
		if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, bytes.NewReader(payload), int64(len(payload)), "", ""), types.ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if encoded := info.UserDefined[checksum.ChecksumMetadataKey]; encoded != "" {
			t.Fatalf("legacy fixture unexpectedly has checksum metadata %q", encoded)
		}
		response := serveObjectAttributes(t, router, objectAttributesRequest(t,
			objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
			credentials, objectAttributesHeaders("ETag,Checksum,ObjectParts,ObjectSize")))
		wire := decodeObjectAttributesWire(t, response)
		if wire.ETag != info.ETag {
			t.Fatalf("ETag = %q, want %q", wire.ETag, info.ETag)
		}
		if wire.Checksum != nil {
			t.Fatalf("legacy object invented checksum metadata: %+v", wire.Checksum)
		}
		if wire.ObjectParts == nil || wire.ObjectParts.PartsCount != len(info.Parts) {
			t.Fatalf("ObjectParts = %+v, want count %d", wire.ObjectParts, len(info.Parts))
		}
		if len(wire.ObjectParts.Parts) != 0 || strings.Contains(response.Body.String(), "<Part>") {
			t.Fatalf("legacy object returned invented Part entries: %s", response.Body.String())
		}
	}, nil)
}

func TestGetObjectAttributesAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		key := "attributes-auth"
		payload := []byte("authorization-object")
		putObjectAttributesFixture(t, router, bucket, credentials, key, payload)

		tests := []struct {
			name        string
			allow, deny []string
			want        int
		}{
			{name: "both-actions", allow: []string{"s3:GetObject", "s3:GetObjectAttributes"}, want: http.StatusOK},
			{name: "missing-attributes", allow: []string{"s3:GetObject"}, want: http.StatusForbidden},
			{name: "missing-read", allow: []string{"s3:GetObjectAttributes"}, want: http.StatusForbidden},
			{name: "version-actions-not-current", allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, want: http.StatusForbidden},
			{name: "explicit-deny-attributes", allow: []string{"s3:GetObject", "s3:GetObjectAttributes"}, deny: []string{"s3:GetObjectAttributes"}, want: http.StatusForbidden},
		}
		for _, anonymous := range []bool{false, true} {
			for index, tc := range tests {
				t.Run(backend+"/anonymous-"+boolString(anonymous)+"/"+tc.name, func(t *testing.T) {
					document := modernDeleteItemDocument(t, bucket, tc.allow, tc.deny, "", anonymous)
					if anonymous {
						if err := globalBucketMetadataSys.Update(bucket, bucketPolicyConfig, []byte(document)); err != nil {
							t.Fatal(err)
						}
						response := serveObjectAttributes(t, router, objectAttributesRequest(t,
							objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
							auth.Credentials{}, objectAttributesHeaders("ETag,Checksum,ObjectSize")))
						if response.Code != tc.want {
							t.Fatalf("status = %d, want %d: %s", response.Code, tc.want, response.Body.String())
						}
						if tc.want == http.StatusOK {
							_ = decodeObjectAttributesWire(t, response)
						} else {
							assertObjectAttributesDeniedHeaders(t, response)
							if objectAttributesErrorCode(t, response) != "AccessDenied" {
								t.Fatalf("error = %s", response.Body.String())
							}
						}
						return
					}
					user := consoleReviewUser(t, obj, "attrs-auth-"+backend+"-"+boolString(anonymous)+"-"+tc.name, document)
					response := serveObjectAttributes(t, router, objectAttributesRequest(t,
						objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
						user, objectAttributesHeaders("ETag,Checksum,ObjectSize")))
					if response.Code != tc.want {
						t.Fatalf("status = %d, want %d: %s", response.Code, tc.want, response.Body.String())
					}
					if tc.want == http.StatusOK {
						_ = decodeObjectAttributesWire(t, response)
					} else {
						assertObjectAttributesDeniedHeaders(t, response)
						if objectAttributesErrorCode(t, response) != "AccessDenied" {
							t.Fatalf("error = %s", response.Body.String())
						}
					}
				})
				_ = index
			}
		}

		for _, anonymous := range []bool{false, true} {
			for _, tc := range []struct {
				name       string
				listBucket bool
				want       int
				code       string
			}{
				{name: "without-list", want: http.StatusForbidden, code: "AccessDenied"},
				{name: "with-list", listBucket: true, want: http.StatusNotFound, code: "NoSuchKey"},
			} {
				t.Run(backend+"/missing/anonymous-"+boolString(anonymous)+"/"+tc.name, func(t *testing.T) {
					actions := []string{"s3:GetObject", "s3:GetObjectAttributes"}
					document := modernDeleteItemDocument(t, bucket, actions, nil, "", anonymous)
					if tc.listBucket {
						document = modernWithListBucket(document, bucket, anonymous)
					}
					var response *httptest.ResponseRecorder
					if anonymous {
						if err := globalBucketMetadataSys.Update(bucket, bucketPolicyConfig, []byte(document)); err != nil {
							t.Fatal(err)
						}
						response = serveObjectAttributes(t, router, objectAttributesRequest(t,
							objectAttributesTarget(bucket, "missing-"+boolString(anonymous), objectAttributesQuery("missing", "")),
							auth.Credentials{}, objectAttributesHeaders("ETag")))
					} else {
						user := consoleReviewUser(t, obj, "attrs-missing-"+backend+"-"+boolString(anonymous)+"-"+tc.name, document)
						response = serveObjectAttributes(t, router, objectAttributesRequest(t,
							objectAttributesTarget(bucket, "missing-"+boolString(anonymous), objectAttributesQuery("missing", "")),
							user, objectAttributesHeaders("ETag")))
					}
					if response.Code != tc.want || objectAttributesErrorCode(t, response) != tc.code {
						t.Fatalf("status/code = %d/%s, want %d/%s: %s",
							response.Code, objectAttributesErrorCode(t, response), tc.want, tc.code, response.Body.String())
					}
					assertObjectAttributesDeniedHeaders(t, response)
				})
			}
		}

		t.Run(backend+"/stored-tag-condition", func(t *testing.T) {
			document := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectAttributes"],"Resource":["arn:aws:s3:::` + bucket + `/*"],"Condition":{"StringEquals":{"s3:ExistingObjectTag/environment":"prod"}}}]}`
			user := consoleReviewUser(t, obj, "attrs-stored-tags-"+backend, document)
			for _, tag := range []string{"prod", "dev"} {
				objectKey := "attributes-tag-" + tag
				req := objectChecksumWriteRequest(t, getPutObjectURL("", bucket, objectKey), []byte("tagged"), credentials, map[string]string{
					xhttp.AmzObjectTagging: "environment=" + tag,
				})
				if response := serveObjectAttributes(t, router, req); response.Code != http.StatusOK {
					t.Fatalf("PutObject tag=%s status %d: %s", tag, response.Code, response.Body.String())
				}
			}
			allowed := serveObjectAttributes(t, router, objectAttributesRequest(t,
				objectAttributesTarget(bucket, "attributes-tag-prod", objectAttributesQuery("attributes-tag-prod", "")),
				user, objectAttributesHeaders("ETag,ObjectParts")))
			_ = decodeObjectAttributesWire(t, allowed)
			denied := serveObjectAttributes(t, router, objectAttributesRequest(t,
				objectAttributesTarget(bucket, "attributes-tag-dev", objectAttributesQuery("attributes-tag-dev", "")),
				user, objectAttributesHeaders("ETag,ObjectParts")))
			if denied.Code != http.StatusForbidden || objectAttributesErrorCode(t, denied) != "AccessDenied" {
				t.Fatalf("stored-tag denial = %d/%s: %s", denied.Code, objectAttributesErrorCode(t, denied), denied.Body.String())
			}
			assertObjectAttributesDeniedHeaders(t, denied)
		})
	}, nil)
}

func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

type objectAttributesStubLayer struct {
	types.ObjectLayer
	getObjectInfo func(context.Context, string, string, types.ObjectOptions) (types.ObjectInfo, error)
}

func (l *objectAttributesStubLayer) GetObjectInfo(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	if l.getObjectInfo != nil {
		return l.getObjectInfo(ctx, bucket, object, opts)
	}
	return l.ObjectLayer.GetObjectInfo(ctx, bucket, object, opts)
}

func useObjectAttributesLayer(t *testing.T, layer types.ObjectLayer) {
	t.Helper()
	saved := newObjectLayerFn()
	setObjectLayer(layer)
	t.Cleanup(func() { setObjectLayer(saved) })
}

func enableObjectAttributesVersioning(t *testing.T, bucket string) {
	t.Helper()
	configuration := []byte(`<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`)
	if err := globalBucketMetadataSys.Update(bucket, bucketVersioningConfig, configuration); err != nil {
		metadata := bucketpkg.NewBucketMetadata(bucket)
		metadata.VersioningConfigXML = configuration
		testBucketMetadataMap(globalBucketMetadataSys)[bucket] = metadata
	}
}

func TestGetObjectAttributesVersionAuthorizationAndHeaders(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		const currentVersion = "11111111-1111-4111-8111-111111111111"
		const historicalVersion = "22222222-2222-4222-8222-222222222222"
		modified := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
		enableObjectAttributesVersioning(t, bucket)
		layer := &objectAttributesStubLayer{
			ObjectLayer: obj,
			getObjectInfo: func(_ context.Context, requestBucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
				if requestBucket != bucket || object != "versioned-attributes" {
					return types.ObjectInfo{}, types.ObjectNotFound{Bucket: requestBucket, Object: object}
				}
				info := types.ObjectInfo{
					Bucket: bucket, Name: object, ETag: "versioned-etag", Size: 9, ModTime: modified,
					StorageClass: "STANDARD", VersionID: currentVersion, IsLatest: true,
					UserDefined: map[string]string{}, Parts: []types.ObjectPartInfo{{Number: 1, Size: 9, ActualSize: 9}},
				}
				switch opts.VersionID {
				case "":
				case historicalVersion:
					info.VersionID = historicalVersion
					info.IsLatest = false
				case types.NullVersionID:
					info.VersionID = types.NullVersionID
					info.IsLatest = false
				default:
					return types.ObjectInfo{}, types.VersionNotFound{Bucket: bucket, Object: object, VersionID: opts.VersionID}
				}
				return info, nil
			},
		}
		useObjectAttributesLayer(t, layer)

		const key = "versioned-attributes"
		for _, anonymous := range []bool{false, true} {
			tests := []struct {
				name        string
				versionID   string
				allow, deny []string
				want        int
				wantVersion string
			}{
				{name: "current-both", allow: []string{"s3:GetObject", "s3:GetObjectAttributes"}, want: http.StatusOK, wantVersion: currentVersion},
				{name: "current-version-actions", allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, want: http.StatusForbidden},
				{name: "uuid-both", versionID: historicalVersion, allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, want: http.StatusOK, wantVersion: historicalVersion},
				{name: "uuid-current-actions", versionID: historicalVersion, allow: []string{"s3:GetObject", "s3:GetObjectAttributes"}, want: http.StatusForbidden},
				{name: "uuid-missing-attributes", versionID: historicalVersion, allow: []string{"s3:GetObjectVersion"}, want: http.StatusForbidden},
				{name: "uuid-mixed-actions", versionID: historicalVersion, allow: []string{"s3:GetObjectVersion", "s3:GetObjectAttributes"}, want: http.StatusForbidden},
				{name: "null-both", versionID: types.NullVersionID, allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, want: http.StatusOK, wantVersion: types.NullVersionID},
				{name: "null-missing-version-attributes", versionID: types.NullVersionID, allow: []string{"s3:GetObjectVersion", "s3:GetObjectAttributes"}, want: http.StatusForbidden},
				{name: "null-current-actions", versionID: types.NullVersionID, allow: []string{"s3:GetObject", "s3:GetObjectAttributes"}, want: http.StatusForbidden},
				{name: "uuid-explicit-version-attributes-deny", versionID: historicalVersion, allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, deny: []string{"s3:GetObjectVersionAttributes"}, want: http.StatusForbidden},
			}
			for _, tc := range tests {
				t.Run(backend+"/anonymous-"+boolString(anonymous)+"/"+tc.name, func(t *testing.T) {
					document := modernDeleteItemDocument(t, bucket, tc.allow, tc.deny, "", anonymous)
					query := objectAttributesQuery(key, tc.versionID)
					var response *httptest.ResponseRecorder
					if anonymous {
						if err := globalBucketMetadataSys.Update(bucket, bucketPolicyConfig, []byte(document)); err != nil {
							t.Fatal(err)
						}
						response = serveObjectAttributes(t, router, objectAttributesRequest(t,
							objectAttributesTarget(bucket, key, query), auth.Credentials{}, objectAttributesHeaders("ETag,ObjectSize")))
					} else {
						user := consoleReviewUser(t, obj, "attrs-version-"+backend+"-"+boolString(anonymous)+"-"+tc.name, document)
						response = serveObjectAttributes(t, router, objectAttributesRequest(t,
							objectAttributesTarget(bucket, key, query), user, objectAttributesHeaders("ETag,ObjectSize")))
					}
					if response.Code != tc.want {
						t.Fatalf("status = %d, want %d: %s", response.Code, tc.want, response.Body.String())
					}
					if tc.want != http.StatusOK {
						assertObjectAttributesDeniedHeaders(t, response)
						if objectAttributesErrorCode(t, response) != "AccessDenied" {
							t.Fatalf("error = %s", response.Body.String())
						}
						return
					}
					wire := decodeObjectAttributesWire(t, response)
					if wire.ETag != "versioned-etag" || wire.ObjectSize == nil || *wire.ObjectSize != 9 {
						t.Fatalf("attributes = %+v", wire)
					}
					if got := objectAttributesHeaderValue(response.Header(), xhttp.AmzVersionID); got != tc.wantVersion {
						t.Fatalf("VersionId = %q, want %q", got, tc.wantVersion)
					}
					if got, want := objectAttributesHeaderValue(response.Header(), xhttp.LastModified), modified.Format(http.TimeFormat); got != want {
						t.Fatalf("Last-Modified = %q, want %q", got, want)
					}
				})
			}
		}
	}, nil)
}

func TestGetObjectAttributesDeleteMarkers(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		const markerVersion = "33333333-3333-4333-8333-333333333333"
		modified := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
		enableObjectAttributesVersioning(t, bucket)
		layer := &objectAttributesStubLayer{
			ObjectLayer: obj,
			getObjectInfo: func(_ context.Context, requestBucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
				if requestBucket != bucket || object != "delete-marker-attributes" {
					return types.ObjectInfo{}, types.ObjectNotFound{Bucket: requestBucket, Object: object}
				}
				marker := types.ObjectInfo{
					Bucket: bucket, Name: object, VersionID: markerVersion, DeleteMarker: true,
					ModTime: modified, Size: 0, StorageClass: "STANDARD", UserDefined: map[string]string{},
				}
				if opts.VersionID == "" || opts.VersionID == markerVersion {
					if opts.VersionID == "" {
						return marker, types.ObjectNotFound{Bucket: bucket, Object: object}
					}
					return marker, types.MethodNotAllowed{Bucket: bucket, Object: object}
				}
				return types.ObjectInfo{}, types.ObjectNotFound{Bucket: bucket, Object: object}
			},
		}
		useObjectAttributesLayer(t, layer)

		key := "delete-marker-attributes"
		current := serveObjectAttributes(t, router, objectAttributesRequest(t,
			objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
			credentials, objectAttributesHeaders("ETag")))
		if current.Code != http.StatusNotFound || objectAttributesErrorCode(t, current) != "NoSuchKey" {
			t.Fatalf("current delete marker = %d/%s: %s", current.Code, objectAttributesErrorCode(t, current), current.Body.String())
		}
		if got := objectAttributesHeaderValue(current.Header(), xhttp.AmzDeleteMarker); got != "true" {
			t.Fatalf("current delete marker header = %q, want true", got)
		}
		if got := objectAttributesHeaderValue(current.Header(), xhttp.AmzVersionID); got != markerVersion {
			t.Fatalf("current delete marker VersionId = %q, want %q", got, markerVersion)
		}
		if got, want := objectAttributesHeaderValue(current.Header(), xhttp.LastModified), modified.Format(http.TimeFormat); got != want {
			t.Fatalf("current delete marker Last-Modified = %q, want %q", got, want)
		}
		if got := objectAttributesHeaderValue(current.Header(), xhttp.ETag); got != "" {
			t.Fatalf("delete marker emitted HTTP ETag %q", got)
		}

		explicit := serveObjectAttributes(t, router, objectAttributesRequest(t,
			objectAttributesTarget(bucket, key, objectAttributesQuery(key, markerVersion)),
			credentials, objectAttributesHeaders("ETag")))
		if explicit.Code != http.StatusMethodNotAllowed || objectAttributesErrorCode(t, explicit) != "MethodNotAllowed" {
			t.Fatalf("explicit delete marker = %d/%s: %s", explicit.Code, objectAttributesErrorCode(t, explicit), explicit.Body.String())
		}
		if got := objectAttributesHeaderValue(explicit.Header(), xhttp.AmzDeleteMarker); got != "true" {
			t.Fatalf("explicit delete marker header = %q, want true", got)
		}
		if got := objectAttributesHeaderValue(explicit.Header(), xhttp.AmzVersionID); got != markerVersion {
			t.Fatalf("explicit delete marker VersionId = %q, want %q", got, markerVersion)
		}
		if got := objectAttributesHeaderValue(explicit.Header(), xhttp.ETag); got != "" {
			t.Fatalf("explicit delete marker emitted HTTP ETag %q", got)
		}

		// A missing key without ListBucket permission still hides the object
		// error and must not disclose delete-marker headers.
		document := modernDeleteItemDocument(t, bucket, []string{"s3:GetObject", "s3:GetObjectAttributes"}, nil, "", false)
		user := consoleReviewUser(t, obj, "attrs-dm-nolist-"+backend, document)
		hidden := serveObjectAttributes(t, router, objectAttributesRequest(t,
			objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
			user, objectAttributesHeaders("ETag")))
		if hidden.Code != http.StatusForbidden || objectAttributesErrorCode(t, hidden) != "AccessDenied" {
			t.Fatalf("delete marker without ListBucket = %d/%s: %s", hidden.Code, objectAttributesErrorCode(t, hidden), hidden.Body.String())
		}
		assertObjectAttributesDeniedHeaders(t, hidden)
	}, nil)
}

func TestGetObjectAttributesRealVersionedDeleteMarker(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		enableObjectAttributesVersioning(t, bucket)
		key := "real-versioned-attributes"
		initiation, _ := client.create(key, checksum.SHA256, checksum.COMPOSITE, time.Time{})
		part, _ := client.putPart(key, initiation.UploadID, 1, checksum.SHA256, checksum.COMPOSITE, []byte("123456789"))
		complete := client.complete(key, initiation.UploadID, checksum.SHA256, checksum.COMPOSITE, []types.PartInfo{part}, nil)
		if complete.Code != http.StatusOK {
			t.Fatalf("complete status = %d: %s", complete.Code, complete.Body.String())
		}
		info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		objAttrs := serveObjectAttributes(t, router, objectAttributesRequest(t,
			objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
			credentials, objectAttributesHeaders("ETag,ObjectSize")))
		wire := decodeObjectAttributesWire(t, objAttrs)
		gotVersion := objectAttributesHeaderValue(objAttrs.Header(), xhttp.AmzVersionID)
		if wire.ETag != info.ETag || gotVersion != initiation.VersionID {
			t.Fatalf("versioned attributes = %+v version %q, want %q", wire, gotVersion, initiation.VersionID)
		}

		marker, err := obj.DeleteObject(ctx, bucket, key, types.ObjectOptions{Versioned: true})
		if err != nil || !marker.DeleteMarker || marker.VersionID == "" {
			t.Fatalf("create delete marker = %+v, %v", marker, err)
		}
		current := serveObjectAttributes(t, router, objectAttributesRequest(t,
			objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
			credentials, objectAttributesHeaders("ETag")))
		if current.Code != http.StatusNotFound || objectAttributesErrorCode(t, current) != "NoSuchKey" {
			t.Fatalf("current delete marker = %d/%s: %s", current.Code, objectAttributesErrorCode(t, current), current.Body.String())
		}
		if objectAttributesHeaderValue(current.Header(), xhttp.AmzDeleteMarker) != "true" ||
			objectAttributesHeaderValue(current.Header(), xhttp.AmzVersionID) != marker.VersionID {
			t.Fatalf("current delete marker headers = %v", current.Header())
		}
		explicitMarker := serveObjectAttributes(t, router, objectAttributesRequest(t,
			objectAttributesTarget(bucket, key, objectAttributesQuery(key, marker.VersionID)),
			credentials, objectAttributesHeaders("ETag")))
		if explicitMarker.Code != http.StatusMethodNotAllowed || objectAttributesErrorCode(t, explicitMarker) != "MethodNotAllowed" {
			t.Fatalf("explicit delete marker = %d/%s: %s", explicitMarker.Code, objectAttributesErrorCode(t, explicitMarker), explicitMarker.Body.String())
		}
		if objectAttributesHeaderValue(explicitMarker.Header(), xhttp.AmzDeleteMarker) != "true" ||
			objectAttributesHeaderValue(explicitMarker.Header(), xhttp.AmzVersionID) != marker.VersionID {
			t.Fatalf("explicit delete marker headers = %v", explicitMarker.Header())
		}
		oldVersion := serveObjectAttributes(t, router, objectAttributesRequest(t,
			objectAttributesTarget(bucket, key, objectAttributesQuery(key, initiation.VersionID)),
			credentials, objectAttributesHeaders("ETag,ObjectSize")))
		oldWire := decodeObjectAttributesWire(t, oldVersion)
		if oldWire.ETag != info.ETag || objectAttributesHeaderValue(oldVersion.Header(), xhttp.AmzVersionID) != initiation.VersionID {
			t.Fatalf("historical version attributes = %+v, header %q", oldWire, objectAttributesHeaderValue(oldVersion.Header(), xhttp.AmzVersionID))
		}
	}, nil)
}

func TestGetObjectAttributesRealMultipartProjection(t *testing.T) {
	ExecObjectLayerAPITest(t, func(_ types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		partOne := bytes.Repeat([]byte("a"), 5*1024*1024+123)
		partTwo := []byte("second-logical-part-payload")
		cases := []struct {
			name       string
			algorithm  checksum.Algorithm
			kind       checksum.ChecksumType
			wantType   string
			partDigest func([]byte) string
			rootDigest func([]byte, []byte) string
		}{
			{
				name: "composite-sha256", algorithm: checksum.SHA256, kind: checksum.COMPOSITE, wantType: "COMPOSITE",
				partDigest: func(payload []byte) string {
					digest := sha256.Sum256(payload)
					return base64.StdEncoding.EncodeToString(digest[:])
				},
				rootDigest: func(one, two []byte) string {
					first := sha256.Sum256(one)
					second := sha256.Sum256(two)
					hasher := sha256.New()
					_, _ = hasher.Write(first[:])
					_, _ = hasher.Write(second[:])
					return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
				},
			},
			{
				name: "full-object-crc64nvme", algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT, wantType: "FULL_OBJECT",
				partDigest: func(payload []byte) string {
					hasher := checksum.CRC64NVME.New()
					_, _ = hasher.Write(payload)
					return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
				},
				rootDigest: func(one, two []byte) string {
					hasher := checksum.CRC64NVME.New()
					_, _ = hasher.Write(one)
					_, _ = hasher.Write(two)
					return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
				},
			},
		}
		for _, tc := range cases {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				key := "real-multipart-" + tc.name + "-" + backend
				initiation, _ := client.create(key, tc.algorithm, tc.kind, time.Time{})
				first, _ := client.putPart(key, initiation.UploadID, 1, tc.algorithm, tc.kind, partOne)
				second, _ := client.putPart(key, initiation.UploadID, 2, tc.algorithm, tc.kind, partTwo)
				complete := client.complete(key, initiation.UploadID, tc.algorithm, tc.kind, []types.PartInfo{first, second}, nil)
				if complete.Code != http.StatusOK || strings.Contains(complete.Body.String(), "<Error>") {
					t.Fatalf("CompleteMultipartUpload = %d: %s", complete.Code, complete.Body.String())
				}

				response := serveObjectAttributes(t, router, objectAttributesRequest(t,
					objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
					credentials, objectAttributesHeaders("Checksum,ObjectParts,ObjectSize")))
				wire := decodeObjectAttributesWire(t, response)
				wantFirst := tc.partDigest(partOne)
				wantSecond := tc.partDigest(partTwo)
				wantRoot := tc.rootDigest(partOne, partTwo)
				if wire.Checksum == nil || wire.Checksum.ChecksumType != tc.wantType {
					t.Fatalf("root checksum = %+v, want type %s", wire.Checksum, tc.wantType)
				}
				var gotRoot string
				switch tc.algorithm {
				case checksum.SHA256:
					gotRoot = wire.Checksum.ChecksumSHA256
				case checksum.CRC64NVME:
					gotRoot = wire.Checksum.ChecksumCRC64NVME
				}
				if gotRoot != wantRoot {
					t.Fatalf("root digest = %q, want independently computed %q", gotRoot, wantRoot)
				}
				if strings.HasSuffix(gotRoot, "-2") || strings.Contains(gotRoot, "-") {
					t.Fatalf("root digest retained composite suffix: %q", gotRoot)
				}
				summary := wire.ObjectParts
				if summary == nil || summary.PartsCount != 2 || summary.MaxParts != 1000 ||
					summary.PartNumberMarker != 0 || summary.NextPartNumberMarker != 0 ||
					summary.IsTruncated || len(summary.Parts) != 2 {
					t.Fatalf("ObjectParts = %+v", summary)
				}
				for index, want := range []struct {
					number int
					size   int64
					digest string
				}{
					{number: 1, size: int64(len(partOne)), digest: wantFirst},
					{number: 2, size: int64(len(partTwo)), digest: wantSecond},
				} {
					part := summary.Parts[index]
					if part.PartNumber != want.number || part.Size != want.size {
						t.Fatalf("part %d = number %d size %d, want number %d logical size %d",
							index, part.PartNumber, part.Size, want.number, want.size)
					}
					switch tc.algorithm {
					case checksum.SHA256:
						if part.ChecksumSHA256 != want.digest {
							t.Fatalf("part %d SHA256 = %q, want %q", want.number, part.ChecksumSHA256, want.digest)
						}
					case checksum.CRC64NVME:
						if part.ChecksumCRC64NVME != want.digest {
							t.Fatalf("part %d CRC64NVME = %q, want %q", want.number, part.ChecksumCRC64NVME, want.digest)
						}
					}
				}
				wantSize := int64(len(partOne) + len(partTwo))
				if wire.ObjectSize == nil || *wire.ObjectSize != wantSize {
					t.Fatalf("ObjectSize = %v, want %d", wire.ObjectSize, wantSize)
				}
			})
		}
	}, nil)
}

func TestGetObjectAttributesRealMultipartSelfCopyRewrite(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		oldKMS, oldTLS := GlobalKMS, globalIsTLS
		GlobalKMS, globalIsTLS = conditionalMatchTestKMS(t), true
		defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()
		savedStorageClass := testStorageClassSnapshot()
		testSetStorageClass(storageclass.Config{
			Standard: storageclass.StorageClass{Parity: 4},
			RRS:      storageclass.StorageClass{Parity: 2},
		})
		defer testSetStorageClass(savedStorageClass)

		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		partOne := bytes.Repeat([]byte("a"), 5*1024*1024+123)
		partTwo := []byte("second-logical-part-payload-after-rewrite")
		payload := append(append([]byte(nil), partOne...), partTwo...)
		cases := []struct {
			name       string
			algorithm  checksum.Algorithm
			kind       checksum.ChecksumType
			wantType   string
			partDigest func([]byte) string
			rootDigest func([]byte, []byte) string
		}{
			{
				name: "composite-sha256", algorithm: checksum.SHA256, kind: checksum.COMPOSITE, wantType: "COMPOSITE",
				partDigest: func(body []byte) string {
					digest := sha256.Sum256(body)
					return base64.StdEncoding.EncodeToString(digest[:])
				},
				rootDigest: func(one, two []byte) string {
					first := sha256.Sum256(one)
					second := sha256.Sum256(two)
					hasher := sha256.New()
					_, _ = hasher.Write(first[:])
					_, _ = hasher.Write(second[:])
					return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
				},
			},
			{
				name: "full-object-crc64nvme", algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT, wantType: "FULL_OBJECT",
				partDigest: func(body []byte) string {
					hasher := checksum.CRC64NVME.New()
					_, _ = hasher.Write(body)
					return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
				},
				rootDigest: func(one, two []byte) string {
					hasher := checksum.CRC64NVME.New()
					_, _ = hasher.Write(one)
					_, _ = hasher.Write(two)
					return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
				},
			},
		}
		readFresh := func(t *testing.T, key string) ([]byte, string) {
			t.Helper()
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/"+key, "", credentials, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("fresh GET %s = %d: %s", key, response.Code, response.Body.String())
			}
			return append([]byte(nil), response.Body.Bytes()...), conditionalMatchResponseHeader(response.Header(), xhttp.ETag)
		}
		for _, tc := range cases {
			for _, encrypted := range []bool{false, true} {
				caseName := tc.name
				if encrypted {
					caseName += "-sse-s3"
				}
				t.Run(backend+"/"+caseName, func(t *testing.T) {
					clientForCase := client
					if encrypted {
						clientForCase.extraHeaders = map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES}
					}
					key := "real-multipart-self-copy-rewrite-" + caseName + "-" + backend
					initiation, _ := clientForCase.create(key, tc.algorithm, tc.kind, time.Time{})
					first, _ := clientForCase.putPart(key, initiation.UploadID, 1, tc.algorithm, tc.kind, partOne)
					second, _ := clientForCase.putPart(key, initiation.UploadID, 2, tc.algorithm, tc.kind, partTwo)
					complete := clientForCase.complete(key, initiation.UploadID, tc.algorithm, tc.kind, []types.PartInfo{first, second}, nil)
					if complete.Code != http.StatusOK || strings.Contains(complete.Body.String(), "<Error>") {
						t.Fatalf("CompleteMultipartUpload = %d: %s", complete.Code, complete.Body.String())
					}
					before := requireCopyObjectMetadata(t, obj, bucket, key)
					if encrypted {
						if _, ok := crypto.IsEncrypted(before.UserDefined); !ok {
							t.Fatalf("SSE-S3 multipart source is not encrypted: %#v", before.UserDefined)
						}
					}
					beforeVisible, _ := readFresh(t, key)
					if !bytes.Equal(beforeVisible, payload) {
						t.Fatalf("source GET bytes = %d, want %d", len(beforeVisible), len(payload))
					}
					beforeBytes, beforeVisibleETag := readFresh(t, key)
					if !bytes.Equal(beforeBytes, payload) || beforeVisibleETag == "" {
						t.Fatalf("source GET validator = %q bytes=%d", beforeVisibleETag, len(beforeBytes))
					}
					beforeData, beforeParity := copyErasureParity(t, obj, bucket, key)
					if beforeData != 0 && (beforeData != 12 || beforeParity != 4) {
						t.Fatalf("source parity = %d/%d, want data=12 parity=4", beforeData, beforeParity)
					}

					copyHeaders := map[string]string{
						xhttp.AmzCopySource:        "/" + bucket + "/" + key,
						xhttp.AmzMetadataDirective: "REPLACE",
						xhttp.AmzStorageClass:      storageclass.RRS,
						"X-Amz-Meta-After":         "rewritten",
					}
					if encrypted {
						copyHeaders[xhttp.AmzServerSideEncryption] = xhttp.AmzEncryptionAES
					}
					response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, copyHeaders)
					if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
						t.Fatalf("self-copy rewrite = %d: %s", response.Code, response.Body.String())
					}
					after := requireCopyObjectMetadata(t, obj, bucket, key)
					if !encrypted && after.ETag != before.ETag {
						t.Fatalf("validator changed: %q -> %q", before.ETag, after.ETag)
					}
					if encrypted {
						if after.ETag == "" {
							t.Fatal("SSE-S3 self-copy rewrite lost stored validator")
						}
						if _, ok := crypto.IsEncrypted(after.UserDefined); !ok {
							t.Fatalf("SSE-S3 self-copy rewrite lost encryption metadata: %#v", after.UserDefined)
						}
					}
					for _, metadataKey := range []string{checksum.ChecksumMetadataKey, checksum.PartStateMetadataKey, checksum.UploadIdentityMetadataKey} {
						if after.UserDefined[metadataKey] != before.UserDefined[metadataKey] {
							t.Fatalf("self-copy rewrite lost %s: %q -> %q", metadataKey, before.UserDefined[metadataKey], after.UserDefined[metadataKey])
						}
					}
					if marker := after.UserDefined[checksum.LogicalPartStateMetadataKey]; marker == "" ||
						marker != checksum.LogicalPartStateMarker(after.UserDefined[checksum.PartStateMetadataKey]) {
						t.Fatalf("self-copy rewrite logical marker = %q, want binding to preserved part state", marker)
					}
					if after.UserDefined[xhttp.AmzStorageClass] != storageclass.RRS || after.UserDefined["X-Amz-Meta-After"] != "rewritten" {
						t.Fatalf("self-copy destination metadata = %#v", after.UserDefined)
					}
					if backend == FSTestStr {
						if len(after.Parts) != 0 {
							t.Fatalf("FS full rewrite physical parts = %d, want 0", len(after.Parts))
						}
					} else if len(after.Parts) != 1 {
						t.Fatalf("XL full rewrite physical parts = %d, want 1", len(after.Parts))
					}
					if afterData, afterParity := copyErasureParity(t, obj, bucket, key); afterData != 0 && (afterData != 14 || afterParity != 2) {
						t.Fatalf("rewritten parity = %d/%d, want data=14 parity=2", afterData, afterParity)
					}

					response = serveObjectAttributes(t, router, objectAttributesRequest(t,
						objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
						credentials, objectAttributesHeaders("Checksum,ObjectParts,ObjectSize")))
					wire := decodeObjectAttributesWire(t, response)
					wantFirst := tc.partDigest(partOne)
					wantSecond := tc.partDigest(partTwo)
					wantRoot := tc.rootDigest(partOne, partTwo)
					if wire.Checksum == nil || wire.Checksum.ChecksumType != tc.wantType {
						t.Fatalf("root checksum = %+v, want type %s", wire.Checksum, tc.wantType)
					}
					var gotRoot string
					switch tc.algorithm {
					case checksum.SHA256:
						gotRoot = wire.Checksum.ChecksumSHA256
					case checksum.CRC64NVME:
						gotRoot = wire.Checksum.ChecksumCRC64NVME
					}
					if gotRoot != wantRoot {
						t.Fatalf("root digest = %q, want independently computed %q", gotRoot, wantRoot)
					}
					summary := wire.ObjectParts
					if summary == nil || summary.PartsCount != 2 || summary.MaxParts != 1000 || summary.PartNumberMarker != 0 ||
						summary.NextPartNumberMarker != 0 || summary.IsTruncated || len(summary.Parts) != 2 {
						t.Fatalf("ObjectParts = %+v", summary)
					}
					for index, want := range []struct {
						number int
						size   int64
						digest string
					}{
						{number: 1, size: int64(len(partOne)), digest: wantFirst},
						{number: 2, size: int64(len(partTwo)), digest: wantSecond},
					} {
						part := summary.Parts[index]
						if part.PartNumber != want.number || part.Size != want.size {
							t.Fatalf("part %d = number %d size %d, want number %d logical size %d", index, part.PartNumber, part.Size, want.number, want.size)
						}
						switch tc.algorithm {
						case checksum.SHA256:
							if part.ChecksumSHA256 != want.digest {
								t.Fatalf("part %d SHA256 = %q, want %q", want.number, part.ChecksumSHA256, want.digest)
							}
						case checksum.CRC64NVME:
							if part.ChecksumCRC64NVME != want.digest {
								t.Fatalf("part %d CRC64NVME = %q, want %q", want.number, part.ChecksumCRC64NVME, want.digest)
							}
						}
					}
					wantSize := int64(len(payload))
					if wire.ObjectSize == nil || *wire.ObjectSize != wantSize {
						t.Fatalf("ObjectSize = %v, want %d", wire.ObjectSize, wantSize)
					}

					afterBytes, afterVisibleETag := readFresh(t, key)
					if !bytes.Equal(afterBytes, payload) {
						t.Fatalf("fresh GET bytes mismatch after rewrite: %d vs %d", len(afterBytes), len(payload))
					}
					conditionalETag := beforeVisibleETag
					if encrypted {
						if afterVisibleETag == "" {
							t.Fatal("SSE-S3 fresh GET returned an empty validator")
						}
						conditionalETag = afterVisibleETag
					} else if afterVisibleETag != beforeVisibleETag {
						t.Fatalf("fresh GET validator changed: %q -> %q", beforeVisibleETag, afterVisibleETag)
					}
					conditional := httptest.NewRecorder()
					router.ServeHTTP(conditional, conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/"+key, "", credentials, http.Header{xhttp.IfMatch: {conditionalETag}}))
					if conditional.Code != http.StatusOK || !bytes.Equal(conditional.Body.Bytes(), payload) {
						t.Fatalf("conditional fresh GET = %d: %s", conditional.Code, conditional.Body.String())
					}
				})
			}
		}
	}, nil)
}

func TestGetObjectAttributesRealSelfCopyChecksumRecompute(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		digestFor := func(algorithm checksum.Algorithm, body []byte) string {
			hasher := algorithm.New()
			_, _ = hasher.Write(body)
			return base64.StdEncoding.EncodeToString(hasher.Sum(nil))
		}
		readFresh := func(t *testing.T, key string) ([]byte, string) {
			t.Helper()
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/"+key, "", credentials, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("fresh GET %s = %d: %s", key, response.Code, response.Body.String())
			}
			return append([]byte(nil), response.Body.Bytes()...), conditionalMatchResponseHeader(response.Header(), xhttp.ETag)
		}
		decodeIdentity := func(t *testing.T, metadata map[string]string) checksum.UploadIdentity {
			t.Helper()
			identity, err := checksum.DecodeUploadIdentity(metadata[checksum.UploadIdentityMetadataKey])
			if err != nil {
				t.Fatalf("decode upload identity: %v (%q)", err, metadata[checksum.UploadIdentityMetadataKey])
			}
			if !identity.Completed || identity.Bucket != bucket {
				t.Fatalf("upload identity = %+v, want completed identity in bucket %q", identity, bucket)
			}
			return identity
		}
		decodeChecksum := func(t *testing.T, metadata map[string]string, algorithm checksum.Algorithm, digest string) {
			t.Helper()
			final, err := checksum.DecodeChecksumMetadata(metadata[checksum.ChecksumMetadataKey])
			if err != nil {
				t.Fatalf("decode checksum metadata: %v", err)
			}
			if final.Algorithm != algorithm || final.Type != checksum.FULL_OBJECT || final.Digest != digest {
				t.Fatalf("checksum metadata = %+v, want %s FULL_OBJECT %q", final, algorithm, digest)
			}
		}

		t.Run(backend+"/ordinary-cross-copy-then-self-recompute", func(t *testing.T) {
			payload := []byte("ordinary cross-copy then self-copy checksum recompute payload")
			sourceKey := "self-recompute-source-" + backend
			crossKey := "self-recompute-cross-" + backend
			sourceDigest := digestFor(checksum.CRC32C, payload)
			request := objectChecksumWriteRequest(t, getPutObjectURL("", bucket, sourceKey), payload, credentials, map[string]string{
				amzChecksumAlgorithm:     "CRC32C",
				checksum.CRC32C.Header(): sourceDigest,
			})
			response := serveObjectAttributes(t, router, request)
			if response.Code != http.StatusOK {
				t.Fatalf("source PutObject = %d: %s", response.Code, response.Body.String())
			}
			response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+crossKey, map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/" + sourceKey,
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("cross-copy = %d: %s", response.Code, response.Body.String())
			}
			before := requireCopyObjectMetadata(t, obj, bucket, crossKey)
			beforeIdentity := decodeIdentity(t, before.UserDefined)
			crossState, err := checksum.DecodePartState(before.UserDefined[checksum.PartStateMetadataKey])
			if err != nil || crossState.Algorithm != checksum.CRC32C || len(crossState.Parts) != 1 {
				t.Fatalf("cross-copy part state = %+v / %v", crossState, err)
			}
			beforeBytes, beforeVisibleETag := readFresh(t, crossKey)
			if !bytes.Equal(beforeBytes, payload) || beforeVisibleETag == "" {
				t.Fatalf("cross-copy fresh GET bytes=%d validator=%q", len(beforeBytes), beforeVisibleETag)
			}

			newDigest := digestFor(checksum.CRC64NVME, payload)
			response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+crossKey, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + crossKey,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Recomputed":    "ordinary",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("self-copy checksum recompute = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), checksum.CRC64NVME.Header()); got != newDigest {
				t.Fatalf("self-copy response CRC64NVME = %q, want %q", got, newDigest)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, crossKey)
			if after.ETag != before.ETag {
				t.Fatalf("self-copy validator changed: %q -> %q", before.ETag, after.ETag)
			}
			if after.UserDefined["X-Amz-Meta-Recomputed"] != "ordinary" {
				t.Fatalf("self-copy replacement metadata = %#v", after.UserDefined)
			}
			decodeChecksum(t, after.UserDefined, checksum.CRC64NVME, newDigest)
			state, err := checksum.DecodePartState(after.UserDefined[checksum.PartStateMetadataKey])
			if err != nil {
				t.Fatalf("recomputed part state: %v (%q)", err, after.UserDefined[checksum.PartStateMetadataKey])
			}
			if state.Algorithm != checksum.CRC64NVME || state.Type != checksum.FULL_OBJECT || len(state.Parts) != 1 ||
				state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(payload)) ||
				base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != newDigest {
				t.Fatalf("recomputed part state = %+v, want one CRC64NVME part of %d bytes with %q", state, len(payload), newDigest)
			}
			afterIdentity := decodeIdentity(t, after.UserDefined)
			if afterIdentity.Object != crossKey || afterIdentity.UploadID != beforeIdentity.UploadID {
				t.Fatalf("self-copy identity = %+v, want preserved upload %q for %q", afterIdentity, beforeIdentity.UploadID, crossKey)
			}
			if marker := after.UserDefined[checksum.LogicalPartStateMetadataKey]; marker != "" && marker != checksum.LogicalPartStateMarker(after.UserDefined[checksum.PartStateMetadataKey]) {
				t.Fatalf("self-copy logical marker %q does not bind recomputed state", marker)
			}
			freshBytes, freshVisibleETag := readFresh(t, crossKey)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag {
				t.Fatalf("recomputed fresh GET bytes=%d validator=%q, want %q", len(freshBytes), freshVisibleETag, beforeVisibleETag)
			}
			response = serveObjectAttributes(t, router, objectAttributesRequest(t,
				objectAttributesTarget(bucket, crossKey, objectAttributesQuery(crossKey, "")),
				credentials, objectAttributesHeaders("Checksum,ObjectParts,ObjectSize")))
			wire := decodeObjectAttributesWire(t, response)
			if wire.Checksum == nil || wire.Checksum.ChecksumType != "FULL_OBJECT" || wire.Checksum.ChecksumCRC64NVME != newDigest {
				t.Fatalf("recomputed attributes checksum = %+v, want CRC64NVME FULL_OBJECT %q", wire.Checksum, newDigest)
			}
			if wire.ObjectSize == nil || *wire.ObjectSize != int64(len(payload)) {
				t.Fatalf("recomputed attributes ObjectSize = %v, want %d", wire.ObjectSize, len(payload))
			}
			if wire.ObjectParts == nil || wire.ObjectParts.PartsCount != len(after.Parts) || len(wire.ObjectParts.Parts) != len(after.Parts) {
				t.Fatalf("recomputed attributes ObjectParts = %+v, stored physical parts = %d", wire.ObjectParts, len(after.Parts))
			}
			if len(after.Parts) > 1 {
				t.Fatalf("recomputed single-object physical parts = %d, want at most 1", len(after.Parts))
			}
			if len(after.Parts) == 1 {
				part := wire.ObjectParts.Parts[0]
				if part.PartNumber != 1 || part.Size != int64(len(payload)) || part.ChecksumCRC64NVME != newDigest {
					t.Fatalf("recomputed attributes part = %+v, want one part of %d bytes with %q", part, len(payload), newDigest)
				}
			}
		})

		t.Run(backend+"/multipart-self-recompute", func(t *testing.T) {
			partOne := bytes.Repeat([]byte("m"), 5*1024*1024+17)
			partTwo := []byte("second logical multipart payload after checksum recompute")
			payload := append(append([]byte(nil), partOne...), partTwo...)
			key := "self-recompute-multipart-" + backend
			client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
			initiation, _ := client.create(key, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
			first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, partOne)
			second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC32C, checksum.FULL_OBJECT, partTwo)
			complete := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil)
			if complete.Code != http.StatusOK || strings.Contains(complete.Body.String(), "<Error>") {
				t.Fatalf("CompleteMultipartUpload = %d: %s", complete.Code, complete.Body.String())
			}
			before := requireCopyObjectMetadata(t, obj, bucket, key)
			beforeIdentity := decodeIdentity(t, before.UserDefined)
			beforeState, err := checksum.DecodePartState(before.UserDefined[checksum.PartStateMetadataKey])
			if err != nil || beforeState.Algorithm != checksum.CRC32C || len(beforeState.Parts) != 2 {
				t.Fatalf("source multipart part state = %+v / %v", beforeState, err)
			}
			beforeBytes, beforeVisibleETag := readFresh(t, key)
			if !bytes.Equal(beforeBytes, payload) || beforeVisibleETag == "" {
				t.Fatalf("source multipart fresh GET bytes=%d validator=%q", len(beforeBytes), beforeVisibleETag)
			}

			wantRoot := digestFor(checksum.CRC64NVME, payload)
			wantFirst := digestFor(checksum.CRC64NVME, partOne)
			wantSecond := digestFor(checksum.CRC64NVME, partTwo)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Recomputed":    "multipart",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("multipart self-copy checksum recompute = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), checksum.CRC64NVME.Header()); got != wantRoot {
				t.Fatalf("multipart self-copy response CRC64NVME = %q, want %q", got, wantRoot)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.ETag != before.ETag {
				t.Fatalf("multipart self-copy validator changed: %q -> %q", before.ETag, after.ETag)
			}
			if after.UserDefined["X-Amz-Meta-Recomputed"] != "multipart" {
				t.Fatalf("multipart self-copy replacement metadata = %#v", after.UserDefined)
			}
			decodeChecksum(t, after.UserDefined, checksum.CRC64NVME, wantRoot)
			state, err := checksum.DecodePartState(after.UserDefined[checksum.PartStateMetadataKey])
			if err != nil {
				t.Fatalf("recomputed multipart part state: %v (%q)", err, after.UserDefined[checksum.PartStateMetadataKey])
			}
			if state.Algorithm != checksum.CRC64NVME || state.Type != checksum.FULL_OBJECT || len(state.Parts) != 2 {
				t.Fatalf("recomputed multipart part state = %+v, want two CRC64NVME FULL_OBJECT parts", state)
			}
			for index, want := range []struct {
				number int
				size   int64
				digest string
			}{
				{number: 1, size: int64(len(partOne)), digest: wantFirst},
				{number: 2, size: int64(len(partTwo)), digest: wantSecond},
			} {
				part := state.Parts[index]
				if part.Number != want.number || part.Size != want.size || base64.StdEncoding.EncodeToString(part.Digest) != want.digest {
					t.Fatalf("recomputed multipart part %d = %+v, want size %d digest %q", index, part, want.size, want.digest)
				}
			}
			if combined, err := state.Algorithm.FullObject(state.Parts); err != nil || combined != wantRoot {
				t.Fatalf("recomputed multipart FullObject(parts) = %q / %v, want %q", combined, err, wantRoot)
			}
			if marker := after.UserDefined[checksum.LogicalPartStateMetadataKey]; marker == "" ||
				marker != checksum.LogicalPartStateMarker(after.UserDefined[checksum.PartStateMetadataKey]) {
				t.Fatalf("recomputed multipart logical marker = %q, want binding to recomputed state", marker)
			}
			afterIdentity := decodeIdentity(t, after.UserDefined)
			if afterIdentity.Object != key || afterIdentity.UploadID != beforeIdentity.UploadID {
				t.Fatalf("multipart self-copy identity = %+v, want preserved upload %q for %q", afterIdentity, beforeIdentity.UploadID, key)
			}
			freshBytes, freshVisibleETag := readFresh(t, key)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag {
				t.Fatalf("multipart recomputed fresh GET bytes=%d validator=%q, want %q", len(freshBytes), freshVisibleETag, beforeVisibleETag)
			}
			conditional := httptest.NewRecorder()
			router.ServeHTTP(conditional, conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/"+key, "", credentials, http.Header{xhttp.IfMatch: {beforeVisibleETag}}))
			if conditional.Code != http.StatusOK || !bytes.Equal(conditional.Body.Bytes(), payload) {
				t.Fatalf("multipart recomputed conditional GET = %d: %s", conditional.Code, conditional.Body.String())
			}
			response = serveObjectAttributes(t, router, objectAttributesRequest(t,
				objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
				credentials, objectAttributesHeaders("Checksum,ObjectParts,ObjectSize")))
			wire := decodeObjectAttributesWire(t, response)
			if wire.Checksum == nil || wire.Checksum.ChecksumType != "FULL_OBJECT" || wire.Checksum.ChecksumCRC64NVME != wantRoot {
				t.Fatalf("recomputed multipart attributes checksum = %+v, want CRC64NVME FULL_OBJECT %q", wire.Checksum, wantRoot)
			}
			if wire.ObjectSize == nil || *wire.ObjectSize != int64(len(payload)) {
				t.Fatalf("recomputed multipart attributes ObjectSize = %v, want %d", wire.ObjectSize, len(payload))
			}
			summary := wire.ObjectParts
			if summary == nil || summary.PartsCount != 2 || len(summary.Parts) != 2 {
				t.Fatalf("recomputed multipart ObjectParts = %+v, want two parts", summary)
			}
			for index, want := range []struct {
				number int
				size   int64
				digest string
			}{
				{number: 1, size: int64(len(partOne)), digest: wantFirst},
				{number: 2, size: int64(len(partTwo)), digest: wantSecond},
			} {
				part := summary.Parts[index]
				if part.PartNumber != want.number || part.Size != want.size || part.ChecksumCRC64NVME != want.digest {
					t.Fatalf("recomputed multipart attributes part %d = %+v, want size %d digest %q", index, part, want.size, want.digest)
				}
			}
		})
	}, nil)
}

func TestGetObjectAttributesRealXLNullVersionAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		client.versioning("Suspended")
		key := "real-null-version-attributes"
		payload := []byte("null-version-attributes-payload")
		digest := putObjectAttributesFixture(t, router, bucket, credentials, key, payload)
		info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: types.NullVersionID})
		if err != nil {
			t.Fatal(err)
		}
		if info.VersionID != types.NullVersionID {
			t.Fatalf("stored null version = %q, want %q", info.VersionID, types.NullVersionID)
		}

		for _, anonymous := range []bool{false, true} {
			tests := []struct {
				name        string
				versionID   string
				allow       []string
				want        int
				wantAllowed bool
			}{
				{name: "explicit-null-version-actions", versionID: types.NullVersionID, allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, want: http.StatusOK, wantAllowed: true},
				{name: "explicit-null-current-actions-denied", versionID: types.NullVersionID, allow: []string{"s3:GetObject", "s3:GetObjectAttributes"}, want: http.StatusForbidden},
				{name: "explicit-null-missing-version-attributes", versionID: types.NullVersionID, allow: []string{"s3:GetObjectVersion", "s3:GetObjectAttributes"}, want: http.StatusForbidden},
				{name: "current-null-object-current-actions", allow: []string{"s3:GetObject", "s3:GetObjectAttributes"}, want: http.StatusOK, wantAllowed: true},
			}
			for _, tc := range tests {
				t.Run(backend+"/anonymous-"+boolString(anonymous)+"/"+tc.name, func(t *testing.T) {
					document := modernDeleteItemDocument(t, bucket, tc.allow, nil, "", anonymous)
					query := objectAttributesQuery(key, tc.versionID)
					var response *httptest.ResponseRecorder
					if anonymous {
						if err := globalBucketMetadataSys.Update(bucket, bucketPolicyConfig, []byte(document)); err != nil {
							t.Fatal(err)
						}
						response = serveObjectAttributes(t, router, objectAttributesRequest(t,
							objectAttributesTarget(bucket, key, query), auth.Credentials{},
							objectAttributesHeaders("ETag,Checksum,ObjectSize")))
					} else {
						user := consoleReviewUser(t, obj, "attrs-null-"+backend+"-"+boolString(anonymous)+"-"+tc.name, document)
						response = serveObjectAttributes(t, router, objectAttributesRequest(t,
							objectAttributesTarget(bucket, key, query), user,
							objectAttributesHeaders("ETag,Checksum,ObjectSize")))
					}
					if response.Code != tc.want {
						t.Fatalf("status = %d, want %d: %s", response.Code, tc.want, response.Body.String())
					}
					if !tc.wantAllowed {
						assertObjectAttributesDeniedHeaders(t, response)
						if code := objectAttributesErrorCode(t, response); code != "AccessDenied" {
							t.Fatalf("error = %s, want AccessDenied", code)
						}
						return
					}
					wire := decodeObjectAttributesWire(t, response)
					if wire.ETag != info.ETag || wire.Checksum == nil ||
						wire.Checksum.ChecksumSHA256 != digest || wire.ObjectSize == nil ||
						*wire.ObjectSize != int64(len(payload)) {
						t.Fatalf("null-version attributes = %+v", wire)
					}
					if got := objectAttributesHeaderValue(response.Header(), xhttp.AmzVersionID); got != types.NullVersionID {
						t.Fatalf("VersionId = %q, want %q", got, types.NullVersionID)
					}
				})
			}
		}
	}, nil)
}

func TestGetObjectAttributesSSEC(t *testing.T) {
	ExecObjectLayerAPITest(t, func(_ types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		key := "attributes-ssec"
		payload := []byte("ssec-attributes-payload")
		customerKey := bytes.Repeat([]byte{0x5a}, 32)
		keySum := md5.Sum(customerKey)
		ssecHeaders := http.Header{
			xhttp.AmzServerSideEncryptionCustomerAlgorithm: {xhttp.AmzEncryptionAES},
			xhttp.AmzServerSideEncryptionCustomerKey:       {base64.StdEncoding.EncodeToString(customerKey)},
			xhttp.AmzServerSideEncryptionCustomerKeyMD5:    {base64.StdEncoding.EncodeToString(keySum[:])},
		}
		putHeaders := make(map[string]string, len(ssecHeaders))
		for name, values := range ssecHeaders {
			putHeaders[name] = values[0]
		}
		put := objectChecksumWriteRequest(t, getPutObjectURL("", bucket, key), payload, credentials, putHeaders)
		if response := serveObjectAttributes(t, router, put); response.Code != http.StatusOK {
			t.Fatalf("SSE-C PutObject status = %d: %s", response.Code, response.Body.String())
		}

		headers := ssecHeaders.Clone()
		headers.Set(attributesHeaderName, "ETag,Checksum,ObjectSize")
		response := serveObjectAttributes(t, router, objectAttributesRequest(t,
			objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
			credentials, headers))
		wire := decodeObjectAttributesWire(t, response)
		if wire.ETag == "" || len(wire.ETag) != 32 {
			t.Fatalf("SSE-C decrypted ETag = %q, want 32 hex chars", wire.ETag)
		}
		if wire.ObjectSize == nil || *wire.ObjectSize != int64(len(payload)) {
			t.Fatalf("SSE-C ObjectSize = %v, want %d", wire.ObjectSize, len(payload))
		}
		if wire.Checksum == nil || wire.Checksum.ChecksumCRC64NVME == "" || wire.Checksum.ChecksumType != "FULL_OBJECT" {
			t.Fatalf("SSE-C checksum = %+v", wire.Checksum)
		}
		if worker := objectAttributesHeaderValue(response.Header(), xhttp.AmzServerSideEncryptionCustomerAlgorithm); worker != xhttp.AmzEncryptionAES {
			t.Fatalf("SSE-C response algorithm = %q", worker)
		}
		if objectAttributesHeaderValue(response.Header(), xhttp.AmzServerSideEncryptionCustomerKeyMD5) != base64.StdEncoding.EncodeToString(keySum[:]) {
			t.Fatalf("SSE-C response key MD5 = %q", objectAttributesHeaderValue(response.Header(), xhttp.AmzServerSideEncryptionCustomerKeyMD5))
		}

		t.Run(backend+"/missing-key", func(t *testing.T) {
			missing := serveObjectAttributes(t, router, objectAttributesRequest(t,
				objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
				credentials, objectAttributesHeaders("ETag,ObjectSize")))
			if missing.Code != http.StatusBadRequest || objectAttributesErrorCode(t, missing) != "InvalidRequest" {
				t.Fatalf("missing SSE-C key = %d/%s: %s", missing.Code, objectAttributesErrorCode(t, missing), missing.Body.String())
			}
			assertObjectAttributesDeniedHeaders(t, missing)
			if strings.Contains(missing.Body.String(), string(payload)) {
				t.Fatal("missing SSE-C key fell through to object content")
			}
		})

		t.Run(backend+"/wrong-key", func(t *testing.T) {
			wrongKey := bytes.Repeat([]byte{0x6b}, 32)
			wrongSum := md5.Sum(wrongKey)
			headers := http.Header{
				xhttp.AmzServerSideEncryptionCustomerAlgorithm: {xhttp.AmzEncryptionAES},
				xhttp.AmzServerSideEncryptionCustomerKey:       {base64.StdEncoding.EncodeToString(wrongKey)},
				xhttp.AmzServerSideEncryptionCustomerKeyMD5:    {base64.StdEncoding.EncodeToString(wrongSum[:])},
				attributesHeaderName:                           {"ETag,ObjectSize"},
			}
			wrong := serveObjectAttributes(t, router, objectAttributesRequest(t,
				objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
				credentials, headers))
			if wrong.Code != http.StatusForbidden || objectAttributesErrorCode(t, wrong) != "AccessDenied" {
				t.Fatalf("wrong SSE-C key = %d/%s: %s", wrong.Code, objectAttributesErrorCode(t, wrong), wrong.Body.String())
			}
			assertObjectAttributesDeniedHeaders(t, wrong)
		})

		t.Run(backend+"/malformed-key", func(t *testing.T) {
			headers := ssecHeaders.Clone()
			headers.Set(attributesHeaderName, "ETag")
			headers.Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, base64.StdEncoding.EncodeToString(make([]byte, 16)))
			malformed := serveObjectAttributes(t, router, objectAttributesRequest(t,
				objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
				credentials, headers))
			if malformed.Code != http.StatusBadRequest || objectAttributesErrorCode(t, malformed) != "InvalidArgument" {
				t.Fatalf("malformed SSE-C key = %d/%s: %s", malformed.Code, objectAttributesErrorCode(t, malformed), malformed.Body.String())
			}
			assertObjectAttributesDeniedHeaders(t, malformed)
		})

		t.Run(backend+"/unsupported-kms", func(t *testing.T) {
			headers := ssecHeaders.Clone()
			headers.Del(xhttp.AmzServerSideEncryptionCustomerAlgorithm)
			headers.Del(xhttp.AmzServerSideEncryptionCustomerKey)
			headers.Del(xhttp.AmzServerSideEncryptionCustomerKeyMD5)
			headers.Set(xhttp.AmzServerSideEncryption, "aws:kms")
			headers.Set(attributesHeaderName, "ETag")
			unsupported := serveObjectAttributes(t, router, objectAttributesRequest(t,
				objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")),
				credentials, headers))
			if unsupported.Code != http.StatusNotImplemented || objectAttributesErrorCode(t, unsupported) != "NotImplemented" {
				t.Fatalf("unsupported KMS = %d/%s: %s", unsupported.Code, objectAttributesErrorCode(t, unsupported), unsupported.Body.String())
			}
			assertObjectAttributesDeniedHeaders(t, unsupported)
		})

		t.Run(backend+"/ssec-on-plaintext", func(t *testing.T) {
			plainKey := "attributes-plain"
			if response := serveObjectAttributes(t, router, objectChecksumWriteRequest(t, getPutObjectURL("", bucket, plainKey), []byte("plain"), credentials, nil)); response.Code != http.StatusOK {
				t.Fatalf("plain PutObject = %d: %s", response.Code, response.Body.String())
			}
			headers := ssecHeaders.Clone()
			headers.Set(attributesHeaderName, "ETag")
			plain := serveObjectAttributes(t, router, objectAttributesRequest(t,
				objectAttributesTarget(bucket, plainKey, objectAttributesQuery(plainKey, "")),
				credentials, headers))
			if plain.Code != http.StatusBadRequest || objectAttributesErrorCode(t, plain) != "InvalidRequest" {
				t.Fatalf("SSE-C on plaintext = %d/%s: %s", plain.Code, objectAttributesErrorCode(t, plain), plain.Body.String())
			}
			assertObjectAttributesDeniedHeaders(t, plain)
		})
	}, nil)
}

func TestObjectAttributesSelectionMapping(t *testing.T) {
	for _, tc := range []struct {
		token string
		bit   objectAttributesSelection
	}{
		{"ETag", objectAttributeETag},
		{"Checksum", objectAttributeChecksum},
		{"ObjectParts", objectAttributeObjectParts},
		{"StorageClass", objectAttributeStorageClass},
		{"ObjectSize", objectAttributeObjectSize},
	} {
		selection, ok := parseObjectAttributesSelection(http.Header{amzObjectAttributes: {tc.token}})
		if !ok || !selection.has(tc.bit) {
			t.Fatalf("token %q selection=%v ok=%v", tc.token, selection, ok)
		}
	}
	for _, value := range []string{"", "ETag,ETag", "ETag,,Checksum", "etag", "Unknown"} {
		if _, ok := parseObjectAttributesSelection(http.Header{amzObjectAttributes: {value}}); ok {
			t.Fatalf("invalid selection %q accepted", value)
		}
	}
	if _, ok := parseObjectAttributesSelection(http.Header{"X-Amz-Object-Attributes": []string{}}); ok {
		t.Fatal("present empty header accepted")
	}
}

func TestSetObjectAttributesChecksumValueAlgorithms(t *testing.T) {
	for _, algorithm := range []checksum.Algorithm{
		checksum.CRC32, checksum.CRC32C, checksum.CRC64NVME, checksum.SHA1, checksum.SHA256,
		checksum.SHA512, checksum.MD5, checksum.XXHASH3, checksum.XXHASH64, checksum.XXHASH128,
	} {
		var got string
		setObjectAttributesChecksumValue(algorithm, "digest", func(field string) { got = field })
		if got != algorithm.String() {
			t.Fatalf("algorithm %v assigned %q", algorithm, got)
		}
	}
	for _, algorithm := range []checksum.Algorithm{checksum.AlgorithmNone, checksum.Algorithm(9999)} {
		called := false
		setObjectAttributesChecksumValue(algorithm, "digest", func(string) { called = true })
		if called {
			t.Fatalf("invalid algorithm %v invoked callback", algorithm)
		}
	}
}
