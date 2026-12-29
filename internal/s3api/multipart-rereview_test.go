// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/fs"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type multipartCorruptCompleteChecksumLayer struct {
	types.ObjectLayer
}

func (o *multipartCorruptCompleteChecksumLayer) CompleteMultipartUpload(ctx context.Context, bucket, object, uploadID string, parts []types.CompletePart, opts types.ObjectOptions) (types.ObjectInfo, error) {
	info, err := o.ObjectLayer.CompleteMultipartUpload(ctx, bucket, object, uploadID, parts, opts)
	if err != nil {
		return info, err
	}
	info.UserDefined = types.CloneMSS(info.UserDefined)
	info.UserDefined[checksum.ChecksumMetadataKey] = "corrupted-checksum-metadata"
	return info, nil
}

func TestMultipartReviewCompleteResponseRejectsCorruptedStoredChecksum(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, credentials auth.Credentials, t *testing.T) {
		layer := &multipartCorruptCompleteChecksumLayer{ObjectLayer: obj}
		router := initTestAPIEndPoints(layer, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"})
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		key := "corrupted-stored-checksum-" + backend
		initiation, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
		part, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, []byte("corrupted-response-payload"))
		response := client.complete(key, initiation.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{part}, nil)
		if response.Code == http.StatusOK {
			t.Fatalf("corrupted stored checksum returned HTTP 200: %s", response.Body.String())
		}
		if response.Code < http.StatusBadRequest {
			t.Fatalf("corrupted stored checksum status = %d, want error status; body %s", response.Code, response.Body.String())
		}
		body := response.Body.String()
		if !strings.Contains(body, "<Error>") || strings.Contains(body, "<CompleteMultipartUploadResult") {
			t.Fatalf("corrupted stored checksum response is not an error body: %s", body)
		}
		if !strings.Contains(body, "<Code>InternalError</Code>") {
			t.Fatalf("corrupted stored checksum error body = %s, want fail-closed InternalError", body)
		}
	}, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"})
}

func multipartLegacyStripMetadata(t *testing.T, obj types.ObjectLayer, bucket, object, uploadID, encodedChecksum string) {
	t.Helper()
	strip := func(metadata map[string]string) {
		delete(metadata, checksum.PartStateMetadataKey)
		delete(metadata, checksum.UploadIdentityMetadataKey)
		delete(metadata, checksum.ChecksumMetadataKey)
		if encodedChecksum != "" {
			metadata[checksum.ChecksumMetadataKey] = encodedChecksum
		}
	}
	if fsObj, ok := obj.(*fs.FSObjects); ok {
		fsPath := *testBucketField[string](fsObj, "fsPath")
		metaJSON := *testBucketField[string](fsObj, "metaJSONFile")
		metadataPath := types.PathJoin(fsPath, types.OpenStorMetaMultipartBucket, types.SHA256Hash([]byte(types.PathJoin(bucket, object))), uploadID, metaJSON)
		raw, err := os.ReadFile(metadataPath)
		if err != nil {
			t.Fatal(err)
		}
		var document map[string]json.RawMessage
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatal(err)
		}
		metadata := make(map[string]string)
		if encoded, ok := document["meta"]; ok && len(encoded) != 0 {
			if err := json.Unmarshal(encoded, &metadata); err != nil {
				t.Fatal(err)
			}
		}
		strip(metadata)
		updated, err := json.Marshal(metadata)
		if err != nil {
			t.Fatal(err)
		}
		document["meta"] = updated
		raw, err = json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(metadataPath, raw, 0644); err != nil {
			t.Fatal(err)
		}
		return
	}
	pools, ok := obj.(*xl.ErasureServerPools)
	if !ok || len(pools.ServerPools) != 1 {
		t.Fatalf("unexpected legacy test backend %T", obj)
	}
	ctx := context.Background()
	uploadIDPath := types.PathJoin(types.SHA256Hex([]byte(types.PathJoin(bucket, object))), uploadID)
	for _, disks := range pools.ServerPools[0].ErasureDisks {
		for _, disk := range disks {
			if disk == nil {
				continue
			}
			fi, err := disk.ReadVersion(ctx, types.OpenStorMetaMultipartBucket, uploadIDPath, "", false)
			if err != nil {
				t.Fatal(err)
			}
			fi.Metadata = types.CloneMSS(fi.Metadata)
			if fi.Metadata == nil {
				fi.Metadata = make(map[string]string)
			}
			strip(fi.Metadata)
			if err := disk.WriteMetadata(ctx, types.OpenStorMetaMultipartBucket, uploadIDPath, fi); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func multipartLegacyChecksumMetadata(t *testing.T, payload []byte) string {
	t.Helper()
	h := checksum.CRC64NVME.New()
	_, _ = h.Write(payload)
	encoded, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
		Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT,
		Digest: base64.StdEncoding.EncodeToString(h.Sum(nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func multipartLegacyCompleteRequest(t *testing.T, client multipartVersionClient, key, uploadID, partETag, partChecksumXML string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	body := []byte("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + partETag + "</ETag>" + partChecksumXML + "</Part></CompleteMultipartUpload>")
	req, err := newTestSignedRequestV4(http.MethodPost, getCompleteMultipartUploadURL("", client.bucket, key, uploadID), int64(len(body)), bytes.NewReader(body), client.credentials.AccessKey, client.credentials.SecretKey, headers)
	if err != nil {
		t.Fatal(err)
	}
	return client.serve(req)
}

func multipartLegacySnapshot(t *testing.T, obj types.ObjectLayer, bucket, key, uploadID string) (map[string]string, []types.PartInfo) {
	t.Helper()
	info, err := obj.GetMultipartInfo(context.Background(), bucket, key, uploadID, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	listed, err := obj.ListObjectParts(context.Background(), bucket, key, uploadID, 0, types.MaxPartID, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return types.CloneMSS(info.UserDefined), append([]types.PartInfo(nil), listed.Parts...)
}

func assertMultipartLegacyUnchanged(t *testing.T, obj types.ObjectLayer, bucket, key, uploadID string, wantMetadata map[string]string, wantParts []types.PartInfo) {
	t.Helper()
	metadata, parts := multipartLegacySnapshot(t, obj, bucket, key, uploadID)
	if !reflect.DeepEqual(metadata, wantMetadata) {
		t.Fatalf("rejected completion changed upload metadata = %v, want %v", metadata, wantMetadata)
	}
	if !reflect.DeepEqual(parts, wantParts) {
		t.Fatalf("rejected completion changed parts = %+v, want %+v", parts, wantParts)
	}
	assertTrailerObjectAbsent(t, obj, bucket, key)
}

func TestMultipartReviewLegacyCompletionChecksumValidation(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, credentials auth.Credentials, t *testing.T) {
		client := multipartVersionClient{t: t, router: initTestAPIEndPoints(obj, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"}), credentials: credentials, bucket: bucket}
		payload := []byte("legacy-http-completion")
		setup := func(t *testing.T, key string, encodedChecksum string) (string, types.PartInfo) {
			t.Helper()
			initiation, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
			part, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, payload)
			multipartLegacyStripMetadata(t, obj, bucket, key, initiation.UploadID, encodedChecksum)
			return initiation.UploadID, part
		}

		t.Run(backend+"/checksum-free-success", func(t *testing.T) {
			key := "legacy-checksum-free"
			uploadID, part := setup(t, key, "")
			response := multipartLegacyCompleteRequest(t, client, key, uploadID, part.ETag, "", nil)
			if response.Code != http.StatusOK {
				t.Fatalf("checksum-free legacy completion = %d: %s", response.Code, response.Body.String())
			}
			if strings.Contains(response.Body.String(), "Checksum") {
				t.Fatalf("checksum-free legacy completion response invented checksum state: %s", response.Body.String())
			}
			stored, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if stored.Size != int64(len(payload)) || stored.UserDefined[checksum.ChecksumMetadataKey] != "" ||
				stored.UserDefined[checksum.PartStateMetadataKey] != "" || stored.UserDefined[checksum.UploadIdentityMetadataKey] != "" {
				t.Fatalf("checksum-free legacy object = %+v metadata %v", stored, stored.UserDefined)
			}
		})

		for _, tc := range []struct {
			name            string
			partChecksumXML func(types.PartInfo) string
			headers         func(types.PartInfo) map[string]string
		}{
			{name: "part-checksum-xml", partChecksumXML: func(part types.PartInfo) string {
				return "<ChecksumCRC64NVME>" + part.Checksum + "</ChecksumCRC64NVME>"
			}},
			{name: "final-checksum-header", headers: func(part types.PartInfo) map[string]string {
				return map[string]string{checksum.CRC64NVME.Header(): part.Checksum}
			}},
			{name: "checksum-type-header", headers: func(types.PartInfo) map[string]string {
				return map[string]string{amzChecksumType: "FULL_OBJECT"}
			}},
			{name: "mp-object-size-header", headers: func(types.PartInfo) map[string]string {
				return map[string]string{"x-amz-mp-object-size": strconv.Itoa(len(payload))}
			}},
		} {
			t.Run(backend+"/ambiguous-"+tc.name, func(t *testing.T) {
				key := "legacy-ambiguous-" + tc.name
				uploadID, part := setup(t, key, "")
				wantMetadata, wantParts := multipartLegacySnapshot(t, obj, bucket, key, uploadID)
				partXML := ""
				if tc.partChecksumXML != nil {
					partXML = tc.partChecksumXML(part)
				}
				var headers map[string]string
				if tc.headers != nil {
					headers = tc.headers(part)
				}
				response := multipartLegacyCompleteRequest(t, client, key, uploadID, part.ETag, partXML, headers)
				if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != "InvalidRequest" {
					t.Fatalf("ambiguous legacy completion = %d %s, want InvalidRequest 400", response.Code, response.Body.String())
				}
				assertMultipartLegacyUnchanged(t, obj, bucket, key, uploadID, wantMetadata, wantParts)
			})
		}

		t.Run(backend+"/unverifiable-legacy-state", func(t *testing.T) {
			key := "legacy-unverifiable-checksum"
			uploadID, part := setup(t, key, multipartLegacyChecksumMetadata(t, payload))
			wantMetadata, wantParts := multipartLegacySnapshot(t, obj, bucket, key, uploadID)
			response := multipartLegacyCompleteRequest(t, client, key, uploadID, part.ETag, "", nil)
			if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != "InvalidRequest" {
				t.Fatalf("unverifiable legacy completion = %d %s, want InvalidRequest 400", response.Code, response.Body.String())
			}
			assertMultipartLegacyUnchanged(t, obj, bucket, key, uploadID, wantMetadata, wantParts)
		})

		t.Run(backend+"/unverifiable-legacy-storage-backstop", func(t *testing.T) {
			key := "legacy-unverifiable-backstop"
			uploadID, part := setup(t, key, multipartLegacyChecksumMetadata(t, payload))
			wantMetadata, wantParts := multipartLegacySnapshot(t, obj, bucket, key, uploadID)
			layer := &multipartLegacyBypassLayer{ObjectLayer: obj}
			router := initTestAPIEndPoints(layer, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"})
			requestClient := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
			response := multipartLegacyCompleteRequest(t, requestClient, key, uploadID, part.ETag, "", nil)
			if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != "InvalidRequest" {
				t.Fatalf("legacy storage backstop = %d %s, want InvalidRequest 400", response.Code, response.Body.String())
			}
			assertMultipartLegacyUnchanged(t, obj, bucket, key, uploadID, wantMetadata, wantParts)
		})
	}, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"})
}

type multipartLegacyBypassLayer struct {
	types.ObjectLayer
}

func (o *multipartLegacyBypassLayer) GetMultipartInfo(ctx context.Context, bucket, object, uploadID string, opts types.ObjectOptions) (types.MultipartInfo, error) {
	info, err := o.ObjectLayer.GetMultipartInfo(ctx, bucket, object, uploadID, opts)
	if err == nil {
		info.UserDefined = types.CloneMSS(info.UserDefined)
		delete(info.UserDefined, checksum.ChecksumMetadataKey)
	}
	return info, err
}
