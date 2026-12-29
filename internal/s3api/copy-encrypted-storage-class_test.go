// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/klauspost/crc32"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func copyErasureParity(t *testing.T, obj types.ObjectLayer, bucket, key string) (int, int) {
	t.Helper()
	pools, ok := obj.(*xl.ErasureServerPools)
	if !ok {
		return 0, 0
	}
	set := pools.ServerPools[0].GetHashedSet(key)
	parts, errs := xl.ReadAllFileInfo(context.Background(), set.GetDisks(), bucket, key, "", false)
	for i, part := range parts {
		if errs[i] == nil && part.Erasure.DataBlocks > 0 {
			return part.Erasure.DataBlocks, part.Erasure.ParityBlocks
		}
	}
	t.Fatalf("no valid stored metadata for %s/%s: parts=%+v errs=%v", bucket, key, parts, errs)
	return 0, 0
}

func copyEncryptionInternalMetadata(metadata map[string]string) map[string]string {
	out := make(map[string]string)
	for _, key := range []string{
		crypto.MetaAlgorithm, crypto.MetaIV, crypto.MetaSealedKeySSEC,
		crypto.MetaSealedKeyS3, crypto.MetaKeyID, crypto.MetaDataEncryptionKey,
	} {
		if value := metadata[key]; value != "" {
			out[key] = value
		}
	}
	return out
}

func TestCopyEncryptedSelfCopyStorageClassRewrite(t *testing.T) {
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

		crcTable := crc32.MakeTable(crc32.Castagnoli)
		digestOf := func(body []byte) string {
			h := crc32.New(crcTable)
			_, _ = h.Write(body)
			return base64.StdEncoding.EncodeToString(h.Sum(nil))
		}
		headerSet := func(values map[string]string) http.Header {
			headers := http.Header{}
			for k, v := range values {
				headers.Set(k, v)
			}
			return headers
		}
		putEncrypted := func(t *testing.T, key string, body []byte, sse map[string]string) types.ObjectInfo {
			t.Helper()
			headers := map[string]string{
				amzChecksumAlgorithm:     "CRC32C",
				checksum.CRC32C.Header(): digestOf(body),
			}
			for k, v := range sse {
				headers[k] = v
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, objectChecksumWriteRequest(t, getPutObjectURL("", bucket, key), body, credentials, headers))
			if response.Code != http.StatusOK {
				t.Fatalf("encrypted source PUT %s = %d: %s", key, response.Code, response.Body.String())
			}
			return requireCopyObjectMetadata(t, obj, bucket, key)
		}
		read := func(t *testing.T, key string, body []byte, headers map[string]string) string {
			t.Helper()
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/"+key, "", credentials, headerSet(headers)))
			if response.Code != http.StatusOK {
				t.Fatalf("encrypted GET %s = %d: %s", key, response.Code, response.Body.String())
			}
			if !bytes.Equal(response.Body.Bytes(), body) {
				t.Fatalf("encrypted GET %s bytes mismatch: %d vs %d", key, response.Body.Len(), len(body))
			}
			return conditionalMatchResponseHeader(response.Header(), xhttp.ETag)
		}
		verifyRewrite := func(t *testing.T, key string, body []byte, before types.ObjectInfo, beforeVisible string, readHeaders map[string]string) {
			t.Helper()
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if visible := read(t, key, body, readHeaders); visible != beforeVisible {
				t.Fatalf("%s fresh visible validator changed: %q -> %q", key, visible, beforeVisible)
			}
			conditional := http.Header{xhttp.IfMatch: {beforeVisible}}
			for k, v := range readHeaders {
				conditional.Set(k, v)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/"+key, "", credentials, conditional))
			if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), body) {
				t.Fatalf("%s conditional GET with preserved validator = %d: %s", key, response.Code, response.Body.String())
			}
			if after.UserDefined[xhttp.AmzStorageClass] != storageclass.RRS {
				t.Fatalf("%s destination storage class = %q, want %q: %#v", key, after.UserDefined[xhttp.AmzStorageClass], storageclass.RRS, after.UserDefined)
			}
			if after.UserDefined["X-Amz-Meta-After"] != "rewritten" {
				t.Fatalf("%s metadata replacement missing: %#v", key, after.UserDefined)
			}
			if after.UserDefined[checksum.ChecksumMetadataKey] != before.UserDefined[checksum.ChecksumMetadataKey] ||
				after.UserDefined[checksum.PartStateMetadataKey] != before.UserDefined[checksum.PartStateMetadataKey] {
				t.Fatalf("%s storage-class rewrite lost checksum state: before=%v after=%v", key, before.UserDefined, after.UserDefined)
			}
			beforeEnc := copyEncryptionInternalMetadata(before.UserDefined)
			afterEnc := copyEncryptionInternalMetadata(after.UserDefined)
			if len(afterEnc) == 0 || reflect.DeepEqual(beforeEnc, afterEnc) {
				t.Fatalf("%s storage-class self-copy did not rewrite encrypted representation: before=%v after=%v", key, beforeEnc, afterEnc)
			}
			if _, encrypted := crypto.IsEncrypted(after.UserDefined); !encrypted {
				t.Fatalf("%s storage-class self-copy lost encryption metadata: %#v", key, after.UserDefined)
			}
			if _, isXL := obj.(*xl.ErasureServerPools); isXL {
				afterData, afterParity := copyErasureParity(t, obj, bucket, key)
				// The source was stored with STANDARD parity 4; the RRS copy
				// must be physically rewritten with parity 2.
				if afterData != 14 || afterParity != 2 {
					t.Fatalf("%s rewritten parity = %d/%d, want data=14 parity=2", key, afterData, afterParity)
				}
			}
		}

		t.Run(backend+"/sse-s3-storage-class", func(t *testing.T) {
			key := "encrypted-self-storage-class-s3-" + strings.ToLower(backend)
			body := []byte("encrypted sse-s3 storage class rewrite payload")
			sse := map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES}
			before := putEncrypted(t, key, body, sse)
			if _, encrypted := crypto.IsEncrypted(before.UserDefined); !encrypted || before.ETag == "" {
				t.Fatalf("SSE-S3 fixture not encrypted: %+v", before)
			}
			beforeData, beforeParity := copyErasureParity(t, obj, bucket, key)
			if beforeData != 0 && (beforeData != 12 || beforeParity != 4) {
				t.Fatalf("SSE-S3 source parity = %d/%d, want data=12 parity=4", beforeData, beforeParity)
			}
			beforeVisible := read(t, key, body, nil)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:           "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective:    "REPLACE",
				xhttp.AmzStorageClass:         storageclass.RRS,
				"X-Amz-Meta-After":            "rewritten",
				xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES,
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("SSE-S3 storage-class self-copy = %d: %s", response.Code, response.Body.String())
			}
			verifyRewrite(t, key, body, before, beforeVisible, nil)
			afterData, afterParity := copyErasureParity(t, obj, bucket, key)
			if afterData != 0 && (afterData != 14 || afterParity != 2) {
				t.Fatalf("SSE-S3 rewritten parity = %d/%d, want data=14 parity=2", afterData, afterParity)
			}
		})

		t.Run(backend+"/sse-c-storage-class", func(t *testing.T) {
			key := "encrypted-self-storage-class-c-" + strings.ToLower(backend)
			body := []byte("encrypted sse-c storage class rewrite payload")
			customer := bytes.Repeat([]byte{7}, 32)
			digest := md5.Sum(customer)
			sse := map[string]string{
				xhttp.AmzServerSideEncryptionCustomerAlgorithm: xhttp.AmzEncryptionAES,
				xhttp.AmzServerSideEncryptionCustomerKey:       base64.StdEncoding.EncodeToString(customer),
				xhttp.AmzServerSideEncryptionCustomerKeyMD5:    base64.StdEncoding.EncodeToString(digest[:]),
			}
			before := putEncrypted(t, key, body, sse)
			if _, encrypted := crypto.IsEncrypted(before.UserDefined); !encrypted || before.ETag == "" {
				t.Fatalf("SSE-C fixture not encrypted: %+v", before)
			}
			beforeData, beforeParity := copyErasureParity(t, obj, bucket, key)
			if beforeData != 0 && (beforeData != 12 || beforeParity != 4) {
				t.Fatalf("SSE-C source parity = %d/%d, want data=12 parity=4", beforeData, beforeParity)
			}
			beforeVisible := read(t, key, body, sse)
			copyHeaders := map[string]string{
				xhttp.AmzCopySource:                                "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective:                         "REPLACE",
				xhttp.AmzStorageClass:                              storageclass.RRS,
				"X-Amz-Meta-After":                                 "rewritten",
				xhttp.AmzServerSideEncryptionCopyCustomerAlgorithm: xhttp.AmzEncryptionAES,
				xhttp.AmzServerSideEncryptionCopyCustomerKey:       sse[xhttp.AmzServerSideEncryptionCustomerKey],
				xhttp.AmzServerSideEncryptionCopyCustomerKeyMD5:    sse[xhttp.AmzServerSideEncryptionCustomerKeyMD5],
			}
			for k, v := range sse {
				copyHeaders[k] = v
			}
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, copyHeaders)
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("SSE-C storage-class self-copy = %d: %s", response.Code, response.Body.String())
			}
			verifyRewrite(t, key, body, before, beforeVisible, sse)
			afterData, afterParity := copyErasureParity(t, obj, bucket, key)
			if afterData != 0 && (afterData != 14 || afterParity != 2) {
				t.Fatalf("SSE-C rewritten parity = %d/%d, want data=14 parity=2", afterData, afterParity)
			}
		})
	}, nil)
}
