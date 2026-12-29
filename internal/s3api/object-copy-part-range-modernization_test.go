// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

func TestObjectSizePartCopyNonzeroRangeTransformedSource(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecExtendedObjectLayerAPITest(t, testObjectSizePartCopyNonzeroRangeTransformedSource, nil)
}

func testObjectSizePartCopyNonzeroRangeTransformedSource(obj types.ObjectLayer, instanceType, bucketName string, apiRouter http.Handler, credentials auth.Credentials, t *testing.T) {
	const (
		sourceObject = "source.txt"
		rangeStart   = int64(1024)
		rangeEnd     = int64(4095)
		rangeLength  = rangeEnd - rangeStart + 1
	)
	sourceBody := bytes.Repeat([]byte("OpenStor nonzero ranged part copy\n"), 1024)
	headers := map[string]string{xhttp.ContentType: "text/plain"}
	encryptionExpected := GlobalKMS != nil
	if encryptionExpected {
		headers[xhttp.AmzServerSideEncryption] = xhttp.AmzEncryptionAES
	}

	req, err := newTestSignedRequestV4(http.MethodPut, "/"+bucketName+"/"+sourceObject, int64(len(sourceBody)), bytes.NewReader(sourceBody), credentials.AccessKey, credentials.SecretKey, headers)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	apiRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s source PUT: status = %d, body = %s", instanceType, rec.Code, rec.Body.String())
	}

	rawSource, err := obj.GetObjectInfo(context.Background(), bucketName, sourceObject, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	globalCompressConfigMu.Lock()
	compressionExpected := globalCompressConfig.Enabled
	globalCompressConfigMu.Unlock()
	if got := rawSource.IsCompressed(); got != compressionExpected {
		t.Fatalf("%s source compressed = %v, want %v; metadata = %+v", instanceType, got, compressionExpected, rawSource.UserDefined)
	}
	if compressionExpected {
		if rawSource.Size >= int64(len(sourceBody)) {
			t.Fatalf("%s source was not physically compressed: physical = %d, logical = %d", instanceType, rawSource.Size, len(sourceBody))
		}
		logicalSize, err := crypto.GetActualSize(rawSource)
		if err != nil || logicalSize != int64(len(sourceBody)) {
			t.Fatalf("%s compressed logical size = %d, %v; want %d", instanceType, logicalSize, err, len(sourceBody))
		}
	}
	if _, encrypted := crypto.IsEncrypted(rawSource.UserDefined); encrypted != encryptionExpected {
		t.Fatalf("%s source encrypted = %v, want %v", instanceType, encrypted, encryptionExpected)
	}

	for _, tc := range []struct {
		name        string
		destination string
		quota       uint64
	}{
		{name: "copied bytes", destination: "destination-copied-bytes"},
		{name: "copied range quota", destination: "destination-copied-range-quota", quota: uint64(rangeLength + 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			destinationObject := tc.destination
			initiation, err := obj.NewMultipartUpload(context.Background(), bucketName, destinationObject, types.ObjectOptions{})
			uploadID := initiation.UploadID
			if err != nil {
				t.Fatal(err)
			}
			if tc.quota > 0 {
				setSizeTestQuota(t, bucketName, tc.quota)
			}

			copyReq, err := newTestSignedRequestV4(http.MethodPut, getCopyObjectPartURL("", bucketName, destinationObject, uploadID, "1"), 0, nil, credentials.AccessKey, credentials.SecretKey, map[string]string{
				xhttp.AmzCopySource:      "/" + bucketName + "/" + sourceObject,
				xhttp.AmzCopySourceRange: "bytes=1024-4095",
			})
			if err != nil {
				t.Fatal(err)
			}
			copyRec := httptest.NewRecorder()
			apiRouter.ServeHTTP(copyRec, copyReq)
			if copyRec.Code != http.StatusOK {
				t.Fatalf("%s nonzero transformed-source range copy: status = %d, body = %s", instanceType, copyRec.Code, copyRec.Body.String())
			}
			var copied CopyObjectPartResponse
			if err := xml.Unmarshal(copyRec.Body.Bytes(), &copied); err != nil || copied.ETag == "" {
				t.Fatalf("decode CopyPartResult %q: %v", copyRec.Body.String(), err)
			}

			completed, err := obj.CompleteMultipartUpload(context.Background(), bucketName, destinationObject, uploadID, []types.CompletePart{{
				PartNumber:        1,
				ETag:              types.CanonicalizeETag(copied.ETag),
				ChecksumCRC64NVME: copied.ChecksumCRC64NVME,
			}}, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if completed.Size != rangeLength {
				t.Fatalf("completed logical size = %d, want copied range length %d", completed.Size, rangeLength)
			}

			reader, err := obj.GetObjectNInfo(context.Background(), bucketName, destinationObject, nil, nil, types.ReadLock, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			got, readErr := io.ReadAll(reader)
			closeErr := reader.Close()
			if readErr != nil || closeErr != nil {
				t.Fatalf("read copied part: read = %v, close = %v", readErr, closeErr)
			}
			want := sourceBody[rangeStart : rangeEnd+1]
			if !bytes.Equal(got, want) {
				t.Fatalf("copied bytes differ: got length = %d, want length = %d", len(got), len(want))
			}
		})
	}
}
