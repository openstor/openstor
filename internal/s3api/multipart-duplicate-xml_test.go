// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestMultipartVersionRejectsDuplicatePartChecksumXML(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		for _, tc := range []struct {
			name             string
			conflictingValue bool
		}{
			{name: "same-value"},
			{name: "different-value", conflictingValue: true},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				key := "duplicate-part-checksum-" + tc.name
				initiation, _ := client.create(key, checksum.SHA256, checksum.COMPOSITE, time.Time{})
				part, _ := client.putPart(key, initiation.UploadID, 1, checksum.SHA256, checksum.COMPOSITE, []byte("duplicate-checksum-payload"))
				secondDigest := part.Checksum
				if tc.conflictingValue {
					h := checksum.SHA256.New()
					_, _ = h.Write([]byte("a-different-payload"))
					secondDigest = base64.StdEncoding.EncodeToString(h.Sum(nil))
				}
				body := []byte("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + part.ETag + "</ETag>" +
					"<ChecksumSHA256>" + part.Checksum + "</ChecksumSHA256>" +
					"<ChecksumSHA256>" + secondDigest + "</ChecksumSHA256>" +
					"</Part></CompleteMultipartUpload>")
				req, err := newTestSignedRequestV4(http.MethodPost, getCompleteMultipartUploadURL("", bucket, key, initiation.UploadID), int64(len(body)), bytes.NewReader(body), credentials.AccessKey, credentials.SecretKey, nil)
				if err != nil {
					t.Fatal(err)
				}
				response := client.serve(req)
				if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != "MalformedXML" {
					t.Fatalf("duplicate completion response = %d %s, want MalformedXML 400", response.Code, response.Body.String())
				}
				assertTrailerObjectAbsent(t, obj, bucket, key)
				listed, err := obj.ListObjectParts(context.Background(), bucket, key, initiation.UploadID, 0, 10, types.ObjectOptions{})
				if err != nil {
					t.Fatalf("rejected duplicate completion damaged upload: %v", err)
				}
				if len(listed.Parts) != 1 || listed.Parts[0].ETag != part.ETag || listed.Parts[0].Checksum != part.Checksum {
					t.Fatalf("rejected duplicate completion changed part state: %+v", listed.Parts)
				}
			})
		}
	}, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"})
}
