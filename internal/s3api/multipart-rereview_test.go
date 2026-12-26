// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/auth"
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
		if strings.Contains(body, "<Code>InternalError</Code>") == false {
			t.Fatalf("corrupted stored checksum error body = %s, want fail-closed InternalError", body)
		}
	}, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"})
}
