// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestGetObjectAttributesRealSuspendedSelfCopyChecksumRecompute(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}

		t.Run(backend+"/suspended-ordinary-identity-binding", func(t *testing.T) {
			client.versioning("Suspended")
			sourceKey := "suspended-identity-source-" + backend
			targetKey := "suspended-identity-target-" + backend
			payload := []byte("suspended null ordinary self-copy recompute payload")
			selfCopyOrdinaryPut(t, router, bucket, sourceKey, credentials, payload)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+targetKey, map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/" + sourceKey,
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("suspended identity cross-copy = %d: %s", response.Code, response.Body.String())
			}
			before := requireCopyObjectMetadata(t, obj, bucket, targetKey)
			if before.VersionID != types.NullVersionID {
				t.Fatalf("suspended ordinary source version = %q, want null", before.VersionID)
			}
			beforeIdentity := selfCopyDecodeIdentity(t, before.UserDefined)
			if beforeIdentity.Bucket != bucket || beforeIdentity.Object != targetKey ||
				beforeIdentity.VersionID != types.NullVersionID || !beforeIdentity.NullVersion {
				t.Fatalf("suspended ordinary source identity = %+v, version=%q", beforeIdentity, before.VersionID)
			}
			beforeBytes, beforeVisibleETag, beforeReadVersion := selfCopyReadCurrent(t, router, bucket, targetKey, credentials)
			if !bytes.Equal(beforeBytes, payload) || beforeVisibleETag == "" || beforeReadVersion != types.NullVersionID {
				t.Fatalf("suspended ordinary source GET bytes=%d validator=%q version=%q",
					len(beforeBytes), beforeVisibleETag, beforeReadVersion)
			}
			wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
			response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+targetKey, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + targetKey,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Recomputed":    "suspended-ordinary",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("suspended ordinary self-copy recompute = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID); got != types.NullVersionID {
				t.Fatalf("suspended ordinary response version = %q, want null", got)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, targetKey)
			if after.VersionID != types.NullVersionID {
				t.Fatalf("suspended ordinary current version = %q, want null", after.VersionID)
			}
			if after.ETag != before.ETag {
				t.Fatalf("suspended ordinary validator changed: %q -> %q", before.ETag, after.ETag)
			}
			state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
			if len(state.Parts) != 1 || state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(payload)) ||
				base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantDigest {
				t.Fatalf("suspended ordinary recomputed state = %+v", state)
			}
			if marker := after.UserDefined[checksum.LogicalPartStateMetadataKey]; marker != "" {
				t.Fatalf("suspended ordinary single-part recompute wrote logical marker %q", marker)
			}
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			if afterIdentity.UploadID != beforeIdentity.UploadID || afterIdentity.Bucket != bucket || afterIdentity.Object != targetKey ||
				afterIdentity.VersionID != types.NullVersionID || !afterIdentity.NullVersion || !afterIdentity.Initiated.Equal(beforeIdentity.Initiated) {
				t.Fatalf("suspended ordinary destination identity = %+v, want upload %q on null version",
					afterIdentity, beforeIdentity.UploadID)
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, targetKey, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag || freshVersion != types.NullVersionID {
				t.Fatalf("suspended ordinary fresh GET bytes=%d validator=%q version=%q, want validator=%q version=null",
					len(freshBytes), freshVisibleETag, freshVersion, beforeVisibleETag)
			}
			var wantParts []selfCopyExpectedPart
			if len(after.Parts) == 1 {
				wantParts = []selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}
			}
			selfCopyAssertAttributes(t, router, bucket, targetKey, credentials, checksum.CRC64NVME, wantDigest, wantParts, int64(len(payload)))
		})

		t.Run(backend+"/suspended-multipart-full-object", func(t *testing.T) {
			client.versioning("Suspended")
			key := "suspended-recompute-multipart-" + backend
			partOne := bytes.Repeat([]byte("n"), 5*1024*1024+11)
			partTwo := []byte("suspended null multipart second logical part")
			payload := append(append([]byte(nil), partOne...), partTwo...)
			initiation, _ := client.create(key, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
			first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, partOne)
			second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC32C, checksum.FULL_OBJECT, partTwo)
			complete := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil)
			if complete.Code != http.StatusOK || strings.Contains(complete.Body.String(), "<Error>") {
				t.Fatalf("suspended multipart completion = %d: %s", complete.Code, complete.Body.String())
			}
			before := requireCopyObjectMetadata(t, obj, bucket, key)
			if before.VersionID != types.NullVersionID || len(before.Parts) != 2 {
				t.Fatalf("suspended multipart source version=%q parts=%d, want null and 2", before.VersionID, len(before.Parts))
			}
			beforeIdentity := selfCopyDecodeIdentity(t, before.UserDefined)
			if beforeIdentity.VersionID != types.NullVersionID || !beforeIdentity.NullVersion ||
				beforeIdentity.Bucket != bucket || beforeIdentity.Object != key {
				t.Fatalf("suspended multipart source identity = %+v, version=%q", beforeIdentity, before.VersionID)
			}
			beforeBytes, beforeVisibleETag, beforeReadVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(beforeBytes, payload) || beforeVisibleETag == "" || beforeReadVersion != types.NullVersionID {
				t.Fatalf("suspended multipart source GET bytes=%d validator=%q version=%q",
					len(beforeBytes), beforeVisibleETag, beforeReadVersion)
			}
			wantRoot := selfCopyDigest(checksum.CRC64NVME, payload)
			wantFirst := selfCopyDigest(checksum.CRC64NVME, partOne)
			wantSecond := selfCopyDigest(checksum.CRC64NVME, partTwo)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Recomputed":    "suspended-multipart",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("suspended multipart self-copy recompute = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID); got != types.NullVersionID {
				t.Fatalf("suspended multipart response version = %q, want null", got)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != types.NullVersionID {
				t.Fatalf("suspended multipart current version = %q, want null", after.VersionID)
			}
			if after.ETag != before.ETag {
				t.Fatalf("suspended multipart validator changed: %q -> %q", before.ETag, after.ETag)
			}
			state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantRoot)
			if len(state.Parts) != 2 ||
				state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(partOne)) || base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantFirst ||
				state.Parts[1].Number != 2 || state.Parts[1].Size != int64(len(partTwo)) || base64.StdEncoding.EncodeToString(state.Parts[1].Digest) != wantSecond {
				t.Fatalf("suspended multipart recomputed state = %+v", state)
			}
			if marker := after.UserDefined[checksum.LogicalPartStateMetadataKey]; marker == "" ||
				marker != checksum.LogicalPartStateMarker(after.UserDefined[checksum.PartStateMetadataKey]) {
				t.Fatalf("suspended multipart logical marker = %q, want binding to recomputed state", marker)
			}
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			if afterIdentity.UploadID != beforeIdentity.UploadID || afterIdentity.Bucket != bucket || afterIdentity.Object != key ||
				afterIdentity.VersionID != types.NullVersionID || !afterIdentity.NullVersion || !afterIdentity.Initiated.Equal(beforeIdentity.Initiated) {
				t.Fatalf("suspended multipart destination identity = %+v, want upload %q on null version",
					afterIdentity, beforeIdentity.UploadID)
			}
			if len(after.Parts) != len(before.Parts) {
				t.Fatalf("suspended multipart physical representation changed: before=%d after=%d", len(before.Parts), len(after.Parts))
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag || freshVersion != types.NullVersionID {
				t.Fatalf("suspended multipart fresh GET bytes=%d validator=%q version=%q, want validator=%q version=null",
					len(freshBytes), freshVisibleETag, freshVersion, beforeVisibleETag)
			}
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantRoot, []selfCopyExpectedPart{
				{number: 1, size: int64(len(partOne)), digest: wantFirst},
				{number: 2, size: int64(len(partTwo)), digest: wantSecond},
			}, int64(len(payload)))
		})
	}, nil)
}
