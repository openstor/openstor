// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// selfCopyMarkTransitionVersion marks an arbitrary selected source version as
// transition-pending without assuming it is the current version. This lets the
// routing matrix exercise old explicit versions as well as current ones.
func selfCopyMarkTransitionVersion(t *testing.T, obj types.ObjectLayer, bucket, key, versionID string) types.ObjectInfo {
	t.Helper()
	ctx := context.Background()
	source, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: versionID})
	if err != nil {
		t.Fatalf("GetObjectInfo transition source %s/%s version %q: %v", bucket, key, versionID, err)
	}
	ref := transitionStorageReference()
	if _, err = obj.PutObjectMetadata(ctx, bucket, key, types.ObjectOptions{
		VersionID:          versionID,
		TransitionStatus:   lifecycle.TransitionPending,
		TransitionedObject: ref,
	}); err != nil {
		t.Fatalf("mark transition pending %s/%s version %q: %v", bucket, key, versionID, err)
	}
	updated, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: versionID})
	if err != nil {
		t.Fatalf("GetObjectInfo transitioned %s/%s version %q: %v", bucket, key, versionID, err)
	}
	if updated.TransitionStatus != lifecycle.TransitionPending || updated.TransitionedObject == nil || *updated.TransitionedObject != *ref {
		t.Fatalf("transition source = %+v ref=%+v, want pending %+v", updated, updated.TransitionedObject, ref)
	}
	if updated.ETag != source.ETag {
		t.Fatalf("transition marker changed source validator: %q -> %q", source.ETag, updated.ETag)
	}
	return updated
}

func selfCopyRoutingVersionInfo(t *testing.T, obj types.ObjectLayer, bucket, key, versionID string) types.ObjectInfo {
	t.Helper()
	info, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{VersionID: versionID})
	if err != nil {
		t.Fatalf("GetObjectInfo(%s/%s version %q): %v", bucket, key, versionID, err)
	}
	return info
}

func TestGetObjectAttributesRealSuspendedExplicitSourceSelfCopyChecksumRecompute(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}

		t.Run(backend+"/suspended-explicit-nonnull-ordinary-identity", func(t *testing.T) {
			client.versioning("Enabled")
			sourceKey := "suspended-explicit-ordinary-source-" + backend
			key := "suspended-explicit-ordinary-target-" + backend
			payload := []byte("suspended explicit non-null ordinary self-copy recompute payload")
			selfCopyOrdinaryPut(t, router, bucket, sourceKey, credentials, payload)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/" + sourceKey,
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("identity source cross-copy = %d: %s", response.Code, response.Body.String())
			}
			source := requireCopyObjectMetadata(t, obj, bucket, key)
			if source.VersionID == "" || source.VersionID == types.NullVersionID {
				t.Fatalf("explicit source version = %q, want concrete UUID", source.VersionID)
			}
			sourceIdentity := selfCopyDecodeIdentity(t, source.UserDefined)
			if sourceIdentity.VersionID != source.VersionID || sourceIdentity.Bucket != bucket ||
				sourceIdentity.Object != key || sourceIdentity.NullVersion {
				t.Fatalf("source identity = %+v, version=%q", sourceIdentity, source.VersionID)
			}
			sourceChecksum := source.UserDefined[checksum.ChecksumMetadataKey]
			sourceState := source.UserDefined[checksum.PartStateMetadataKey]
			_, sourceVisibleETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
			client.versioning("Suspended")
			wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
			response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key + "?versionId=" + source.VersionID,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Recomputed":    "suspended-explicit-ordinary",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("suspended explicit non-null ordinary self-copy = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID); got != types.NullVersionID {
				t.Fatalf("response version = %q, want null", got)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != types.NullVersionID || after.ETag != source.ETag {
				t.Fatalf("destination version=%q validator=%q, want null and %q", after.VersionID, after.ETag, source.ETag)
			}
			state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
			if len(state.Parts) != 1 || state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(payload)) ||
				base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantDigest {
				t.Fatalf("destination recomputed state = %+v", state)
			}
			if marker := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey); marker != "" {
				t.Fatalf("destination single-part recompute wrote marker %q", marker)
			}
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			if afterIdentity.UploadID != sourceIdentity.UploadID || afterIdentity.Bucket != bucket || afterIdentity.Object != key ||
				afterIdentity.VersionID != types.NullVersionID || !afterIdentity.NullVersion || !afterIdentity.Initiated.Equal(sourceIdentity.Initiated) {
				t.Fatalf("destination identity = %+v, want upload %q rebound to null", afterIdentity, sourceIdentity.UploadID)
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != sourceVisibleETag || freshVersion != types.NullVersionID {
				t.Fatalf("fresh GET bytes=%d validator=%q version=%q, want validator=%q version=null",
					len(freshBytes), freshVisibleETag, freshVersion, sourceVisibleETag)
			}
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantDigest,
				[]selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}, int64(len(payload)))

			old := selfCopyRoutingVersionInfo(t, obj, bucket, key, source.VersionID)
			if old.VersionID != source.VersionID || old.ETag != source.ETag ||
				old.UserDefined[checksum.ChecksumMetadataKey] != sourceChecksum ||
				old.UserDefined[checksum.PartStateMetadataKey] != sourceState ||
				old.UserDefined[checksum.UploadIdentityMetadataKey] != source.UserDefined[checksum.UploadIdentityMetadataKey] {
				t.Fatalf("old source version changed: %+v", old)
			}
			if oldBytes := selfCopyReadVersionBytes(t, obj, bucket, key, source.VersionID); !bytes.Equal(oldBytes, payload) {
				t.Fatalf("old source version bytes=%d, want %d", len(oldBytes), len(payload))
			}
		})

		t.Run(backend+"/suspended-explicit-nonnull-multipart", func(t *testing.T) {
			client.versioning("Enabled")
			key := "suspended-explicit-multipart-" + backend
			partOne := bytes.Repeat([]byte("m"), 5*1024*1024+11)
			partTwo := []byte("suspended explicit non-null multipart second logical part")
			payload := append(append([]byte(nil), partOne...), partTwo...)
			initiation, _ := client.create(key, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
			first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, partOne)
			second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC32C, checksum.FULL_OBJECT, partTwo)
			complete := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil)
			if complete.Code != http.StatusOK || strings.Contains(complete.Body.String(), "<Error>") {
				t.Fatalf("multipart completion = %d: %s", complete.Code, complete.Body.String())
			}
			source := requireCopyObjectMetadata(t, obj, bucket, key)
			if source.VersionID == "" || source.VersionID == types.NullVersionID || len(source.Parts) != 2 {
				t.Fatalf("multipart source version=%q parts=%d, want concrete version and 2 parts", source.VersionID, len(source.Parts))
			}
			sourceIdentity := selfCopyDecodeIdentity(t, source.UserDefined)
			if sourceIdentity.VersionID != source.VersionID || sourceIdentity.NullVersion {
				t.Fatalf("multipart source identity = %+v, version=%q", sourceIdentity, source.VersionID)
			}
			sourceChecksum := source.UserDefined[checksum.ChecksumMetadataKey]
			sourceState := source.UserDefined[checksum.PartStateMetadataKey]
			sourceMarker := source.UserDefined[checksum.LogicalPartStateMetadataKey]
			_, sourceVisibleETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
			client.versioning("Suspended")
			wantRoot := selfCopyDigest(checksum.CRC64NVME, payload)
			wantFirst := selfCopyDigest(checksum.CRC64NVME, partOne)
			wantSecond := selfCopyDigest(checksum.CRC64NVME, partTwo)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key + "?versionId=" + source.VersionID,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Recomputed":    "suspended-explicit-multipart",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("suspended explicit non-null multipart self-copy = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID); got != types.NullVersionID {
				t.Fatalf("response version = %q, want null", got)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != types.NullVersionID || after.ETag != source.ETag {
				t.Fatalf("destination version=%q validator=%q, want null and %q", after.VersionID, after.ETag, source.ETag)
			}
			state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantRoot)
			if len(state.Parts) != 2 ||
				state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(partOne)) || base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantFirst ||
				state.Parts[1].Number != 2 || state.Parts[1].Size != int64(len(partTwo)) || base64.StdEncoding.EncodeToString(state.Parts[1].Digest) != wantSecond {
				t.Fatalf("destination recomputed state = %+v", state)
			}
			if marker := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey); marker == "" ||
				marker != checksum.LogicalPartStateMarker(types.MetadataValueFold(after.UserDefined, checksum.PartStateMetadataKey)) {
				t.Fatalf("destination logical marker = %q, want binding to recomputed state", marker)
			}
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			if afterIdentity.UploadID != sourceIdentity.UploadID || afterIdentity.Bucket != bucket || afterIdentity.Object != key ||
				afterIdentity.VersionID != types.NullVersionID || !afterIdentity.NullVersion || !afterIdentity.Initiated.Equal(sourceIdentity.Initiated) {
				t.Fatalf("destination identity = %+v, want upload %q rebound to null", afterIdentity, sourceIdentity.UploadID)
			}
			if len(after.Parts) != 1 {
				t.Fatalf("rewritten physical parts = %d, want compacted single independent part", len(after.Parts))
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != sourceVisibleETag || freshVersion != types.NullVersionID {
				t.Fatalf("fresh GET bytes=%d validator=%q version=%q, want validator=%q version=null",
					len(freshBytes), freshVisibleETag, freshVersion, sourceVisibleETag)
			}
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantRoot, []selfCopyExpectedPart{
				{number: 1, size: int64(len(partOne)), digest: wantFirst},
				{number: 2, size: int64(len(partTwo)), digest: wantSecond},
			}, int64(len(payload)))

			old := selfCopyRoutingVersionInfo(t, obj, bucket, key, source.VersionID)
			if old.VersionID != source.VersionID || old.ETag != source.ETag || len(old.Parts) != 2 ||
				old.UserDefined[checksum.ChecksumMetadataKey] != sourceChecksum ||
				old.UserDefined[checksum.PartStateMetadataKey] != sourceState ||
				old.UserDefined[checksum.LogicalPartStateMetadataKey] != sourceMarker ||
				old.UserDefined[checksum.UploadIdentityMetadataKey] != source.UserDefined[checksum.UploadIdentityMetadataKey] {
				t.Fatalf("old multipart source version changed: parts=%d metadata=%v", len(old.Parts), old.UserDefined)
			}
			if oldBytes := selfCopyReadVersionBytes(t, obj, bucket, key, source.VersionID); !bytes.Equal(oldBytes, payload) {
				t.Fatalf("old multipart source version bytes=%d, want %d", len(oldBytes), len(payload))
			}
		})

		t.Run(backend+"/suspended-explicit-null-ordinary", func(t *testing.T) {
			client.versioning("Suspended")
			key := "suspended-explicit-null-" + backend
			seedKey := key + "-seed"
			payload := []byte("suspended explicit null ordinary self-copy recompute payload")
			selfCopyOrdinaryPut(t, router, bucket, seedKey, credentials, payload)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/" + seedKey,
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("identity source cross-copy = %d: %s", response.Code, response.Body.String())
			}
			source := requireCopyObjectMetadata(t, obj, bucket, key)
			if source.VersionID != types.NullVersionID {
				t.Fatalf("explicit null source version = %q, want null", source.VersionID)
			}
			sourceIdentity := selfCopyDecodeIdentity(t, source.UserDefined)
			if sourceIdentity.VersionID != types.NullVersionID || !sourceIdentity.NullVersion {
				t.Fatalf("explicit null source identity = %+v", sourceIdentity)
			}
			_, sourceVisibleETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
			wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
			response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key + "?versionId=null",
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Recomputed":    "suspended-explicit-null",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("suspended explicit null self-copy = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID); got != types.NullVersionID {
				t.Fatalf("response version = %q, want null", got)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != types.NullVersionID || after.ETag != source.ETag {
				t.Fatalf("destination version=%q validator=%q, want null and %q", after.VersionID, after.ETag, source.ETag)
			}
			selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			if afterIdentity.UploadID != sourceIdentity.UploadID || afterIdentity.VersionID != types.NullVersionID || !afterIdentity.NullVersion {
				t.Fatalf("destination identity = %+v, want upload %q on null", afterIdentity, sourceIdentity.UploadID)
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != sourceVisibleETag || freshVersion != types.NullVersionID {
				t.Fatalf("fresh GET bytes=%d validator=%q version=%q", len(freshBytes), freshVisibleETag, freshVersion)
			}
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantDigest,
				[]selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}, int64(len(payload)))
		})

		t.Run(backend+"/suspended-explicit-nonnull-transitioned", func(t *testing.T) {
			client.versioning("Enabled")
			key := "suspended-explicit-transitioned-" + backend
			seedKey := key + "-seed"
			payload := []byte("suspended explicit transitioned source self-copy payload")
			selfCopyOrdinaryPut(t, router, bucket, seedKey, credentials, payload)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/" + seedKey,
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("identity source cross-copy = %d: %s", response.Code, response.Body.String())
			}
			source := requireCopyObjectMetadata(t, obj, bucket, key)
			if source.VersionID == "" || source.VersionID == types.NullVersionID {
				t.Fatalf("transitioned explicit source version = %q, want UUID", source.VersionID)
			}
			source = selfCopyMarkTransitionVersion(t, obj, bucket, key, source.VersionID)
			sourceIdentity := selfCopyDecodeIdentity(t, source.UserDefined)
			sourceChecksum := source.UserDefined[checksum.ChecksumMetadataKey]
			_, sourceVisibleETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
			client.versioning("Suspended")
			wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
			response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key + "?versionId=" + source.VersionID,
				xhttp.AmzMetadataDirective: "REPLACE",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("suspended transitioned explicit self-copy = %d: %s", response.Code, response.Body.String())
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != types.NullVersionID || after.ETag != source.ETag {
				t.Fatalf("destination version=%q validator=%q, want null and %q", after.VersionID, after.ETag, source.ETag)
			}
			selfCopyAssertTransitionCleared(t, after)
			selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			if afterIdentity.UploadID != sourceIdentity.UploadID || afterIdentity.VersionID != types.NullVersionID || !afterIdentity.NullVersion {
				t.Fatalf("destination identity = %+v, want upload %q on null", afterIdentity, sourceIdentity.UploadID)
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != sourceVisibleETag || freshVersion != types.NullVersionID {
				t.Fatalf("fresh GET bytes=%d validator=%q version=%q", len(freshBytes), freshVisibleETag, freshVersion)
			}
			old := selfCopyRoutingVersionInfo(t, obj, bucket, key, source.VersionID)
			if old.TransitionStatus != lifecycle.TransitionPending || old.TransitionedObject == nil ||
				old.ETag != source.ETag || old.UserDefined[checksum.ChecksumMetadataKey] != sourceChecksum {
				t.Fatalf("old transitioned version changed: %+v", old)
			}
			if oldBytes := selfCopyReadVersionBytes(t, obj, bucket, key, source.VersionID); !bytes.Equal(oldBytes, payload) {
				t.Fatalf("old transitioned version bytes=%d, want %d", len(oldBytes), len(payload))
			}
		})

		t.Run(backend+"/suspended-explicit-null-transitioned-fail-closed", func(t *testing.T) {
			client.versioning("Suspended")
			key := "suspended-null-transitioned-fail-closed-" + backend
			payload := []byte("suspended transitioned null must fail closed")
			selfCopyOrdinaryPut(t, router, bucket, key, credentials, payload)
			source := requireCopyObjectMetadata(t, obj, bucket, key)
			source = selfCopyMarkTransitionVersion(t, obj, bucket, key, source.VersionID)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key + "?versionId=null",
				xhttp.AmzMetadataDirective: "REPLACE",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusNotImplemented {
				t.Fatalf("transitioned null overwrite status = %d, want 501 fail-closed (body %s)", response.Code, response.Body.String())
			}
			if strings.Contains(response.Body.String(), "IncompleteBody") {
				t.Fatalf("transitioned null overwrite returned IncompleteBody: %s", response.Body.String())
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.ETag != source.ETag || after.TransitionStatus != lifecycle.TransitionPending || after.TransitionedObject == nil ||
				after.UserDefined[checksum.ChecksumMetadataKey] != source.UserDefined[checksum.ChecksumMetadataKey] {
				t.Fatalf("failed-closed transitioned null changed: %+v", after)
			}
			if bytesNow, _, _ := selfCopyReadCurrent(t, router, bucket, key, credentials); !bytes.Equal(bytesNow, payload) {
				t.Fatalf("failed-closed transitioned null bytes=%d, want %d", len(bytesNow), len(payload))
			}
		})
	}, nil)
}
