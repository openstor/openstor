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

func selfCopyMarkTransitionPending(t *testing.T, obj types.ObjectLayer, bucket, key, versionID string) types.ObjectInfo {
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
	current, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
	if err != nil {
		t.Fatalf("GetObjectInfo transitioned current %s/%s: %v", bucket, key, err)
	}
	if current.VersionID != source.VersionID || current.TransitionStatus != lifecycle.TransitionPending ||
		current.TransitionedObject == nil || *current.TransitionedObject != *ref {
		t.Fatalf("transition source = %+v ref=%+v, want version %q pending with %+v",
			current, current.TransitionedObject, source.VersionID, ref)
	}
	if current.ETag != source.ETag {
		t.Fatalf("transition marker changed source validator: %q -> %q", source.ETag, current.ETag)
	}
	return current
}

func selfCopyAssertTransitionCleared(t *testing.T, info types.ObjectInfo) {
	t.Helper()
	if info.TransitionStatus != "" || info.TransitionedObject != nil {
		t.Fatalf("destination inherited transition state: status=%q ref=%+v", info.TransitionStatus, info.TransitionedObject)
	}
	for _, key := range []string{
		types.TransitionReferenceKey,
		types.TransitionRestorePartsKey,
		types.TransitionDeleteIntentKey,
		types.ReservedMetadataPrefixLower + "transition-status",
	} {
		if value := types.MetadataValueFold(info.UserDefined, key); value != "" {
			t.Fatalf("destination inherited transition metadata %q = %q", key, value)
		}
	}
}

func selfCopyAssertOldVersion(t *testing.T, obj types.ObjectLayer, bucket, key, versionID, etag string, payload []byte, transitionPending bool) {
	t.Helper()
	old, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{VersionID: versionID})
	if err != nil {
		t.Fatalf("GetObjectInfo old version %q: %v", versionID, err)
	}
	if old.ETag != etag {
		t.Fatalf("old version %q validator = %q, want %q", versionID, old.ETag, etag)
	}
	if transitionPending {
		if old.TransitionStatus != lifecycle.TransitionPending || old.TransitionedObject == nil {
			t.Fatalf("old transitioned version = %+v, want pending version %q", old, versionID)
		}
	} else if old.TransitionStatus != "" || old.TransitionedObject != nil {
		t.Fatalf("old control version = %+v, want non-transitioned version %q", old, versionID)
	}
	if oldBytes := selfCopyReadVersionBytes(t, obj, bucket, key, versionID); !bytes.Equal(oldBytes, payload) {
		t.Fatalf("old version %q bytes=%d, want %d", versionID, len(oldBytes), len(payload))
	}
}

func TestGetObjectAttributesRealSelfCopyChecksumRecomputeTransitioned(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			// Transitioned versions are an XL storage flow; FS rejects transition writes.
			return
		}
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}

		t.Run(backend+"/versioned-transitioned-ordinary-full-object", func(t *testing.T) {
			client.versioning("Enabled")
			key := "versioned-transitioned-recompute-ordinary-" + backend
			payload := []byte("versioned transitioned ordinary self-copy checksum recompute payload")
			selfCopyOrdinaryPut(t, router, bucket, key, credentials, payload)
			source := requireCopyObjectMetadata(t, obj, bucket, key)
			if source.VersionID == "" || source.VersionID == types.NullVersionID || source.TransitionStatus != "" {
				t.Fatalf("ordinary transition fixture = %+v", source)
			}
			before := selfCopyMarkTransitionPending(t, obj, bucket, key, source.VersionID)
			if types.MetadataValueFold(before.UserDefined, checksum.UploadIdentityMetadataKey) != "" {
				t.Fatalf("ordinary transition fixture unexpectedly has upload identity: %q",
					types.MetadataValueFold(before.UserDefined, checksum.UploadIdentityMetadataKey))
			}
			beforeBytes, beforeVisibleETag, beforeReadVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(beforeBytes, payload) || beforeVisibleETag == "" || beforeReadVersion != before.VersionID {
				t.Fatalf("transitioned ordinary GET bytes=%d validator=%q version=%q, want %q",
					len(beforeBytes), beforeVisibleETag, beforeReadVersion, before.VersionID)
			}
			wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Recomputed":    "transitioned-ordinary",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("transitioned ordinary self-copy recompute = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), checksum.CRC64NVME.Header()); got != wantDigest {
				t.Fatalf("transitioned ordinary response CRC64NVME = %q, want %q", got, wantDigest)
			}
			responseVersion := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID)
			if responseVersion == "" || responseVersion == before.VersionID || responseVersion == types.NullVersionID {
				t.Fatalf("transitioned ordinary response version = %q, source=%q", responseVersion, before.VersionID)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != responseVersion {
				t.Fatalf("transitioned ordinary new current version = %q, response=%q", after.VersionID, responseVersion)
			}
			if after.ETag != before.ETag {
				t.Fatalf("transitioned ordinary validator changed: %q -> %q", before.ETag, after.ETag)
			}
			if after.UserDefined["X-Amz-Meta-Recomputed"] != "transitioned-ordinary" {
				t.Fatalf("transitioned ordinary replacement metadata = %#v", after.UserDefined)
			}
			selfCopyAssertTransitionCleared(t, after)
			state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
			if len(state.Parts) != 1 || state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(payload)) ||
				base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantDigest {
				t.Fatalf("transitioned ordinary recomputed state = %+v", state)
			}
			if marker := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey); marker != "" {
				t.Fatalf("transitioned ordinary single-part recompute wrote logical marker %q", marker)
			}
			if identity := types.MetadataValueFold(after.UserDefined, checksum.UploadIdentityMetadataKey); identity != "" {
				t.Fatalf("transitioned ordinary recompute invented upload identity %q", identity)
			}
			if len(after.Parts) != 1 {
				t.Fatalf("transitioned ordinary rewritten physical parts = %d, want compacted single independent part", len(after.Parts))
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag || freshVersion != responseVersion {
				t.Fatalf("transitioned ordinary fresh GET bytes=%d validator=%q version=%q, want validator=%q version=%q",
					len(freshBytes), freshVisibleETag, freshVersion, beforeVisibleETag, responseVersion)
			}
			selfCopyAssertOldVersion(t, obj, bucket, key, before.VersionID, before.ETag, payload, true)
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantDigest,
				[]selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}, int64(len(payload)))
		})

		t.Run(backend+"/versioned-transitioned-ordinary-identity-binding", func(t *testing.T) {
			client.versioning("Enabled")
			sourceKey := "versioned-transitioned-identity-source-" + backend
			key := "versioned-transitioned-identity-target-" + backend
			payload := []byte("versioned transitioned identity binding recompute payload")
			selfCopyOrdinaryPut(t, router, bucket, sourceKey, credentials, payload)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/" + sourceKey,
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("transitioned identity cross-copy = %d: %s", response.Code, response.Body.String())
			}
			source := requireCopyObjectMetadata(t, obj, bucket, key)
			sourceIdentity := selfCopyDecodeIdentity(t, source.UserDefined)
			if sourceIdentity.VersionID != source.VersionID || source.VersionID == "" || source.VersionID == types.NullVersionID {
				t.Fatalf("transitioned identity source = %+v version=%q", sourceIdentity, source.VersionID)
			}
			before := selfCopyMarkTransitionPending(t, obj, bucket, key, source.VersionID)
			beforeIdentity := selfCopyDecodeIdentity(t, before.UserDefined)
			_, beforeVisibleETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
			wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
			response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("transitioned identity self-copy recompute = %d: %s", response.Code, response.Body.String())
			}
			responseVersion := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID)
			if responseVersion == "" || responseVersion == before.VersionID || responseVersion == types.NullVersionID {
				t.Fatalf("transitioned identity response version = %q, source=%q", responseVersion, before.VersionID)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != responseVersion {
				t.Fatalf("transitioned identity current version = %q, response=%q", after.VersionID, responseVersion)
			}
			if after.ETag != before.ETag {
				t.Fatalf("transitioned identity validator changed: %q -> %q", before.ETag, after.ETag)
			}
			selfCopyAssertTransitionCleared(t, after)
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			if afterIdentity.UploadID != beforeIdentity.UploadID || afterIdentity.Bucket != bucket || afterIdentity.Object != key ||
				afterIdentity.VersionID != responseVersion || afterIdentity.NullVersion || !afterIdentity.Initiated.Equal(beforeIdentity.Initiated) {
				t.Fatalf("transitioned identity destination = %+v, want upload %q rebound to version %q",
					afterIdentity, beforeIdentity.UploadID, responseVersion)
			}
			state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
			if len(state.Parts) != 1 || state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(payload)) ||
				base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantDigest {
				t.Fatalf("transitioned identity recomputed state = %+v", state)
			}
			if marker := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey); marker != "" {
				t.Fatalf("transitioned identity single-part recompute wrote logical marker %q", marker)
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag || freshVersion != responseVersion {
				t.Fatalf("transitioned identity fresh GET bytes=%d validator=%q version=%q, want validator=%q version=%q",
					len(freshBytes), freshVisibleETag, freshVersion, beforeVisibleETag, responseVersion)
			}
			selfCopyAssertOldVersion(t, obj, bucket, key, before.VersionID, before.ETag, payload, true)
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantDigest,
				[]selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}, int64(len(payload)))
		})

		t.Run(backend+"/versioned-transitioned-multipart-full-object", func(t *testing.T) {
			client.versioning("Enabled")
			key := "versioned-transitioned-recompute-multipart-" + backend
			partOne := bytes.Repeat([]byte("t"), 5*1024*1024+19)
			partTwo := []byte("versioned transitioned multipart second logical part")
			payload := append(append([]byte(nil), partOne...), partTwo...)
			initiation, _ := client.create(key, checksum.CRC32C, checksum.FULL_OBJECT, time.Time{})
			first, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC32C, checksum.FULL_OBJECT, partOne)
			second, _ := client.putPart(key, initiation.UploadID, 2, checksum.CRC32C, checksum.FULL_OBJECT, partTwo)
			complete := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.FULL_OBJECT, []types.PartInfo{first, second}, nil)
			if complete.Code != http.StatusOK || strings.Contains(complete.Body.String(), "<Error>") {
				t.Fatalf("transitioned multipart completion = %d: %s", complete.Code, complete.Body.String())
			}
			source := requireCopyObjectMetadata(t, obj, bucket, key)
			sourceIdentity := selfCopyDecodeIdentity(t, source.UserDefined)
			if source.VersionID == "" || source.VersionID == types.NullVersionID || sourceIdentity.VersionID != source.VersionID {
				t.Fatalf("transitioned multipart source = %+v identity=%+v version=%q", source, sourceIdentity, source.VersionID)
			}
			if len(source.Parts) != 2 {
				t.Fatalf("transitioned multipart source physical parts = %d, want 2", len(source.Parts))
			}
			before := selfCopyMarkTransitionPending(t, obj, bucket, key, source.VersionID)
			beforeIdentity := selfCopyDecodeIdentity(t, before.UserDefined)
			if beforeIdentity.VersionID != before.VersionID || beforeIdentity.UploadID != sourceIdentity.UploadID || len(before.Parts) != 2 {
				t.Fatalf("transitioned multipart source changed: info=%+v identity=%+v parts=%d", before, beforeIdentity, len(before.Parts))
			}
			beforeBytes, beforeVisibleETag, beforeReadVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(beforeBytes, payload) || beforeVisibleETag == "" || beforeReadVersion != before.VersionID {
				t.Fatalf("transitioned multipart GET bytes=%d validator=%q version=%q", len(beforeBytes), beforeVisibleETag, beforeReadVersion)
			}
			wantRoot := selfCopyDigest(checksum.CRC64NVME, payload)
			wantFirst := selfCopyDigest(checksum.CRC64NVME, partOne)
			wantSecond := selfCopyDigest(checksum.CRC64NVME, partTwo)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Recomputed":    "transitioned-multipart",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("transitioned multipart self-copy recompute = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), checksum.CRC64NVME.Header()); got != wantRoot {
				t.Fatalf("transitioned multipart response CRC64NVME = %q, want %q", got, wantRoot)
			}
			responseVersion := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID)
			if responseVersion == "" || responseVersion == before.VersionID || responseVersion == types.NullVersionID {
				t.Fatalf("transitioned multipart response version = %q, source=%q", responseVersion, before.VersionID)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != responseVersion {
				t.Fatalf("transitioned multipart new current version = %q, response=%q", after.VersionID, responseVersion)
			}
			if after.ETag != before.ETag {
				t.Fatalf("transitioned multipart validator changed: %q -> %q", before.ETag, after.ETag)
			}
			if after.UserDefined["X-Amz-Meta-Recomputed"] != "transitioned-multipart" {
				t.Fatalf("transitioned multipart replacement metadata = %#v", after.UserDefined)
			}
			selfCopyAssertTransitionCleared(t, after)
			state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantRoot)
			if len(state.Parts) != 2 ||
				state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(partOne)) || base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantFirst ||
				state.Parts[1].Number != 2 || state.Parts[1].Size != int64(len(partTwo)) || base64.StdEncoding.EncodeToString(state.Parts[1].Digest) != wantSecond {
				t.Fatalf("transitioned multipart recomputed state = %+v", state)
			}
			if combined, err := state.Algorithm.FullObject(state.Parts); err != nil || combined != wantRoot {
				t.Fatalf("transitioned multipart FullObject(parts) = %q / %v, want %q", combined, err, wantRoot)
			}
			if marker := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey); marker == "" ||
				marker != checksum.LogicalPartStateMarker(after.UserDefined[checksum.PartStateMetadataKey]) {
				t.Fatalf("transitioned multipart logical marker = %q, want binding to recomputed state", marker)
			}
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			if afterIdentity.UploadID != beforeIdentity.UploadID || afterIdentity.Bucket != bucket || afterIdentity.Object != key ||
				afterIdentity.VersionID != responseVersion || afterIdentity.NullVersion || !afterIdentity.Initiated.Equal(beforeIdentity.Initiated) {
				t.Fatalf("transitioned multipart destination identity = %+v, want upload %q rebound to version %q",
					afterIdentity, beforeIdentity.UploadID, responseVersion)
			}
			if len(after.Parts) != 1 {
				t.Fatalf("transitioned multipart rewritten physical parts = %d, want compacted independent single part", len(after.Parts))
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag || freshVersion != responseVersion {
				t.Fatalf("transitioned multipart fresh GET bytes=%d validator=%q version=%q, want validator=%q version=%q",
					len(freshBytes), freshVisibleETag, freshVersion, beforeVisibleETag, responseVersion)
			}
			selfCopyAssertOldVersion(t, obj, bucket, key, before.VersionID, before.ETag, payload, true)
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantRoot, []selfCopyExpectedPart{
				{number: 1, size: int64(len(partOne)), digest: wantFirst},
				{number: 2, size: int64(len(partTwo)), digest: wantSecond},
			}, int64(len(payload)))
		})

		t.Run(backend+"/versioned-non-transitioned-control", func(t *testing.T) {
			client.versioning("Enabled")
			key := "versioned-non-transitioned-control-" + backend
			payload := []byte("versioned non-transitioned self-copy recompute control")
			selfCopyOrdinaryPut(t, router, bucket, key, credentials, payload)
			before := requireCopyObjectMetadata(t, obj, bucket, key)
			if before.VersionID == "" || before.VersionID == types.NullVersionID || len(before.Parts) != 1 {
				t.Fatalf("non-transitioned control fixture = %+v", before)
			}
			_, beforeVisibleETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
			wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("non-transitioned control self-copy = %d: %s", response.Code, response.Body.String())
			}
			responseVersion := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID)
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if responseVersion == "" || responseVersion == before.VersionID || after.VersionID != responseVersion {
				t.Fatalf("non-transitioned control versions response=%q source=%q current=%q", responseVersion, before.VersionID, after.VersionID)
			}
			if after.ETag != before.ETag {
				t.Fatalf("non-transitioned control validator changed: %q -> %q", before.ETag, after.ETag)
			}
			selfCopyAssertTransitionCleared(t, after)
			state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
			if len(state.Parts) != 1 || state.Parts[0].Size != int64(len(payload)) || len(after.Parts) != 1 {
				t.Fatalf("non-transitioned control state=%+v physical parts=%d", state, len(after.Parts))
			}
			if marker := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey); marker != "" {
				t.Fatalf("non-transitioned control single-part recompute wrote marker %q", marker)
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag || freshVersion != responseVersion {
				t.Fatalf("non-transitioned control fresh GET bytes=%d validator=%q version=%q", len(freshBytes), freshVisibleETag, freshVersion)
			}
			selfCopyAssertOldVersion(t, obj, bucket, key, before.VersionID, before.ETag, payload, false)
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantDigest,
				[]selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}, int64(len(payload)))
		})

		t.Run(backend+"/suspended-null-control", func(t *testing.T) {
			client.versioning("Suspended")
			key := "suspended-null-control-" + backend
			payload := []byte("suspended null self-copy recompute control")
			selfCopyOrdinaryPut(t, router, bucket, key, credentials, payload)
			before := requireCopyObjectMetadata(t, obj, bucket, key)
			if before.VersionID != types.NullVersionID {
				t.Fatalf("suspended control source version = %q, want null", before.VersionID)
			}
			_, beforeVisibleETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
			wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("suspended control self-copy = %d: %s", response.Code, response.Body.String())
			}
			if got := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID); got != types.NullVersionID {
				t.Fatalf("suspended control response version = %q, want null", got)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != types.NullVersionID {
				t.Fatalf("suspended control current version = %q, want null", after.VersionID)
			}
			if after.ETag != before.ETag {
				t.Fatalf("suspended control validator changed: %q -> %q", before.ETag, after.ETag)
			}
			selfCopyAssertTransitionCleared(t, after)
			state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
			if len(state.Parts) != 1 || state.Parts[0].Size != int64(len(payload)) || len(after.Parts) != 1 {
				t.Fatalf("suspended control state=%+v physical parts=%d", state, len(after.Parts))
			}
			if marker := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey); marker != "" {
				t.Fatalf("suspended control single-part recompute wrote marker %q", marker)
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != beforeVisibleETag || freshVersion != types.NullVersionID {
				t.Fatalf("suspended control fresh GET bytes=%d validator=%q version=%q", len(freshBytes), freshVisibleETag, freshVersion)
			}
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantDigest,
				[]selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}, int64(len(payload)))
		})
	}, nil)
}
