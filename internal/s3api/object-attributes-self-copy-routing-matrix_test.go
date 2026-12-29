// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type selfCopyRoutingOperation int

const (
	selfCopyRoutingPreserve selfCopyRoutingOperation = iota
	selfCopyRoutingRecomputeFull
	selfCopyRoutingRecomputeNonFull
)

type selfCopyRoutingCase struct {
	name          string
	versioning    string // "", "Enabled", "Suspended"
	sourceVersion string // "current", "null", "non-null"
	transitioned  bool
	operation     selfCopyRoutingOperation
}

func (tc selfCopyRoutingCase) suffix() string {
	return strings.ReplaceAll(tc.name, "/", "-")
}

func runSelfCopyRoutingCase(t *testing.T, obj types.ObjectLayer, router http.Handler, credentials auth.Credentials, client multipartVersionClient, bucket string, tc selfCopyRoutingCase) {
	t.Helper()
	payload := []byte("self-copy routing payload " + tc.name)
	key := "route-" + tc.suffix()
	seedKey := key + "-seed"

	setupVersioning := func() {
		switch tc.versioning {
		case "Enabled":
			if tc.sourceVersion == "null" {
				client.versioning("Suspended")
			} else {
				client.versioning("Enabled")
			}
		case "Suspended":
			if tc.sourceVersion == "non-null" {
				client.versioning("Enabled")
			} else {
				client.versioning("Suspended")
			}
		}
	}
	setupVersioning()
	selfCopyOrdinaryPut(t, router, bucket, seedKey, credentials, payload)

	// Create the source at the test key through a cross-copy so every matrix
	// row carries a completed upload identity that must bind to the destination
	// version or null identity.
	response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
		xhttp.AmzCopySource: "/" + bucket + "/" + seedKey,
	})
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
		t.Fatalf("matrix source cross-copy = %d: %s", response.Code, response.Body.String())
	}
	if tc.versioning == "Enabled" && tc.sourceVersion == "null" {
		client.versioning("Enabled")
	}
	source := requireCopyObjectMetadata(t, obj, bucket, key)
	sourceIdentity := selfCopyDecodeIdentity(t, source.UserDefined)
	sourceChecksum := types.MetadataValueFold(source.UserDefined, checksum.ChecksumMetadataKey)
	sourceState := types.MetadataValueFold(source.UserDefined, checksum.PartStateMetadataKey)
	sourceMarker := types.MetadataValueFold(source.UserDefined, checksum.LogicalPartStateMetadataKey)
	if sourceChecksum == "" {
		t.Fatalf("matrix source %s missing checksum state: %#v", tc.name, source.UserDefined)
	}
	if tc.transitioned {
		source = selfCopyMarkTransitionVersion(t, obj, bucket, key, source.VersionID)
	}
	if tc.versioning == "Suspended" && tc.sourceVersion == "non-null" {
		client.versioning("Suspended")
	}
	if tc.versioning == "Enabled" && tc.sourceVersion == "null" && tc.transitioned {
		// The null version was marked after enabling; it remains the selected
		// explicit null source for the self-copy.
	}
	_, sourceVisibleETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)

	sourcePath := "/" + bucket + "/" + key
	switch tc.sourceVersion {
	case "null":
		sourcePath += "?versionId=null"
	case "non-null":
		if source.VersionID == "" || source.VersionID == types.NullVersionID {
			t.Fatalf("matrix non-null source version = %q", source.VersionID)
		}
		sourcePath += "?versionId=" + source.VersionID
	}
	headers := map[string]string{
		xhttp.AmzCopySource:        sourcePath,
		xhttp.AmzMetadataDirective: "REPLACE",
		"X-Amz-Meta-Route":         tc.name,
	}
	switch tc.operation {
	case selfCopyRoutingRecomputeFull:
		headers[amzChecksumAlgorithm] = "CRC64NVME"
	case selfCopyRoutingRecomputeNonFull:
		headers[amzChecksumAlgorithm] = "SHA256"
	}
	response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, headers)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
		t.Fatalf("routing self-copy %s = %d: %s", tc.name, response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "IncompleteBody") {
		t.Fatalf("routing self-copy %s returned IncompleteBody: %s", tc.name, response.Body.String())
	}

	after := requireCopyObjectMetadata(t, obj, bucket, key)
	switch tc.versioning {
	case "":
		if after.VersionID != "" && after.VersionID != types.NullVersionID {
			t.Fatalf("unversioned destination version = %q", after.VersionID)
		}
	case "Enabled":
		if after.VersionID == "" || after.VersionID == types.NullVersionID || after.VersionID == source.VersionID {
			t.Fatalf("versioned destination version = %q, source=%q", after.VersionID, source.VersionID)
		}
	case "Suspended":
		if after.VersionID != types.NullVersionID {
			t.Fatalf("suspended destination version = %q, want null", after.VersionID)
		}
	}
	if after.ETag != source.ETag {
		t.Fatalf("routing self-copy %s changed validator: %q -> %q", tc.name, source.ETag, after.ETag)
	}
	afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
	wantFinalNull := tc.versioning == "Suspended"
	wantFinalVersion := after.VersionID
	if wantFinalNull {
		wantFinalVersion = types.NullVersionID
	}
	if afterIdentity.UploadID != sourceIdentity.UploadID || afterIdentity.Bucket != bucket || afterIdentity.Object != key ||
		afterIdentity.NullVersion != wantFinalNull || afterIdentity.VersionID != wantFinalVersion ||
		!afterIdentity.Initiated.Equal(sourceIdentity.Initiated) {
		t.Fatalf("routing self-copy %s destination identity = %+v, want upload %q version %q null=%v",
			tc.name, afterIdentity, sourceIdentity.UploadID, wantFinalVersion, wantFinalNull)
	}

	switch tc.operation {
	case selfCopyRoutingPreserve:
		if got := types.MetadataValueFold(after.UserDefined, checksum.ChecksumMetadataKey); got != sourceChecksum {
			t.Fatalf("routing preserve %s changed checksum state: %q -> %q", tc.name, sourceChecksum, got)
		}
		if got := types.MetadataValueFold(after.UserDefined, checksum.PartStateMetadataKey); got != sourceState {
			t.Fatalf("routing preserve %s changed part state: %q -> %q", tc.name, sourceState, got)
		}
		if got := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey); got != sourceMarker {
			t.Fatalf("routing preserve %s changed marker: %q -> %q", tc.name, sourceMarker, got)
		}
	case selfCopyRoutingRecomputeFull:
		wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
		state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
		if len(state.Parts) != 1 || state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(payload)) ||
			base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != wantDigest {
			t.Fatalf("routing full recompute %s state = %+v", tc.name, state)
		}
		if marker := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey); marker != "" {
			t.Fatalf("routing full recompute %s wrote single-part marker %q", tc.name, marker)
		}
		wantParts := []selfCopyExpectedPart(nil)
		if len(after.Parts) == 1 {
			wantParts = []selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}
		}
		selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantDigest, wantParts, int64(len(payload)))
	case selfCopyRoutingRecomputeNonFull:
		digest := sha256.Sum256(payload)
		wantDigest := base64.StdEncoding.EncodeToString(digest[:])
		final, err := checksum.DecodeChecksumMetadata(types.MetadataValueFold(after.UserDefined, checksum.ChecksumMetadataKey))
		if err != nil || final.Algorithm != checksum.SHA256 || final.Type != checksum.FULL_OBJECT || final.Digest != wantDigest {
			t.Fatalf("routing non-full recompute %s checksum = %+v / %v, want SHA256 FULL_OBJECT %q", tc.name, final, err, wantDigest)
		}
		if state := types.MetadataValueFold(after.UserDefined, checksum.PartStateMetadataKey); state != "" {
			t.Fatalf("routing non-full recompute %s retained part state %q", tc.name, state)
		}
		if marker := types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey); marker != "" {
			t.Fatalf("routing non-full recompute %s retained marker %q", tc.name, marker)
		}
		if len(after.Parts) > 1 {
			t.Fatalf("routing non-full recompute %s physical parts = %d, want compacted single-part shape", tc.name, len(after.Parts))
		}
		wantParts := []selfCopyExpectedPart(nil)
		if len(after.Parts) == 1 {
			wantParts = []selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}
		}
		selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.SHA256, wantDigest, wantParts, int64(len(payload)))
	}

	if tc.transitioned {
		inPlace := (tc.versioning == "" || tc.versioning == "Suspended") && tc.sourceVersion == "current"
		if inPlace {
			if after.TransitionStatus != lifecycle.TransitionPending || after.TransitionedObject == nil {
				t.Fatalf("routing in-place %s lost source transition state: %+v", tc.name, after)
			}
		} else {
			selfCopyAssertTransitionCleared(t, after)
		}
	} else {
		selfCopyAssertTransitionCleared(t, after)
	}

	freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
	if !bytes.Equal(freshBytes, payload) || freshVisibleETag != sourceVisibleETag ||
		(tc.versioning != "" && freshVersion != after.VersionID) {
		t.Fatalf("routing self-copy %s fresh GET bytes=%d validator=%q version=%q, want validator=%q version=%q",
			tc.name, len(freshBytes), freshVisibleETag, freshVersion, sourceVisibleETag, after.VersionID)
	}

	oldVersionRetained := tc.versioning == "Enabled" ||
		(tc.versioning == "Suspended" && tc.sourceVersion == "non-null")
	if oldVersionRetained {
		old := selfCopyRoutingVersionInfo(t, obj, bucket, key, source.VersionID)
		if old.ETag != source.ETag ||
			types.MetadataValueFold(old.UserDefined, checksum.ChecksumMetadataKey) != sourceChecksum ||
			types.MetadataValueFold(old.UserDefined, checksum.PartStateMetadataKey) != sourceState ||
			types.MetadataValueFold(old.UserDefined, checksum.LogicalPartStateMetadataKey) != sourceMarker ||
			types.MetadataValueFold(old.UserDefined, checksum.UploadIdentityMetadataKey) != types.MetadataValueFold(source.UserDefined, checksum.UploadIdentityMetadataKey) {
			t.Fatalf("routing self-copy %s changed retained source version %q: %+v", tc.name, source.VersionID, old)
		}
		if tc.transitioned {
			if old.TransitionStatus != lifecycle.TransitionPending || old.TransitionedObject == nil {
				t.Fatalf("routing self-copy %s lost retained source transition: %+v", tc.name, old)
			}
		} else if old.TransitionStatus != "" || old.TransitionedObject != nil {
			t.Fatalf("routing self-copy %s invented retained source transition: %+v", tc.name, old)
		}
		if oldBytes := selfCopyReadVersionBytes(t, obj, bucket, key, source.VersionID); !bytes.Equal(oldBytes, payload) {
			t.Fatalf("routing self-copy %s retained source bytes=%d, want %d", tc.name, len(oldBytes), len(payload))
		}
	}
}

func TestGetObjectAttributesSelfCopyRoutingMatrix(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}

		unversioned := []selfCopyRoutingCase{
			{name: "unversioned-current-preserve", sourceVersion: "current", operation: selfCopyRoutingPreserve},
			{name: "unversioned-current-full", sourceVersion: "current", operation: selfCopyRoutingRecomputeFull},
			{name: "unversioned-current-nonfull", sourceVersion: "current", operation: selfCopyRoutingRecomputeNonFull},
			{name: "unversioned-current-transitioned-full", sourceVersion: "current", transitioned: true, operation: selfCopyRoutingRecomputeFull},
			{name: "unversioned-null-preserve", sourceVersion: "null", operation: selfCopyRoutingPreserve},
			{name: "unversioned-null-full", sourceVersion: "null", operation: selfCopyRoutingRecomputeFull},
			{name: "unversioned-null-nonfull", sourceVersion: "null", operation: selfCopyRoutingRecomputeNonFull},
		}
		if backend == FSTestStr {
			for _, tc := range unversioned {
				if tc.transitioned {
					continue // FS rejects transition state writes.
				}
				t.Run(backend+"/"+tc.name, func(t *testing.T) {
					runSelfCopyRoutingCase(t, obj, router, credentials, client, bucket, tc)
				})
			}
			return
		}
		for _, tc := range unversioned {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				runSelfCopyRoutingCase(t, obj, router, credentials, client, bucket, tc)
			})
		}

		versioned := []selfCopyRoutingCase{
			{name: "versioned-current-preserve", versioning: "Enabled", sourceVersion: "current", operation: selfCopyRoutingPreserve},
			{name: "versioned-current-full", versioning: "Enabled", sourceVersion: "current", operation: selfCopyRoutingRecomputeFull},
			{name: "versioned-current-nonfull", versioning: "Enabled", sourceVersion: "current", operation: selfCopyRoutingRecomputeNonFull},
			{name: "versioned-current-transitioned-preserve", versioning: "Enabled", sourceVersion: "current", transitioned: true, operation: selfCopyRoutingPreserve},
			{name: "versioned-current-transitioned-full", versioning: "Enabled", sourceVersion: "current", transitioned: true, operation: selfCopyRoutingRecomputeFull},
			{name: "versioned-null-preserve", versioning: "Enabled", sourceVersion: "null", operation: selfCopyRoutingPreserve},
			{name: "versioned-null-full", versioning: "Enabled", sourceVersion: "null", operation: selfCopyRoutingRecomputeFull},
			{name: "versioned-null-nonfull", versioning: "Enabled", sourceVersion: "null", operation: selfCopyRoutingRecomputeNonFull},
			{name: "versioned-null-transitioned-full", versioning: "Enabled", sourceVersion: "null", transitioned: true, operation: selfCopyRoutingRecomputeFull},
			{name: "versioned-nonnull-preserve", versioning: "Enabled", sourceVersion: "non-null", operation: selfCopyRoutingPreserve},
			{name: "versioned-nonnull-full", versioning: "Enabled", sourceVersion: "non-null", operation: selfCopyRoutingRecomputeFull},
			{name: "versioned-nonnull-nonfull", versioning: "Enabled", sourceVersion: "non-null", operation: selfCopyRoutingRecomputeNonFull},
			{name: "versioned-nonnull-transitioned-preserve", versioning: "Enabled", sourceVersion: "non-null", transitioned: true, operation: selfCopyRoutingPreserve},
			{name: "versioned-nonnull-transitioned-full", versioning: "Enabled", sourceVersion: "non-null", transitioned: true, operation: selfCopyRoutingRecomputeFull},
		}
		for _, tc := range versioned {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				runSelfCopyRoutingCase(t, obj, router, credentials, client, bucket, tc)
			})
		}

		suspended := []selfCopyRoutingCase{
			{name: "suspended-current-preserve", versioning: "Suspended", sourceVersion: "current", operation: selfCopyRoutingPreserve},
			{name: "suspended-current-full", versioning: "Suspended", sourceVersion: "current", operation: selfCopyRoutingRecomputeFull},
			{name: "suspended-current-nonfull", versioning: "Suspended", sourceVersion: "current", operation: selfCopyRoutingRecomputeNonFull},
			{name: "suspended-current-transitioned-full", versioning: "Suspended", sourceVersion: "current", transitioned: true, operation: selfCopyRoutingRecomputeFull},
			{name: "suspended-null-preserve", versioning: "Suspended", sourceVersion: "null", operation: selfCopyRoutingPreserve},
			{name: "suspended-null-full", versioning: "Suspended", sourceVersion: "null", operation: selfCopyRoutingRecomputeFull},
			{name: "suspended-null-nonfull", versioning: "Suspended", sourceVersion: "null", operation: selfCopyRoutingRecomputeNonFull},
			{name: "suspended-nonnull-preserve", versioning: "Suspended", sourceVersion: "non-null", operation: selfCopyRoutingPreserve},
			{name: "suspended-nonnull-full", versioning: "Suspended", sourceVersion: "non-null", operation: selfCopyRoutingRecomputeFull},
			{name: "suspended-nonnull-nonfull", versioning: "Suspended", sourceVersion: "non-null", operation: selfCopyRoutingRecomputeNonFull},
			{name: "suspended-nonnull-transitioned-preserve", versioning: "Suspended", sourceVersion: "non-null", transitioned: true, operation: selfCopyRoutingPreserve},
			{name: "suspended-nonnull-transitioned-full", versioning: "Suspended", sourceVersion: "non-null", transitioned: true, operation: selfCopyRoutingRecomputeFull},
		}
		for _, tc := range suspended {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				runSelfCopyRoutingCase(t, obj, router, credentials, client, bucket, tc)
			})
		}
	}, nil)
}

func TestGetObjectAttributesSelfCopyRoutingSameExplicitVersion(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}

		run := func(t *testing.T, versioning string, transitioned bool) {
			t.Helper()
			key := "same-explicit-" + versioning + "-" + t.Name()
			key = strings.ReplaceAll(key, "/", "-")
			seedKey := key + "-seed"
			payload := []byte("same explicit version self-copy " + versioning + " " + t.Name())
			client.versioning(versioning)
			selfCopyOrdinaryPut(t, router, bucket, seedKey, credentials, payload)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/" + seedKey,
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("source cross-copy = %d: %s", response.Code, response.Body.String())
			}
			source := requireCopyObjectMetadata(t, obj, bucket, key)
			sourceIdentity := selfCopyDecodeIdentity(t, source.UserDefined)
			if source.VersionID == "" {
				t.Fatalf("same explicit source version is empty: %+v", source)
			}
			if transitioned {
				source = selfCopyMarkTransitionVersion(t, obj, bucket, key, source.VersionID)
			}
			_, sourceVisibleETag, _ := selfCopyReadCurrent(t, router, bucket, key, credentials)
			versionQuery := source.VersionID
			if versioning == "Suspended" {
				versionQuery = types.NullVersionID
			}
			target := "/" + bucket + "/" + key + "?versionId=" + versionQuery
			sourcePath := "/" + bucket + "/" + key + "?versionId=" + versionQuery
			wantDigest := selfCopyDigest(checksum.CRC64NVME, payload)
			response = copyTestRequest(t, router, credentials, target, map[string]string{
				xhttp.AmzCopySource:        sourcePath,
				xhttp.AmzMetadataDirective: "REPLACE",
				amzChecksumAlgorithm:       "CRC64NVME",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("same explicit version self-copy = %d: %s", response.Code, response.Body.String())
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			wantVersion := source.VersionID
			if versioning == "Suspended" {
				wantVersion = types.NullVersionID
			}
			if after.VersionID != wantVersion || after.ETag != source.ETag {
				t.Fatalf("same explicit destination version=%q validator=%q, want %q and %q",
					after.VersionID, after.ETag, wantVersion, source.ETag)
			}
			selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, wantDigest)
			afterIdentity := selfCopyDecodeIdentity(t, after.UserDefined)
			wantNull := versioning == "Suspended"
			if afterIdentity.UploadID != sourceIdentity.UploadID || afterIdentity.VersionID != wantVersion ||
				afterIdentity.NullVersion != wantNull || afterIdentity.Bucket != bucket || afterIdentity.Object != key {
				t.Fatalf("same explicit destination identity = %+v, want upload %q version %q null=%v",
					afterIdentity, sourceIdentity.UploadID, wantVersion, wantNull)
			}
			if transitioned {
				if after.TransitionStatus != lifecycle.TransitionPending || after.TransitionedObject == nil {
					t.Fatalf("same explicit version lost transition state: %+v", after)
				}
			} else {
				selfCopyAssertTransitionCleared(t, after)
			}
			freshBytes, freshVisibleETag, freshVersion := selfCopyReadCurrent(t, router, bucket, key, credentials)
			if !bytes.Equal(freshBytes, payload) || freshVisibleETag != sourceVisibleETag || freshVersion != wantVersion {
				t.Fatalf("same explicit fresh GET bytes=%d validator=%q version=%q, want validator=%q version=%q",
					len(freshBytes), freshVisibleETag, freshVersion, sourceVisibleETag, wantVersion)
			}
			selfCopyAssertAttributes(t, router, bucket, key, credentials, checksum.CRC64NVME, wantDigest,
				[]selfCopyExpectedPart{{number: 1, size: int64(len(payload)), digest: wantDigest}}, int64(len(payload)))
		}

		t.Run(backend+"/versioned-same-explicit", func(t *testing.T) {
			run(t, "Enabled", false)
		})
		t.Run(backend+"/suspended-same-null", func(t *testing.T) {
			run(t, "Suspended", false)
		})
		t.Run(backend+"/versioned-transitioned-same-explicit", func(t *testing.T) {
			run(t, "Enabled", true)
		})
	}, nil)
}
