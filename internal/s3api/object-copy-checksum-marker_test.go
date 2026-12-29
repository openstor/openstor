// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type copyChecksumSourceStubLayer struct {
	types.ObjectLayer
	getObjectNInfo func(context.Context, string, string, *types.HTTPRangeSpec, http.Header, types.LockType, types.ObjectOptions) (*types.GetObjectReader, error)
}

func (l *copyChecksumSourceStubLayer) GetObjectNInfo(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, lockType types.LockType, opts types.ObjectOptions) (*types.GetObjectReader, error) {
	if l.getObjectNInfo != nil {
		return l.getObjectNInfo(ctx, bucket, object, rs, h, lockType, opts)
	}
	return l.ObjectLayer.GetObjectNInfo(ctx, bucket, object, rs, h, lockType, opts)
}

func TestCopySelfChecksumRecomputeRequiresCompletedIdentityForLogicalMarker(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		payload := []byte("marker identity negative payload")
		split := 9
		partOne := payload[:split]
		partTwo := payload[split:]
		firstDigest, err := checksum.CRC32C.Decode(selfCopyDigest(checksum.CRC32C, partOne))
		if err != nil {
			t.Fatal(err)
		}
		secondDigest, err := checksum.CRC32C.Decode(selfCopyDigest(checksum.CRC32C, partTwo))
		if err != nil {
			t.Fatal(err)
		}
		sourceState := checksum.PartState{
			Algorithm: checksum.CRC32C,
			Type:      checksum.FULL_OBJECT,
			Parts: []checksum.PartChecksum{
				{Number: 1, Size: int64(len(partOne)), Digest: firstDigest},
				{Number: 2, Size: int64(len(partTwo)), Digest: secondDigest},
			},
		}
		encodedState, err := checksum.EncodePartState(sourceState)
		if err != nil {
			t.Fatal(err)
		}
		combined, err := checksum.CRC32C.FullObject(sourceState.Parts)
		if err != nil {
			t.Fatal(err)
		}
		encodedChecksum, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
			Algorithm: checksum.CRC32C,
			Type:      checksum.FULL_OBJECT,
			Digest:    combined,
		})
		if err != nil {
			t.Fatal(err)
		}
		identityFor := func(name, requestBucket, requestObject string, completed bool) string {
			t.Helper()
			encoded, encodeErr := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
				UploadID:  "marker-identity-" + name,
				Bucket:    requestBucket,
				Object:    requestObject,
				Initiated: time.Date(2026, 12, 25, 2, 0, 0, 0, time.UTC),
				Completed: completed,
			})
			if encodeErr != nil {
				t.Fatal(encodeErr)
			}
			return encoded
		}

		type variant struct {
			name       string
			identity   string
			deleteKey  bool
			wantCommit bool
		}
		variants := []variant{
			{name: "missing", deleteKey: true},
			{name: "malformed", identity: "{not-json"},
			{name: "incomplete"},
			{name: "wrong-bucket"},
			{name: "wrong-object"},
			{name: "completed", wantCommit: true},
		}

		craftedInfos := make(map[string]types.ObjectInfo, len(variants))
		beforeInfos := make(map[string]types.ObjectInfo, len(variants))
		keys := make(map[string]string, len(variants))
		for _, tc := range variants {
			key := "marker-identity-" + tc.name + "-" + backend
			keys[tc.name] = key
			selfCopyOrdinaryPut(t, router, bucket, key, credentials, payload)
			before := requireCopyObjectMetadata(t, obj, bucket, key)
			beforeInfos[tc.name] = before
			crafted := before.Clone()
			metadata := types.CloneMSS(before.UserDefined)
			if metadata == nil {
				metadata = map[string]string{}
			}
			for _, metadataKey := range []string{
				checksum.ChecksumMetadataKey,
				checksum.PartStateMetadataKey,
				checksum.UploadIdentityMetadataKey,
				checksum.LogicalPartStateMetadataKey,
			} {
				deleteMetadataFold(metadata, metadataKey)
			}
			metadata[checksum.ChecksumMetadataKey] = encodedChecksum
			metadata[checksum.PartStateMetadataKey] = encodedState
			if !tc.deleteKey {
				switch tc.name {
				case "malformed":
					metadata[checksum.UploadIdentityMetadataKey] = tc.identity
				case "incomplete":
					metadata[checksum.UploadIdentityMetadataKey] = identityFor(tc.name, bucket, key, false)
				case "wrong-bucket":
					metadata[checksum.UploadIdentityMetadataKey] = identityFor(tc.name, "other-bucket", key, true)
				case "wrong-object":
					metadata[checksum.UploadIdentityMetadataKey] = identityFor(tc.name, bucket, "other-object", true)
				case "completed":
					metadata[checksum.UploadIdentityMetadataKey] = identityFor(tc.name, bucket, key, true)
				}
			}
			crafted.UserDefined = metadata
			craftedInfos[key] = crafted
		}

		useObjectAttributesLayer(t, &copyChecksumSourceStubLayer{
			ObjectLayer: obj,
			getObjectNInfo: func(ctx context.Context, requestBucket, object string, rs *types.HTTPRangeSpec, h http.Header, lockType types.LockType, opts types.ObjectOptions) (*types.GetObjectReader, error) {
				reader, err := obj.GetObjectNInfo(ctx, requestBucket, object, rs, h, lockType, opts)
				if err != nil {
					return nil, err
				}
				if requestBucket == bucket && opts.VersionID == "" {
					if crafted, ok := craftedInfos[object]; ok {
						reader.ObjInfo = crafted.Clone()
					}
				}
				return reader, nil
			},
		})

		for _, tc := range variants {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				key := keys[tc.name]
				request := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
					xhttp.AmzCopySource:        "/" + bucket + "/" + key,
					xhttp.AmzMetadataDirective: "REPLACE",
					"X-Amz-Meta-Marker":        tc.name,
					amzChecksumAlgorithm:       "CRC64NVME",
				})
				after := requireCopyObjectMetadata(t, obj, bucket, key)
				if !tc.wantCommit {
					if request.Code != http.StatusInternalServerError || !strings.Contains(request.Body.String(), "<Code>InternalError</Code>") {
						t.Fatalf("self-copy recompute with %s identity = %d: %s", tc.name, request.Code, request.Body.String())
					}
					before := beforeInfos[tc.name]
					if after.ETag != before.ETag {
						t.Fatalf("failed recompute changed validator: %q -> %q", before.ETag, after.ETag)
					}
					if after.UserDefined[checksum.ChecksumMetadataKey] != before.UserDefined[checksum.ChecksumMetadataKey] ||
						types.MetadataValueFold(after.UserDefined, checksum.PartStateMetadataKey) != "" ||
						types.MetadataValueFold(after.UserDefined, checksum.LogicalPartStateMetadataKey) != "" ||
						after.UserDefined["X-Amz-Meta-Marker"] != "" {
						t.Fatalf("failed recompute committed state: before=%v after=%v", before.UserDefined, after.UserDefined)
					}
					return
				}
				if request.Code != http.StatusOK || strings.Contains(request.Body.String(), "<Error>") {
					t.Fatalf("self-copy recompute with completed identity = %d: %s", request.Code, request.Body.String())
				}
				if after.UserDefined["X-Amz-Meta-Marker"] != tc.name {
					t.Fatalf("completed recompute replacement metadata = %v", after.UserDefined)
				}
				state := selfCopyAssertChecksum(t, after.UserDefined, checksum.CRC64NVME, selfCopyDigest(checksum.CRC64NVME, payload))
				if len(state.Parts) != 2 || state.Parts[0].Size != int64(len(partOne)) || state.Parts[1].Size != int64(len(partTwo)) {
					t.Fatalf("completed recompute part state = %+v", state)
				}
				if marker := after.UserDefined[checksum.LogicalPartStateMetadataKey]; marker == "" ||
					marker != checksum.LogicalPartStateMarker(after.UserDefined[checksum.PartStateMetadataKey]) {
					t.Fatalf("completed recompute marker = %q, want binding to new state", marker)
				}
				identity := selfCopyDecodeIdentity(t, after.UserDefined)
				if identity.Bucket != bucket || identity.Object != key {
					t.Fatalf("completed recompute identity = %+v", identity)
				}
			})
		}
	}, nil)
}
