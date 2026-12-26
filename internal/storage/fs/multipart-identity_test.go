// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	hashpkg "github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type multipartIdentityCase struct {
	algorithm checksum.Algorithm
	kind      checksum.ChecksumType
}

func multipartIdentityCases() []multipartIdentityCase {
	cases := make([]multipartIdentityCase, 0, 12)
	for _, algorithm := range []checksum.Algorithm{
		checksum.CRC32, checksum.CRC32C, checksum.CRC64NVME, checksum.SHA1, checksum.SHA256,
		checksum.SHA512, checksum.MD5, checksum.XXHASH3, checksum.XXHASH64, checksum.XXHASH128,
	} {
		if algorithm != checksum.CRC64NVME {
			cases = append(cases, multipartIdentityCase{algorithm: algorithm, kind: checksum.COMPOSITE})
		}
		switch algorithm {
		case checksum.CRC32, checksum.CRC32C, checksum.CRC64NVME:
			cases = append(cases, multipartIdentityCase{algorithm: algorithm, kind: checksum.FULL_OBJECT})
		}
	}
	return cases
}

func multipartIdentityOptions(t *testing.T, tc multipartIdentityCase, versionID string, initiated time.Time) types.ObjectOptions {
	t.Helper()
	encoded, err := checksum.EncodePartState(checksum.PartState{Algorithm: tc.algorithm, Type: tc.kind})
	if err != nil {
		t.Fatal(err)
	}
	opts := types.ObjectOptions{
		Versioned: true, VersionID: versionID, MTime: initiated,
		UserDefined: map[string]string{checksum.PartStateMetadataKey: encoded},
	}
	if versionID == types.NullVersionID {
		opts.Versioned = false
		opts.VersionSuspended = true
	}
	return opts
}

func multipartIdentityReader(t *testing.T, partNumber int, algorithm checksum.Algorithm, logical, stored []byte, logicalSize int64) *types.PutObjReader {
	t.Helper()
	if stored == nil {
		stored = logical
	}
	raw, err := hashpkg.NewReader(bytes.NewReader(stored), int64(len(stored)), types.MD5Hash(stored), "", logicalSize)
	if err != nil {
		t.Fatal(err)
	}
	reader := types.NewPutObjReader(raw)
	reader.FinalizeMetadata = func(metadata map[string]string) error {
		state, err := checksum.DecodePartState(metadata[checksum.PartStateMetadataKey])
		if err != nil {
			return err
		}
		h := algorithm.New()
		_, _ = h.Write(logical)
		part := checksum.PartChecksum{Number: partNumber, Size: logicalSize, Digest: h.Sum(nil)}
		for i := range state.Parts {
			if state.Parts[i].Number == partNumber {
				state.Parts[i] = part
				encoded, err := checksum.EncodePartState(state)
				if err == nil {
					metadata[checksum.PartStateMetadataKey] = encoded
				}
				return err
			}
		}
		state.Parts = append(state.Parts, part)
		encoded, err := checksum.EncodePartState(state)
		if err == nil {
			metadata[checksum.PartStateMetadataKey] = encoded
		}
		return err
	}
	return reader
}

func multipartIdentityCompletePart(part types.PartInfo, algorithm checksum.Algorithm) types.CompletePart {
	completed := types.CompletePart{PartNumber: part.PartNumber, ETag: part.ETag}
	switch algorithm {
	case checksum.CRC32:
		completed.ChecksumCRC32 = part.Checksum
	case checksum.CRC32C:
		completed.ChecksumCRC32C = part.Checksum
	case checksum.CRC64NVME:
		completed.ChecksumCRC64NVME = part.Checksum
	case checksum.SHA1:
		completed.ChecksumSHA1 = part.Checksum
	case checksum.SHA256:
		completed.ChecksumSHA256 = part.Checksum
	case checksum.SHA512:
		completed.ChecksumSHA512 = part.Checksum
	case checksum.MD5:
		completed.ChecksumMD5 = part.Checksum
	case checksum.XXHASH3:
		completed.ChecksumXXHASH3 = part.Checksum
	case checksum.XXHASH64:
		completed.ChecksumXXHASH64 = part.Checksum
	case checksum.XXHASH128:
		completed.ChecksumXXHASH128 = part.Checksum
	}
	return completed
}

func multipartIdentityDigest(t *testing.T, algorithm checksum.Algorithm, data []byte) string {
	t.Helper()
	h := algorithm.New()
	_, _ = h.Write(data)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func TestMultipartIdentityChecksumAlgorithmsFS(t *testing.T) {
	obj, err := New(context.Background(), t.TempDir(), testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Shutdown(context.Background())
	const bucket = "multipart-identity"
	if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	for index, tc := range multipartIdentityCases() {
		t.Run(tc.algorithm.String()+"/"+tc.kind.String(), func(t *testing.T) {
			key := tc.algorithm.String() + "-" + tc.kind.String()
			versionID := "00000000-0000-0000-0000-000000000001"
			initiated := time.Date(2026, 12, 25, 1, 2, 3, index+1, time.UTC)
			initiation, err := obj.NewMultipartUpload(context.Background(), bucket, key, multipartIdentityOptions(t, tc, versionID, initiated))
			if err != nil {
				t.Fatal(err)
			}
			if initiation.UploadID == "" || initiation.VersionID != versionID || !initiation.Initiated.Equal(initiated) {
				t.Fatalf("initiation = %+v, want version %q at %s", initiation, versionID, initiated.Format(time.RFC3339Nano))
			}
			payload := []byte("123456789")
			part, err := obj.PutObjectPart(context.Background(), bucket, key, initiation.UploadID, 1, multipartIdentityReader(t, 1, tc.algorithm, payload, nil, int64(len(payload))), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			wantPartDigest := multipartIdentityDigest(t, tc.algorithm, payload)
			if part.VersionID != versionID || part.Checksum != wantPartDigest || part.Size != int64(len(payload)) {
				t.Fatalf("part = %+v, want version %q digest %q size %d", part, versionID, wantPartDigest, len(payload))
			}
			listed, err := obj.ListObjectParts(context.Background(), bucket, key, initiation.UploadID, 0, 10, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if listed.VersionID != versionID || len(listed.Parts) != 1 || listed.Parts[0].VersionID != versionID || listed.Parts[0].Size != int64(len(payload)) || listed.Parts[0].Checksum != wantPartDigest {
				t.Fatalf("listed parts = %+v", listed)
			}
			uploads, err := obj.ListMultipartUploads(context.Background(), bucket, key, "", "", "", 100)
			if err != nil {
				t.Fatal(err)
			}
			if len(uploads.Uploads) != 1 || uploads.Uploads[0].VersionID != versionID || !uploads.Uploads[0].Initiated.Equal(initiated) {
				t.Fatalf("upload listing = %+v", uploads.Uploads)
			}
			object, err := obj.CompleteMultipartUpload(context.Background(), bucket, key, initiation.UploadID, []types.CompletePart{multipartIdentityCompletePart(part, tc.algorithm)}, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			state, err := checksum.DecodePartState(object.UserDefined[checksum.PartStateMetadataKey])
			if err != nil || len(state.Parts) != 1 {
				t.Fatalf("completed part state = %+v, %v", state, err)
			}
			var wantFinal string
			if tc.kind == checksum.COMPOSITE {
				wantFinal, err = tc.algorithm.Composite(state.Parts)
			} else {
				wantFinal, err = tc.algorithm.FullObject(state.Parts)
			}
			if err != nil {
				t.Fatal(err)
			}
			final, err := checksum.DecodeChecksumMetadata(object.UserDefined[checksum.ChecksumMetadataKey])
			if err != nil || final.Digest != wantFinal || final.Algorithm != tc.algorithm || final.Type != tc.kind {
				t.Fatalf("final checksum = %+v, %v; want %q", final, err, wantFinal)
			}
			identity, err := checksum.DecodeUploadIdentity(object.UserDefined[checksum.UploadIdentityMetadataKey])
			if err != nil || !identity.Completed || identity.UploadID != initiation.UploadID || identity.VersionID != versionID || !identity.Initiated.Equal(initiated) {
				t.Fatalf("completed identity = %+v, %v", identity, err)
			}
			if object.VersionID != versionID || !object.ModTime.Equal(initiated) {
				t.Fatalf("completed object identity = version %q time %s", object.VersionID, object.ModTime.Format(time.RFC3339Nano))
			}
		})
	}
}

func TestMultipartIdentityRestartFS(t *testing.T) {
	root := t.TempDir()
	obj, err := New(context.Background(), root, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	const bucket = "multipart-restart"
	if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	tc := multipartIdentityCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}
	initiated := time.Date(2026, 12, 25, 4, 5, 6, 123456789, time.UTC)
	initiation, err := obj.NewMultipartUpload(context.Background(), bucket, "object", multipartIdentityOptions(t, tc, "null", initiated))
	if err != nil {
		t.Fatal(err)
	}
	if err := obj.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	obj, err = New(context.Background(), root, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = obj.Shutdown(context.Background()) }()
	info, err := obj.GetMultipartInfo(context.Background(), bucket, "object", initiation.UploadID, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if info.VersionID != "null" || !info.Initiated.Equal(initiated) {
		t.Fatalf("restart multipart info = %+v", info)
	}
	payload := []byte("restart")
	part, err := obj.PutObjectPart(context.Background(), bucket, "object", initiation.UploadID, 1, multipartIdentityReader(t, 1, tc.algorithm, payload, nil, int64(len(payload))), types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obj.CompleteMultipartUpload(context.Background(), bucket, "object", initiation.UploadID, []types.CompletePart{multipartIdentityCompletePart(part, tc.algorithm)}, types.ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := obj.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	obj, err = New(context.Background(), root, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	object, err := obj.GetObjectInfo(context.Background(), bucket, "object", types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := checksum.DecodeUploadIdentity(object.UserDefined[checksum.UploadIdentityMetadataKey])
	if err != nil || !identity.Completed || identity.UploadID != initiation.UploadID || !identity.Initiated.Equal(initiated) {
		t.Fatalf("identity after completed restart = %+v, %v", identity, err)
	}
}

func TestSuspendedNullMultipartStaleCompletionFS(t *testing.T) {
	obj, err := New(context.Background(), t.TempDir(), testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Shutdown(context.Background())
	const bucket = "suspended-null"
	if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	tc := multipartIdentityCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}
	olderTime := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)
	newerTime := olderTime.Add(time.Second)
	newSuspended := func(t *testing.T, initiated time.Time) types.MultipartInitiation {
		opts := multipartIdentityOptions(t, tc, "null", initiated)
		opts.Versioned = false
		opts.VersionSuspended = true
		initiation, err := obj.NewMultipartUpload(context.Background(), bucket, "object", opts)
		if err != nil {
			t.Fatal(err)
		}
		if initiation.VersionID != "null" {
			t.Fatalf("suspended initiation version = %q", initiation.VersionID)
		}
		return initiation
	}
	older := newSuspended(t, olderTime)
	newer := newSuspended(t, newerTime)
	complete := func(initiation types.MultipartInitiation, payload string) (types.ObjectInfo, error) {
		data := []byte(payload)
		part, err := obj.PutObjectPart(context.Background(), bucket, "object", initiation.UploadID, 1, multipartIdentityReader(t, 1, tc.algorithm, data, nil, int64(len(data))), types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return obj.CompleteMultipartUpload(context.Background(), bucket, "object", initiation.UploadID, []types.CompletePart{multipartIdentityCompletePart(part, tc.algorithm)}, types.ObjectOptions{VersionSuspended: true})
	}
	newerObject, err := complete(newer, "newer-data")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := complete(older, "older-data"); !errors.Is(err, types.ErrConditionalRequestConflict) {
		t.Fatalf("older completion error = %v, want ConditionalRequestConflict", err)
	}
	current, err := obj.GetObjectInfo(context.Background(), bucket, "object", types.ObjectOptions{VersionSuspended: true})
	if err != nil {
		t.Fatal(err)
	}
	if current.ETag != newerObject.ETag || !current.ModTime.Equal(newerTime) {
		t.Fatalf("stale completion mutated current object: before etag %q, after %+v", newerObject.ETag, current)
	}
	if _, err := obj.GetMultipartInfo(context.Background(), bucket, "object", older.UploadID, types.ObjectOptions{}); err != nil {
		t.Fatalf("rejected completion removed or damaged older upload: %v", err)
	}
}

func TestMultipartIdentityLogicalSizesAndCeilingFS(t *testing.T) {
	obj, err := New(context.Background(), t.TempDir(), testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Shutdown(context.Background())
	const bucket = "multipart-logical-size"
	if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	tc := multipartIdentityCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}
	initiation, err := obj.NewMultipartUpload(context.Background(), bucket, "sizes", multipartIdentityOptions(t, tc, "null", time.Now().UTC()))
	if err != nil {
		t.Fatal(err)
	}
	logical := []byte("logical")
	stored := bytes.Repeat([]byte("p"), 100)
	part, err := obj.PutObjectPart(context.Background(), bucket, "sizes", initiation.UploadID, 1, multipartIdentityReader(t, 1, tc.algorithm, logical, stored, int64(len(logical))), types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if part.Size != int64(len(stored)) {
		t.Fatalf("PutObjectPart physical size = %d, want %d", part.Size, len(stored))
	}
	listed, err := obj.ListObjectParts(context.Background(), bucket, "sizes", initiation.UploadID, 0, 10, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Parts) != 1 || listed.Parts[0].Size != int64(len(logical)) || listed.Parts[0].ActualSize != int64(len(logical)) {
		t.Fatalf("ListObjectParts did not return logical size: %+v", listed.Parts)
	}
	for _, tc := range []struct {
		name string
		size int64
		want error
	}{{name: "exact-50TB", size: types.MaxMultipartObjectSize}, {name: "50TB-plus-one", size: types.MaxMultipartObjectSize + 1, want: types.ErrDataTooLarge}} {
		t.Run(tc.name, func(t *testing.T) {
			initiation, err := obj.NewMultipartUpload(context.Background(), bucket, tc.name, multipartIdentityOptions(t, multipartIdentityCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}, "null", time.Now().UTC()))
			if err != nil {
				t.Fatal(err)
			}
			part, err := obj.PutObjectPart(context.Background(), bucket, tc.name, initiation.UploadID, 1, multipartIdentityReader(t, 1, checksum.CRC64NVME, []byte("x"), nil, tc.size), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			_, err = obj.CompleteMultipartUpload(context.Background(), bucket, tc.name, initiation.UploadID, []types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, types.ObjectOptions{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("completion error = %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				if _, statErr := obj.GetObjectInfo(context.Background(), bucket, tc.name, types.ObjectOptions{}); !types.IsErrObjectNotFound(types.ToObjectErr(statErr, bucket, tc.name)) {
					t.Fatalf("over-limit completion committed an object: %v", statErr)
				}
				if _, uploadErr := obj.GetMultipartInfo(context.Background(), bucket, tc.name, initiation.UploadID, types.ObjectOptions{}); uploadErr != nil {
					t.Fatalf("over-limit completion damaged upload: %v", uploadErr)
				}
			}
		})
	}
}
