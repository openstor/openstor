// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xl

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/s3api"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/dsync"
	hashpkg "github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type multipartIdentityXLCase struct {
	algorithm checksum.Algorithm
	kind      checksum.ChecksumType
}

func multipartIdentityXLCases() []multipartIdentityXLCase {
	cases := make([]multipartIdentityXLCase, 0, 12)
	for _, algorithm := range []checksum.Algorithm{
		checksum.CRC32, checksum.CRC32C, checksum.CRC64NVME, checksum.SHA1, checksum.SHA256,
		checksum.SHA512, checksum.MD5, checksum.XXHASH3, checksum.XXHASH64, checksum.XXHASH128,
	} {
		if algorithm != checksum.CRC64NVME {
			cases = append(cases, multipartIdentityXLCase{algorithm: algorithm, kind: checksum.COMPOSITE})
		}
		switch algorithm {
		case checksum.CRC32, checksum.CRC32C, checksum.CRC64NVME:
			cases = append(cases, multipartIdentityXLCase{algorithm: algorithm, kind: checksum.FULL_OBJECT})
		}
	}
	return cases
}

func openMultipartIdentityXL(t *testing.T, roots []string) types.ObjectLayer {
	t.Helper()
	return openMultipartIdentityXLWith(t, roots, nil, false)
}

func openMultipartIdentityXLWith(t *testing.T, roots []string, wrapStorage func(types.StorageAPI) types.StorageAPI, productionReader bool) types.ObjectLayer {
	t.Helper()
	endpoints := mustGetNewEndpoints(roots...)
	pools := types.EndpointServerPools{{SetCount: 1, DrivesPerSet: len(roots), Endpoints: endpoints}}
	cfg := Config{
		Context: context.Background(), OperationTimeout: storagelock.NewDynamicTimeout(10*time.Second, time.Second),
		DeleteOperationTimeout: storagelock.NewDynamicTimeout(10*time.Second, time.Second),
		StorageClass:           new(storageclass.Store), LocalNodeName: func() string { return "" }, DefaultStorageClass: "STANDARD",
		BucketVersioned: func(string) bool { return true }, BucketVersionSuspended: func(string) bool { return true },
	}
	var rt *Runtime
	deps := Deps{
		NewStorageAPI: func(endpoint types.Endpoint, _ bool) (types.StorageAPI, error) {
			storage, err := NewXLStorage(endpoint, rt)
			if err != nil {
				return nil, err
			}
			api := types.StorageAPI(NewXLStorageDiskIDCheck(storage, rt))
			if wrapStorage != nil {
				api = wrapStorage(api)
			}
			return api, nil
		},
		NewLockAPI:      func(types.Endpoint) dsync.NetLocker { return rt.LocalLockServer },
		LocalLockServer: storagelock.NewLocalLocker(""), SaveBucketMetadata: func(context.Context, types.ObjectLayer, string, types.BucketOptions) error { return nil },
		BucketMetadataTransactionKey: func(bucket string) string { return bucket },
		CheckListMultipartArgs:       func(context.Context, string, string, string, string, string, types.ObjectLayer) error { return nil },
		CheckNewMultipartArgs:        func(context.Context, string, string, types.ObjectLayer) error { return nil },
		CheckPutObjectPartArgs:       func(context.Context, string, string, types.ObjectLayer) error { return nil },
		CheckListPartsArgs:           func(context.Context, string, string, types.ObjectLayer) error { return nil },
		CheckAbortMultipartArgs:      func(context.Context, string, string, types.ObjectLayer) error { return nil },
		CheckCompleteMultipartArgs:   func(context.Context, string, string, types.ObjectLayer) error { return nil },
		CheckGetObjArgs:              func(context.Context, string, string) error { return nil },
		CheckPutObjectArgs: func(context.Context, string, string, interface {
			GetBucketInfo(context.Context, string) (types.BucketInfo, error)
		}) error {
			return nil
		},
		CheckDelObjArgs:             func(context.Context, string, string) error { return nil },
		CheckConditionalCopyOptions: func(types.ObjectOptions) error { return nil },
		CheckDeletePreconditions: func(context.Context, string, string, types.ObjectOptions, types.GetObjectInfoFn) error {
			return nil
		},
		CleanupTransitionBeforeDelete: func(context.Context, types.ObjectInfo, types.ObjectOptions) error { return nil },
		CheckWritePreconditions: func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			if opts.RequireNewObject {
				if err := types.RequireNewObject(ctx, bucket, object, func(ctx context.Context, bucket, object string) (types.ObjectInfo, error) {
					return get(ctx, bucket, object, types.ObjectOptions{NoLock: true})
				}); err != nil {
					return err
				}
			}
			if opts.MutationPrecondition != nil {
				return opts.MutationPrecondition(ctx, bucket, object, opts, get)
			}
			return nil
		},
		NewGetObjectReader: func(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
			var off, length int64
			var err error
			if rs != nil {
				off, length, err = rs.GetOffsetLength(oi.Size)
			} else {
				off, length = 0, oi.Size
			}
			if err != nil {
				for i := len(cleanUpFns) - 1; i >= 0; i-- {
					cleanUpFns[i]()
				}
				return nil, 0, 0, err
			}
			fn := func(input io.Reader, _ http.Header, _ types.CheckPreconditionFn, cFns ...func()) (*types.GetObjectReader, error) {
				all := append(append([]func(){}, cleanUpFns...), cFns...)
				if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(oi) {
					for i := len(all) - 1; i >= 0; i-- {
						all[i]()
					}
					return nil, types.PreConditionFailed{}
				}
				return &types.GetObjectReader{ObjInfo: oi, PReader: input, CleanUpFns: all, Opts: opts}, nil
			}
			return fn, off, length, nil
		},
	}
	if productionReader {
		handler := s3api.NewHandler(s3api.Deps{})
		deps.NewGetObjectReader = func(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
			return handler.NewGetObjectReader(rs, oi, opts, cleanUpFns...)
		}
	}
	rt = NewRuntime(cfg, deps)
	obj, err := rt.newErasureServerPools(context.Background(), pools)
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

func newMultipartIdentityXLRoots(t *testing.T) []string {
	t.Helper()
	return []string{t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()}
}

func multipartIdentityXLOptions(t *testing.T, tc multipartIdentityXLCase, versionID string, initiated time.Time) types.ObjectOptions {
	t.Helper()
	encoded, err := checksum.EncodePartState(checksum.PartState{Algorithm: tc.algorithm, Type: tc.kind})
	if err != nil {
		t.Fatal(err)
	}
	opts := types.ObjectOptions{Versioned: true, VersionID: versionID, MTime: initiated, UserDefined: map[string]string{checksum.PartStateMetadataKey: encoded}}
	if versionID == types.NullVersionID {
		opts.Versioned = false
		opts.VersionSuspended = true
	}
	return opts
}

func multipartIdentityXLReader(t *testing.T, partNumber int, algorithm checksum.Algorithm, logical, stored []byte, logicalSize int64) *types.PutObjReader {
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

func multipartIdentityXLCompletePart(part types.PartInfo, algorithm checksum.Algorithm) types.CompletePart {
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

func multipartIdentityXLDigest(t *testing.T, algorithm checksum.Algorithm, data []byte) string {
	t.Helper()
	h := algorithm.New()
	_, _ = h.Write(data)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func TestMultipartIdentityChecksumAlgorithmsXL(t *testing.T) {
	obj := openMultipartIdentityXL(t, newMultipartIdentityXLRoots(t))
	defer obj.Shutdown(context.Background())
	const bucket = "multipart-identity"
	if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	for index, tc := range multipartIdentityXLCases() {
		t.Run(tc.algorithm.String()+"/"+tc.kind.String(), func(t *testing.T) {
			key := tc.algorithm.String() + "-" + tc.kind.String()
			versionID := "00000000-0000-0000-0000-000000000001"
			initiated := time.Date(2026, 12, 25, 1, 2, 3, index+1, time.UTC)
			initiation, err := obj.NewMultipartUpload(context.Background(), bucket, key, multipartIdentityXLOptions(t, tc, versionID, initiated))
			if err != nil {
				t.Fatal(err)
			}
			if initiation.UploadID == "" || initiation.VersionID != versionID || !initiation.Initiated.Equal(initiated) {
				t.Fatalf("initiation = %+v", initiation)
			}
			payload := []byte("123456789")
			part, err := obj.PutObjectPart(context.Background(), bucket, key, initiation.UploadID, 1, multipartIdentityXLReader(t, 1, tc.algorithm, payload, nil, int64(len(payload))), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			wantPartDigest := multipartIdentityXLDigest(t, tc.algorithm, payload)
			if part.VersionID != versionID || part.Checksum != wantPartDigest || part.Size != int64(len(payload)) {
				t.Fatalf("part = %+v, want digest %q size %d", part, wantPartDigest, len(payload))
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
			object, err := obj.CompleteMultipartUpload(context.Background(), bucket, key, initiation.UploadID, []types.CompletePart{multipartIdentityXLCompletePart(part, tc.algorithm)}, types.ObjectOptions{})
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

func TestMultipartIdentityInitiationOrderingXL(t *testing.T) {
	obj := openMultipartIdentityXL(t, newMultipartIdentityXLRoots(t))
	defer obj.Shutdown(context.Background())
	const bucket = "multipart-ordering"
	if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	tc := multipartIdentityXLCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}
	olderTime := time.Date(2026, 12, 25, 1, 0, 0, 1, time.UTC)
	newerTime := olderTime.Add(time.Second)
	olderID := "00000000-0000-0000-0000-000000000001"
	newerID := "00000000-0000-0000-0000-000000000002"
	older, err := obj.NewMultipartUpload(context.Background(), bucket, "object", multipartIdentityXLOptions(t, tc, olderID, olderTime))
	if err != nil {
		t.Fatal(err)
	}
	newer, err := obj.NewMultipartUpload(context.Background(), bucket, "object", multipartIdentityXLOptions(t, tc, newerID, newerTime))
	if err != nil {
		t.Fatal(err)
	}
	complete := func(initiation types.MultipartInitiation, payload string) types.ObjectInfo {
		t.Helper()
		data := []byte(payload)
		part, err := obj.PutObjectPart(context.Background(), bucket, "object", initiation.UploadID, 1, multipartIdentityXLReader(t, 1, tc.algorithm, data, nil, int64(len(data))), types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		object, err := obj.CompleteMultipartUpload(context.Background(), bucket, "object", initiation.UploadID, []types.CompletePart{multipartIdentityXLCompletePart(part, tc.algorithm)}, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return object
	}
	newerObject := complete(newer, "newer")
	olderObject := complete(older, "older")
	if !olderObject.ModTime.Equal(olderTime) || !newerObject.ModTime.Equal(newerTime) {
		t.Fatalf("completion overwrote initiation times: older %s newer %s", olderObject.ModTime, newerObject.ModTime)
	}
	current, err := obj.GetObjectInfo(context.Background(), bucket, "object", types.ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	if current.VersionID != newerID || current.ETag != newerObject.ETag || !current.ModTime.Equal(newerTime) {
		t.Fatalf("current version = %+v, want newer initiation %q", current, newerID)
	}
	historical, err := obj.GetObjectInfo(context.Background(), bucket, "object", types.ObjectOptions{Versioned: true, VersionID: olderID})
	if err != nil || historical.ETag != olderObject.ETag || !historical.ModTime.Equal(olderTime) {
		t.Fatalf("historical older version = %+v, %v", historical, err)
	}
}

func TestMultipartIdentityRestartXL(t *testing.T) {
	roots := newMultipartIdentityXLRoots(t)
	obj := openMultipartIdentityXL(t, roots)
	const bucket = "multipart-restart"
	if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	tc := multipartIdentityXLCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}
	initiated := time.Date(2026, 12, 25, 4, 5, 6, 123456789, time.UTC)
	initiation, err := obj.NewMultipartUpload(context.Background(), bucket, "object", multipartIdentityXLOptions(t, tc, "null", initiated))
	if err != nil {
		t.Fatal(err)
	}
	if err := obj.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	obj = openMultipartIdentityXL(t, roots)
	defer func() { _ = obj.Shutdown(context.Background()) }()
	info, err := obj.GetMultipartInfo(context.Background(), bucket, "object", initiation.UploadID, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if info.VersionID != "null" || !info.Initiated.Equal(initiated) {
		t.Fatalf("restart multipart info = %+v", info)
	}
	payload := []byte("restart")
	part, err := obj.PutObjectPart(context.Background(), bucket, "object", initiation.UploadID, 1, multipartIdentityXLReader(t, 1, tc.algorithm, payload, nil, int64(len(payload))), types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obj.CompleteMultipartUpload(context.Background(), bucket, "object", initiation.UploadID, []types.CompletePart{multipartIdentityXLCompletePart(part, tc.algorithm)}, types.ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := obj.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	obj = openMultipartIdentityXL(t, roots)
	object, err := obj.GetObjectInfo(context.Background(), bucket, "object", types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := checksum.DecodeUploadIdentity(object.UserDefined[checksum.UploadIdentityMetadataKey])
	if err != nil || !identity.Completed || identity.UploadID != initiation.UploadID || !identity.Initiated.Equal(initiated) {
		t.Fatalf("identity after completed restart = %+v, %v", identity, err)
	}
}

func TestSuspendedNullMultipartStaleCompletionXL(t *testing.T) {
	obj := openMultipartIdentityXL(t, newMultipartIdentityXLRoots(t))
	defer obj.Shutdown(context.Background())
	const bucket = "suspended-null"
	if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	tc := multipartIdentityXLCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}
	olderTime := time.Date(2026, 12, 25, 1, 0, 0, 0, time.UTC)
	newerTime := olderTime.Add(time.Second)
	newSuspended := func(t *testing.T, initiated time.Time) types.MultipartInitiation {
		initiation, err := obj.NewMultipartUpload(context.Background(), bucket, "object", multipartIdentityXLOptions(t, tc, "null", initiated))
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
		part, err := obj.PutObjectPart(context.Background(), bucket, "object", initiation.UploadID, 1, multipartIdentityXLReader(t, 1, tc.algorithm, data, nil, int64(len(data))), types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return obj.CompleteMultipartUpload(context.Background(), bucket, "object", initiation.UploadID, []types.CompletePart{multipartIdentityXLCompletePart(part, tc.algorithm)}, types.ObjectOptions{VersionSuspended: true})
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

func TestMultipartIdentityLogicalSizesAndCeilingXL(t *testing.T) {
	obj := openMultipartIdentityXL(t, newMultipartIdentityXLRoots(t))
	defer obj.Shutdown(context.Background())
	const bucket = "multipart-logical-size"
	if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	tc := multipartIdentityXLCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}
	initiation, err := obj.NewMultipartUpload(context.Background(), bucket, "sizes", multipartIdentityXLOptions(t, tc, "null", time.Now().UTC()))
	if err != nil {
		t.Fatal(err)
	}
	logical := []byte("logical")
	stored := bytes.Repeat([]byte("p"), 100)
	part, err := obj.PutObjectPart(context.Background(), bucket, "sizes", initiation.UploadID, 1, multipartIdentityXLReader(t, 1, tc.algorithm, logical, stored, int64(len(logical))), types.ObjectOptions{})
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
	for _, boundary := range []struct {
		name string
		size int64
		want error
	}{{name: "exact-50TB", size: types.MaxMultipartObjectSize}, {name: "50TB-plus-one", size: types.MaxMultipartObjectSize + 1, want: types.ErrDataTooLarge}} {
		t.Run(boundary.name, func(t *testing.T) {
			initiation, err := obj.NewMultipartUpload(context.Background(), bucket, boundary.name, multipartIdentityXLOptions(t, tc, "null", time.Now().UTC()))
			if err != nil {
				t.Fatal(err)
			}
			part, err := obj.PutObjectPart(context.Background(), bucket, boundary.name, initiation.UploadID, 1, multipartIdentityXLReader(t, 1, tc.algorithm, []byte("x"), nil, boundary.size), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			_, err = obj.CompleteMultipartUpload(context.Background(), bucket, boundary.name, initiation.UploadID, []types.CompletePart{multipartIdentityXLCompletePart(part, tc.algorithm)}, types.ObjectOptions{})
			if !errors.Is(err, boundary.want) {
				t.Fatalf("completion error = %v, want %v", err, boundary.want)
			}
			if boundary.want != nil {
				if _, statErr := obj.GetObjectInfo(context.Background(), bucket, boundary.name, types.ObjectOptions{}); !types.IsErrObjectNotFound(types.ToObjectErr(statErr, bucket, boundary.name)) {
					t.Fatalf("over-limit completion committed an object: %v", statErr)
				}
				if _, uploadErr := obj.GetMultipartInfo(context.Background(), bucket, boundary.name, initiation.UploadID, types.ObjectOptions{}); uploadErr != nil {
					t.Fatalf("over-limit completion damaged upload: %v", uploadErr)
				}
			}
		})
	}
}
