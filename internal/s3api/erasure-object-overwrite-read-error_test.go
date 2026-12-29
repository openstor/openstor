// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
)

type overwriteReadErrorDisk struct {
	types.StorageAPI

	bucket, key string
	readFailed  atomic.Bool
	renamed     atomic.Bool
}

func (d *overwriteReadErrorDisk) ReadVersion(ctx context.Context, bucket, key, versionID string, readData bool) (types.FileInfo, error) {
	if bucket == d.bucket && key == d.key && d.readFailed.CompareAndSwap(false, true) {
		return types.FileInfo{}, types.ErrFaultyDisk
	}
	return d.StorageAPI.ReadVersion(ctx, bucket, key, versionID, readData)
}

func (d *overwriteReadErrorDisk) RenameData(ctx context.Context, srcVolume, srcPath string, fi types.FileInfo, dstVolume, dstPath string) error {
	if dstVolume == d.bucket && dstPath == d.key {
		d.renamed.Store(true)
	}
	return d.StorageAPI.RenameData(ctx, srcVolume, srcPath, fi, dstVolume, dstPath)
}

func TestErasurePutObjectReadErrorPreservesTransitionReference(t *testing.T) {
	skipIfWindowsErasureExec(t)
	ctx := context.Background()
	obj, roots, err := prepareErasure(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRoots(roots)
	defer obj.Shutdown(ctx)
	const bucket = "overwrite-read-error"
	if err = obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	backend := obj.(*xl.ErasureServerPools).ServerPools[0].Sets[0]
	disks := backend.GetDisks()
	for _, target := range []struct {
		key  string
		opts types.ObjectOptions
	}{
		{key: "null"},
		{key: "suspended-null", opts: types.ObjectOptions{VersionSuspended: true}},
		{key: "named", opts: types.ObjectOptions{Versioned: true, VersionID: types.MustGetUUID()}},
	} {
		t.Run(target.key, func(t *testing.T) {
			original := []byte("source with one durable remote recovery record")
			if _, err := backend.PutObject(ctx, bucket, target.key, mustGetPutObjReader(t, bytes.NewReader(original), int64(len(original)), "", ""), target.opts); err != nil {
				t.Fatal(err)
			}
			metadata, readErrs := xl.ReadAllFileInfo(ctx, disks, bucket, target.key, target.opts.VersionID, true)
			for i := range metadata {
				if readErrs[i] != nil {
					t.Fatal(readErrs[i])
				}
				metadata[i].Metadata["split"] = fmt.Sprint(i)
			}
			metadata[0].TransitionStatus = lifecycle.TransitionPending
			metadata[0].Metadata[types.ReservedMetadataPrefixLower+"transition-status"] = lifecycle.TransitionPending
			if err := xlmeta.SetTransitionedObject(metadata[0].Metadata, transitionStorageReference()); err != nil {
				t.Fatal(err)
			}
			if _, err := xl.WriteUniqueFileInfo(ctx, disks, bucket, target.key, metadata, len(disks)); err != nil {
				t.Fatal(err)
			}
			if _, err := backend.GetObjectInfo(ctx, bucket, target.key, types.ObjectOptions{VersionID: target.opts.VersionID}); !errors.Is(err, types.ErrErasureReadQuorum) {
				t.Fatalf("fixture must lack an old metadata read quorum: %v", err)
			}
			before, err := disks[0].ReadAll(ctx, bucket, types.PathJoin(target.key, xl.XLStorageFormatFile))
			if err != nil {
				t.Fatal(err)
			}
			transient := &overwriteReadErrorDisk{StorageAPI: disks[0], bucket: bucket, key: target.key}
			wrapped := append([]types.StorageAPI(nil), disks...)
			wrapped[0] = transient
			faulty := *backend
			faulty.DisksFn = func() []types.StorageAPI { return wrapped }
			// Exercise healing explicitly after checking the upload's disk state.
			faulty.MRFOpCh = nil
			replacement := []byte("replacement on the three ordinary disks")
			if _, err := faulty.PutObject(ctx, bucket, target.key, mustGetPutObjReader(t, bytes.NewReader(replacement), int64(len(replacement)), "", ""), target.opts); err != nil {
				t.Fatalf("three ordinary disks must still satisfy write quorum: %v", err)
			}
			if !transient.readFailed.Load() || !transient.renamed.Load() {
				t.Fatal("fixture must fail the safety read and then attempt a recovered rename")
			}
			assertReferenceUnchanged := func() {
				t.Helper()
				after, readErr := disks[0].ReadAll(ctx, bucket, types.PathJoin(target.key, xl.XLStorageFormatFile))
				if readErr != nil || !bytes.Equal(before, after) {
					t.Fatalf("the only transition recovery metadata was overwritten: %v", readErr)
				}
			}
			assertReferenceUnchanged()
			if _, err := backend.HealObject(ctx, bucket, target.key, target.opts.VersionID, admin.HealOpts{}); err == nil {
				t.Fatal("healing must refuse to discard the retained remote recovery record")
			}
			assertReferenceUnchanged()
		})
	}
}

func TestXLStorageHealsPendingTransitionMetadata(t *testing.T) {
	skipIfWindowsErasureExec(t)
	ctx := context.Background()
	obj, roots, err := prepareErasure(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRoots(roots)
	defer obj.Shutdown(ctx)
	const bucket, key = "heal-pending-transition", "source"
	if err = obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	backend := obj.(*xl.ErasureServerPools).ServerPools[0].Sets[0]
	disks := backend.GetDisks()
	original := bytes.Repeat([]byte("pending transition source."), 1<<16)
	if _, err = backend.PutObject(ctx, bucket, key, mustGetPutObjReader(t, bytes.NewReader(original), int64(len(original)), "", ""), types.ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	metadata, readErrs := xl.ReadAllFileInfo(ctx, disks, bucket, key, "", false)
	for i := range metadata {
		if readErrs[i] != nil {
			t.Fatal(readErrs[i])
		}
		metadata[i].TransitionStatus = lifecycle.TransitionPending
		metadata[i].Metadata[types.ReservedMetadataPrefixLower+"transition-status"] = lifecycle.TransitionPending
		if err := xlmeta.SetTransitionedObject(metadata[i].Metadata, transitionStorageReference()); err != nil {
			t.Fatal(err)
		}
		metadata[i].Metadata[types.TransitionDeleteIntentKey] = metadata[i].Metadata[types.TransitionReferenceKey]
	}
	if _, err := xl.WriteUniqueFileInfo(ctx, disks, bucket, key, metadata, len(disks)); err != nil {
		t.Fatal(err)
	}
	if err := disks[0].Delete(ctx, bucket, types.PathJoin(key, metadata[0].DataDir, "part.1"), false); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.HealObject(ctx, bucket, key, "", admin.HealOpts{ScanMode: admin.HealNormalScan}); err != nil {
		t.Fatalf("same-source healing must preserve the transition and repair its shard: %v", err)
	}
	for i, disk := range disks {
		fi, readErr := disk.ReadVersion(ctx, bucket, key, "", false)
		if readErr != nil || fi.TransitionStatus != lifecycle.TransitionPending ||
			fi.Metadata[types.TransitionReferenceKey] != metadata[i].Metadata[types.TransitionReferenceKey] ||
			fi.Metadata[types.TransitionDeleteIntentKey] != metadata[i].Metadata[types.TransitionDeleteIntentKey] {
			t.Fatalf("healing lost disk %d's transition state, destination or intent: %+v / %v", i, fi, readErr)
		}
	}
	var got bytes.Buffer
	if err := backend.GetObject(ctx, bucket, key, 0, int64(len(original)), &got, "", types.ObjectOptions{}); err != nil || !bytes.Equal(got.Bytes(), original) {
		t.Fatalf("healing changed the source bytes: %d / %v", got.Len(), err)
	}
}
