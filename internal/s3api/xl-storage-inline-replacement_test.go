// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
)

func TestXLStorageInlineReplacementRealErasure(t *testing.T) {
	skipIfWindowsErasureExec(t)
	ctx := context.Background()
	obj, disks, err := prepareErasure(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Shutdown(ctx)
	defer removeRoots(disks)
	const bucket = "inline-replacement"
	if err = obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, named := range []bool{false, true} {
		name := "null"
		opts := types.ObjectOptions{}
		if named {
			name = "named"
			opts.Versioned, opts.VersionID = true, types.MustGetUUID()
		}
		t.Run(name, func(t *testing.T) {
			for step, payload := range [][]byte{
				[]byte(`{"schema":1,"jobs":{}}`),
				bytes.Repeat([]byte("large replacement."), 150000),
				[]byte("small again"),
				{},
				bytes.Repeat([]byte("different replacement."), 130000),
			} {
				if _, err = obj.PutObject(ctx, bucket, name, mustGetPutObjReader(t, bytes.NewReader(payload), int64(len(payload)), "", ""), opts); err != nil {
					t.Fatal(err)
				}
				reader, readErr := obj.GetObjectNInfo(ctx, bucket, name, nil, http.Header{}, types.ReadLock, types.ObjectOptions{VersionID: opts.VersionID})
				if readErr != nil {
					t.Fatalf("step %d open after inline change: %v", step, readErr)
				}
				got, readErr := io.ReadAll(reader)
				reader.Close()
				if readErr != nil || !bytes.Equal(got, payload) {
					t.Fatalf("step %d retained stale inline bytes: got=%d want=%d err=%v", step, len(got), len(payload), readErr)
				}
				if len(payload) > 1<<20 {
					for _, disk := range obj.(*xl.ErasureServerPools).ServerPools[0].Sets[0].GetDisks() {
						fi, metadataErr := disk.ReadVersion(ctx, bucket, name, opts.VersionID, true)
						if metadataErr != nil || len(fi.Data) != 0 {
							t.Fatalf("step %d noninline object retained inline metadata: size=%d data=%d err=%v", step, fi.Size, len(fi.Data), metadataErr)
						}
					}
				}
			}
		})
	}
}

func TestXLStorageInlineMetadataPreservesData(t *testing.T) {
	skipIfWindowsErasureExec(t)
	ctx := context.Background()
	obj, disks, err := prepareErasure(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Shutdown(ctx)
	defer removeRoots(disks)
	const bucket, key = "inline-metadata", "small"
	if err = obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	data := []byte("inline source stays readable during pending metadata writes")
	if _, err = obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), types.ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	ref := transitionStorageReference()
	intent, err := json.Marshal(ref)
	if err != nil {
		t.Fatal(err)
	}
	for _, disk := range obj.(*xl.ErasureServerPools).ServerPools[0].Sets[0].GetDisks() {
		fi, readErr := disk.ReadVersion(ctx, bucket, key, "", false)
		if readErr != nil || len(fi.Data) != 0 {
			t.Fatalf("metadata-only fixture unexpectedly contains data: %v", readErr)
		}
		fi.TransitionStatus = lifecycle.TransitionPending
		fi.Metadata[types.ReservedMetadataPrefixLower+"transition-status"] = lifecycle.TransitionPending
		fi.Metadata[types.TransitionDeleteIntentKey] = string(intent)
		if err = xlmeta.SetTransitionedObject(fi.Metadata, ref); err != nil {
			t.Fatal(err)
		}
		if err = disk.WriteMetadata(ctx, bucket, key, fi); err != nil {
			t.Fatal(err)
		}
	}
	reader, err := obj.GetObjectNInfo(ctx, bucket, key, nil, http.Header{}, types.ReadLock, types.ObjectOptions{TransitionStatus: lifecycle.TransitionPending})
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(reader)
	reader.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("metadata-only write discarded inline payload: got=%q err=%v", got, err)
	}
}
