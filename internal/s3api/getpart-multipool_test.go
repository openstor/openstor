// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestGetPartMultiPoolSelectsExistingUploadAndCompletedVersion(t *testing.T) {
	obj, pools, bucket, _ := openMultiPoolDeleteFixture(t, nil)
	ctx := context.Background()
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	for poolIndex := range pools.ServerPools {
		key := "pool-" + string(rune('0'+poolIndex))
		pool := pools.ServerPools[poolIndex]
		initiation, err := pool.NewMultipartUpload(ctx, bucket, key, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		payload := "payload-in-pool-" + key
		part, err := pool.PutObjectPart(ctx, bucket, key, initiation.UploadID, 1,
			mustGetMultipartPutObjReader(t, 1, strings.NewReader(payload), int64(len(payload)), "", "", nil), types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}

		// In-progress lookup must route to the pool owning the upload and must
		// not fabricate the upload in another pool.
		gr, err := obj.GetObjectPart(ctx, bucket, key, initiation.UploadID, 1, nil, types.ObjectOptions{})
		if err != nil {
			t.Fatalf("pool %d in-progress GetPart: %v", poolIndex, err)
		}
		body, err := io.ReadAll(gr)
		gr.Close()
		if err != nil || string(body) != payload {
			t.Fatalf("pool %d in-progress body=%q err=%v", poolIndex, body, err)
		}
		other := pools.ServerPools[(poolIndex+1)%len(pools.ServerPools)]
		if _, err := other.GetMultipartInfo(ctx, bucket, key, initiation.UploadID, types.ObjectOptions{}); err == nil {
			t.Fatalf("pool %d lookup created an unrelated upload in the other pool", poolIndex)
		}

		// Complete on the owning pool and resolve the persisted identity via
		// version metadata across pools.
		if _, err := obj.CompleteMultipartUpload(ctx, bucket, key, initiation.UploadID, []types.CompletePart{{
			PartNumber: 1, ETag: part.ETag, ChecksumCRC64NVME: part.Checksum,
		}}, types.ObjectOptions{}); err != nil {
			t.Fatalf("pool %d completion: %v", poolIndex, err)
		}
		gr, err = obj.GetObjectPart(ctx, bucket, key, initiation.UploadID, 1, nil, types.ObjectOptions{})
		if err != nil {
			t.Fatalf("pool %d completed GetPart: %v", poolIndex, err)
		}
		body, err = io.ReadAll(gr)
		gr.Close()
		if err != nil || string(body) != payload {
			t.Fatalf("pool %d completed body=%q err=%v", poolIndex, body, err)
		}
		// Verify the persisted state remains tied to the right part checksum.
		gr, err = obj.GetObjectPart(ctx, bucket, key, initiation.UploadID, 1, nil, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got := types.MetadataValueFold(gr.ObjInfo.UserDefined, checksum.PartStateMetadataKey); got == "" {
			gr.Close()
			t.Fatal("completed part lost part checksum state")
		}
		state, _, err := multipart.DecodePartStateForRead(gr.ObjInfo.UserDefined)
		gr.Close()
		if err != nil {
			t.Fatal(err)
		}
		if partState, ok := multipart.SelectPartChecksum(state, 1); !ok || partState.Size != int64(len(payload)) {
			t.Fatalf("pool %d completed part state = %+v", poolIndex, state)
		}
	}
}
