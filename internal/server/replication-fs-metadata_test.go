package server

import (
	"bytes"
	"context"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/replication"
)

type unsupportedReplicationMetadataLayer struct{ types.ObjectLayer }

func TestUpdateReplicationMetadataFSAndUnsupportedExplicitError(t *testing.T) {
	obj, fsDir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRoots([]string{fsDir})
	savedObj, savedMeta, savedNotify, savedTargets := newObjectLayerFn(), testApp.bucketMetadataSys, testApp.notify, testApp.bucketTargetSys
	savedVersioning := testApp.bucketVersioningSys
	t.Cleanup(func() {
		setObjectLayer(savedObj)
		testApp.bucketMetadataSys, testApp.notify, testApp.bucketTargetSys = savedMeta, savedNotify, savedTargets
		testApp.bucketVersioningSys = savedVersioning
	})
	setObjectLayer(obj)
	newTestBucketSys()
	const bucket = "replication-fs-metadata"
	ctx := context.Background()
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	data := []byte("fs replication metadata")
	marker := types.ReservedMetadataPrefixLower + "encrypted-multipart"
	info, err := obj.PutObject(ctx, bucket, "key", mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), types.ObjectOptions{
		UserDefined: map[string]string{
			"x-amz-meta-keep":      "preserved",
			"x-amz-meta-empty":     "",
			marker:                 "",
			xhttp.AmzObjectTagging: "environment=dev",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	updated := info.Clone()
	updated.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Completed.String()
	if err := testApp.bucket.Deps().UpdateReplicationMetadata(ctx, obj, bucket, "key", updated, true); err != nil {
		t.Fatalf("FS replication metadata update: %v", err)
	}
	fresh, err := obj.GetObjectInfo(ctx, bucket, "key", types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if fresh.UserDefined[xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("FS replication status not updated: %#v", fresh.UserDefined)
	}
	if fresh.UserDefined["x-amz-meta-keep"] != "preserved" || fresh.UserDefined[marker] != "" {
		t.Fatalf("FS replication update damaged metadata: %#v", fresh.UserDefined)
	}
	if fresh.UserTags != "environment=dev" {
		t.Fatalf("FS replication update damaged tags: %q", fresh.UserTags)
	}
	if fresh.ETag != info.ETag || !fresh.ModTime.Equal(info.ModTime) {
		t.Fatalf("FS replication update changed identity: etag %q->%q mtime %s->%s", info.ETag, fresh.ETag, info.ModTime, fresh.ModTime)
	}
	wrapped := unsupportedReplicationMetadataLayer{ObjectLayer: obj}
	if err := testApp.bucket.Deps().UpdateReplicationMetadata(ctx, wrapped, bucket, "key", updated, true); err == nil {
		t.Fatal("unsupported object layer silently succeeded replication metadata update")
	}
}
