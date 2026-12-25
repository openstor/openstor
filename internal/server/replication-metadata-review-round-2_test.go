// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package server

import (
	"bytes"
	"context"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/replication"
)

func TestUpdateReplicationMetadataPreservesUntouchedEmptyXL(t *testing.T) {
	obj, _, bucket := targetTestSetup(t)
	ctx := context.Background()
	const key = "replication-metadata-empty"
	reservedMarker := types.ReservedMetadataPrefixLower + "encrypted-multipart"
	data := []byte("replication metadata")
	info, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), types.ObjectOptions{
		Versioned: true,
		UserDefined: map[string]string{
			"x-amz-meta-empty":     "",
			"x-amz-meta-keep":      "preserved",
			reservedMarker:         "",
			xhttp.AmzObjectTagging: "environment=dev",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	before, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: info.VersionID})
	if err != nil {
		t.Fatal(err)
	}
	if value, ok := before.UserDefined["x-amz-meta-empty"]; !ok || value != "" {
		t.Fatalf("fixture lost empty user metadata before replication update: %#v", before.UserDefined)
	}
	updated := before.Clone()
	updated.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Completed.String()
	if err := testApp.bucket.Deps().UpdateReplicationMetadata(ctx, obj, bucket, key, updated, true); err != nil {
		t.Fatal(err)
	}
	fresh, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: info.VersionID})
	if err != nil {
		t.Fatal(err)
	}
	if value, ok := fresh.UserDefined["x-amz-meta-empty"]; !ok || value != "" {
		t.Errorf("replication update deleted untouched empty user metadata: %#v", fresh.UserDefined)
	}
	if value, ok := fresh.UserDefined[reservedMarker]; !ok || value != "" {
		t.Errorf("replication update deleted meaningful reserved empty marker: %#v", fresh.UserDefined)
	}
	if fresh.UserDefined["x-amz-meta-keep"] != "preserved" {
		t.Errorf("replication update changed unrelated metadata: %#v", fresh.UserDefined)
	}
	if fresh.UserTags != "environment=dev" {
		t.Errorf("replication update changed tags: %q", fresh.UserTags)
	}
	if fresh.UserDefined[xhttp.AmzBucketReplicationStatus] != replication.Completed.String() || fresh.ReplicationStatus != replication.Completed {
		t.Errorf("replication status was not updated: metadata=%#v status=%q", fresh.UserDefined, fresh.ReplicationStatus)
	}
	if fresh.VersionID != before.VersionID || !fresh.ModTime.Equal(before.ModTime) {
		t.Errorf("replication update changed version identity: VersionID=%q ModTime=%s, want %q %s", fresh.VersionID, fresh.ModTime, before.VersionID, before.ModTime)
	}
}
