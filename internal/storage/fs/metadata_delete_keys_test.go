// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
)

func TestFSPutObjectMetadataDeleteMetadataKeys(t *testing.T) {
	disk, err := os.MkdirTemp("", "openstor-fs-delete-keys-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(disk) })
	fs := initFSObjects(disk, t).(*FSObjects)
	ctx := context.Background()
	if err := fs.MakeBucketWithLocation(ctx, "bucket", types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	reservedMarker := types.ReservedMetadataPrefixLower + "encrypted-multipart"
	_, err = fs.PutObject(ctx, "bucket", "object", mustGetPutObjReader(t, bytes.NewReader([]byte("payload")), 7, "", ""), types.ObjectOptions{
		UserDefined: map[string]string{
			"X-OpenStor-Internal-s3-event-hold-v1": "state",
			"x-amz-object-lock-mode":               "GOVERNANCE",
			"x-amz-meta-remove":                    "old",
			"x-amz-meta-empty":                     "",
			reservedMarker:                         "",
			"x-amz-meta-keep":                      "preserved",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	returned, err := fs.PutObjectMetadata(ctx, "bucket", "object", types.ObjectOptions{
		UserDefined:        map[string]string{"x-amz-meta-keep": "updated"},
		DeleteMetadataKeys: []string{"X-OpenStor-Internal-s3-event-hold-v1", "x-amz-object-lock-mode", "x-amz-meta-remove"},
	})
	if err != nil {
		t.Fatal(err)
	}
	current, err := fs.GetObjectInfo(ctx, "bucket", "object", types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]types.ObjectInfo{"returned": returned, "fresh": current} {
		if _, ok := got.UserDefined["X-OpenStor-Internal-s3-event-hold-v1"]; ok {
			t.Fatalf("%s retained deleted event-hold key: %#v", name, got.UserDefined)
		}
		if _, ok := got.UserDefined["x-amz-object-lock-mode"]; ok {
			t.Fatalf("%s retained deleted lock mode: %#v", name, got.UserDefined)
		}
		if _, ok := got.UserDefined["x-amz-meta-remove"]; ok {
			t.Fatalf("%s retained deleted user key: %#v", name, got.UserDefined)
		}
		if got.UserDefined["x-amz-meta-keep"] != "updated" {
			t.Fatalf("%s did not apply update: %#v", name, got.UserDefined)
		}
		if value, ok := got.UserDefined["x-amz-meta-empty"]; !ok || value != "" {
			t.Fatalf("%s lost unrelated empty user metadata: %#v", name, got.UserDefined)
		}
		if value, ok := got.UserDefined[reservedMarker]; !ok || value != "" {
			t.Fatalf("%s lost meaningful reserved marker: %#v", name, got.UserDefined)
		}
	}
}
