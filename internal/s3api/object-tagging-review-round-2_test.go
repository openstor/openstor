// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"reflect"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
)

func TestPutObjectTagsXLPreservesMetadataPatchBoundary(t *testing.T) {
	testObjectTaggingMetadataPatchBoundaryXL(t, false)
}

func TestDeleteObjectTagsXLPreservesMetadataPatchBoundary(t *testing.T) {
	testObjectTaggingMetadataPatchBoundaryXL(t, true)
}

func testObjectTaggingMetadataPatchBoundaryXL(t *testing.T, deleteTags bool) {
	t.Helper()
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		key := "put-tags-metadata-patch"
		if deleteTags {
			key = "delete-tags-metadata-patch"
		}
		reservedMarker := types.ReservedMetadataPrefixLower + "encrypted-multipart"
		info := objectLockSecurityPut(t, obj, bucket, key, map[string]string{
			"x-amz-meta-empty":     "",
			"x-amz-meta-remove":    "old",
			"x-amz-meta-replace":   "old",
			"x-amz-meta-keep":      "preserved",
			reservedMarker:         "",
			xhttp.AmzObjectTagging: "environment=old",
		})
		if _, err := obj.PutObjectMetadata(ctx, bucket, key, types.ObjectOptions{
			VersionID:          info.VersionID,
			TransitionStatus:   lifecycle.TransitionComplete,
			TransitionedObject: transitionStorageReference(),
		}); err != nil {
			t.Fatal(err)
		}
		before := objectLockSecurityGet(t, obj, bucket, key, info.VersionID)
		if value, ok := before.UserDefined["x-amz-meta-empty"]; !ok || value != "" {
			t.Fatalf("fixture lost empty user metadata before tagging: %#v", before.UserDefined)
		}
		if value, ok := before.UserDefined[reservedMarker]; !ok || value != "" {
			t.Fatalf("fixture lost reserved empty marker before tagging: %#v", before.UserDefined)
		}
		if before.UserTags != "environment=old" || before.TransitionStatus != lifecycle.TransitionComplete || before.TransitionedObject == nil {
			t.Fatalf("invalid tagging fixture: tags=%q transition=%q reference=%#v", before.UserTags, before.TransitionStatus, before.TransitionedObject)
		}

		opts := types.ObjectOptions{
			VersionID: info.VersionID,
			UserDefined: map[string]string{
				"x-amz-meta-remove":  "",
				"x-amz-meta-replace": "new",
			},
		}
		var returned types.ObjectInfo
		var err error
		if deleteTags {
			returned, err = obj.DeleteObjectTags(ctx, bucket, key, opts)
		} else {
			returned, err = obj.PutObjectTags(ctx, bucket, key, "environment=new", opts)
		}
		if err != nil {
			t.Fatal(err)
		}
		fresh := objectLockSecurityGet(t, obj, bucket, key, info.VersionID)
		wantTags := "environment=new"
		if deleteTags {
			wantTags = ""
		}
		for name, current := range map[string]types.ObjectInfo{
			"returned":   returned,
			"fresh-read": fresh,
		} {
			t.Run(name, func(t *testing.T) {
				if value, ok := current.UserDefined["x-amz-meta-empty"]; !ok || value != "" {
					t.Errorf("lost untouched empty user metadata: %#v", current.UserDefined)
				}
				if value, ok := current.UserDefined[reservedMarker]; !ok || value != "" {
					t.Errorf("lost meaningful reserved empty marker: %#v", current.UserDefined)
				}
				if _, ok := current.UserDefined["x-amz-meta-remove"]; ok {
					t.Errorf("retained explicitly deleted metadata: %#v", current.UserDefined)
				}
				if current.UserDefined["x-amz-meta-replace"] != "new" || current.UserDefined["x-amz-meta-keep"] != "preserved" {
					t.Errorf("changed unrelated or replacement metadata: %#v", current.UserDefined)
				}
				if current.UserTags != wantTags {
					t.Errorf("tags = %q, want %q", current.UserTags, wantTags)
				}
				if deleteTags {
					if _, ok := current.UserDefined[xhttp.AmzObjectTagging]; ok {
						t.Errorf("retained removed tag metadata: %#v", current.UserDefined)
					}
				} else if current.UserDefined[xhttp.AmzObjectTagging] != wantTags {
					t.Errorf("stored tag metadata = %q, want %q", current.UserDefined[xhttp.AmzObjectTagging], wantTags)
				}
				if current.VersionID != before.VersionID {
					t.Errorf("VersionID = %q, want %q", current.VersionID, before.VersionID)
				}
				if !current.ModTime.Equal(before.ModTime) {
					t.Errorf("ModTime = %s, want %s", current.ModTime, before.ModTime)
				}
				if current.TransitionStatus != before.TransitionStatus || !reflect.DeepEqual(current.TransitionedObject, before.TransitionedObject) {
					t.Errorf("transition changed: status=%q reference=%#v, want status=%q reference=%#v", current.TransitionStatus, current.TransitionedObject, before.TransitionStatus, before.TransitionedObject)
				}
			})
		}
		if !reflect.DeepEqual(returned.UserDefined, fresh.UserDefined) || returned.UserTags != fresh.UserTags {
			t.Errorf("returned and fresh-read metadata disagree: returned=%#v tags=%q fresh=%#v tags=%q", returned.UserDefined, returned.UserTags, fresh.UserDefined, fresh.UserTags)
		}
	}, nil)
}
