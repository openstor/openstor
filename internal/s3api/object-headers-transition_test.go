// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package s3api

import (
	"net/http/httptest"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
)

func TestTransitionStorageClassHeaderSurvivesRuleRemoval(t *testing.T) {
	previousLifecycle, previousMetadata := globalLifecycleSys, globalBucketMetadataSys
	bucketSys := newTestBucketSys()
	globalLifecycleSys, globalBucketMetadataSys = bucketSys.Lifecycle, bucketSys.Metadata
	t.Cleanup(func() { globalLifecycleSys, globalBucketMetadataSys = previousLifecycle, previousMetadata })
	oi := types.ObjectInfo{Bucket: "removed-lifecycle", Name: "old-version", VersionID: "specific-version", Size: 21,
		TransitionStatus: lifecycle.TransitionComplete, StorageClass: "ARCHIVE"}
	w := httptest.NewRecorder()
	if err := setObjectHeaders(w, oi, nil, types.ObjectOptions{VersionID: oi.VersionID}); err != nil {
		t.Fatal(err)
	}
	if got := w.Header().Get(xhttp.AmzStorageClass); got != "ARCHIVE" {
		t.Fatalf("persisted tier header depends on removed lifecycle: got %q", got)
	}
	if got := w.Header()[xhttp.AmzVersionID]; len(got) != 1 || got[0] != oi.VersionID || w.Header().Get(xhttp.ContentLength) != "21" {
		t.Fatal("exact-version headers changed")
	}
}
