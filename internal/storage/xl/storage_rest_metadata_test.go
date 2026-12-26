// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xl

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
)

func TestStorageRESTClientUpdateMetadataPreservesDeletion(t *testing.T) {
	ctx := context.Background()
	storage := securityStorage(t)
	fi := securityFileInfo()
	fi.Metadata = map[string]string{
		"X-OpenStor-Internal-s3-event-hold-v1": `{"Mode":"GOVERNANCE","State":"OFF"}`,
		"x-amz-object-lock-mode":               "GOVERNANCE",
		"x-amz-meta-keep":                      "original",
		"x-amz-meta-remove":                    "old",
	}
	if err := storage.WriteMetadata(ctx, "bucket", "object", fi); err != nil {
		t.Fatal(err)
	}

	rt := testRuntime()
	rt.ValidateRequest = func(*http.Request) error { return nil }
	rt.NewAuthToken = func(string) string { return "token" }
	restServer := NewStorageRESTServer(storage, rt)
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, StorageRESTMethodUpdateMetadata) {
			http.NotFound(w, r)
			return
		}
		restServer.UpdateMetadataHandler(w, r)
	}))
	defer httpServer.Close()
	endpointURL, err := url.Parse(httpServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	endpointURL.Path = "/disk"
	endpoint := types.Endpoint{URL: endpointURL, IsLocal: false}
	client := NewStorageRESTClient(rt, endpoint, false)
	defer client.Close()

	// A mixed update must carry both the explicit patch and the deletion list.
	if err := client.UpdateMetadata(ctx, "bucket", "object", types.FileInfo{
		VersionID:          fi.VersionID,
		Metadata:           map[string]string{"x-amz-meta-keep": "updated"},
		DeleteMetadataKeys: []string{"X-OpenStor-Internal-s3-event-hold-v1", "x-amz-meta-remove"},
	}); err != nil {
		t.Fatalf("UpdateMetadata mixed patch: %v", err)
	}
	current, err := storage.ReadVersion(ctx, "bucket", "object", fi.VersionID, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := current.Metadata["X-OpenStor-Internal-s3-event-hold-v1"]; ok {
		t.Fatalf("event-hold key survived remote UpdateMetadata: %#v", current.Metadata)
	}
	if _, ok := current.Metadata["x-amz-meta-remove"]; ok {
		t.Fatalf("removed metadata key survived remote UpdateMetadata: %#v", current.Metadata)
	}
	if current.Metadata["x-amz-meta-keep"] != "updated" {
		t.Fatalf("metadata update lost over REST: %#v", current.Metadata)
	}

	// Deletion-only patches must also be accepted and applied over REST.
	if err := client.UpdateMetadata(ctx, "bucket", "object", types.FileInfo{
		VersionID:          fi.VersionID,
		DeleteMetadataKeys: []string{"x-amz-object-lock-mode"},
	}); err != nil {
		t.Fatalf("UpdateMetadata deletion-only patch: %v", err)
	}
	current, err = storage.ReadVersion(ctx, "bucket", "object", fi.VersionID, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := current.Metadata["x-amz-object-lock-mode"]; ok {
		t.Fatalf("deletion-only key survived remote UpdateMetadata: %#v", current.Metadata)
	}
	if current.Metadata["x-amz-meta-keep"] != "updated" {
		t.Fatalf("deletion-only patch lost unrelated metadata: %#v", current.Metadata)
	}
}
