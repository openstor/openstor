// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xl

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/tinylib/msgp/msgp"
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
	if err := client.UpdateMetadata(ctx, "bucket", "object", types.MetadataPatch{
		FileInfo:           types.FileInfo{VersionID: fi.VersionID, Metadata: map[string]string{"x-amz-meta-keep": "updated"}},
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
	if err := client.UpdateMetadata(ctx, "bucket", "object", types.MetadataPatch{
		FileInfo:           types.FileInfo{VersionID: fi.VersionID},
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

func TestStorageRESTMetadataPatchTransportAndFailClosed(t *testing.T) {
	patch := types.MetadataPatch{
		FileInfo:           types.FileInfo{VersionID: "version", Metadata: map[string]string{"x-amz-meta-keep": "updated"}},
		DeleteMetadataKeys: []string{"X-OpenStor-Internal-s3-event-hold-v1"},
	}
	var encoded bytes.Buffer
	if err := msgp.Encode(&encoded, &patch); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/updatemetadata", &encoded)
	var decoded types.MetadataPatch
	if err := decodeStorageMetadataPatch(request, &decoded); err != nil {
		t.Fatalf("decode MetadataPatch: %v", err)
	}
	if decoded.FileInfo.VersionID != "version" || decoded.FileInfo.Metadata["x-amz-meta-keep"] != "updated" ||
		len(decoded.DeleteMetadataKeys) != 1 || decoded.DeleteMetadataKeys[0] != patch.DeleteMetadataKeys[0] {
		t.Fatalf("decoded MetadataPatch = %+v", decoded)
	}

	// An old FileInfo-only body is not silently accepted as a metadata patch.
	var fiBytes bytes.Buffer
	if err := msgp.Encode(&fiBytes, &types.FileInfo{VersionID: "version"}); err != nil {
		t.Fatal(err)
	}
	request = httptest.NewRequest(http.MethodPost, "/updatemetadata", &fiBytes)
	if err := decodeStorageMetadataPatch(request, &decoded); err == nil {
		t.Fatal("FileInfo-only metadata patch body must fail closed")
	}

	// Trailing bytes after a valid patch must also fail closed.
	withTrailing := append(append([]byte(nil), encoded.Bytes()...), 0xc0)
	request = httptest.NewRequest(http.MethodPost, "/updatemetadata", bytes.NewReader(withTrailing))
	if err := decodeStorageMetadataPatch(request, &decoded); err == nil {
		t.Fatal("MetadataPatch trailing bytes must fail closed")
	}
}
