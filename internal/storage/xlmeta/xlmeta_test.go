/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xlmeta

import (
	"net/http"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/osxl"
)

func TestXLMetaAdapterRoundTripAndConverter(t *testing.T) {
	id := "01234567-89ab-cdef-0123-456789abcdef"
	fi := types.FileInfo{
		Volume: "bucket", Name: "object", VersionID: id,
		DataDir:  "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		ModTime:  time.Unix(1700000000, 0).UTC(),
		Size:     8,
		Parts:    []types.ObjectPartInfo{{Number: 1, Size: 8, ActualSize: 8, ETag: "etag"}},
		Erasure:  types.ErasureInfo{Algorithm: types.ErasureAlgorithm, DataBlocks: 2, ParityBlocks: 1, BlockSize: 4, Index: 1, Distribution: []int{1, 2, 3}},
		Metadata: map[string]string{"content-type": "text/plain"},
		Data:     []byte("12345678"),
	}
	var meta XLMetaV2
	if err := meta.AddVersion(fi); err != nil {
		t.Fatal(err)
	}
	buf, err := meta.AppendTo(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !osxl.IsFormat(buf) {
		t.Fatal("adapter did not emit OSXL")
	}
	var loaded XLMetaV2
	if err := loaded.Load(buf); err != nil {
		t.Fatal(err)
	}
	got, err := GetFileInfo(buf, "bucket", "object", id, true)
	if err != nil || got.Size != fi.Size || string(got.Data) != string(fi.Data) {
		t.Fatalf("GetFileInfo = %+v, %v", got, err)
	}
	obj := ToObjectInfo(fi, "bucket", "object", ToObjectInfoOptions{Versioned: true, DefaultStorageClass: "STANDARD"})
	if obj.VersionID != id || obj.StorageClass != "STANDARD" {
		t.Fatalf("converted object = %+v", obj)
	}
	emptyVer := fi
	emptyVer.VersionID = ""
	if obj := ToObjectInfo(emptyVer, "bucket", "object", ToObjectInfoOptions{VersionSuspended: true}); obj.VersionID != types.NullVersionID {
		t.Fatalf("suspended version id = %q, want null", obj.VersionID)
	}

	metaBytes := fi.Metadata
	ref := &types.TransitionedObject{ARN: "arn:openstor:ilm::bucket:archive", Key: "object", VersionID: id, StorageClass: "ARCHIVE"}
	if err := SetTransitionedObject(metaBytes, ref); err != nil {
		t.Fatal(err)
	}
	if parsed := ParseTransitionedObject(metaBytes); parsed == nil || *parsed != *ref {
		t.Fatalf("transition parse = %+v", parsed)
	}
	metaBytes[types.TransitionDeleteIntentKey] = `{"arn":"bad"}`
}

func TestXLMetaObjectLockMetadataDeletionRoundTrip(t *testing.T) {
	id := "01234567-89ab-cdef-0123-456789abcdef"
	reservedMarker := types.ReservedMetadataPrefixLower + "encrypted-multipart"
	reservedKeep := types.ReservedMetadataPrefixLower + "test-keep"
	fi := types.FileInfo{
		Volume: "bucket", Name: "object", VersionID: id,
		DataDir: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		ModTime: time.Unix(1700000000, 0).UTC(),
		Size:    8,
		Parts:   []types.ObjectPartInfo{{Number: 1, Size: 8, ActualSize: 8, ETag: "etag"}},
		Erasure: types.ErasureInfo{Algorithm: types.ErasureAlgorithm, DataBlocks: 2, ParityBlocks: 1, BlockSize: 4, Index: 1, Distribution: []int{1, 2, 3}},
		Metadata: map[string]string{
			"x-amz-meta-remove":  "old",
			"x-amz-meta-replace": "old",
			"x-amz-meta-keep":    "preserved",
			reservedMarker:       "",
			reservedKeep:         "preserved",
		},
		Data: []byte("12345678"),
	}
	var meta XLMetaV2
	if err := meta.AddVersion(fi); err != nil {
		t.Fatal(err)
	}
	updated := fi
	updated.Data = nil
	updated.Metadata = map[string]string{
		"x-amz-meta-remove":  "",
		"x-amz-meta-replace": "new",
		reservedMarker:       "",
	}
	if err := meta.UpdateObjectVersion(updated); err != nil {
		t.Fatal(err)
	}
	encoded, err := meta.AppendTo(nil)
	if err != nil {
		t.Fatal(err)
	}
	var loaded XLMetaV2
	if err := loaded.Load(encoded); err != nil {
		t.Fatal(err)
	}
	got, err := loaded.ToFileInfo("bucket", "object", id)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Metadata["x-amz-meta-remove"]; ok {
		t.Fatalf("deleted key survived metadata round trip: %#v", got.Metadata)
	}
	if value, ok := got.Metadata[reservedMarker]; !ok || value != "" {
		t.Fatalf("meaningful empty reserved marker was deleted: %#v", got.Metadata)
	}
	if got.Metadata["x-amz-meta-replace"] != "new" || got.Metadata["x-amz-meta-keep"] != "preserved" || got.Metadata[reservedKeep] != "preserved" {
		t.Fatalf("metadata replacement/preservation failed: %#v", got.Metadata)
	}
}

func TestXLMetaRestoreParsing(t *testing.T) {
	expires := time.Now().UTC().Add(24 * time.Hour).Format(http.TimeFormat)
	meta := map[string]string{"x-amz-restore": `ongoing-request=false, expiry-date=` + expires}
	ongoing, expiry, err := ParseRestoreHeaderFromMeta(meta)
	if err != nil || ongoing || expiry.IsZero() {
		t.Fatalf("ParseRestoreHeaderFromMeta = %v, %v, %v", ongoing, expiry, err)
	}
	if !TransitionHasLocalData(types.FileInfo{TransitionStatus: lifecycle.TransitionComplete, Metadata: meta}) {
		t.Fatal("active restore should have local data")
	}
	ClearTransitionMetadata(meta)
	if meta["x-amz-restore"] != "" {
		t.Fatal("restore header was not cleared")
	}
}
