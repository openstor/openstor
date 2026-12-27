package xl

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/osxl"
)

func adapterFixture(versionID string) types.FileInfo {
	return types.FileInfo{
		Volume:    "bucket",
		Name:      "object",
		VersionID: versionID,
		DataDir:   types.MustGetUUID(),
		ModTime:   time.Unix(1700000000, 0).UTC(),
		Size:      8,
		Parts:     []types.ObjectPartInfo{{Number: 1, Size: 8, ActualSize: 8, ETag: "etag"}},
		Erasure: types.ErasureInfo{
			Algorithm:    types.ErasureAlgorithm,
			DataBlocks:   2,
			ParityBlocks: 1,
			BlockSize:    4,
			Index:        1,
			Distribution: []int{1, 2, 3},
		},
		Metadata: map[string]string{"content-type": "application/octet-stream"},
	}
}

func TestOSXLAdapterRoundTripAndInlineData(t *testing.T) {
	fi := adapterFixture(types.MustGetUUID())
	fi.Data = []byte("inline-bytes")
	meta := xlmeta.XLMetaV2{}
	if err := meta.AddVersion(fi); err != nil {
		t.Fatal(err)
	}
	encoded, err := meta.AppendTo(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(encoded, []byte("OSXL")) {
		t.Fatal("adapter did not emit OSXL")
	}
	var loaded xlmeta.XLMetaV2
	if err := loaded.Load(encoded); err != nil {
		t.Fatal(err)
	}
	got, err := loaded.ToFileInfo("bucket", "object", fi.VersionID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Size != fi.Size {
		t.Fatalf("size = %d, want %d", got.Size, fi.Size)
	}
	if got.Metadata["content-type"] != "application/octet-stream" {
		t.Fatalf("metadata lost: %+v", got.Metadata)
	}
	inline, ok := loaded.FindInlineData(osxl.VersionKey(versionIDForAdapter(t, fi.VersionID)))
	if !ok || string(inline) != "inline-bytes" {
		t.Fatalf("inline data = %q, %v", inline, ok)
	}
	versions, latest, err := loaded.ListVersions("bucket", "object")
	if err != nil || len(versions) != 1 || !versions[0].IsLatest || !latest.Equal(fi.ModTime) {
		t.Fatalf("ListVersions = %+v, %v, %v", versions, latest, err)
	}
}

func versionIDForAdapter(_ *testing.T, versionID string) [16]byte {
	return xlmeta.VersionIDBytesForKey(versionID)
}

func TestOSXLAdapterTrimData(t *testing.T) {
	fi := adapterFixture(types.MustGetUUID())
	fi.Size = 0
	fi.Parts = nil
	fi.Data = nil
	meta := xlmeta.XLMetaV2{}
	if err := meta.AddVersion(fi); err != nil {
		t.Fatal(err)
	}
	encoded, err := meta.AppendTo(nil)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := xlmeta.TrimData(encoded)
	if len(trimmed) >= len(encoded) {
		t.Fatal("inline data was not trimmed")
	}
	var original xlmeta.XLMetaV2
	if err := original.Load(encoded); err != nil {
		t.Fatal(err)
	}
	if len(original.InlineData()) == 0 {
		t.Fatal("original inline data missing")
	}
	if len(trimmed) != len(encoded)-len(original.InlineData()) {
		t.Fatal("unexpected trim length")
	}
}

func TestOSXLAdapterFailClosedWritesAndRepair(t *testing.T) {
	root := t.TempDir()
	s, err := NewLocalXLStorage(root, testRuntime())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = s.MakeVol(ctx, "bucket"); err != nil {
		t.Fatal(err)
	}
	fi := adapterFixture(types.MustGetUUID())
	fi.Volume, fi.Name = "bucket", "object"
	fi.Data = []byte("payload")
	if err := s.WriteMetadata(ctx, "bucket", "object", fi); err != nil {
		t.Fatal(err)
	}
	metaPath := filepath.Join(root, "bucket", "object", XLStorageFormatFile)
	corrupt := []byte("not-osxl-metadata")
	if err := os.WriteFile(metaPath, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	assertUnchanged := func() {
		t.Helper()
		got, err := os.ReadFile(metaPath)
		if err != nil || !bytes.Equal(got, corrupt) {
			t.Fatalf("corrupt metadata changed: %q / %v", got, err)
		}
	}
	if _, err := s.ReadVersion(ctx, "bucket", "object", "", false); err != types.ErrFileCorrupt {
		t.Fatalf("ReadVersion corrupt error = %v", err)
	}
	if err := s.WriteMetadata(ctx, "bucket", "object", fi); err != types.ErrFileCorrupt {
		t.Fatalf("WriteMetadata corrupt error = %v", err)
	}
	assertUnchanged()
	update := fi
	update.Metadata = map[string]string{"content-type": "application/octet-stream"}
	if err := s.UpdateMetadata(ctx, "bucket", "object", types.MetadataPatch{FileInfo: update}); err != types.ErrFileCorrupt {
		t.Fatalf("UpdateMetadata corrupt error = %v", err)
	}
	assertUnchanged()
	if err := s.DeleteVersion(ctx, "bucket", "object", types.FileInfo{VersionID: fi.VersionID}, false); err != types.ErrFileCorrupt {
		t.Fatalf("DeleteVersion corrupt error = %v", err)
	}
	assertUnchanged()
	if err := s.RepairMetadata(ctx, "bucket", "object", fi); err != nil {
		t.Fatalf("RepairMetadata: %v", err)
	}
	repaired, err := os.ReadFile(metaPath)
	if err != nil || !bytes.HasPrefix(repaired, []byte("OSXL")) {
		t.Fatalf("repair did not write OSXL: %v", err)
	}
	got, err := s.ReadVersion(ctx, "bucket", "object", "", false)
	if err != nil || got.VersionID != fi.VersionID {
		t.Fatalf("repaired metadata unreadable: %+v / %v", got, err)
	}
}

func TestOSXLAdapterListEmptyAndMetadataFiltering(t *testing.T) {
	var empty xlmeta.XLMetaV2
	if _, _, err := empty.ListVersions("bucket", "object"); err != types.ErrFileNotFound {
		t.Fatalf("empty ListVersions error = %v", err)
	}
	fi := adapterFixture(types.MustGetUUID())
	fi.Metadata = map[string]string{
		"content-type":                        "text/plain",
		xhttp.AmzMetaUnencryptedContentLength: "8",
		xhttp.AmzMetaUnencryptedContentMD5:    "abc",
	}
	meta := xlmeta.XLMetaV2{}
	if err := meta.AddVersion(fi); err != nil {
		t.Fatal(err)
	}
	got, err := meta.ToFileInfo("bucket", "object", fi.VersionID)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{xhttp.AmzMetaUnencryptedContentLength, xhttp.AmzMetaUnencryptedContentMD5} {
		if _, ok := got.Metadata[key]; ok {
			t.Fatalf("sensitive metadata %q leaked", key)
		}
	}
}

func TestOSXLAdapterTrimmedInlineMetaCache(t *testing.T) {
	fi := adapterFixture(types.MustGetUUID())
	fi.Size = 0
	fi.Parts = nil
	fi.Data = nil
	meta := xlmeta.XLMetaV2{}
	if err := meta.AddVersion(fi); err != nil {
		t.Fatal(err)
	}
	encoded, err := meta.AppendTo(nil)
	if err != nil {
		t.Fatal(err)
	}
	trimmed := xlmeta.TrimData(encoded)
	entry := metacache.Entry{Name: "object", Metadata: trimmed}
	if entry.IsLatestDeletemarker() {
		t.Fatal("trimmed inline object misclassified as delete marker")
	}
	got, err := entry.FileInfo("bucket")
	if err != nil || got.Size != 0 || got.Deleted {
		t.Fatalf("trimmed inline fileInfo = %+v / %v", got, err)
	}
}
