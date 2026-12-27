/*
 * OpenStor Cloud Storage, (C) 2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xlmeta"
	"github.com/openstor/openstor/pkg/osxl"
)

func securityStorage(t *testing.T) *XLStorage {
	t.Helper()
	root := t.TempDir()
	s, err := NewLocalXLStorage(root, testRuntime())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "bucket"), 0755); err != nil {
		t.Fatal(err)
	}
	return s
}

func securityFileInfo() types.FileInfo {
	return types.FileInfo{
		Volume: "bucket", Name: "object", DataDir: "c99b6572-9e2e-4b06-9d38-3c3c64c56402", ModTime: types.UTCNow(), Size: 8,
		Parts:   []types.ObjectPartInfo{{Number: 1, Size: 8}},
		Erasure: types.ErasureInfo{Algorithm: types.ErasureAlgorithm, DataBlocks: 2, ParityBlocks: 2, BlockSize: 4, Index: 1, Distribution: []int{1, 2, 3, 4}, Checksums: []types.ChecksumInfo{{PartNumber: 1, Algorithm: types.HighwayHash256S}}},
	}
}

func TestStorageSecurityPaths(t *testing.T) {
	s := securityStorage(t)
	for _, name := range []string{"bucket", "bucket/nested", types.OpenStorMetaBucket, types.OpenStorMetaTmpBucket, types.OpenStorMetaMultipartBucket, "bucket/目录/", "bucket/a..b"} {
		t.Run("valid/"+name, func(t *testing.T) {
			got, err := s.GetVolDir(name)
			if err != nil || !types.StoragePathWithin(s.diskPath, got) {
				t.Fatalf("valid volume %q rejected: %q, %v", name, got, err)
			}
		})
	}
	for _, name := range []string{"", ".", "..", "/", "../outside", "bucket/../../outside", "bucket/../other", "bucket/./object", "/absolute", `C:\outside`, `C:outside`, `bucket\..\outside`, "nul\x00path"} {
		t.Run("invalid/"+strconv.Quote(name), func(t *testing.T) {
			if _, err := s.GetVolDir(name); err == nil {
				t.Fatalf("accepted volume %q", name)
			}
		})
	}
	// Root listing/empty Delete are explicitly distinct from root aliases.
	if !types.ValidStoragePath("") {
		t.Fatal("empty object path must preserve root operations")
	}
	if _, err := s.ListDir(context.Background(), "bucket", "", -1); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(context.Background(), "bucket", "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.diskPath, "bucket")); err != nil {
		t.Fatal("root no-op removed volume:", err)
	}
}

func TestStorageSecurityBoundaryOperations(t *testing.T) {
	s := securityStorage(t)
	ctx := context.Background()
	outside := filepath.Join(s.diskPath, "bucket-other")
	if err := os.MkdirAll(outside, 0755); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(outside, "sentinel")
	if err := os.WriteFile(sentinel, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.deleteFile(filepath.Join(s.diskPath, "bucket"), sentinel, false); err == nil {
		t.Fatal("sibling-prefix deletion accepted")
	}
	fi := securityFileInfo()
	for _, name := range []string{"../bucket-other/sentinel", "folder/../../bucket-other/sentinel", ".", "/", "folder/..", `..\bucket-other\sentinel`, `C:sentinel`} {
		t.Run(strconv.Quote(name), func(t *testing.T) {
			calls := map[string]func() error{
				"write":     func() error { return s.WriteAll(ctx, "bucket", name, []byte("bad")) },
				"append":    func() error { return s.AppendFile(ctx, "bucket", name, []byte("bad")) },
				"create":    func() error { return s.CreateFile(ctx, "bucket", name, 3, strings.NewReader("bad")) },
				"read":      func() error { _, err := s.ReadAll(ctx, "bucket", name); return err },
				"read-file": func() error { _, err := s.ReadFile(ctx, "bucket", name, 0, make([]byte, 4), nil); return err },
				"stream": func() error {
					r, err := s.ReadFileStream(ctx, "bucket", name, 0, 4)
					if r != nil {
						r.Close()
					}
					return err
				},
				"delete":             func() error { return s.Delete(ctx, "bucket", name, true) },
				"metadata":           func() error { return s.WriteMetadata(ctx, "bucket", name, fi) },
				"update":             func() error { return s.UpdateMetadata(ctx, "bucket", name, types.MetadataPatch{}) },
				"read-version":       func() error { _, err := s.ReadVersion(ctx, "bucket", name, "", false); return err },
				"delete-version":     func() error { return s.DeleteVersion(ctx, "bucket", name, types.FileInfo{}, false) },
				"check":              func() error { return s.CheckParts(ctx, "bucket", name, fi) },
				"verify":             func() error { return s.VerifyFile(ctx, "bucket", name, fi) },
				"rename-source":      func() error { return s.RenameFile(ctx, "bucket", name, "bucket", "target") },
				"rename-destination": func() error { return s.RenameFile(ctx, "bucket", "source", "bucket", name) },
				"rename-data":        func() error { return s.RenameData(ctx, "bucket", "source", fi, "bucket", name) },
			}
			for operation, call := range calls {
				if err := call(); err == nil {
					t.Errorf("%s accepted %q", operation, name)
				}
			}
		})
	}
	b, err := os.ReadFile(sentinel)
	if err != nil || string(b) != "keep" {
		t.Fatalf("outside sentinel changed: %q %v", b, err)
	}
	var output bytes.Buffer
	if err := s.WalkDir(ctx, types.WalkDirOptions{Bucket: "bucket", BaseDir: "../bucket-other"}, &output); err == nil || output.Len() != 0 {
		t.Fatal("invalid walk emitted a stream")
	}
}

func TestStorageSecurityBatchPreflight(t *testing.T) {
	s := securityStorage(t)
	ctx := context.Background()
	if err := s.MakeVolBulk(ctx, "fresh-volume", "../outside"); err == nil {
		t.Fatal("invalid bulk volume accepted")
	}
	if _, err := os.Stat(filepath.Join(s.diskPath, "fresh-volume")); !os.IsNotExist(err) {
		t.Fatal("first volume created before late validation")
	}
	good := filepath.Join(s.diskPath, "bucket", "good")
	if err := os.MkdirAll(good, 0755); err != nil {
		t.Fatal(err)
	}
	errs := s.DeleteVersions(ctx, "bucket", []types.FileInfo{{Name: "good/"}, {Name: "../outside/"}})
	if len(errs) != 2 || errs[0] == nil || errs[1] == nil {
		t.Fatalf("bad batch errors: %v", errs)
	}
	if _, err := os.Stat(good); err != nil {
		t.Fatal("first entry deleted before late validation", err)
	}
	if _, err := s.NSScanner(ctx, types.DataUsageCache{Info: types.DataUsageCacheInfo{Name: "bucket"}, Cache: map[string]types.DataUsageEntry{"../outside": {}}}); err == nil {
		t.Fatal("scanner accepted body traversal")
	}
}

func TestStorageSecurityMetadata(t *testing.T) {
	s := securityStorage(t)
	ctx := context.Background()
	valid := securityFileInfo()
	partPath := filepath.Join(s.diskPath, "bucket", "object", valid.DataDir, "part.1")
	if err := os.MkdirAll(filepath.Dir(partPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(partPath, make([]byte, 4), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckParts(ctx, "bucket", "object", valid); err != nil {
		t.Fatal("valid shard rejected", err)
	}
	for name, mutate := range map[string]func(*types.FileInfo){
		"zero-block":        func(fi *types.FileInfo) { fi.Erasure.BlockSize = 0 },
		"negative-block":    func(fi *types.FileInfo) { fi.Erasure.BlockSize = -1 },
		"huge-block":        func(fi *types.FileInfo) { fi.Erasure.BlockSize = types.BlockSizeV1 + 1 },
		"zero-data":         func(fi *types.FileInfo) { fi.Erasure.DataBlocks = 0 },
		"negative-parity":   func(fi *types.FileInfo) { fi.Erasure.ParityBlocks = -1 },
		"overflow-data":     func(fi *types.FileInfo) { fi.Erasure.DataBlocks = int(^uint(0) >> 1) },
		"negative-part":     func(fi *types.FileInfo) { fi.Parts[0].Size = -1 },
		"negative-total":    func(fi *types.FileInfo) { fi.Size = -1 },
		"datadir-traversal": func(fi *types.FileInfo) { fi.DataDir = "../../outside" },
		"name-traversal":    func(fi *types.FileInfo) { fi.Name = "../outside" },
	} {
		t.Run(name, func(t *testing.T) {
			fi := securityFileInfo()
			mutate(&fi)
			if err := s.CheckParts(ctx, "bucket", "object", fi); err == nil {
				t.Fatal("CheckParts accepted invalid metadata")
			}
			if err := s.VerifyFile(ctx, "bucket", "object", fi); err == nil {
				t.Fatal("VerifyFile accepted invalid metadata")
			}
			var meta xlmeta.XLMetaV2
			if err := meta.AddVersion(fi); err == nil {
				t.Fatal("AddVersion persisted invalid metadata")
			}
			if len(meta.Entries()) != 0 {
				t.Fatal("invalid write mutated metadata")
			}
		})
	}
	if err := os.Truncate(partPath, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckParts(ctx, "bucket", "object", valid); err != types.ErrFileCorrupt {
		t.Fatalf("truncated shard reported healthy: %v", err)
	}
	var meta xlmeta.XLMetaV2
	if err := meta.AddVersion(valid); err != nil {
		t.Fatal(err)
	}
	version, err := osxl.DecodeEntry(meta.Entries()[0])
	if err != nil {
		t.Fatal(err)
	}
	badObject := *version.Object
	badObject.PartSizes = nil
	if err := (osxl.Version{Type: osxl.ObjectType, Object: &badObject}).Validate(); err == nil {
		t.Fatal("mismatched parallel arrays accepted")
	}
	badObject = *version.Object
	badObject.PartSizes = []int64{-1}
	if err := (osxl.Version{Type: osxl.ObjectType, Object: &badObject}).Validate(); err == nil {
		t.Fatal("negative persisted part accepted")
	}
	fi := securityFileInfo()
	fi.Erasure.Checksums[0].Algorithm = 0
	if err := s.VerifyFile(ctx, "bucket", "object", fi); err == nil {
		t.Fatal("unknown bitrot algorithm accepted")
	}
}
