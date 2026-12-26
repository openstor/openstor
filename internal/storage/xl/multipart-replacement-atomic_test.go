// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xl

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type multipartReplacementFaultDisk struct {
	types.StorageAPI
	uploadIDPath             string
	failMetadataWrites       int32
	failMetadataWritesByDisk map[int]int32
	diskIndex                int
	failDataRename           bool
	failRestoreRename        bool
	metadataAttempts         atomic.Int32
	partRenames              atomic.Int32
}

func (d *multipartReplacementFaultDisk) WriteMetadata(ctx context.Context, volume, path string, fi types.FileInfo) error {
	if volume == types.OpenStorMetaMultipartBucket && path == d.uploadIDPath {
		limit := d.failMetadataWrites
		if configured, ok := d.failMetadataWritesByDisk[d.diskIndex]; ok {
			limit = configured
		}
		if limit > 0 && d.metadataAttempts.Add(1) <= limit {
			return types.ErrDiskNotFound
		}
	}
	return d.StorageAPI.WriteMetadata(ctx, volume, path, fi)
}

func (d *multipartReplacementFaultDisk) RenameFile(ctx context.Context, srcVolume, srcPath, dstVolume, dstPath string) error {
	if srcVolume == types.OpenStorMetaTmpBucket && dstVolume == types.OpenStorMetaMultipartBucket {
		switch d.partRenames.Add(1) {
		case 1:
			if d.failDataRename {
				return types.ErrDiskNotFound
			}
		case 2:
			if d.failRestoreRename {
				return types.ErrDiskNotFound
			}
		}
	}
	return d.StorageAPI.RenameFile(ctx, srcVolume, srcPath, dstVolume, dstPath)
}

func multipartReplacementErasure(t *testing.T, obj types.ObjectLayer) *ErasureObjects {
	t.Helper()
	pools, ok := obj.(*ErasureServerPools)
	if !ok || len(pools.ServerPools) != 1 || len(pools.ServerPools[0].Sets) != 1 {
		t.Fatalf("unexpected test topology %T", obj)
	}
	return pools.ServerPools[0].Sets[0]
}

func multipartGenerationMetadataXL(t *testing.T, er *ErasureObjects, bucket, object, uploadID string) (types.FileInfo, []types.FileInfo, []types.StorageAPI) {
	t.Helper()
	ctx := context.Background()
	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)
	metadata, errs := ReadAllFileInfo(ctx, er.getDisks(), types.OpenStorMetaMultipartBucket, uploadIDPath, "", true)
	readQuorum, _, err := er.rt.ObjectQuorumFromMeta(ctx, metadata, errs, er.defaultParityCount)
	if err != nil {
		t.Fatal(err)
	}
	if reduced := types.ReduceReadQuorumErrs(ctx, errs, objectOpIgnoredErrs(), readQuorum); reduced != nil {
		t.Fatal(reduced)
	}
	onlineDisks, modTime, dataDir := ListOnlineDisks(er.getDisks(), metadata, errs)
	fi, err := PickValidFileInfo(ctx, metadata, modTime, dataDir, readQuorum)
	if err != nil {
		t.Fatal(err)
	}
	return fi, metadata, onlineDisks
}

func readMultipartGenerationXL(t *testing.T, er *ErasureObjects, bucket, object, uploadID string) []byte {
	t.Helper()
	return readMultipartGenerationExcludingDiskXL(t, er, bucket, object, uploadID, -1)
}

func readMultipartGenerationExcludingDiskXL(t *testing.T, er *ErasureObjects, bucket, object, uploadID string, excludedDisk int) []byte {
	t.Helper()
	fi, metadata, onlineDisks := multipartGenerationMetadataXL(t, er, bucket, object, uploadID)
	if excludedDisk >= 0 {
		onlineDisks[excludedDisk] = nil
	}
	var size int64
	for _, part := range fi.Parts {
		size += part.Size
	}
	fi.Size = size
	var decoded bytes.Buffer
	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)
	if err := er.getObjectWithFileInfo(context.Background(), types.OpenStorMetaMultipartBucket, uploadIDPath, 0, size, &decoded, fi, metadata, onlineDisks); err != nil {
		t.Fatal(err)
	}
	return decoded.Bytes()
}

func multipartBackupDirsOnDiskXL(t *testing.T, er *ErasureObjects, diskIndex int, partSuffix string) []string {
	t.Helper()
	ctx := context.Background()
	disk := er.getDisks()[diskIndex]
	entries, err := disk.ListDir(ctx, types.OpenStorMetaTmpBucket, "", -1)
	if err != nil {
		if err == types.ErrFileNotFound || err == types.ErrVolumeNotFound {
			return nil
		}
		t.Fatal(err)
	}
	var dirs []string
	for _, entry := range entries {
		partEntries, err := disk.ListDir(ctx, types.OpenStorMetaTmpBucket, entry, -1)
		if err != nil {
			continue
		}
		for _, name := range partEntries {
			if name == partSuffix {
				dirs = append(dirs, entry)
				break
			}
		}
	}
	return dirs
}

func multipartBackupDirsByDiskXL(t *testing.T, er *ErasureObjects, partSuffix string) map[int][]string {
	t.Helper()
	backups := make(map[int][]string)
	for i := range er.getDisks() {
		if dirs := multipartBackupDirsOnDiskXL(t, er, i, partSuffix); len(dirs) > 0 {
			backups[i] = dirs
		}
	}
	return backups
}

func readMultipartBackupGenerationXL(t *testing.T, er *ErasureObjects, bucket, object, uploadID, backupDir string) []byte {
	t.Helper()
	ctx := context.Background()
	fi, metadata, onlineDisks := multipartGenerationMetadataXL(t, er, bucket, object, uploadID)
	for i := range metadata {
		if metadata[i].IsValid() {
			metadata[i].DataDir = backupDir
		}
	}
	fi.DataDir = backupDir
	var size int64
	for _, part := range fi.Parts {
		size += part.Size
	}
	fi.Size = size
	var decoded bytes.Buffer
	if err := er.getObjectWithFileInfo(ctx, types.OpenStorMetaTmpBucket, "", 0, size, &decoded, fi, metadata, onlineDisks); err != nil {
		t.Fatal(err)
	}
	return decoded.Bytes()
}

func TestMultipartIdentityXLReplacementFailureAtomicity(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		metadataFailWrites       int32
		metadataFailWritesByDisk map[int]int32
		failDataRenameDisks      map[int]bool
		failRestoreRenameDisk    map[int]bool
		expectErr                bool
		expectOldAtPath          bool
		expectBackup             bool
		expectPartialBackup      bool
	}{
		{name: "successful-new-generation"},
		{name: "failed-replacement-metadata-write", metadataFailWrites: 1, expectErr: true, expectOldAtPath: true},
		{name: "failed-data-rename-restores-old-generation", failDataRenameDisks: map[int]bool{0: true, 1: true}, expectErr: true, expectOldAtPath: true},
		{name: "failed-data-rename-and-restore-preserves-backup", failDataRenameDisks: map[int]bool{0: true, 1: true}, failRestoreRenameDisk: map[int]bool{0: true, 1: true}, expectErr: true, expectBackup: true},
		{name: "failed-metadata-write-and-restore-preserves-backup", metadataFailWrites: 1, failRestoreRenameDisk: map[int]bool{0: true, 1: true}, expectErr: true, expectBackup: true},
		{name: "failed-metadata-restore-preserves-backup", metadataFailWrites: 2, expectErr: true, expectBackup: true},
		{name: "mixed-metadata-write-and-restore-outcomes-preserves-backup", metadataFailWritesByDisk: map[int]int32{0: 2, 1: 2}, expectErr: true, expectBackup: true},
		{name: "partial-metadata-write-byte-restore-preserves-backup", metadataFailWrites: 1, failRestoreRenameDisk: map[int]bool{0: true}, expectErr: true, expectBackup: true, expectPartialBackup: true},
		{name: "partial-data-rename-byte-restore-preserves-backup", failDataRenameDisks: map[int]bool{0: true, 1: true}, failRestoreRenameDisk: map[int]bool{0: true}, expectErr: true, expectBackup: true, expectPartialBackup: true},
		{name: "partial-byte-restore-on-last-disk-preserves-backup-and-blocks-completion", metadataFailWrites: 1, failRestoreRenameDisk: map[int]bool{3: true}, expectErr: true, expectBackup: true, expectPartialBackup: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := openMultipartIdentityXL(t, newMultipartIdentityXLRoots(t))
			defer obj.Shutdown(context.Background())
			er := multipartReplacementErasure(t, obj)
			const bucket = "multipart-replacement"
			const object = "object"
			ctx := context.Background()
			if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}
			initiation, err := obj.NewMultipartUpload(ctx, bucket, object, multipartIdentityXLOptions(t, multipartIdentityXLCase{
				algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT,
			}, types.NullVersionID, time.Now().UTC()))
			if err != nil {
				t.Fatal(err)
			}
			oldPayload := []byte("old-generation-bytes")
			oldPart, err := obj.PutObjectPart(ctx, bucket, object, initiation.UploadID, 1, multipartIdentityXLReader(t, 1, checksum.CRC64NVME, oldPayload, nil, int64(len(oldPayload))), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}

			originalDisks := er.getDisks()
			uploadIDPath := er.getUploadIDDir(bucket, object, initiation.UploadID)
			wrapped := make([]types.StorageAPI, len(originalDisks))
			for i, disk := range originalDisks {
				wrapped[i] = &multipartReplacementFaultDisk{
					StorageAPI: disk, uploadIDPath: uploadIDPath,
					failMetadataWrites:       tc.metadataFailWrites,
					failMetadataWritesByDisk: tc.metadataFailWritesByDisk,
					diskIndex:                i,
					failDataRename:           tc.failDataRenameDisks[i],
					failRestoreRename:        tc.failRestoreRenameDisk[i],
				}
			}
			er.DisksFn = func() []types.StorageAPI { return wrapped }
			defer func() { er.DisksFn = func() []types.StorageAPI { return originalDisks } }()

			newPayload := []byte("new-generation-bytes-with-a-different-length")
			newPart, replaceErr := obj.PutObjectPart(ctx, bucket, object, initiation.UploadID, 1, multipartIdentityXLReader(t, 1, checksum.CRC64NVME, newPayload, nil, int64(len(newPayload))), types.ObjectOptions{})
			if tc.expectErr && replaceErr == nil {
				t.Fatal("replacement unexpectedly succeeded despite injected fault")
			}
			if !tc.expectErr && replaceErr != nil {
				t.Fatal(replaceErr)
			}

			wantPayload := newPayload
			wantPart := newPart
			if tc.expectErr {
				wantPayload = oldPayload
				wantPart = oldPart
			}
			listed, err := obj.ListObjectParts(ctx, bucket, object, initiation.UploadID, 0, 10, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(listed.Parts) != 1 || listed.Parts[0].ETag != wantPart.ETag || listed.Parts[0].Checksum != wantPart.Checksum {
				t.Fatalf("fresh part metadata = %+v, want ETag %q checksum %q", listed.Parts, wantPart.ETag, wantPart.Checksum)
			}

			backupsByDisk := multipartBackupDirsByDiskXL(t, er, "part.1")
			if tc.expectBackup {
				if len(backupsByDisk) == 0 {
					t.Fatal("no backup directories retained for recovery")
				}
				if tc.expectPartialBackup {
					if len(backupsByDisk) != 1 {
						t.Fatalf("partial restoration backup disks = %v, want exactly the failed restore disk", backupsByDisk)
					}
					for _, dirs := range backupsByDisk {
						if len(dirs) != 1 {
							t.Fatalf("partial restoration backup directories = %v, want one preserved recovery generation", dirs)
						}
					}
					var failedRestoreDisk int
					for diskIndex := range backupsByDisk {
						failedRestoreDisk = diskIndex
					}
					if got := readMultipartGenerationExcludingDiskXL(t, er, bucket, object, initiation.UploadID, failedRestoreDisk); !bytes.Equal(got, oldPayload) {
						t.Fatalf("active old-generation bytes = %q, want %q", got, oldPayload)
					}
				} else {
					if len(backupsByDisk) != len(originalDisks) {
						t.Fatalf("backup disks = %v, want backup on every disk", backupsByDisk)
					}
					for _, dirs := range backupsByDisk {
						if len(dirs) != 1 {
							t.Fatalf("backup directories = %v, want one preserved recovery generation", dirs)
						}
						if got := readMultipartBackupGenerationXL(t, er, bucket, object, initiation.UploadID, dirs[0]); !bytes.Equal(got, oldPayload) {
							t.Fatalf("preserved backup bytes = %q, want %q", got, oldPayload)
						}
					}
				}
			} else {
				if len(backupsByDisk) != 0 {
					t.Fatalf("backup directories = %v, want cleanup after committed or restored generation", backupsByDisk)
				}
			}
			if tc.expectOldAtPath || !tc.expectErr {
				if got := readMultipartGenerationXL(t, er, bucket, object, initiation.UploadID); !bytes.Equal(got, wantPayload) {
					t.Fatalf("fresh part bytes = %q, want %q", got, wantPayload)
				}
			}

			if tc.expectErr {
				if _, badCompletionErr := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID, []types.CompletePart{
					multipartIdentityXLCompletePart(newPart, checksum.CRC64NVME),
				}, types.ObjectOptions{VersionSuspended: true}); badCompletionErr == nil {
					t.Fatal("failed replacement committed the rejected new generation")
				}
				if _, statErr := obj.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{}); !types.IsErrObjectNotFound(types.ToObjectErr(statErr, bucket, object)) {
					t.Fatalf("rejected replacement completion created an object: %v", statErr)
				}
			}
			if tc.expectBackup {
				if _, oldCompletionErr := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID, []types.CompletePart{
					multipartIdentityXLCompletePart(oldPart, checksum.CRC64NVME),
				}, types.ObjectOptions{VersionSuspended: true}); oldCompletionErr == nil {
					t.Fatal("failed replacement allowed old-ETag completion to commit an inconsistent generation")
				}
				if _, statErr := obj.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{}); !types.IsErrObjectNotFound(types.ToObjectErr(statErr, bucket, object)) {
					t.Fatalf("failed old-ETag completion created an object: %v", statErr)
				}
				listedAfter, err := obj.ListObjectParts(ctx, bucket, object, initiation.UploadID, 0, 10, types.ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if len(listedAfter.Parts) != 1 || listedAfter.Parts[0].ETag != oldPart.ETag || listedAfter.Parts[0].Checksum != oldPart.Checksum {
					t.Fatalf("old metadata after failed completions = %+v, want ETag %q checksum %q", listedAfter.Parts, oldPart.ETag, oldPart.Checksum)
				}
				backupsAfter := multipartBackupDirsByDiskXL(t, er, "part.1")
				if len(backupsAfter) != len(backupsByDisk) {
					t.Fatalf("backup disks after failed completions = %v, want %v", backupsAfter, backupsByDisk)
				}
				return
			}

			if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID, []types.CompletePart{
				multipartIdentityXLCompletePart(wantPart, checksum.CRC64NVME),
			}, types.ObjectOptions{VersionSuspended: true}); err != nil {
				t.Fatalf("completion of the consistent generation failed: %v", err)
			}
			var decoded bytes.Buffer
			if err := er.getObject(ctx, bucket, object, 0, -1, &decoded, types.ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(decoded.Bytes(), wantPayload) {
				t.Fatalf("completed bytes = %q, want %q", decoded.Bytes(), wantPayload)
			}
		})
	}
}
