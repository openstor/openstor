// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
)

func newFSFinalizationUpload(t *testing.T) (*FSObjects, string, string, string, string) {
	t.Helper()
	obj := initFSObjects(t.TempDir(), t)
	fs := obj.(*FSObjects)
	const bucket = "multipart-finalization"
	const object = "object"
	ctx := context.Background()
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	uploadID, err := obj.NewMultipartUpload(ctx, bucket, object, types.ObjectOptions{UserDefined: map[string]string{"initial": "preserved"}})
	if err != nil {
		t.Fatal(err)
	}
	metadataPath := types.PathJoin(fs.getUploadIDDir(bucket, object, uploadID.UploadID), fs.metaJSONFile)
	return fs, bucket, object, uploadID.UploadID, metadataPath
}

func finalizedFSPartReader(t *testing.T, data []byte, finalize func(map[string]string) error) *types.PutObjReader {
	t.Helper()
	reader := mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), types.MD5Hash(data), "")
	reader.FinalizeMetadata = finalize
	return reader
}

func readFSFinalizationMetadata(t *testing.T, metadataPath string) fsMetaV1 {
	t.Helper()
	raw, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	var metadata fsMetaV1
	if err := json.Unmarshal(raw, &metadata); err != nil {
		t.Fatalf("metadata is not complete JSON: %v\n%s", err, raw)
	}
	return metadata
}

func TestFSPutObjectPartFinalizationConcurrentWriters(t *testing.T) {
	fs, bucket, object, uploadID, metadataPath := newFSFinalizationUpload(t)
	start := make(chan struct{})
	secondFinalizer := make(chan struct{})
	var finalizerCalls atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for index := 1; index <= 2; index++ {
		partID := index
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			reader := finalizedFSPartReader(t, []byte(fmt.Sprintf("part-%d", partID)), func(metadata map[string]string) error {
				metadata[fmt.Sprintf("part-%d", partID)] = "present"
				if finalizerCalls.Add(1) == 1 {
					select {
					case <-secondFinalizer:
					case <-time.After(250 * time.Millisecond):
					}
				} else {
					close(secondFinalizer)
				}
				return nil
			})
			_, err := fs.PutObjectPart(context.Background(), bucket, object, uploadID, partID, reader, types.ObjectOptions{})
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	metadata := readFSFinalizationMetadata(t, metadataPath)
	for _, key := range []string{"initial", "part-1", "part-2"} {
		if _, ok := metadata.Meta[key]; !ok {
			t.Fatalf("concurrent finalization lost %q: %#v", key, metadata.Meta)
		}
	}
}

func TestFSPutObjectPartFinalizationNeverExposesPartialJSON(t *testing.T) {
	fs, bucket, object, uploadID, metadataPath := newFSFinalizationUpload(t)
	stop := make(chan struct{})
	invalid := make(chan error, 1)
	var readers sync.WaitGroup
	readers.Add(1)
	go func() {
		defer readers.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			raw, err := os.ReadFile(metadataPath)
			if err != nil {
				invalid <- err
				return
			}
			var metadata fsMetaV1
			if err := json.Unmarshal(raw, &metadata); err != nil {
				invalid <- fmt.Errorf("reader observed partial metadata: %w (%d bytes)", err, len(raw))
				return
			}
		}
	}()
	defer func() {
		close(stop)
		readers.Wait()
	}()

	for partID := 1; partID <= 4; partID++ {
		reader := finalizedFSPartReader(t, []byte("payload"), func(metadata map[string]string) error {
			metadata["large"] = strings.Repeat("x", 16<<20)
			return nil
		})
		if _, err := fs.PutObjectPart(context.Background(), bucket, object, uploadID, partID, reader, types.ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-invalid:
			t.Fatal(err)
		default:
		}
	}
	select {
	case err := <-invalid:
		t.Fatal(err)
	default:
	}
}

func TestFSPutObjectPartFinalizationRenameFailureRestoresMetadata(t *testing.T) {
	fs, bucket, object, uploadID, metadataPath := newFSFinalizationUpload(t)
	original, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("rename-failure")
	partPath := types.PathJoin(fs.getUploadIDDir(bucket, object, uploadID), fs.encodePartFile(1, types.MD5Hash(payload), int64(len(payload))))
	if err := os.Mkdir(partPath, 0755); err != nil {
		t.Fatal(err)
	}
	reader := finalizedFSPartReader(t, payload, func(metadata map[string]string) error {
		metadata["failed-part"] = "must-not-remain"
		return nil
	})
	if _, err := fs.PutObjectPart(context.Background(), bucket, object, uploadID, 1, reader, types.ObjectOptions{}); err == nil {
		t.Fatal("part rename unexpectedly succeeded")
	}
	after, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, original) {
		t.Fatalf("failed part commit changed durable metadata:\nbefore: %s\nafter:  %s", original, after)
	}
}

func TestFSPutObjectPartFinalizationWriteFailureLeavesNoPart(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission-denied injection requires a non-root user")
	}
	fs, bucket, object, uploadID, metadataPath := newFSFinalizationUpload(t)
	original, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	uploadIDDir := fs.getUploadIDDir(bucket, object, uploadID)
	defer func() {
		_ = os.Chmod(uploadIDDir, 0755)
		_ = os.Chmod(metadataPath, 0644)
	}()
	reader := finalizedFSPartReader(t, []byte("write-failure"), func(metadata map[string]string) error {
		metadata["failed-write"] = "must-not-commit-part"
		if err := os.Chmod(metadataPath, 0400); err != nil {
			return err
		}
		return os.Chmod(uploadIDDir, 0500)
	})
	if _, err := fs.PutObjectPart(context.Background(), bucket, object, uploadID, 1, reader, types.ObjectOptions{}); err == nil {
		t.Fatal("metadata write unexpectedly succeeded")
	}
	after, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, original) {
		t.Fatalf("failed metadata write changed durable metadata:\nbefore: %s\nafter:  %s", original, after)
	}
	entries, err := types.ReadDir(uploadIDDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry != fs.metaJSONFile {
			t.Fatalf("failed metadata write committed part file %q", entry)
		}
	}
}
