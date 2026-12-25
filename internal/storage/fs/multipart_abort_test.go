// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
)

func TestFSPutObjectPartAbortDuringFinalizationDoesNotResurrectUpload(t *testing.T) {
	for _, tc := range []struct {
		name               string
		forceRenameFailure bool
	}{
		{name: "metadata-publication"},
		{name: "rename-rollback", forceRenameFailure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs, bucket, object, uploadID, _ := newFSFinalizationUpload(t)
			ctx := context.Background()
			payload := []byte("abort-during-finalization")
			uploadIDDir := fs.getUploadIDDir(bucket, object, uploadID)
			partPath := types.PathJoin(uploadIDDir, fs.encodePartFile(1, types.MD5Hash(payload), int64(len(payload))))

			abortReturned := make(chan struct{})
			var abortErr error
			abortBeforeFinalize := false
			reader := finalizedFSPartReader(t, payload, func(metadata map[string]string) error {
				go func() {
					abortErr = fs.AbortMultipartUpload(ctx, bucket, object, uploadID, types.ObjectOptions{})
					close(abortReturned)
				}()

				// Without a shared lock, abort completes here and removes the upload
				// before metadata publication. With the required lock, the bounded
				// fallback lets finalization linearize first instead of deadlocking.
				select {
				case <-abortReturned:
					abortBeforeFinalize = true
				case <-time.After(250 * time.Millisecond):
				}

				if tc.forceRenameFailure {
					if err := os.MkdirAll(partPath, 0755); err != nil {
						return err
					}
				}
				metadata["aborted"] = "must-not-resurrect"
				return nil
			})

			_, partErr := fs.PutObjectPart(ctx, bucket, object, uploadID, 1, reader, types.ObjectOptions{})
			<-abortReturned
			if abortErr != nil {
				t.Fatalf("abort multipart upload: %v", abortErr)
			}
			if abortBeforeFinalize && partErr == nil {
				t.Fatal("part committed after abort had already removed the upload")
			}
			if !abortBeforeFinalize && !tc.forceRenameFailure && partErr != nil {
				t.Fatalf("finalization before abort failed: %v", partErr)
			}
			if tc.forceRenameFailure && partErr == nil {
				t.Fatal("forced part rename failure unexpectedly succeeded")
			}

			entries, err := os.ReadDir(uploadIDDir)
			if !os.IsNotExist(err) {
				t.Fatalf("aborted upload directory still exists (entries %v, error %v)", entries, err)
			}
			if _, err := fs.GetMultipartInfo(ctx, bucket, object, uploadID, types.ObjectOptions{}); err == nil {
				t.Fatal("aborted upload metadata is still readable")
			}
		})
	}
}
