// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xl

import (
	"bytes"
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type blockedReadGate struct {
	armed       atomic.Bool
	started     chan struct{}
	release     chan struct{}
	startOnce   sync.Once
	releaseOnce sync.Once
}

func (g *blockedReadGate) Arm() {
	g.armed.Store(true)
}

func (g *blockedReadGate) WaitAndBlock() {
	if !g.armed.Load() {
		return
	}
	g.startOnce.Do(func() {
		close(g.started)
		<-g.release
	})
}

func (g *blockedReadGate) Release() {
	g.armed.Store(false)
	g.releaseOnce.Do(func() {
		close(g.release)
	})
}

type gatedReadStorage struct {
	types.StorageAPI
	gate *blockedReadGate
}

func (s *gatedReadStorage) ReadFile(ctx context.Context, volume, path string, offset int64, buf []byte, verifier *types.BitrotVerifier) (int64, error) {
	s.gate.WaitAndBlock()
	return s.StorageAPI.ReadFile(ctx, volume, path, offset, buf, verifier)
}

func (s *gatedReadStorage) ReadFileStream(ctx context.Context, volume, path string, offset, length int64) (io.ReadCloser, error) {
	s.gate.WaitAndBlock()
	return s.StorageAPI.ReadFileStream(ctx, volume, path, offset, length)
}

func TestGetPartProducerCleanupWaitsBeforeLocksXL(t *testing.T) {
	for _, action := range []string{"replacement", "abort"} {
		t.Run(action, func(t *testing.T) {
			roots := newMultipartIdentityXLRoots(t)
			gate := &blockedReadGate{started: make(chan struct{}), release: make(chan struct{})}
			obj := openMultipartIdentityXLWith(t, roots, func(disk types.StorageAPI) types.StorageAPI {
				return &gatedReadStorage{StorageAPI: disk, gate: gate}
			}, true)
			defer func() { _ = obj.Shutdown(context.Background()) }()

			ctx := context.Background()
			const bucket, object = "getpart-cleanup", "key"
			if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}
			initiation, _, readOpts := initGetPartXLUpload(t, obj, bucket, object, "")
			oldPayload := bytes.Repeat([]byte("old-generation-payload-"), 64)
			putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 1, oldPayload)

			gate.Arm()
			gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-gate.started:
			case <-time.After(2 * time.Second):
				gate.Release()
				t.Fatal("XL pipe producer never reached the gated disk read")
			}

			cleanupStarted := make(chan struct{})
			var observerOnce sync.Once
			gr.CleanUpFns = append(gr.CleanUpFns, func() {
				observerOnce.Do(func() { close(cleanupStarted) })
			})
			closeDone := make(chan struct{})
			go func() {
				_ = gr.Close()
				close(closeDone)
			}()
			select {
			case <-cleanupStarted:
			case <-time.After(2 * time.Second):
				gate.Release()
				t.Fatal("reader cleanup never started")
			}

			select {
			case <-closeDone:
				gate.Release()
				t.Fatal("reader cleanup released locks before the pipe producer exited")
			case <-time.After(100 * time.Millisecond):
			}

			blockedCtx, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
			switch action {
			case "replacement":
				_, err = obj.PutObjectPart(blockedCtx, bucket, object, initiation.UploadID, 1,
					multipartIdentityXLReader(t, 1, checksum.CRC64NVME, []byte("new-generation"), nil, int64(len("new-generation"))), types.ObjectOptions{})
			case "abort":
				err = obj.AbortMultipartUpload(blockedCtx, bucket, object, initiation.UploadID, types.ObjectOptions{})
			}
			cancel()
			if err == nil {
				gate.Release()
				t.Fatalf("%s succeeded while the pipe producer was still blocked", action)
			}

			gate.Release()
			select {
			case <-closeDone:
			case <-time.After(2 * time.Second):
				t.Fatal("reader cleanup deadlocked after the pipe producer was released")
			}

			switch action {
			case "replacement":
				newPayload := []byte("new-generation")
				part := putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 1, newPayload)
				gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
				if err != nil {
					t.Fatalf("re-read after replacement: %v", err)
				}
				body, info := readGetPartXL(t, gr)
				if !bytes.Equal(body, newPayload) || info.ETag != part.ETag {
					t.Fatalf("replacement read body=%q etag=%q want etag=%q", body, info.ETag, part.ETag)
				}
			case "abort":
				if err := obj.AbortMultipartUpload(ctx, bucket, object, initiation.UploadID, types.ObjectOptions{}); err != nil {
					t.Fatalf("abort after cleanup: %v", err)
				}
				if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts); err == nil {
					t.Fatal("aborted upload remained readable")
				}
			}
		})
	}
}
