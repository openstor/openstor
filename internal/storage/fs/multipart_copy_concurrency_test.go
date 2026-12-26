// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"bytes"
	"context"
	"io"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

var fsSelfCopyPayload = []byte("self-copy completion must not deadlock")

type fsSelfCopyReadGate struct {
	reader    io.Reader
	remaining int64
	reached   chan struct{}
	release   chan struct{}
	once      sync.Once
}

func (g *fsSelfCopyReadGate) Read(p []byte) (n int, err error) {
	n, err = g.reader.Read(p)
	if n > 0 {
		g.remaining -= int64(n)
		if g.remaining == 0 {
			g.once.Do(func() { close(g.reached) })
			<-g.release
		}
	}
	return n, err
}

type fsSelfCopyFixture struct {
	fs       *FSObjects
	bucket   string
	object   string
	uploadID string
	reader   *types.GetObjectReader
	gate     *fsSelfCopyReadGate
	srcInfo  types.ObjectInfo
	part     types.CompletePart

	releaseOnce sync.Once
}

func newFSSelfCopyFixture(t *testing.T) *fsSelfCopyFixture {
	t.Helper()
	obj := initFSObjects(t.TempDir(), t)
	fs := obj.(*FSObjects)
	fs.cfg.OperationTimeout = storagelock.NewDynamicTimeout(time.Second, 100*time.Millisecond)

	const bucket = "multipart-self-copy"
	const object = "object"
	ctx := context.Background()
	if err := fs.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.PutObject(ctx, bucket, object,
		mustGetPutObjReader(t, bytes.NewReader(fsSelfCopyPayload), int64(len(fsSelfCopyPayload)), types.MD5Hash(fsSelfCopyPayload), ""),
		types.ObjectOptions{UserDefined: map[string]string{"source": "original"}}); err != nil {
		t.Fatal(err)
	}
	uploadID, err := fs.NewMultipartUpload(ctx, bucket, object, types.ObjectOptions{UserDefined: map[string]string{"initiated": "upload-metadata"}})
	if err != nil {
		t.Fatal(err)
	}

	// Completion must see a valid part while the replacement copy is still
	// streaming. Otherwise it correctly returns InvalidPart before lock nesting.
	seed, err := fs.PutObjectPart(ctx, bucket, object, uploadID.UploadID, 1,
		multipartIdentityReader(t, 1, checksum.CRC64NVME, fsSelfCopyPayload, nil, int64(len(fsSelfCopyPayload))),
		types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}

	gr, err := fs.GetObjectNInfo(ctx, bucket, object, nil, nil, types.ReadLock, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	gate := &fsSelfCopyReadGate{
		reader:    gr,
		remaining: int64(len(fsSelfCopyPayload)),
		reached:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	putReader := mustGetPutObjReader(t, gate, int64(len(fsSelfCopyPayload)), types.MD5Hash(fsSelfCopyPayload), "")
	putReader.FinalizeMetadata = func(metadata map[string]string) error {
		state, err := checksum.DecodePartState(metadata[checksum.PartStateMetadataKey])
		if err != nil {
			return err
		}
		h := checksum.CRC64NVME.New()
		_, _ = h.Write(fsSelfCopyPayload)
		part := checksum.PartChecksum{Number: 1, Size: int64(len(fsSelfCopyPayload)), Digest: h.Sum(nil)}
		for i := range state.Parts {
			if state.Parts[i].Number == 1 {
				state.Parts[i] = part
			}
		}
		encoded, err := checksum.EncodePartState(state)
		if err != nil {
			return err
		}
		metadata[checksum.PartStateMetadataKey] = encoded
		metadata["copy-finalized"] = "verified"
		return nil
	}
	srcInfo := gr.ObjInfo
	srcInfo.Reader = putReader.Reader
	srcInfo.PutObjReader = putReader

	fixture := &fsSelfCopyFixture{
		fs:       fs,
		bucket:   bucket,
		object:   object,
		uploadID: uploadID.UploadID,
		reader:   gr,
		gate:     gate,
		srcInfo:  srcInfo,
		part:     types.CompletePart{PartNumber: 1, ETag: seed.ETag, ChecksumCRC64NVME: seed.Checksum},
	}
	t.Cleanup(func() {
		fixture.releaseCopy()
		_ = gr.Close()
	})
	return fixture
}

func (f *fsSelfCopyFixture) releaseCopy() {
	f.releaseOnce.Do(func() { close(f.gate.release) })
}

func (f *fsSelfCopyFixture) startCopy(t *testing.T) <-chan error {
	t.Helper()
	result := make(chan error, 1)
	go func() {
		defer f.reader.Close()
		part, err := f.fs.CopyObjectPart(context.Background(), f.bucket, f.object, f.bucket, f.object, f.uploadID, 1,
			0, int64(len(fsSelfCopyPayload)), f.srcInfo, types.ObjectOptions{}, types.ObjectOptions{})
		if err == nil && (part.PartNumber != 1 || part.ETag != types.MD5Hash(fsSelfCopyPayload)) {
			t.Errorf("copied part = %#v, want part 1 with source ETag", part)
		}
		result <- err
	}()
	select {
	case <-f.gate.reached:
	case err := <-result:
		t.Fatalf("self-copy ended before reaching the streaming gate: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("self-copy did not reach the streaming gate")
	}
	return result
}

// waitForCompletionContention detects invalid upload-before-object ordering:
// once completion owns the upload lock while the source read lock is held, a
// probe cannot acquire that upload lock. With object-before-upload ordering,
// probes remain successful while completion waits for the reader to close.
func (f *fsSelfCopyFixture) waitForCompletionContention() {
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		probe := f.fs.newMultipartUploadLock(f.bucket, f.object, f.uploadID)
		_, err := probe.GetLock(context.Background(), storagelock.NewDynamicTimeout(20*time.Millisecond, 20*time.Millisecond))
		if err != nil {
			return
		}
		probe.Unlock()
		if time.Now().After(deadline) {
			return
		}
		runtime.Gosched()
	}
}

func TestFSSelfCopyPartWithCompletionDoesNotDeadlock(t *testing.T) {
	fixture := newFSSelfCopyFixture(t)
	copyResult := fixture.startCopy(t)

	type completeResult struct {
		info types.ObjectInfo
		err  error
	}
	completed := make(chan completeResult, 1)
	go func() {
		info, err := fixture.fs.CompleteMultipartUpload(context.Background(), fixture.bucket, fixture.object, fixture.uploadID,
			[]types.CompletePart{fixture.part}, types.ObjectOptions{})
		completed <- completeResult{info: info, err: err}
	}()

	fixture.waitForCompletionContention()
	fixture.releaseCopy()

	var copyErr error
	select {
	case copyErr = <-copyResult:
	case <-time.After(5 * time.Second):
		t.Fatal("self-copy timed out while completion held the upload lock")
	}
	var completion completeResult
	select {
	case completion = <-completed:
	case <-time.After(5 * time.Second):
		t.Fatal("completion timed out while self-copy held the source object read lock")
	}
	if copyErr != nil || completion.err != nil {
		t.Fatalf("self-copy/completion deadlock: copy error = %v, completion error = %v", copyErr, completion.err)
	}
	if completion.info.UserDefined["initiated"] != "upload-metadata" || completion.info.UserDefined["copy-finalized"] != "verified" {
		t.Fatalf("completion lost multipart metadata: %#v", completion.info.UserDefined)
	}

	reader, err := fixture.fs.GetObjectNInfo(context.Background(), fixture.bucket, fixture.object, nil, nil, types.NoLock, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	content, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read completed object: read error = %v, close error = %v", readErr, closeErr)
	}
	if !bytes.Equal(content, fsSelfCopyPayload) {
		t.Fatalf("completed object content = %q, want %q", content, fsSelfCopyPayload)
	}
	info, err := fixture.fs.GetObjectInfo(context.Background(), fixture.bucket, fixture.object, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if info.UserDefined["initiated"] != "upload-metadata" || info.UserDefined["copy-finalized"] != "verified" {
		t.Fatalf("durable object metadata = %#v", info.UserDefined)
	}
	if _, err := os.Stat(fixture.fs.getUploadIDDir(fixture.bucket, fixture.object, fixture.uploadID)); !os.IsNotExist(err) {
		t.Fatalf("completed upload directory still exists: %v", err)
	}
}

func TestFSSelfCopyPartWithAbortOrCleanupDoesNotResurrectUpload(t *testing.T) {
	for _, operation := range []string{"abort", "stale-cleanup"} {
		t.Run(operation, func(t *testing.T) {
			fixture := newFSSelfCopyFixture(t)
			copyResult := fixture.startCopy(t)
			uploadIDDir := fixture.fs.getUploadIDDir(fixture.bucket, fixture.object, fixture.uploadID)

			switch operation {
			case "abort":
				if err := fixture.fs.AbortMultipartUpload(context.Background(), fixture.bucket, fixture.object, fixture.uploadID, types.ObjectOptions{}); err != nil {
					t.Fatal(err)
				}
			case "stale-cleanup":
				ctx, cancel := context.WithCancel(context.Background())
				cleanupDone := make(chan struct{})
				go func() {
					fixture.fs.cleanupStaleUploads(ctx, time.Millisecond, 0)
					close(cleanupDone)
				}()
				deadline := time.Now().Add(5 * time.Second)
				for {
					_, err := os.Stat(uploadIDDir)
					if os.IsNotExist(err) {
						break
					}
					if time.Now().After(deadline) {
						cancel()
						<-cleanupDone
						t.Fatalf("stale cleanup did not remove upload: %v", err)
					}
					runtime.Gosched()
				}
				cancel()
				<-cleanupDone
			}

			fixture.releaseCopy()
			select {
			case err := <-copyResult:
				if _, ok := err.(types.InvalidUploadID); !ok {
					t.Fatalf("copy after %s error = %T %v, want InvalidUploadID", operation, err, err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("copy after %s did not finish", operation)
			}
			if _, err := os.Stat(uploadIDDir); !os.IsNotExist(err) {
				t.Fatalf("%s upload was resurrected: %v", operation, err)
			}
			if _, err := fixture.fs.GetMultipartInfo(context.Background(), fixture.bucket, fixture.object, fixture.uploadID, types.ObjectOptions{}); err == nil {
				t.Fatalf("%s upload metadata was resurrected", operation)
			}
		})
	}
}
