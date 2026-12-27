package fs

import (
	"context"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestReplicationMultipartCompletionPreservesInitiationETagAbove5TiBSparseFS(t *testing.T) {
	obj, err := New(context.Background(), t.TempDir(), testConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Shutdown(context.Background())
	const bucket = "replication-completion-etag"
	if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	tc := multipartIdentityCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}
	initiated := time.Date(2026, 12, 27, 1, 2, 3, 0, time.UTC)
	opts := multipartIdentityOptions(t, tc, "", initiated)
	opts.Versioned = false
	opts.VersionSuspended = false
	opts.UserDefined["etag"] = "sparse-source-etag"
	const logicalSize = int64(5)*1024*1024*1024*1024 + 1
	initiation, err := obj.NewMultipartUpload(context.Background(), bucket, "sparse", opts)
	if err != nil {
		t.Fatal(err)
	}
	part, err := obj.PutObjectPart(context.Background(), bucket, "sparse", initiation.UploadID, 1,
		multipartIdentityReader(t, 1, checksum.CRC64NVME, []byte("x"), nil, logicalSize), types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	info, err := obj.CompleteMultipartUpload(context.Background(), bucket, "sparse", initiation.UploadID,
		[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if info.ETag != "sparse-source-etag" {
		t.Fatalf("sparse completion ETag = %q, want preserved initiation etag", info.ETag)
	}
	if info.VersionID != "" {
		t.Fatalf("unversioned sparse completion version = %q", info.VersionID)
	}
	identity, err := checksum.DecodeUploadIdentity(info.UserDefined[checksum.UploadIdentityMetadataKey])
	if err != nil || identity.VersionID != "" || identity.NullVersion {
		t.Fatalf("sparse completion identity = %+v err=%v", identity, err)
	}
}
