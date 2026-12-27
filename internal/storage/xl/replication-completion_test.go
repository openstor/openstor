package xl

import (
	"context"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestReplicationMultipartCompletionPreservesInitiationETagAbove5TiBSparseXL(t *testing.T) {
	ctx := context.Background()
	roots := newMultipartIdentityXLRoots(t)
	obj := openMultipartIdentityXL(t, roots)
	defer obj.Shutdown(ctx)
	const bucket = "replication-completion-etag"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	tc := multipartIdentityXLCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}
	initiated := time.Date(2026, 12, 27, 1, 2, 3, 0, time.UTC)
	opts := multipartIdentityXLOptions(t, tc, "", initiated)
	opts.Versioned = false
	opts.VersionSuspended = false
	opts.UserDefined["etag"] = "sparse-source-etag"
	const logicalSize = int64(5)*1024*1024*1024*1024 + 1
	initiation, err := obj.NewMultipartUpload(ctx, bucket, "sparse", opts)
	if err != nil {
		t.Fatal(err)
	}
	part, err := obj.PutObjectPart(ctx, bucket, "sparse", initiation.UploadID, 1,
		multipartIdentityXLReader(t, 1, checksum.CRC64NVME, []byte("x"), nil, logicalSize), types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	info, err := obj.CompleteMultipartUpload(ctx, bucket, "sparse", initiation.UploadID,
		[]types.CompletePart{multipartIdentityXLCompletePart(part, checksum.CRC64NVME)}, types.ObjectOptions{})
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
