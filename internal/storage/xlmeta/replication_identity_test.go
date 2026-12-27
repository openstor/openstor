package xlmeta

import (
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestToObjectInfoDoesNotMaskStaleUploadIdentityVersion(t *testing.T) {
	versionA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	versionB := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	identity, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
		UploadID: "stale", Bucket: "bucket", Object: "object", VersionID: versionB,
		Initiated: time.Date(2026, 12, 27, 1, 2, 3, 0, time.UTC), Completed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	fi := types.FileInfo{VersionID: versionA, Metadata: map[string]string{checksum.UploadIdentityMetadataKey: identity}}
	info := ToObjectInfo(fi, "bucket", "object", ToObjectInfoOptions{Versioned: true, DefaultStorageClass: "STANDARD"})
	if info.VersionID != versionA {
		t.Fatalf("stale identity masked authoritative version: got %q want %q", info.VersionID, versionA)
	}
}
