package multipart

import (
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestLogicalPartStateIdentityRequiresExpectedVersion(t *testing.T) {
	raw := []byte{1, 2, 3, 4}
	partState, err := checksum.EncodePartState(checksum.PartState{
		Algorithm: checksum.CRC32C, Type: checksum.FULL_OBJECT,
		Parts: []checksum.PartChecksum{{Number: 1, Size: 4, Digest: raw}, {Number: 2, Size: 5, Digest: raw}},
	})
	if err != nil {
		t.Fatal(err)
	}
	versionA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	versionB := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	identity, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
		UploadID: "upload-a", Bucket: "bucket", Object: "object", VersionID: versionA,
		Initiated: time.Date(2026, 12, 27, 1, 2, 3, 0, time.UTC), Completed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]string{
		checksum.PartStateMetadataKey:        partState,
		checksum.UploadIdentityMetadataKey:   identity,
		checksum.LogicalPartStateMetadataKey: checksum.LogicalPartStateMarker(partState),
	}
	if err := checksum.ValidateLogicalPartStateIdentity(metadata, "bucket", "object", versionA); err != nil {
		t.Fatalf("matching version identity rejected: %v", err)
	}
	if err := checksum.ValidateLogicalPartStateIdentity(metadata, "bucket", "object"); err != nil {
		t.Fatalf("unversioned helper call rejected valid identity: %v", err)
	}
	if err := checksum.ValidateLogicalPartStateIdentity(metadata, "bucket", "object", versionB); err == nil {
		t.Fatal("stale cross-version identity was accepted")
	}
	metadata[checksum.UploadIdentityMetadataKey] = mustEncodeIdentity(t, checksum.UploadIdentity{
		UploadID: "upload-null", Bucket: "bucket", Object: "object", VersionID: types.NullVersionID,
		NullVersion: true, Initiated: time.Date(2026, 12, 27, 1, 2, 3, 0, time.UTC), Completed: true,
	})
	if err := checksum.ValidateLogicalPartStateIdentity(metadata, "bucket", "object", ""); err == nil {
		t.Fatal("null identity was accepted for empty version")
	}
}

func mustEncodeIdentity(t *testing.T, identity checksum.UploadIdentity) string {
	t.Helper()
	encoded, err := checksum.EncodeUploadIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
