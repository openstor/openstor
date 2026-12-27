package checksum

import (
	"testing"
	"time"
)

func TestPartStateFingerprintCanonicalAndSensitive(t *testing.T) {
	if got, err := PartStateFingerprint(nil); err != nil || got != ReplicationFingerprintNone {
		t.Fatalf("nil fingerprint = %q, %v", got, err)
	}
	state := &PartState{Algorithm: CRC32, Type: FULL_OBJECT, Parts: []PartChecksum{{Number: 1, Size: 3, Digest: mustDecodeDigestForTest(t, "y/Q5Jg==")}}}
	first, err := PartStateFingerprint(state)
	if err != nil {
		t.Fatal(err)
	}
	same, err := PartStateFingerprint(&PartState{Algorithm: CRC32, Type: FULL_OBJECT, Parts: []PartChecksum{{Number: 1, Size: 3, Digest: append([]byte(nil), state.Parts[0].Digest...)}}})
	if err != nil || first != same {
		t.Fatalf("canonical fingerprint mismatch: %q %q %v", first, same, err)
	}
	changed, err := PartStateFingerprint(&PartState{Algorithm: CRC32, Type: FULL_OBJECT, Parts: []PartChecksum{{Number: 1, Size: 4, Digest: state.Parts[0].Digest}}})
	if err != nil || changed == first {
		t.Fatalf("boundary-insensitive fingerprint: %q %q %v", first, changed, err)
	}
}

func TestUploadIdentityFingerprintSemanticAndSensitive(t *testing.T) {
	if got, err := UploadIdentityFingerprint(nil); err != nil || got != ReplicationFingerprintNone {
		t.Fatalf("nil fingerprint = %q, %v", got, err)
	}
	initiated := time.Date(2026, 12, 27, 1, 2, 3, 4, time.UTC)
	base := &UploadIdentity{UploadID: "u1", Bucket: "source", Object: "key", VersionID: "11111111-1111-1111-1111-111111111111", Initiated: initiated, StorageClass: "STANDARD", Completed: true}
	first, err := UploadIdentityFingerprint(base)
	if err != nil {
		t.Fatal(err)
	}
	relocated := *base
	relocated.Bucket = "dest"
	relocated.Object = "rekey"
	relocated.StorageClass = "GLACIER"
	relocated.Encryption = map[string]string{"x": "y"}
	same, err := UploadIdentityFingerprint(&relocated)
	if err != nil || first != same {
		t.Fatalf("relocation changed fingerprint: %q %q %v", first, same, err)
	}
	for name, mutate := range map[string]func(*UploadIdentity){
		"upload":    func(i *UploadIdentity) { i.UploadID = "u2" },
		"version":   func(i *UploadIdentity) { i.VersionID = "22222222-2222-2222-2222-222222222222" },
		"null":      func(i *UploadIdentity) { i.VersionID = "null"; i.NullVersion = true },
		"initiated": func(i *UploadIdentity) { i.Initiated = initiated.Add(time.Second) },
		"completed": func(i *UploadIdentity) { i.Completed = false },
	} {
		changed := *base
		mutate(&changed)
		got, err := UploadIdentityFingerprint(&changed)
		if err != nil || got == first {
			t.Fatalf("%s change did not affect fingerprint: %q %q %v", name, first, got, err)
		}
	}
}
