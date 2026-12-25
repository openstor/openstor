package checksum

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestChecksumMetadataRoundTrip(t *testing.T) {
	want := ChecksumMetadata{
		Algorithm: SHA256,
		Type:      COMPOSITE,
		Digest:    "XMag/IGpahxquNRc0ebSkYGZswsoNVMUORyQKz1Lnv8=-3",
	}
	encoded, err := EncodeChecksumMetadata(want)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(encoded, `"version":1`) || !strings.Contains(encoded, `"algorithm":"SHA256"`) || !strings.Contains(encoded, `"type":"COMPOSITE"`) {
		t.Fatalf("checksum metadata is not versioned protocol JSON: %s", encoded)
	}
	got, err := DecodeChecksumMetadata(encoded)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("checksum metadata round trip = %+v, %v; want %+v", got, err, want)
	}
	if ChecksumMetadataKey != "X-OpenStor-Internal-S3-Checksum-V1" {
		t.Errorf("checksum metadata key = %q", ChecksumMetadataKey)
	}
}

func TestPartStateRoundTrip(t *testing.T) {
	want := PartState{
		Algorithm: CRC64NVME,
		Type:      FULL_OBJECT,
		Parts: []PartChecksum{
			{Number: 1, Size: 5, Digest: mustDecodeDigestForTest(t, "rosUhgp5mIg=")},
			{Number: 2, Size: 0, Digest: mustDecodeDigestForTest(t, "AAAAAAAAAAA=")},
			{Number: 3, Size: 5 << 30, Digest: mustDecodeDigestForTest(t, "zjb+AoVWnSA=")},
		},
	}
	encoded, err := EncodePartState(want)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(encoded, `"version":1`) || !strings.Contains(encoded, `"size":5368709120`) {
		t.Fatalf("part state does not preserve version and int64 logical size: %s", encoded)
	}
	got, err := DecodePartState(encoded)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("part state round trip = %+v, %v; want %+v", got, err, want)
	}
	if PartStateMetadataKey != "X-OpenStor-Internal-S3-Part-Checksums-V1" {
		t.Errorf("part state metadata key = %q", PartStateMetadataKey)
	}
	got.Parts[0].Digest[0] ^= 0xff
	if reflect.DeepEqual(got.Parts[0].Digest, want.Parts[0].Digest) {
		t.Fatal("decoded part digest aliases the input state")
	}
}

func TestUploadIdentityRoundTrip(t *testing.T) {
	want := UploadIdentity{
		UploadID:     "upload-123",
		Bucket:       "bucket",
		Object:       "path/to/object",
		VersionID:    "null",
		NullVersion:  true,
		Initiated:    time.Date(2026, time.December, 25, 12, 34, 56, 123456789, time.UTC),
		Encryption:   map[string]string{"algorithm": "DAREv2-HMAC-SHA256", "sealed-key": "AAECAwQ="},
		StorageClass: "STANDARD",
		Completed:    true,
	}
	encoded, err := EncodeUploadIdentity(want)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(encoded, `"version":1`) || !strings.Contains(encoded, `"nullVersion":true`) {
		t.Fatalf("upload identity is not versioned or lost null state: %s", encoded)
	}
	got, err := DecodeUploadIdentity(encoded)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("upload identity round trip = %+v, %v; want %+v", got, err, want)
	}
	if UploadIdentityMetadataKey != "X-OpenStor-Internal-S3-Upload-Identity-V1" {
		t.Errorf("upload identity metadata key = %q", UploadIdentityMetadataKey)
	}
	got.Encryption["algorithm"] = "changed"
	if want.Encryption["algorithm"] == "changed" {
		t.Fatal("decoded encryption metadata aliases the input state")
	}
}

func TestMetadataCodecsRejectInvalidVersionsAndState(t *testing.T) {
	checksumJSON, err := EncodeChecksumMetadata(ChecksumMetadata{Algorithm: CRC32, Type: FULL_OBJECT, Digest: "y/Q5Jg=="})
	if err != nil {
		t.Fatal(err)
	}
	partJSON, err := EncodePartState(PartState{Algorithm: CRC32, Type: FULL_OBJECT, Parts: []PartChecksum{{Number: 1, Size: 9, Digest: mustDecodeDigestForTest(t, "y/Q5Jg==")}}})
	if err != nil {
		t.Fatal(err)
	}
	identityJSON, err := EncodeUploadIdentity(UploadIdentity{UploadID: "id", Bucket: "bucket", Object: "object", Initiated: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		decode func() error
	}{
		{name: "checksum future version", decode: func() error {
			_, err := DecodeChecksumMetadata(strings.Replace(checksumJSON, `"version":1`, `"version":2`, 1))
			return err
		}},
		{name: "checksum trailing JSON", decode: func() error { _, err := DecodeChecksumMetadata(checksumJSON + `{}`); return err }},
		{name: "checksum bad digest", decode: func() error {
			_, err := DecodeChecksumMetadata(strings.Replace(checksumJSON, "y/Q5Jg==", "not-base64!", 1))
			return err
		}},
		{name: "checksum invalid composite", decode: func() error {
			_, err := EncodeChecksumMetadata(ChecksumMetadata{Algorithm: CRC64NVME, Type: COMPOSITE, Digest: "AAAAAAAAAAA=-1"})
			return err
		}},
		{name: "part future version", decode: func() error {
			_, err := DecodePartState(strings.Replace(partJSON, `"version":1`, `"version":2`, 1))
			return err
		}},
		{name: "part unknown algorithm", decode: func() error {
			_, err := DecodePartState(strings.Replace(partJSON, `"algorithm":"CRC32"`, `"algorithm":"ROT13"`, 1))
			return err
		}},
		{name: "part bad digest", decode: func() error {
			_, err := EncodePartState(PartState{Algorithm: CRC32, Type: FULL_OBJECT, Parts: []PartChecksum{{Number: 1, Size: 1, Digest: []byte{1}}}})
			return err
		}},
		{name: "identity future version", decode: func() error {
			_, err := DecodeUploadIdentity(strings.Replace(identityJSON, `"version":1`, `"version":2`, 1))
			return err
		}},
		{name: "identity missing upload ID", decode: func() error {
			_, err := EncodeUploadIdentity(UploadIdentity{Bucket: "bucket", Object: "object", Initiated: time.Now().UTC()})
			return err
		}},
		{name: "identity unknown field", decode: func() error {
			_, err := DecodeUploadIdentity(strings.TrimSuffix(identityJSON, "}") + `,"unexpected":true}`)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.decode(); err == nil {
				t.Fatal("invalid metadata was accepted")
			}
		})
	}
}

func mustDecodeDigestForTest(t *testing.T, encoded string) []byte {
	t.Helper()
	digest, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}
