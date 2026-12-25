package checksum

import (
	"encoding/base64"
	"testing"
)

func TestCompositePublishedVectors(t *testing.T) {
	for _, vector := range publishedVectors {
		t.Run(vector.name, func(t *testing.T) {
			parts := []PartChecksum{
				{Number: 3, Size: 5, Digest: digestForTest(t, vector.algorithm, []byte("omega"))},
				{Number: 1, Size: 5, Digest: digestForTest(t, vector.algorithm, []byte("alpha"))},
				{Number: 2, Size: 0, Digest: digestForTest(t, vector.algorithm, nil)},
			}
			got, err := vector.algorithm.Composite(parts)
			if vector.algorithm == CRC64NVME {
				if got != "" || err == nil {
					t.Fatalf("CRC64NVME composite = %q, %v; want rejection", got, err)
				}
				return
			}
			if err != nil || got != vector.composite {
				t.Fatalf("composite = %q, %v; want published vector %q", got, err, vector.composite)
			}
			if parts[0].Number != 3 || parts[1].Number != 1 || parts[2].Number != 2 {
				t.Fatalf("Composite mutated caller part order: %+v", parts)
			}
		})
	}
}

func TestFullObjectMatchesDirectHashForEveryPublishedVector(t *testing.T) {
	long := publishedLongData()
	for _, vector := range publishedVectors[:3] {
		t.Run(vector.name, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				data []byte
				want string
			}{
				{name: "empty", data: nil, want: vector.empty},
				{name: "check", data: []byte("123456789"), want: vector.check},
				{name: "long", data: long, want: vector.long},
				{name: "streaming", data: []byte("streamed OpenStor checksum data"), want: vector.stream},
			} {
				t.Run(tc.name, func(t *testing.T) {
					third := len(tc.data) / 3
					twoThirds := 2 * len(tc.data) / 3
					boundaries := []int{0, 0, third, third, twoThirds, len(tc.data)}
					parts := make([]PartChecksum, 0, len(boundaries)-1)
					for i := 1; i < len(boundaries); i++ {
						data := tc.data[boundaries[i-1]:boundaries[i]]
						parts = append(parts, PartChecksum{Number: i, Size: int64(len(data)), Digest: digestForTest(t, vector.algorithm, data)})
					}
					for left, right := 0, len(parts)-1; left < right; left, right = left+1, right-1 {
						parts[left], parts[right] = parts[right], parts[left]
					}
					got, err := vector.algorithm.FullObject(parts)
					if err != nil || got != tc.want {
						t.Fatalf("full object = %q, %v; want direct hash %q", got, err, tc.want)
					}
					single, err := vector.algorithm.FullObject([]PartChecksum{{Number: 1, Size: int64(len(tc.data)), Digest: digestForTest(t, vector.algorithm, tc.data)}})
					if err != nil || single != tc.want {
						t.Errorf("single-part full object = %q, %v; want %q", single, err, tc.want)
					}
				})
			}
		})
	}
}

func TestFullObjectLinearizesLogicalSizeBeyondFourGiB(t *testing.T) {
	const largeSize = int64(5 << 30)
	for _, tc := range []struct {
		algorithm Algorithm
		large     string
		tail      string
		want      string
	}{
		{algorithm: CRC32, large: "GTg4ww==", tail: "fDe0XQ==", want: "QUNVpg=="},
		{algorithm: CRC32C, large: "LMX21g==", tail: "B21LrQ==", want: "6119cQ=="},
		{algorithm: CRC64NVME, large: "zjb+AoVWnSA=", tail: "sAra2CkCEgw=", want: "tPv6sUwDMQA="},
	} {
		t.Run(tc.algorithm.String(), func(t *testing.T) {
			large, err := base64.StdEncoding.DecodeString(tc.large)
			if err != nil {
				t.Fatal(err)
			}
			tail, err := base64.StdEncoding.DecodeString(tc.tail)
			if err != nil {
				t.Fatal(err)
			}
			got, err := tc.algorithm.FullObject([]PartChecksum{
				{Number: 2, Size: 4, Digest: tail},
				{Number: 1, Size: largeSize, Digest: large},
			})
			if err != nil || got != tc.want {
				t.Fatalf("5 GiB full object = %q, %v; want direct streamed hash %q", got, err, tc.want)
			}
		})
	}
}

func TestMultipartRejectsInvalidInput(t *testing.T) {
	validSHA := PartChecksum{Number: 1, Size: 1, Digest: digestForTest(t, SHA256, []byte("x"))}
	validCRC := PartChecksum{Number: 1, Size: 1, Digest: digestForTest(t, CRC32, []byte("x"))}
	for _, tc := range []struct {
		name      string
		algorithm Algorithm
		parts     []PartChecksum
	}{
		{name: "no parts", algorithm: SHA256},
		{name: "unknown algorithm", algorithm: Algorithm(999), parts: []PartChecksum{validSHA}},
		{name: "zero part number", algorithm: SHA256, parts: []PartChecksum{{Number: 0, Size: 1, Digest: validSHA.Digest}}},
		{name: "negative size", algorithm: SHA256, parts: []PartChecksum{{Number: 1, Size: -1, Digest: validSHA.Digest}}},
		{name: "short digest", algorithm: SHA256, parts: []PartChecksum{{Number: 1, Size: 1, Digest: []byte{1}}}},
		{name: "duplicate parts", algorithm: SHA256, parts: []PartChecksum{validSHA, validSHA}},
	} {
		t.Run("composite/"+tc.name, func(t *testing.T) {
			if got, err := tc.algorithm.Composite(tc.parts); got != "" || err == nil {
				t.Errorf("Composite = %q, %v; want rejection", got, err)
			}
		})
	}
	for _, tc := range []struct {
		name      string
		algorithm Algorithm
		parts     []PartChecksum
	}{
		{name: "no parts", algorithm: CRC32},
		{name: "SHA256 unsupported", algorithm: SHA256, parts: []PartChecksum{validSHA}},
		{name: "MD5 unsupported", algorithm: MD5, parts: []PartChecksum{{Number: 1, Size: 1, Digest: digestForTest(t, MD5, []byte("x"))}}},
		{name: "XXH3 unsupported", algorithm: XXHASH3, parts: []PartChecksum{{Number: 1, Size: 1, Digest: digestForTest(t, XXHASH3, []byte("x"))}}},
		{name: "negative size", algorithm: CRC32, parts: []PartChecksum{{Number: 1, Size: -1, Digest: validCRC.Digest}}},
		{name: "short digest", algorithm: CRC32, parts: []PartChecksum{{Number: 1, Size: 1, Digest: []byte{1}}}},
		{name: "duplicate parts", algorithm: CRC32, parts: []PartChecksum{validCRC, validCRC}},
	} {
		t.Run("full-object/"+tc.name, func(t *testing.T) {
			if got, err := tc.algorithm.FullObject(tc.parts); got != "" || err == nil {
				t.Errorf("FullObject = %q, %v; want rejection", got, err)
			}
		})
	}
}
