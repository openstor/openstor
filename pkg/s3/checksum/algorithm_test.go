package checksum

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

type algorithmVector struct {
	name       string
	algorithm  Algorithm
	header     string
	rawSize    int
	base64Size int
	empty      string
	check      string
	long       string
	stream     string
	composite  string
}

var publishedVectors = []algorithmVector{
	{name: "CRC32", algorithm: CRC32, header: "x-amz-checksum-crc32", rawSize: 4, base64Size: 8, empty: "AAAAAA==", check: "y/Q5Jg==", long: "BNDkNQ==", stream: "WMoLBA==", composite: "uEr/rw==-3"},
	{name: "CRC32C", algorithm: CRC32C, header: "x-amz-checksum-crc32c", rawSize: 4, base64Size: 8, empty: "AAAAAA==", check: "4waSgw==", long: "fSWybQ==", stream: "oXZ/WA==", composite: "kHAHfw==-3"},
	{name: "CRC64NVME", algorithm: CRC64NVME, header: "x-amz-checksum-crc64nvme", rawSize: 8, base64Size: 12, empty: "AAAAAAAAAAA=", check: "rosUhgp5mIg=", long: "mh5mgVctYTs=", stream: "SfaW6/ipwHM="},
	{name: "SHA1", algorithm: SHA1, header: "x-amz-checksum-sha1", rawSize: 20, base64Size: 28, empty: "2jmj7l5rSw0yVb/vlWAYkK/YBwk=", check: "98O8HYCOBHMq32eZZczDTKeuNEE=", long: "7PyOhv3YOBH5zJv1AJk7YwaZI74=", stream: "YU2Wb9RdIMxMBwMIL/3euyldjqg=", composite: "NiDJVJ9DMvzeK5kly+s24FrWCXQ=-3"},
	{name: "SHA256", algorithm: SHA256, header: "x-amz-checksum-sha256", rawSize: 32, base64Size: 44, empty: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=", check: "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU=", long: "+7qyiff5SyVzbFi+RqmUxEH9AlUsxgIjUuPYbS+rfIM=", stream: "pWqAHm6w4QGMc+EjmB7ocB/2ruUwT4Dw2JBYIq9J2Uk=", composite: "XMag/IGpahxquNRc0ebSkYGZswsoNVMUORyQKz1Lnv8=-3"},
	{name: "SHA512", algorithm: SHA512, header: "x-amz-checksum-sha512", rawSize: 64, base64Size: 88, empty: "z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==", check: "2eZ2LdHI6vbWGzxhkvxAjU1tXxF20MKRabwk5xw/J0rSf81YEbMT1oH35V7ALXPUmclUVba1u1A6z1dPuo/+hQ==", long: "rB0Je06m9q17pkAnW5rCkOSCjNdgoOv3bVVUY6T1Bfld9PYRYpU5ot0YSOfBMEYzuqGCZGKzyHUhwMbjRptnrw==", stream: "TUC+a6+x4Rjoouzjt3KKWkOXb/m54I3y3CxLgD+IwKihSJr3TJR/OACyYtLPRvnRvvotgA5ajFWCE4Lbq6fd2w==", composite: "eWxeozXs6t7o/k+7HIf3vYnB5ohuUjHkZfOWMz1dZ8PBy/j1pGDno8Ck2qMgwh1OetlW5M37Oj581m8YKhMEUA==-3"},
	{name: "MD5", algorithm: MD5, header: "x-amz-checksum-md5", rawSize: 16, base64Size: 24, empty: "1B2M2Y8AsgTpgAmY7PhCfg==", check: "JfnnlDI7RTiF9RgfG2JNCw==", long: "w1zH2NkXKKDLBSgxvE7zcg==", stream: "Ju73Vd9vK697WSd5lQtM9A==", composite: "Dky3kCHtDTuglc4FI9c+ug==-3"},
	{name: "XXHASH3", algorithm: XXHASH3, header: "x-amz-checksum-xxhash3", rawSize: 8, base64Size: 12, empty: "LQaABTjTlMI=", check: "ctyxi2ehff8=", long: "02wOE6PfE54=", stream: "TjDJMEH0iVA=", composite: "vKmcHzLqmgM=-3"},
	{name: "XXHASH64", algorithm: XXHASH64, header: "x-amz-checksum-xxhash64", rawSize: 8, base64Size: 12, empty: "70bbN1HY6Zk=", check: "jLhB20DmroM=", long: "ROx1QFed0/A=", stream: "gAWAmck067c=", composite: "PhkA2iBTkog=-3"},
	{name: "XXHASH128", algorithm: XXHASH128, header: "x-amz-checksum-xxhash128", rawSize: 16, base64Size: 24, empty: "maoG0wFHmNhgAcMkRo1Jfw==", check: "MxGUd+3l3NXpcWQnaB1YYA==", long: "GyCNKDkJN3TTbA4To98Tng==", stream: "tCTxkBH4uo0Zv/u/fEj5Gg==", composite: "d5VXPoISSQny7VFgYadLOw==-3"},
}

func publishedLongData() []byte {
	data := make([]byte, 1<<20)
	for i := range data {
		data[i] = byte(i)
	}
	return data
}

func digestForTest(t *testing.T, algorithm Algorithm, data []byte) []byte {
	t.Helper()
	h := algorithm.New()
	if h == nil {
		t.Fatalf("algorithm %v has no hash constructor", algorithm)
	}
	if _, err := h.Write(data); err != nil {
		t.Fatal(err)
	}
	return h.Sum(nil)
}

func TestAlgorithmPublishedVectors(t *testing.T) {
	long := publishedLongData()
	const streaming = "streamed OpenStor checksum data"
	for _, vector := range publishedVectors {
		t.Run(vector.name, func(t *testing.T) {
			if got := vector.algorithm.String(); got != vector.name {
				t.Errorf("String() = %q, want %q", got, vector.name)
			}
			if got := vector.algorithm.Header(); got != vector.header {
				t.Errorf("Header() = %q, want %q", got, vector.header)
			}
			if got := vector.algorithm.RawSize(); got != vector.rawSize {
				t.Fatalf("RawSize() = %d, want %d", got, vector.rawSize)
			}
			parsed, err := ParseAlgorithm(vector.name)
			if err != nil || parsed != vector.algorithm {
				t.Fatalf("ParseAlgorithm(%q) = %v, %v", vector.name, parsed, err)
			}

			for _, tc := range []struct {
				name string
				data []byte
				want string
			}{
				{name: "empty", data: nil, want: vector.empty},
				{name: "check", data: []byte("123456789"), want: vector.check},
				{name: "long", data: long, want: vector.long},
				{name: "streaming", data: []byte(streaming), want: vector.stream},
			} {
				t.Run(tc.name, func(t *testing.T) {
					got := base64.StdEncoding.EncodeToString(digestForTest(t, vector.algorithm, tc.data))
					if got != tc.want {
						t.Fatalf("digest = %q, want published vector %q", got, tc.want)
					}
					if len(got) != vector.base64Size {
						t.Errorf("base64 digest length = %d, want %d", len(got), vector.base64Size)
					}
					raw, err := vector.algorithm.Decode(got)
					if err != nil || len(raw) != vector.rawSize || !bytes.Equal(raw, digestForTest(t, vector.algorithm, tc.data)) {
						t.Errorf("decoded digest = %x, %v; want %d raw bytes", raw, err, vector.rawSize)
					}
					fromReader, err := vector.algorithm.Read(iotest.OneByteReader(bytes.NewReader(tc.data)))
					if err != nil || fromReader != tc.want {
						t.Errorf("streaming digest = %q, %v; want %q", fromReader, err, tc.want)
					}
				})
			}
		})
	}
}

func TestAlgorithmReadAndVerifyErrors(t *testing.T) {
	injected := errors.New("input interrupted")
	if got, err := SHA256.Read(iotest.ErrReader(injected)); got != "" || !errors.Is(err, injected) {
		t.Fatalf("interrupted read = %q, %v", got, err)
	}
	if err := SHA256.Verify(strings.NewReader("123456789"), publishedVectors[4].check); err != nil {
		t.Fatalf("valid verification failed: %v", err)
	}
	if err := SHA256.Verify(strings.NewReader("corrupted"), publishedVectors[4].check); err == nil {
		t.Fatal("corrupted stream passed verification")
	}
	if err := SHA256.Verify(iotest.ErrReader(injected), publishedVectors[4].check); !errors.Is(err, injected) {
		t.Fatalf("verification read error = %v, want %v", err, injected)
	}
}

func TestAlgorithmRejectsInvalidValues(t *testing.T) {
	for _, vector := range publishedVectors {
		t.Run(vector.name, func(t *testing.T) {
			for _, encoded := range []string{"not-base64!", base64.StdEncoding.EncodeToString(make([]byte, vector.rawSize+1))} {
				if raw, err := vector.algorithm.Decode(encoded); raw != nil || err == nil {
					t.Errorf("Decode(%q) = %x, %v; want nil and an error", encoded, raw, err)
				}
			}
		})
	}
	const invalid = Algorithm(999)
	if invalid.New() != nil || invalid.RawSize() != 0 || invalid.Header() != "" || invalid.String() != "<invalid>" {
		t.Errorf("invalid algorithm exposed a usable implementation")
	}
	if got, err := invalid.Read(strings.NewReader("data")); got != "" || err == nil {
		t.Errorf("invalid algorithm Read = %q, %v", got, err)
	}
	if raw, err := invalid.Decode("AAAA"); raw != nil || err == nil {
		t.Errorf("invalid algorithm Decode = %x, %v", raw, err)
	}
	if got, err := ParseAlgorithm("ROT13"); got != AlgorithmNone || err == nil {
		t.Errorf("ParseAlgorithm(ROT13) = %v, %v", got, err)
	}
}

func TestChecksumTypeProtocolValues(t *testing.T) {
	for _, tc := range []struct {
		value ChecksumType
		text  string
	}{
		{value: COMPOSITE, text: "COMPOSITE"},
		{value: FULL_OBJECT, text: "FULL_OBJECT"},
	} {
		if got := tc.value.String(); got != tc.text {
			t.Errorf("String() = %q, want %q", got, tc.text)
		}
		parsed, err := ParseChecksumType(tc.text)
		if err != nil || parsed != tc.value {
			t.Errorf("ParseChecksumType(%q) = %v, %v", tc.text, parsed, err)
		}
	}
	if got, err := ParseChecksumType("PARTIAL"); got != ChecksumTypeNone || err == nil {
		t.Errorf("invalid checksum type = %v, %v", got, err)
	}
	if got := ChecksumTypeNone.String(); got != "" {
		t.Errorf("empty checksum type String() = %q", got)
	}
}
