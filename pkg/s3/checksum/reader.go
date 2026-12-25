package checksum

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

// Read consumes r and returns its base64-encoded raw digest.
func (a Algorithm) Read(r io.Reader) (string, error) {
	digest, err := a.readRaw(r)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(digest), nil
}

// Decode decodes and validates one base64-encoded raw digest.
func (a Algorithm) Decode(value string) ([]byte, error) {
	if a.RawSize() == 0 {
		return nil, fmt.Errorf("cannot decode checksum for algorithm %v", a)
	}
	digest, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("invalid %s checksum encoding: %w", a, err)
	}
	if len(digest) != a.RawSize() {
		return nil, fmt.Errorf("invalid %s checksum length: got %d bytes, want %d", a, len(digest), a.RawSize())
	}
	return digest, nil
}

// Verify consumes r and compares its digest with the supplied base64 value.
func (a Algorithm) Verify(r io.Reader, expected string) error {
	want, err := a.Decode(expected)
	if err != nil {
		return err
	}
	got, err := a.readRaw(r)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return fmt.Errorf("%s checksum mismatch", a)
	}
	return nil
}

func (a Algorithm) readRaw(r io.Reader) ([]byte, error) {
	h := a.New()
	if h == nil {
		return nil, fmt.Errorf("cannot compute checksum for algorithm %v", a)
	}
	if r == nil {
		return nil, errors.New("checksum input reader is nil")
	}
	if _, err := io.Copy(h, r); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}
