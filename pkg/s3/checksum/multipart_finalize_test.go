package checksum

import (
	"encoding/base64"
	"testing"
)

func TestMultipartIdentityFinalizeAndDigestValidation(t *testing.T) {
	parts := []PartChecksum{
		{Number: 1, Size: 5, Digest: digestForTest(t, SHA256, []byte("alpha"))},
		{Number: 2, Size: 5, Digest: digestForTest(t, SHA256, []byte("omega"))},
	}
	state := PartState{Algorithm: SHA256, Type: COMPOSITE, Parts: parts}
	final, selected, err := state.Finalize([]int{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	want, err := SHA256.Composite(parts)
	if err != nil {
		t.Fatal(err)
	}
	if final.Algorithm != SHA256 || final.Type != COMPOSITE || final.Digest != want {
		t.Fatalf("final metadata = %+v, want SHA256 COMPOSITE %q", final, want)
	}
	if len(selected.Parts) != 2 || selected.Parts[0].Number != 1 || selected.Parts[1].Number != 2 {
		t.Fatalf("selected state = %+v", selected)
	}
	withoutSuffix := want[:len(want)-2]
	for _, supplied := range []string{want, withoutSuffix} {
		if err := ValidateFinalDigest(final, supplied, 2); err != nil {
			t.Fatalf("valid final digest %q rejected: %v", supplied, err)
		}
	}
	for _, supplied := range []string{withoutSuffix + "-1", withoutSuffix + "-3", withoutSuffix + "-x", "AAAA-2"} {
		if err := ValidateFinalDigest(final, supplied, 2); err == nil {
			t.Errorf("invalid final digest %q accepted", supplied)
		}
	}
}

func TestMultipartIdentityFinalizeRejectsIncompleteState(t *testing.T) {
	validSHA := PartChecksum{Number: 1, Size: 1, Digest: digestForTest(t, SHA256, []byte("x"))}
	state := PartState{Algorithm: SHA256, Type: COMPOSITE, Parts: []PartChecksum{validSHA, {Number: 3, Size: 1, Digest: digestForTest(t, SHA256, []byte("z"))}}}
	for _, numbers := range [][]int{nil, {1, 3}, {2, 1}, {1, 1}, {2}} {
		if _, _, err := state.Finalize(numbers); err == nil {
			t.Errorf("Finalize(%v) accepted incomplete or non-consecutive state", numbers)
		}
	}
	if _, selected, err := state.Finalize([]int{1}); err != nil || len(selected.Parts) != 1 || selected.Parts[0].Number != 1 {
		t.Fatalf("valid consecutive prefix rejected: selected %+v, error %v", selected, err)
	}
	encodedDigest := base64.StdEncoding.EncodeToString(validSHA.Digest)
	for name, values := range map[string]map[string]string{
		"missing":         {},
		"multiple":        {SHA256.Header(): encodedDigest, CRC32.Header(): "y/Q5Jg=="},
		"wrong algorithm": {CRC32.Header(): "y/Q5Jg=="},
		"malformed":       {SHA256.Header(): "not-base64!"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := state.ValidatePartDigest(values); err == nil {
				t.Fatal("invalid part digest selection accepted")
			}
		})
	}
	if err := state.ValidatePartDigest(map[string]string{SHA256.Header(): encodedDigest}); err != nil {
		t.Fatalf("valid selected-algorithm digest rejected: %v", err)
	}
}
