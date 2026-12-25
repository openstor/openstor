/*
 * OpenStor Cloud Storage, (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package types

import (
	"bytes"
	"errors"
	"testing"

	"github.com/openstor/openstor/pkg/hash"
)

func TestPutObjReaderFinalize(t *testing.T) {
	raw, err := hash.NewReader(bytes.NewReader(nil), 0, "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	reader := NewPutObjReader(raw)
	metadata := map[string]string{"existing": "value"}
	if err := reader.Finalize(metadata); err != nil {
		t.Fatalf("nil finalizer returned an error: %v", err)
	}

	finalizerErr := errors.New("finalizer rejected metadata")
	calls := 0
	reader.FinalizeMetadata = func(got map[string]string) error {
		calls++
		if got["existing"] != "value" {
			t.Errorf("finalizer metadata = %v", got)
		}
		got["computed"] = "verified"
		return finalizerErr
	}
	if err := reader.Finalize(metadata); !errors.Is(err, finalizerErr) {
		t.Fatalf("Finalize error = %v, want %v", err, finalizerErr)
	}
	if calls != 1 || metadata["computed"] != "verified" {
		t.Fatalf("finalizer calls = %d, metadata = %v", calls, metadata)
	}
}
