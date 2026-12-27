// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package types

import "testing"

func TestMetadataValueFold(t *testing.T) {
	if got := MetadataValueFold(nil, "missing"); got != "" {
		t.Fatalf("nil metadata = %q", got)
	}
	metadata := map[string]string{
		"x-amz-meta-target": "exact",
		"X-AMZ-META-TARGET": "upper",
		"x-amz-meta-other":  "other",
	}
	if got := MetadataValueFold(metadata, "x-amz-meta-target"); got != "exact" {
		t.Fatalf("exact priority = %q", got)
	}
	folded := map[string]string{"X-AMZ-META-TARGET": "upper"}
	if got := MetadataValueFold(folded, "x-amz-meta-target"); got != "upper" {
		t.Fatalf("fold lookup = %q", got)
	}
	if got := MetadataValueFold(metadata, "missing"); got != "" {
		t.Fatalf("missing = %q", got)
	}
}
