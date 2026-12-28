// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import "testing"

func TestDeleteMetadataFoldRemovesAllCaseVariants(t *testing.T) {
	metadata := map[string]string{
		"x-amz-meta-keep":   "keep",
		"X-Amz-Meta-Target": "one",
		"x-amz-meta-target": "two",
		"X-AMZ-META-TARGET": "three",
	}
	deleteMetadataFold(metadata, "x-amz-meta-target")
	if got := metadata["x-amz-meta-keep"]; got != "keep" {
		t.Fatalf("unrelated metadata changed: %q", got)
	}
	for key := range metadata {
		if key != "x-amz-meta-keep" {
			t.Fatalf("case variant remained: %q", key)
		}
	}
	deleteMetadataFold(nil, "x-amz-meta-target")
}
