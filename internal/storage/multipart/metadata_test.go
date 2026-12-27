// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package multipart

import (
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestApplyCompletionMetadata(t *testing.T) {
	metadata := map[string]string{
		"etag": "old",
		"keep": "yes",
		"X-OpenStor-Internal-S3-Upload-Identity-V1": "old-id",
	}
	updates := map[string]string{
		"etag": "override",
		"x-openstor-internal-s3-upload-identity-v1": "new-id",
		"x-amz-bucket-replication-status":           "COMPLETED",
		"not-allowed":                               "drop",
		"empty":                                     "",
	}
	got := ApplyCompletionMetadata(metadata, updates, 42, "calculated")
	if got["keep"] != "yes" || got["etag"] != "override" {
		t.Fatalf("unexpected metadata: %#v", got)
	}
	if MetadataValue(got, checksum.UploadIdentityMetadataKey) != "new-id" {
		t.Fatalf("identity not replaced: %#v", got)
	}
	if _, ok := got["X-OpenStor-Internal-S3-Upload-Identity-V1"]; ok {
		t.Fatalf("old identity key remained: %#v", got)
	}
	if _, ok := got["old-id"]; ok {
		t.Fatalf("unexpected old value key: %#v", got)
	}
	if _, ok := got["not-allowed"]; ok {
		t.Fatalf("unallowed field accepted: %#v", got)
	}
	if _, ok := got["empty"]; ok {
		t.Fatalf("empty field accepted: %#v", got)
	}
	if got[types.ReservedMetadataPrefix+"actual-size"] != "42" {
		t.Fatalf("actual-size = %q", got[types.ReservedMetadataPrefix+"actual-size"])
	}
	nilResult := ApplyCompletionMetadata(nil, map[string]string{"etag": ""}, 7, "calc")
	if nilResult["etag"] != "calc" || nilResult[types.ReservedMetadataPrefix+"actual-size"] != "7" {
		t.Fatalf("nil map result: %#v", nilResult)
	}
}
