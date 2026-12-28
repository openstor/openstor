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

func TestAddLogicalPartSize(t *testing.T) {
	for _, tc := range []struct {
		name     string
		total    int64
		partSize int64
		want     int64
		wantErr  bool
	}{
		{name: "zero", total: 0, partSize: 0, want: 0},
		{name: "exact ceiling", total: types.MaxMultipartObjectSize - 5, partSize: 5, want: types.MaxMultipartObjectSize},
		{name: "above ceiling", total: types.MaxMultipartObjectSize, partSize: 1, want: types.MaxMultipartObjectSize, wantErr: true},
		{name: "negative part", total: 0, partSize: -1, want: 0, wantErr: true},
		{name: "overflow", total: types.MaxMultipartObjectSize - 1, partSize: 2, want: types.MaxMultipartObjectSize - 1, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AddLogicalPartSize(tc.total, tc.partSize)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
}
