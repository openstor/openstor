// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestUploadIdentityMatchesVersion(t *testing.T) {
	tests := []struct {
		name     string
		identity checksum.UploadIdentity
		version  string
		want     bool
	}{
		{name: "unversioned", identity: checksum.UploadIdentity{}, version: "", want: true},
		{name: "explicit", identity: checksum.UploadIdentity{VersionID: "v1"}, version: "v1", want: true},
		{name: "null", identity: checksum.UploadIdentity{VersionID: types.NullVersionID, NullVersion: true}, version: types.NullVersionID, want: true},
		{name: "null mismatch", identity: checksum.UploadIdentity{VersionID: types.NullVersionID}, version: types.NullVersionID, want: false},
		{name: "version mismatch", identity: checksum.UploadIdentity{VersionID: "v1"}, version: "v2", want: false},
		{name: "null flag mismatch", identity: checksum.UploadIdentity{VersionID: "v1", NullVersion: true}, version: "v1", want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := uploadIdentityMatchesVersion(tc.identity, tc.version); got != tc.want {
				t.Fatalf("uploadIdentityMatchesVersion() = %v, want %v", got, tc.want)
			}
		})
	}
}
