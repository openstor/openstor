/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package types

import (
	"encoding/json"
	"testing"
)

func TestChecksumInfoJSONRoundTrip(t *testing.T) {
	info := ChecksumInfo{PartNumber: 2, Algorithm: HighwayHash256S, Hash: []byte{1, 2, 3, 4}}
	data, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	var got ChecksumInfo
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.PartNumber != info.PartNumber || got.Algorithm != info.Algorithm || string(got.Hash) != string(info.Hash) {
		t.Fatalf("roundtrip = %+v, want %+v", got, info)
	}
	bad := ChecksumInfo{}
	if err := json.Unmarshal([]byte(`{"name":"part.1","algorithm":"invalid","hash":"00"}`), &bad); err != ErrBitrotHashAlgoInvalid {
		t.Fatalf("invalid algorithm error = %v", err)
	}
}

func TestStorageErrorHelpers(t *testing.T) {
	if !IsErrObjectNotFound(ObjectNotFound{Bucket: "b", Object: "o"}) {
		t.Fatal("ObjectNotFound not recognized")
	}
	if !IsErrBucketNotFound(BucketNotFound{Bucket: "b"}) {
		t.Fatal("BucketNotFound not recognized")
	}
	err := ToObjectErr(ErrFileNotFound, "bucket", "dir/object")
	apiErr, ok := err.(ObjectNotFound)
	if !ok || apiErr.Bucket != "bucket" || apiErr.Object != "dir/object" {
		t.Fatalf("ToObjectErr = %#v", err)
	}
	if ValidStoragePath("../escape") || ValidStoragePath("a\\b") || !ValidStoragePath("a/b") {
		t.Fatal("ValidStoragePath rejected or accepted wrong paths")
	}
}
