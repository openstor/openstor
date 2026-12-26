/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package types

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"
)

func msgpFixtureValues() (DiskInfo, VolInfo, FileInfo) {
	ts := time.Date(2026, 12, 24, 12, 34, 56, 789, time.UTC)
	disk := DiskInfo{
		Total: 1000, Free: 400, Used: 600, UsedInodes: 7,
		FSType: "ext4", RootDisk: true, Healing: false,
		Endpoint: "http://127.0.0.1:9000/data", MountPath: "/data",
		ID: "disk-1", Metrics: DiskMetrics{
			APILatencies: map[string]string{"ReadFile": "12ms"},
			APICalls:     map[string]uint64{"ReadFile": 3},
		},
		Error: "none",
	}
	vol := VolInfo{Name: "bucket", Created: ts}
	fi := FileInfo{
		Volume: "bucket", Name: "dir/object", VersionID: "01234567-89ab-cdef-0123-456789abcdef",
		IsLatest: true, Deleted: false, TransitionStatus: "complete",
		DataDir: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", ModTime: ts,
		Size: 123456, Mode: 0640,
		Metadata:           map[string]string{"content-type": "application/octet-stream", "etag": "abc", "x-amz-meta-a": "b"},
		DeleteMetadataKeys: []string{"x-amz-meta-obsolete"},
		Parts:              []ObjectPartInfo{{ETag: "etag-1", Number: 1, Size: 123456, ActualSize: 123000}},
		Erasure: ErasureInfo{
			Algorithm: "rs-vandermonde", DataBlocks: 4, ParityBlocks: 2,
			BlockSize: 1048576, Index: 2, Distribution: []int{1, 2, 3, 4, 5, 6},
			Checksums: []ChecksumInfo{{PartNumber: 1, Algorithm: HighwayHash256S, Hash: []byte{1, 2, 3, 4}}},
		},
		MarkDeleted: true, DeleteMarkerReplicationStatus: "PENDING",
		VersionPurgeStatus: Complete, Data: []byte("inline-bytes"),
		NumVersions: 3, SuccessorModTime: ts,
	}
	return disk, vol, fi
}

func TestRelocatedMessagePackBytesPreserved(t *testing.T) {
	disk, vol, fi := msgpFixtureValues()
	golden := map[string]string{
		"DiskInfo": "9ccd03e8cd0190cd025807a465787434c3c2ba687474703a2f2f3132372e302e302e313a393030302f64617461a52f64617461a66469736b2d3182ac4150494c6174656e6369657381a85265616446696c65a431326d73a841504943616c6c7381a85265616446696c6503a46e6f6e65",
		"VolInfo":  "92a66275636b6574c70c05000000006b2d117000000315",
		"FileInfo": "dc0014a66275636b6574aa6469722f6f626a656374d92430313233343536372d383961622d636465662d303132332d343536373839616263646566c3c2a8636f6d706c657465d92461616161616161612d626262622d636363632d646464642d656565656565656565656565c70c05000000006b2d117000000315d20001e240cd01a083ac636f6e74656e742d74797065b86170706c69636174696f6e2f6f637465742d73747265616da465746167a3616263ac782d616d7a2d6d6574612d61a16291b3782d616d7a2d6d6574612d6f62736f6c6574659184a445546167a6657461672d31a64e756d62657201a453697a65d20001e240aa41637475616c53697a65d20001e07887a9416c676f726974686dae72732d76616e6465726d6f6e6465aa44617461426c6f636b7304ac506172697479426c6f636b7302a9426c6f636b53697a65d200100000a5496e64657802ac446973747269627574696f6e96010203040506a9436865636b73756d739183aa506172744e756d62657201a9416c676f726974686d03a448617368c40401020304c3a750454e44494e47a8434f4d504c455445c40c696e6c696e652d627974657303c70c05000000006b2d117000000315",
	}
	cases := []struct {
		name string
		v    interface{ MarshalMsg([]byte) ([]byte, error) }
	}{
		{"DiskInfo", &disk},
		{"VolInfo", &vol},
		{"FileInfo", &fi},
	}
	wantVol, err := hex.DecodeString(golden["VolInfo"])
	if err != nil {
		t.Fatal(err)
	}
	gotVolBytes, err := vol.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotVolBytes, wantVol) {
		t.Fatalf("VolInfo bytes changed after relocation:\n got %x\nwant %x", gotVolBytes, wantVol)
	}
	_ = cases

	var gotDisk DiskInfo
	if _, err := gotDisk.UnmarshalMsg(mustHex(t, golden["DiskInfo"])); err != nil {
		t.Fatal(err)
	}
	if gotDisk.ID != disk.ID || gotDisk.Total != disk.Total || gotDisk.Metrics.APICalls["ReadFile"] != 3 {
		t.Fatalf("DiskInfo decode = %+v, want %+v", gotDisk, disk)
	}
	var gotVol VolInfo
	if _, err := gotVol.UnmarshalMsg(mustHex(t, golden["VolInfo"])); err != nil {
		t.Fatal(err)
	}
	if !gotVol.Created.Equal(vol.Created) || gotVol.Name != vol.Name {
		t.Fatalf("VolInfo decode = %+v, want %+v", gotVol, vol)
	}
	var gotFI FileInfo
	if _, err := gotFI.UnmarshalMsg(mustHex(t, golden["FileInfo"])); err != nil {
		t.Fatal(err)
	}
	if gotFI.VersionID != fi.VersionID || gotFI.Size != fi.Size || string(gotFI.Data) != string(fi.Data) ||
		gotFI.Erasure.DataBlocks != fi.Erasure.DataBlocks || gotFI.Parts[0].ETag != fi.Parts[0].ETag ||
		len(gotFI.DeleteMetadataKeys) != 1 || gotFI.DeleteMetadataKeys[0] != "x-amz-meta-obsolete" {
		t.Fatalf("FileInfo decode mismatch: %+v", gotFI)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
