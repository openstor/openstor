// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package multipart

import (
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestResolveCompletedPartPhysicalAndLogical(t *testing.T) {
	state := checksum.PartState{Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT, Parts: []checksum.PartChecksum{
		{Number: 1, Size: 4, Digest: []byte{0, 0, 0, 0, 0, 0, 0, 1}}, {Number: 2, Size: 6, Digest: []byte{0, 0, 0, 0, 0, 0, 0, 2}},
	}}
	physical := []types.ObjectPartInfo{{Number: 1, Size: 4, ActualSize: 4}, {Number: 2, Size: 6, ActualSize: 6}}
	selected, part, offset, err := ResolveCompletedPart(state, nil, physical, "b", "o", "u", 2, nil)
	if err != nil || selected.Number != 2 || part.Number != 2 || offset != 4 {
		t.Fatalf("physical selection = %+v / %+v / %d / %v", selected, part, offset, err)
	}
	encoded, err := checksum.EncodePartState(state)
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]string{
		checksum.PartStateMetadataKey:        encoded,
		checksum.LogicalPartStateMetadataKey: checksum.LogicalPartStateMarker(encoded),
	}
	selected, part, offset, err = ResolveCompletedPart(state, metadata, nil, "b", "o", "u", 2, func(item checksum.PartChecksum) types.ObjectPartInfo {
		return types.ObjectPartInfo{Number: item.Number, Size: item.Size, ActualSize: item.Size}
	})
	if err != nil || selected.Number != 2 || part.Number != 2 || offset != 4 {
		t.Fatalf("logical selection = %+v / %+v / %d / %v", selected, part, offset, err)
	}
}

func TestResolveCompletedPartRejectsInvalidStateAndMarker(t *testing.T) {
	state := checksum.PartState{Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT, Parts: []checksum.PartChecksum{{Number: 1, Size: 4}, {Number: 3, Size: 4}}}
	if _, _, _, err := ResolveCompletedPart(state, nil, nil, "b", "o", "u", 1, nil); err == nil {
		t.Fatal("non-consecutive state accepted")
	}
	state.Parts = []checksum.PartChecksum{{Number: 1, Size: 4}}
	encoded, _ := checksum.EncodePartState(state)
	metadata := map[string]string{
		checksum.PartStateMetadataKey:        encoded,
		checksum.LogicalPartStateMetadataKey: "bad",
	}
	if _, _, _, err := ResolveCompletedPart(state, metadata, nil, "b", "o", "u", 1, func(checksum.PartChecksum) types.ObjectPartInfo { return types.ObjectPartInfo{} }); err == nil {
		t.Fatal("marker mismatch accepted")
	}
	metadata[checksum.LogicalPartStateMetadataKey] = checksum.LogicalPartStateMarker(encoded)
	if _, _, _, err := ResolveCompletedPart(state, metadata, nil, "b", "o", "u", 1, nil); err == nil {
		t.Fatal("nil geometry accepted")
	}
}
