package osxl

import (
	"bytes"
	"testing"
)

func TestSignatureDeterministicAndDiskIndependent(t *testing.T) {
	base := validObjectVersion(1, 1000)
	sig1, err := Signature(base)
	if err != nil {
		t.Fatal(err)
	}
	// ErasureIndex and ErasureDist are per-disk and excluded.
	disk := validObjectVersion(1, 1000)
	disk.Object.ErasureIndex = 7
	disk.Object.ErasureDist = []uint8{3, 1, 2}
	sig2, err := Signature(disk)
	if err != nil {
		t.Fatal(err)
	}
	if sig1 != sig2 {
		t.Fatal("per-disk fields changed signature")
	}
	// Logical fields change signature.
	for name, mutate := range map[string]func(*Version){
		"size":        func(v *Version) { v.Object.Size++ },
		"mod-time":    func(v *Version) { v.Object.ModTime++ },
		"meta-user":   func(v *Version) { v.Object.MetaUser = map[string]string{"content-type": "text/plain"} },
		"meta-sys":    func(v *Version) { v.Object.MetaSys = map[string][]byte{"x-openstor-internal-a": []byte("x")} },
		"part-etag":   func(v *Version) { v.Object.PartETags[0] = "other" },
		"part-actual": func(v *Version) { v.Object.PartActualSizes[0]++ },
	} {
		t.Run(name, func(t *testing.T) {
			v := validObjectVersion(1, 1000)
			mutate(&v)
			sig, err := Signature(v)
			if err != nil {
				t.Fatal(err)
			}
			if sig == sig1 {
				t.Fatal("logical field change did not change signature")
			}
		})
	}
	// Nil vs empty maps and iteration order are canonical.
	a := validObjectVersion(1, 1000)
	a.Object.MetaUser = nil
	a.Object.MetaSys = nil
	// Validate requires non-nil? Meta maps may be nil; signature treats nil as empty.
	sigA, err := Signature(a)
	if err != nil {
		t.Fatal(err)
	}
	b := validObjectVersion(1, 1000)
	b.Object.MetaUser = map[string]string{}
	b.Object.MetaSys = map[string][]byte{}
	sigB, err := Signature(b)
	if err != nil {
		t.Fatal(err)
	}
	if sigA != sigB {
		t.Fatal("nil and empty maps produced different signatures")
	}
	c := validObjectVersion(1, 1000)
	c.Object.MetaUser = map[string]string{"b": "2", "a": "1"}
	d := validObjectVersion(1, 1000)
	d.Object.MetaUser = map[string]string{"a": "1", "b": "2"}
	sigC, _ := Signature(c)
	sigD, _ := Signature(d)
	if sigC != sigD {
		t.Fatal("map order changed signature")
	}
	if _, err := Signature(validDeleteVersion(2, 1000)); err != nil {
		t.Fatal(err)
	}
}

func TestCompareHeadersAndSortEntries(t *testing.T) {
	vNew := validObjectVersion(1, 200)
	vOld := validObjectVersion(2, 100)
	hNew := mustHeader(t, vNew, false)
	hOld := mustHeader(t, vOld, false)
	if CompareHeaders(hNew, hOld) >= 0 {
		t.Fatal("newer header should precede older header")
	}
	if CompareHeaders(hOld, hNew) <= 0 {
		t.Fatal("older header should follow newer header")
	}
	entries := []Entry{
		{Header: hOld, Payload: mustPayload(t, vOld)},
		{Header: hNew, Payload: mustPayload(t, vNew)},
	}
	SortEntries(entries)
	if CompareHeaders(entries[0].Header, hNew) != 0 {
		t.Fatal("SortEntries did not put newest first")
	}
	// Type ascending breaks equal modtime ties: Object before Delete.
	del := validDeleteVersion(3, 200)
	hDel := mustHeader(t, del, false)
	if CompareHeaders(hNew, hDel) >= 0 {
		t.Fatal("ObjectType should precede DeleteType at equal modtime")
	}
}

func TestBuildHeaderFlags(t *testing.T) {
	v := validObjectVersion(4, 100)
	h, err := BuildHeader(v, true)
	if err != nil {
		t.Fatal(err)
	}
	if h.Flags != FlagInlineData || h.DataBlocks != 2 || h.ParityBlocks != 1 {
		t.Fatalf("inline flags = %v/%d/%d", h.Flags, h.DataBlocks, h.ParityBlocks)
	}
	h, err = BuildHeader(v, false)
	if err != nil {
		t.Fatal(err)
	}
	if h.Flags != FlagUsesDataDir {
		t.Fatalf("normal object flags = %v", h.Flags)
	}
	v.Object.MetaSys["x-openstor-internal-transition-status"] = []byte("complete")
	h, err = BuildHeader(v, false)
	if err != nil {
		t.Fatal(err)
	}
	if h.Flags != 0 {
		t.Fatalf("fully transitioned object flags = %v", h.Flags)
	}
	v.Object.MetaUser["X-Amz-Restore"] = "ongoing-request=false"
	h, err = BuildHeader(v, false)
	if err != nil {
		t.Fatal(err)
	}
	if h.Flags != FlagUsesDataDir {
		t.Fatalf("restored object flags = %v", h.Flags)
	}
	del := validDeleteVersion(5, 100)
	h, err = BuildHeader(del, false)
	if err != nil {
		t.Fatal(err)
	}
	if h.Flags != 0 || h.DataBlocks != 0 || h.ParityBlocks != 0 {
		t.Fatalf("delete header = %+v", h)
	}
}

func TestDecodeEntryRejectsHeaderPayloadDivergence(t *testing.T) {
	v := validObjectVersion(6, 100)
	h := mustHeader(t, v, false)
	p := mustPayload(t, v)
	// Change payload logical values while keeping old header.
	v2 := validObjectVersion(6, 100)
	v2.Object.Size++
	p2 := mustPayload(t, v2)
	if _, err := DecodeEntry(Entry{Header: h, Payload: p2}); err == nil {
		t.Fatal("header/payload size divergence accepted")
	}
	if _, err := DecodeEntry(Entry{Header: h, Payload: p}); err != nil {
		t.Fatalf("valid entry rejected: %v", err)
	}
	// Corrupt trailing bytes and invalid msgpack.
	if _, err := DecodeEntry(Entry{Header: h, Payload: append(append([]byte(nil), p...), 0)}); err == nil {
		t.Fatal("trailing byte accepted")
	}
	if _, err := DecodeEntry(Entry{Header: h, Payload: []byte{0xff}}); err == nil {
		t.Fatal("invalid msgpack accepted")
	}
}

func TestMetaLatestTypeEmptyAndCanonical(t *testing.T) {
	var m Meta
	if _, ok := m.LatestType(); ok {
		t.Fatal("empty meta reported a latest type")
	}
	v := validObjectVersion(7, 100)
	h := mustHeader(t, v, false)
	m.Entries = []Entry{{Header: h, Payload: mustPayload(t, v)}}
	if typ, ok := m.LatestType(); !ok || typ != ObjectType {
		t.Fatalf("LatestType = %v, %v", typ, ok)
	}
}

func TestVersionKeyCanonical(t *testing.T) {
	var zero [16]byte
	if VersionKey(zero) != "null" {
		t.Fatalf("zero key = %q", VersionKey(zero))
	}
	id := testVersionID(8)
	key := VersionKey(id)
	if len(key) != 36 || key[8] != '-' || key[13] != '-' || key[18] != '-' || key[23] != '-' {
		t.Fatalf("bad UUID key %q", key)
	}
	if !bytes.Equal([]byte(key), []byte("08090a0b-0c0d-4e0f-9011-121314151617")) {
		t.Fatalf("unexpected UUID key %q", key)
	}
}
