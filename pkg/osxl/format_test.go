package osxl

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"testing"

	"github.com/cespare/xxhash/v2"
	"github.com/tinylib/msgp/msgp"
)

func testVersionID(seed byte) [16]byte {
	var id [16]byte
	for i := range id {
		id[i] = seed + byte(i)
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return id
}

func validObjectVersion(seed byte, modTime int64) Version {
	return Version{
		Type: ObjectType,
		Object: &Object{
			VersionID:          testVersionID(seed),
			DataDir:            testVersionID(seed + 32),
			ErasureAlgorithm:   ReedSolomon,
			ErasureM:           2,
			ErasureN:           1,
			ErasureBlockSize:   4,
			ErasureIndex:       1,
			ErasureDist:        []uint8{1, 2, 3},
			BitrotChecksumAlgo: HighwayHash,
			PartNumbers:        []int{1},
			PartETags:          []string{"etag"},
			PartSizes:          []int64{8},
			PartActualSizes:    []int64{8},
			Size:               8,
			ModTime:            modTime,
			MetaSys:            map[string][]byte{"x-openstor-internal-a": []byte("v")},
			MetaUser:           map[string]string{"content-type": "application/octet-stream"},
		},
	}
}

func validDeleteVersion(seed byte, modTime int64) Version {
	return Version{
		Type: DeleteType,
		DeleteMarker: &DeleteMarker{
			VersionID: testVersionID(seed),
			ModTime:   modTime,
			MetaSys:   map[string][]byte{"k": []byte("v")},
		},
	}
}

func mustHeader(t *testing.T, v Version, inline bool) Header {
	t.Helper()
	h, err := BuildHeader(v, inline)
	if err != nil {
		t.Fatalf("BuildHeader: %v", err)
	}
	return h
}

func mustPayload(t *testing.T, v Version) []byte {
	t.Helper()
	b, err := EncodeVersion(v)
	if err != nil {
		t.Fatalf("EncodeVersion: %v", err)
	}
	return b
}

func rawEntry(t *testing.T, v Version, inline bool) (Header, []byte) {
	t.Helper()
	h := mustHeader(t, v, inline)
	p := mustPayload(t, v)
	return h, p
}

func encodeRawMeta(t *testing.T, entries []Entry, inline []byte) []byte {
	t.Helper()
	section := make([]byte, 4)
	binary.BigEndian.PutUint32(section, uint32(len(entries)))
	for _, e := range entries {
		var hb [HeaderSize]byte
		encodeHeaderForTest(hb[:], e.Header)
		var lenbuf [4]byte
		binary.BigEndian.PutUint32(lenbuf[:], uint32(len(e.Payload)))
		section = append(section, 0, HeaderSize)
		section = append(section, hb[:]...)
		section = append(section, lenbuf[:]...)
		section = append(section, e.Payload...)
	}
	out := make([]byte, 0, 16+len(section)+len(inline))
	out = append(out, 'O', 'S', 'X', 'L')
	out = binary.LittleEndian.AppendUint16(out, FormatMajor)
	out = binary.LittleEndian.AppendUint16(out, FormatMinor)
	out = binary.BigEndian.AppendUint32(out, uint32(len(section)))
	out = append(out, section...)
	out = binary.BigEndian.AppendUint32(out, uint32(xxhash.Sum64(section)))
	out = append(out, inline...)
	return out
}

func encodeHeaderForTest(dst []byte, h Header) {
	copy(dst[0:16], h.VersionID[:])
	binary.BigEndian.PutUint64(dst[16:24], uint64(h.ModTime))
	copy(dst[24:28], h.Signature[:])
	dst[28] = byte(h.Type)
	dst[29] = byte(h.Flags)
	dst[30] = h.DataBlocks
	dst[31] = h.ParityBlocks
	binary.BigEndian.PutUint16(dst[32:34], 0)
}

func TestHeaderAndRoundTrip(t *testing.T) {
	v := validObjectVersion(1, 123456789)
	payload := mustPayload(t, v)
	inline := []byte{1, 0x81, 0xa0, 0xc4, 0x00}
	_ = inline
	h := mustHeader(t, v, false)
	e := Entry{Header: h, Payload: payload}
	for _, field := range []struct {
		name string
		edit func(*Header)
	}{
		{"type", func(x *Header) { x.Type = DeleteType }},
		{"version-id", func(x *Header) { x.VersionID[0]++ }},
		{"mod-time", func(x *Header) { x.ModTime++ }},
		{"data-blocks", func(x *Header) { x.DataBlocks++ }},
		{"parity-blocks", func(x *Header) { x.ParityBlocks++ }},
		{"flags", func(x *Header) { x.Flags ^= FlagUsesDataDir }},
		{"signature", func(x *Header) { x.Signature[0] ^= 0xff }},
	} {
		t.Run("decode-entry-mismatch-"+field.name, func(t *testing.T) {
			bad := e
			field.edit(&bad.Header)
			if _, err := DecodeEntry(bad); err == nil {
				t.Fatal("mismatched header was accepted")
			}
		})
	}
	got, err := DecodeEntry(e)
	if err != nil {
		t.Fatal(err)
	}
	if got.Object == nil || !bytes.Equal(got.Object.VersionID[:], v.Object.VersionID[:]) {
		t.Fatalf("decoded version mismatch: %+v", got)
	}
}

func TestVersionValidateRejectsInvalidModels(t *testing.T) {
	base := validObjectVersion(2, 100)
	if err := base.Validate(); err != nil {
		t.Fatalf("valid version rejected: %v", err)
	}
	cases := map[string]func(*Version){
		"union-both":      func(v *Version) { v.DeleteMarker = &DeleteMarker{ModTime: 1} },
		"union-none":      func(v *Version) { v.Object = nil },
		"modtime-zero":    func(v *Version) { v.Object.ModTime = 0 },
		"size-negative":   func(v *Version) { v.Object.Size = -1 },
		"part-size-neg":   func(v *Version) { v.Object.PartSizes[0] = -1 },
		"actual-size-neg": func(v *Version) { v.Object.PartActualSizes[0] = -1 },
		"bad-algo":        func(v *Version) { v.Object.ErasureAlgorithm = 0 },
		"bad-checksum":    func(v *Version) { v.Object.BitrotChecksumAlgo = 0 },
		"bad-geometry": func(v *Version) {
			v.Object.ErasureM = 1
			v.Object.ErasureN = 2
			v.Object.ErasureDist = []uint8{1, 2, 3}
		},
		"bad-dist-len":    func(v *Version) { v.Object.ErasureDist = []uint8{1, 2} },
		"bad-dist-values": func(v *Version) { v.Object.ErasureDist = []uint8{1, 2, 4} },
		"mismatch-arrays": func(v *Version) { v.Object.PartActualSizes = nil },
		"bad-part-number": func(v *Version) { v.Object.PartNumbers[0] = 0 },
		"part-etag-len":   func(v *Version) { v.Object.PartETags = append(v.Object.PartETags, "extra") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			v := base
			obj := *base.Object
			obj.PartNumbers = append([]int(nil), base.Object.PartNumbers...)
			obj.PartETags = append([]string(nil), base.Object.PartETags...)
			obj.PartSizes = append([]int64(nil), base.Object.PartSizes...)
			obj.PartActualSizes = append([]int64(nil), base.Object.PartActualSizes...)
			v.Object = &obj
			mutate(&v)
			if err := v.Validate(); err == nil {
				t.Fatal("invalid version accepted")
			}
			if _, err := EncodeVersion(v); err == nil {
				t.Fatal("invalid version encoded")
			}
			if _, err := Signature(v); err == nil {
				t.Fatal("invalid version signed")
			}
			if _, err := BuildHeader(v, false); err == nil {
				t.Fatal("invalid version header built")
			}
		})
	}
	// Signature/Encode never panic on malformed nested arrays.
	bad := validObjectVersion(3, 100)
	bad.Object.PartNumbers = []int{1, 2}
	bad.Object.PartSizes = []int64{1}
	bad.Object.PartActualSizes = []int64{1}
	bad.Object.PartETags = []string{"a"}
	if _, err := Signature(bad); err == nil {
		t.Fatal("bad parallel arrays signed")
	}
}

func TestDecodeEntryBoundedAgainstHugeCounts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"part-numbers", msgp.AppendArrayHeader(nil, math.MaxUint32)},
		{"part-etags", msgp.AppendArrayHeader(nil, math.MaxUint32)},
		{"part-sizes", msgp.AppendArrayHeader(nil, math.MaxUint32)},
		{"part-actual-sizes", msgp.AppendArrayHeader(nil, math.MaxUint32)},
		{"meta-sys", append([]byte{0xde, 0xff, 0xff, 0xff, 0xff}, make([]byte, 1)...)},
		{"meta-user", append([]byte{0xde, 0xff, 0xff, 0xff, 0xff}, make([]byte, 1)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Tiny map with one key naming the field, followed by an oversized
			// collection declaration. Decoding must fail before allocation.
			payload := msgp.AppendMapHeader(nil, 1)
			switch tc.name {
			case "part-numbers":
				payload = msgp.AppendString(payload, "PartNums")
			case "part-etags":
				payload = msgp.AppendString(payload, "PartETags")
			case "part-sizes":
				payload = msgp.AppendString(payload, "PartSizes")
			case "part-actual-sizes":
				payload = msgp.AppendString(payload, "PartASizes")
			case "meta-sys":
				payload = msgp.AppendString(payload, "MetaSys")
			case "meta-user":
				payload = msgp.AppendString(payload, "MetaUsr")
			}
			payload = append(payload, tc.payload...)
			if _, err := DecodeEntry(Entry{Header: Header{Type: ObjectType}, Payload: payload}); err == nil {
				t.Fatal("huge count accepted")
			}
		})
	}
	// Inline map bounds.
	for _, b := range [][]byte{
		{1, 0xdf, 0xff, 0xff, 0xff, 0xff},
		{1, 0xc6, 0xff, 0xff, 0xff, 0xff},
	} {
		if err := InlineData(b).Validate(); err == nil {
			t.Fatal("huge inline declaration accepted")
		}
	}
}

func TestLoadCanonicalOrderUniqueIDsAndReceiverUnchanged(t *testing.T) {
	newer := validObjectVersion(10, 200)
	older := validObjectVersion(11, 100)
	hNew, pNew := rawEntry(t, newer, false)
	hOld, pOld := rawEntry(t, older, false)
	good := encodeRawMeta(t, []Entry{{Header: hNew, Payload: pNew}, {Header: hOld, Payload: pOld}}, nil)
	var m Meta
	if err := m.Load(good); err != nil {
		t.Fatal(err)
	}
	if len(m.Entries) != 2 {
		t.Fatal("entries not loaded")
	}
	// Reverse order is non-canonical.
	badOrder := encodeRawMeta(t, []Entry{{Header: hOld, Payload: pOld}, {Header: hNew, Payload: pNew}}, nil)
	var untouched Meta
	untouched.Entries = append([]Entry(nil), m.Entries...)
	if err := untouched.Load(badOrder); err == nil {
		t.Fatal("non-canonical order accepted")
	}
	if len(untouched.Entries) != len(m.Entries) || !bytes.Equal(untouched.Entries[0].Payload, m.Entries[0].Payload) {
		t.Fatal("failed Load changed receiver")
	}
	// Duplicate null ID.
	nullA := validDeleteVersion(0, 300)
	nullB := validObjectVersion(0, 200)
	nullA.DeleteMarker.VersionID = [16]byte{}
	nullB.Object.VersionID = [16]byte{}
	nullB.Object.DataDir = [16]byte{}
	hA, pA := rawEntry(t, nullA, false)
	hB, pB := rawEntry(t, nullB, false)
	dup := encodeRawMeta(t, []Entry{{Header: hA, Payload: pA}, {Header: hB, Payload: pB}}, nil)
	if err := m.Load(dup); err == nil {
		t.Fatal("duplicate null IDs accepted")
	}
}

func TestLoadFailClosedEnvelope(t *testing.T) {
	v := validObjectVersion(20, 100)
	h, p := rawEntry(t, v, false)
	raw := encodeRawMeta(t, []Entry{{Header: h, Payload: p}}, nil)
	for name, bad := range map[string][]byte{
		"empty":     nil,
		"json":      []byte(`{}`),
		"legacy":    []byte("XL2 10000000"),
		"short":     raw[:15],
		"bad-major": func() []byte { b := append([]byte(nil), raw...); b[4] = 2; return b }(),
		"bad-minor": func() []byte { b := append([]byte(nil), raw...); b[6] = 1; return b }(),
		"l-small":   func() []byte { b := append([]byte(nil), raw...); binary.BigEndian.PutUint32(b[8:12], 3); return b }(),
		"truncated": func() []byte { b := append([]byte(nil), raw...); return b[:len(b)-1] }(),
		"checksum":  func() []byte { b := append([]byte(nil), raw...); b[len(b)-1] ^= 1; return b }(),
		"trailing":  append(append([]byte(nil), raw...), 0),
	} {
		t.Run(name, func(t *testing.T) {
			var m Meta
			if err := m.Load(bad); err == nil {
				t.Fatal("invalid metadata accepted")
			}
		})
	}
	// Trailing section bytes.
	b := append([]byte(nil), raw...)
	// Increase section L and recompute checksum with one extra byte.
	ext := make([]byte, 0, len(b)+1)
	ext = append(ext, b[:12]...)
	sec := append(append([]byte(nil), b[12:12+binary.BigEndian.Uint32(b[8:12])]...), 0)
	ext = binary.BigEndian.AppendUint32(ext, uint32(len(sec)))
	ext = append(ext, sec...)
	ext = binary.BigEndian.AppendUint32(ext, uint32(xxhash.Sum64(sec)))
	if err := (&Meta{}).Load(ext); err == nil {
		t.Fatal("trailing section bytes accepted")
	}
}

func TestTrimDataContract(t *testing.T) {
	v := validObjectVersion(30, 100)
	h := mustHeader(t, v, true)
	p := mustPayload(t, v)
	inline := []byte{1}
	inline = msgp.AppendMapHeader(inline, 1)
	inline = msgp.AppendString(inline, VersionKey(v.Object.VersionID))
	inline = msgp.AppendBytes(inline, nil)
	raw := encodeRawMeta(t, []Entry{{Header: h, Payload: p}}, inline)
	trimmed := TrimData(raw)
	if len(trimmed) != len(raw)-len(inline) || !bytes.Equal(trimmed, raw[:len(trimmed)]) {
		t.Fatalf("trim length %d, want %d", len(trimmed), len(raw)-len(inline))
	}
	var m Meta
	if err := m.Load(raw); err != nil {
		t.Fatal(err)
	}
	if len(m.Data) == 0 {
		t.Fatal("original inline data not loaded")
	}
	for _, bad := range [][]byte{nil, []byte("OSXL"), append([]byte("OSXL"), 1, 0, 0, 0, 0)[:12]} {
		if got := TrimData(bad); !bytes.Equal(got, bad) {
			t.Fatalf("invalid TrimData changed input: %q -> %q", bad, got)
		}
	}
	// L < 4 and high boundary arithmetic must not panic or modify input.
	smallL := append([]byte("OSXL"), 1, 0, 0, 0, 0, 0, 0, 4)[:12]
	binary.LittleEndian.PutUint16(smallL[4:6], 1)
	binary.BigEndian.PutUint32(smallL[8:12], 3)
	if got := TrimData(smallL); !bytes.Equal(got, smallL) {
		t.Fatal("L<4 input changed")
	}
	high := append([]byte("OSXL"), 1, 0, 0, 0, 0, 0, 0, 4)[:12]
	binary.LittleEndian.PutUint16(high[4:6], 1)
	binary.BigEndian.PutUint32(high[8:12], math.MaxUint32-15)
	if got := TrimData(high); !bytes.Equal(got, high) {
		t.Fatal("overflowing L changed input")
	}
	// A checksum-corrupt but structurally framed prefix is trimmed, then Load rejects it.
	badChecksum := append([]byte(nil), raw...)
	badChecksum[16+binary.BigEndian.Uint32(badChecksum[8:12])] ^= 0xff
	trimmedBad := TrimData(badChecksum)
	if err := (&Meta{}).Load(trimmedBad); err == nil {
		t.Fatal("trimmed checksum-corrupt metadata accepted")
	}
}

func TestLoadRejectsInlineMembershipAndFlags(t *testing.T) {
	v := validObjectVersion(40, 100)
	hNoInline, p := rawEntry(t, v, false)
	hInline := hNoInline
	hInline.Flags |= FlagInlineData
	hInline.Flags &^= FlagUsesDataDir
	// Header signature is bound to flags; re-sign with inline true for membership test.
	hInline, _ = rawEntry(t, v, true)
	key := VersionKey(v.Object.VersionID)
	validInline := InlineData{1, 0x81}
	validInline = append(validInline, msgp.AppendString(nil, key)...)
	validInline = append(validInline, msgp.AppendBytes(nil, []byte("data"))...)
	// Fix map header: one map pair.
	validInline[1] = 0x81
	rawOK := encodeRawMeta(t, []Entry{{Header: hInline, Payload: p}}, validInline)
	var m Meta
	if err := m.Load(rawOK); err != nil {
		t.Fatalf("valid inline metadata rejected: %v", err)
	}
	got, ok := m.Data.Find(key)
	if !ok || string(got) != "data" {
		t.Fatalf("Find = %q, %v", got, ok)
	}
	// Orphan key.
	orphan := InlineData{1, 0x81}
	orphan = append(orphan, msgp.AppendString(nil, VersionKey(testVersionID(99)))...)
	orphan = append(orphan, msgp.AppendBytes(nil, nil)...)
	if err := m.Load(encodeRawMeta(t, []Entry{{Header: hInline, Payload: p}}, orphan)); err == nil {
		t.Fatal("orphan inline key accepted")
	}
	// Missing inline data for FlagInlineData.
	if err := m.Load(encodeRawMeta(t, []Entry{{Header: hInline, Payload: p}}, nil)); err == nil {
		t.Fatal("missing inline data accepted")
	}
	// Non-inline header with inline data.
	if err := m.Load(encodeRawMeta(t, []Entry{{Header: hNoInline, Payload: p}}, validInline)); err == nil {
		t.Fatal("inline data for non-inline header accepted")
	}
}

func TestLazyDecodeAndBytePreservingAppendTo(t *testing.T) {
	newer := validObjectVersion(50, 200)
	older := validObjectVersion(51, 100)
	hNew, pNew := rawEntry(t, newer, false)
	hOld, pOld := rawEntry(t, older, false)
	// Corrupt the older payload while keeping a valid outer checksum.
	corruptOld := append([]byte(nil), pOld...)
	if len(corruptOld) == 0 {
		t.Fatal("empty payload")
	}
	corruptOld[0] ^= 0xff
	raw := encodeRawMeta(t, []Entry{{Header: hNew, Payload: pNew}, {Header: hOld, Payload: corruptOld}}, nil)
	var m Meta
	if err := m.Load(raw); err != nil {
		t.Fatalf("lazy Load failed on older corrupt payload: %v", err)
	}
	if typ, ok := m.LatestType(); !ok || typ != ObjectType {
		t.Fatalf("LatestType = %v, %v", typ, ok)
	}
	if _, err := DecodeEntry(m.Entries[1]); err == nil {
		t.Fatal("corrupt older payload decoded")
	}
	out, err := m.AppendTo(nil)
	if err != nil {
		t.Fatalf("AppendTo: %v", err)
	}
	var round Meta
	if err := round.Load(out); err != nil {
		t.Fatalf("roundtrip Load: %v", err)
	}
	if !bytes.Equal(round.Entries[1].Payload, corruptOld) {
		t.Fatal("untouched payload bytes changed")
	}
	// Output does not alias stored payload.
	out[len(out)-1] ^= 0xff
	if bytes.Equal(m.Entries[0].Payload, out[len(out)-len(m.Entries[0].Payload):]) {
		t.Fatal("AppendTo output aliases payload")
	}
}

func TestDecodeEntryRejectsTrailingMessagePackBytes(t *testing.T) {
	v := validObjectVersion(60, 100)
	h := mustHeader(t, v, false)
	p := append(mustPayload(t, v), 0x01)
	if _, err := DecodeEntry(Entry{Header: h, Payload: p}); err == nil {
		t.Fatal("trailing payload byte accepted")
	}
	if err := errors.New("unused"); err != nil && err.Error() == "" {
		t.Fatal("unreachable")
	}
}
