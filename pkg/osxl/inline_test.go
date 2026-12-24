package osxl

import (
	"bytes"
	"testing"

	"github.com/tinylib/msgp/msgp"
)

func TestInlineDataPresenceMutationsAndValidation(t *testing.T) {
	var d InlineData
	if err := d.Validate(); err != nil {
		t.Fatal("empty inline data invalid")
	}
	if _, ok := d.Find("null"); ok {
		t.Fatal("empty inline data reported present key")
	}
	if err := d.Replace("null", []byte{}); err != nil {
		t.Fatal(err)
	}
	val, ok := d.Find("null")
	if !ok || len(val) != 0 {
		t.Fatalf("present-empty value Find = %q, %v", val, ok)
	}
	if d.Entries() != 1 {
		t.Fatalf("entries = %d", d.Entries())
	}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := d.Replace("null", []byte("data")); err != nil {
		t.Fatal(err)
	}
	val, ok = d.Find("null")
	if !ok || string(val) != "data" {
		t.Fatalf("Find = %q, %v", val, ok)
	}
	other := VersionKey(testVersionID(77))
	if err := d.Replace(other, []byte("x")); err != nil {
		t.Fatal(err)
	}
	list, err := d.List()
	if err != nil || len(list) != 2 || list[0] != "null" || list[1] != other {
		t.Fatalf("List = %v, %v", list, err)
	}
	found, err := d.Rename(other, "null")
	if err == nil && found {
		t.Fatal("rename onto existing key accepted")
	}
	found, err = d.Rename("null", other)
	if err == nil || found {
		t.Fatalf("rename to existing key = %v, %v", found, err)
	}
	// Rename null to a new canonical key.
	fresh := VersionKey(testVersionID(78))
	if err := d.Replace(fresh, []byte("z")); err != nil {
		t.Fatal(err)
	}
	found, err = d.Rename("null", VersionKey(testVersionID(79)))
	if err != nil || !found {
		t.Fatalf("rename missing key result = %v, %v", found, err)
	}
	if _, ok := d.Find("null"); ok {
		t.Fatal("old key remained after rename")
	}
	found, err = d.Remove(fresh)
	if err != nil || !found {
		t.Fatalf("Remove = %v, %v", found, err)
	}
	found, err = d.Remove(fresh)
	if err != nil || found {
		t.Fatalf("Remove absent = %v, %v", found, err)
	}
}

func TestInlineDataRejectsMalformedMaps(t *testing.T) {
	key := VersionKey(testVersionID(80))
	makeMap := func(keys []string, extra []byte) []byte {
		out := []byte{1}
		out = msgp.AppendMapHeader(out, uint32(len(keys)))
		for _, k := range keys {
			out = msgp.AppendString(out, k)
			out = msgp.AppendBytes(out, []byte("v"))
		}
		return append(out, extra...)
	}
	bad := map[string][]byte{
		"version":      {2, 0x80},
		"trailing":     makeMap([]string{key}, []byte{0x00}),
		"duplicate":    makeMap([]string{key, key}, nil),
		"empty-key":    makeMap([]string{""}, nil),
		"uppercase":    makeMap([]string{"090A0B0C-0D0E-4E0F-9011-121314151617"}, nil),
		"noncanonical": makeMap([]string{"deadbeef"}, nil),
		"bad-map":      {1, 0x81, 0xa1, 'a'},
		"huge-map":     {1, 0xdf, 0xff, 0xff, 0xff, 0xff},
		"bad-value":    {1, 0x81, 0xa4, 'n', 'u', 'l', 'l', 0x01},
	}
	for name, data := range bad {
		t.Run(name, func(t *testing.T) {
			if err := InlineData(data).Validate(); err == nil {
				t.Fatal("malformed inline data accepted")
			}
		})
	}
	// Canonical present empty value is valid.
	valid := []byte{1}
	valid = msgp.AppendMapHeader(valid, 1)
	valid = msgp.AppendString(valid, "null")
	valid = msgp.AppendBytes(valid, nil)
	if err := InlineData(valid).Validate(); err != nil {
		t.Fatalf("valid inline rejected: %v", err)
	}
	if v, ok := InlineData(valid).Find("null"); !ok || len(v) != 0 {
		t.Fatalf("empty present value = %q, %v", v, ok)
	}
	if _, ok := InlineData(valid).Find("missing"); ok {
		t.Fatal("absent key reported present")
	}
}

func TestInlineDataMutationsFailClosedOnInvalidInput(t *testing.T) {
	bad := InlineData{1, 0x81, 0xa4, 'n', 'u', 'l', 'l', 0x01}
	if err := bad.Replace("null", []byte("x")); err == nil {
		t.Fatal("Replace accepted invalid inline")
	}
	if _, err := bad.Remove("null"); err == nil {
		t.Fatal("Remove accepted invalid inline")
	}
	if _, err := bad.Rename("null", "null"); err == nil {
		t.Fatal("Rename accepted invalid inline")
	}
	if got, ok := bad.Find("null"); ok || got != nil {
		t.Fatal("Find accepted invalid inline")
	}
	if bad.Entries() != 0 {
		t.Fatal("Entries accepted invalid inline")
	}
	if _, err := bad.List(); err == nil {
		t.Fatal("List accepted invalid inline")
	}
	// Remove last key results in nil inline data.
	var d InlineData
	if err := d.Replace("null", nil); err != nil {
		t.Fatal(err)
	}
	found, err := d.Remove("null")
	if err != nil || !found {
		t.Fatalf("remove = %v, %v", found, err)
	}
	if len(d) != 0 {
		t.Fatalf("empty inline remained: %v", []byte(d))
	}
	if !bytes.Equal([]byte(d), nil) {
		t.Fatal("empty inline not nil")
	}
}
