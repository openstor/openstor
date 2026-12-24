package osxl

import (
	"errors"
	"fmt"

	"github.com/tinylib/msgp/msgp"
)

// InlineData is the raw v1 inline-data section: version byte 1 followed by
// exactly one MessagePack map[string][]byte.
type InlineData []byte

type inlinePair struct {
	key   string
	value []byte
}

const inlineVersion = 1

// VersionKey returns the canonical inline-data key for a version ID.
func VersionKey(id [16]byte) string {
	var zero [16]byte
	if id == zero {
		return "null"
	}
	const hex = "0123456789abcdef"
	out := make([]byte, 36)
	pos := 0
	for i, b := range id {
		if i == 4 || i == 6 || i == 8 || i == 10 {
			out[pos] = '-'
			pos++
		}
		out[pos] = hex[b>>4]
		out[pos+1] = hex[b&0x0f]
		pos += 2
	}
	return string(out)
}

func isCanonicalInlineKey(key string) bool {
	if key == "null" {
		return true
	}
	if len(key) != 36 {
		return false
	}
	if key[8] != '-' || key[13] != '-' || key[18] != '-' || key[23] != '-' {
		return false
	}
	for i := 0; i < len(key); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := key[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	if key == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	return true
}

func decodeInlinePairs(data []byte) ([]inlinePair, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if data[0] != inlineVersion {
		return nil, fmt.Errorf("osxl: unknown inline version %d", data[0])
	}
	used, err := preflightMsgpack(data[1:])
	if err != nil {
		return nil, fmt.Errorf("osxl: inline preflight: %w", err)
	}
	if used != len(data)-1 {
		return nil, errors.New("osxl: trailing bytes after inline map")
	}
	count, rest, err := msgp.ReadMapHeaderBytes(data[1:])
	if err != nil {
		return nil, fmt.Errorf("osxl: inline map header: %w", err)
	}
	if uint64(count) > uint64(len(rest))/2 {
		return nil, errors.New("osxl: inline map count exceeds input")
	}
	pairs := make([]inlinePair, 0, int(count))
	seen := make(map[string]struct{}, int(count))
	for i := uint32(0); i < count; i++ {
		var keyBytes []byte
		keyBytes, rest, err = msgp.ReadMapKeyZC(rest)
		if err != nil {
			return nil, fmt.Errorf("osxl: inline key: %w", err)
		}
		key := string(keyBytes)
		if key == "" || !isCanonicalInlineKey(key) {
			return nil, fmt.Errorf("osxl: invalid inline key %q", key)
		}
		if _, exists := seen[key]; exists {
			return nil, fmt.Errorf("osxl: duplicate inline key %q", key)
		}
		seen[key] = struct{}{}
		var value []byte
		value, rest, err = msgp.ReadBytesZC(rest)
		if err != nil {
			return nil, fmt.Errorf("osxl: inline value for %q: %w", key, err)
		}
		pairs = append(pairs, inlinePair{key: key, value: value})
	}
	if len(rest) != 0 {
		return nil, errors.New("osxl: trailing bytes after inline map")
	}
	return pairs, nil
}

func serializeInlinePairs(pairs []inlinePair) (InlineData, error) {
	if len(pairs) == 0 {
		return nil, nil
	}
	if err := checkUint32Length(len(pairs)); err != nil {
		return nil, err
	}
	out := make([]byte, 1, 1+msgp.MapHeaderSize)
	out[0] = inlineVersion
	out = msgp.AppendMapHeader(out, uint32(len(pairs)))
	for _, pair := range pairs {
		if !isCanonicalInlineKey(pair.key) {
			return nil, fmt.Errorf("osxl: invalid inline key %q", pair.key)
		}
		if err := checkUint32Length(len(pair.value)); err != nil {
			return nil, err
		}
		out = msgp.AppendString(out, pair.key)
		out = msgp.AppendBytes(out, pair.value)
	}
	return InlineData(out), nil
}

// Validate verifies one exact v1 inline map with canonical unique keys and no
// trailing bytes.
func (x InlineData) Validate() error {
	_, err := decodeInlinePairs([]byte(x))
	return err
}

// Find returns the inline value for key and whether the key is present.
func (x InlineData) Find(key string) ([]byte, bool) {
	pairs, err := decodeInlinePairs([]byte(x))
	if err != nil {
		return nil, false
	}
	for _, pair := range pairs {
		if pair.key == key {
			return append([]byte(nil), pair.value...), true
		}
	}
	return nil, false
}

// List returns inline keys in stored order.
func (x InlineData) List() ([]string, error) {
	pairs, err := decodeInlinePairs([]byte(x))
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		keys = append(keys, pair.key)
	}
	return keys, nil
}

// Entries returns the valid inline entry count, or zero for invalid data.
func (x InlineData) Entries() int {
	pairs, err := decodeInlinePairs([]byte(x))
	if err != nil {
		return 0
	}
	return len(pairs)
}

// Replace sets or adds a key. Present empty values remain present.
func (x *InlineData) Replace(key string, value []byte) error {
	if !isCanonicalInlineKey(key) {
		return fmt.Errorf("osxl: invalid inline key %q", key)
	}
	pairs, err := decodeInlinePairs([]byte(*x))
	if err != nil {
		return err
	}
	replaced := false
	for i := range pairs {
		if pairs[i].key == key {
			pairs[i].value = append([]byte(nil), value...)
			replaced = true
			break
		}
	}
	if !replaced {
		pairs = append(pairs, inlinePair{key: key, value: append([]byte(nil), value...)})
	}
	encoded, err := serializeInlinePairs(pairs)
	if err != nil {
		return err
	}
	*x = encoded
	return nil
}

// Rename renames an existing key. Renaming onto another existing key fails.
func (x *InlineData) Rename(oldKey, newKey string) (bool, error) {
	if !isCanonicalInlineKey(newKey) {
		return false, fmt.Errorf("osxl: invalid inline key %q", newKey)
	}
	pairs, err := decodeInlinePairs([]byte(*x))
	if err != nil {
		return false, err
	}
	oldIndex := -1
	newIndex := -1
	for i := range pairs {
		if pairs[i].key == oldKey {
			oldIndex = i
		}
		if pairs[i].key == newKey {
			newIndex = i
		}
	}
	if oldIndex < 0 {
		return false, nil
	}
	if newIndex >= 0 && newIndex != oldIndex {
		return false, fmt.Errorf("osxl: inline key %q already exists", newKey)
	}
	pairs[oldIndex].key = newKey
	encoded, err := serializeInlinePairs(pairs)
	if err != nil {
		return false, err
	}
	*x = encoded
	return true, nil
}

// Remove deletes key if present.
func (x *InlineData) Remove(key string) (bool, error) {
	pairs, err := decodeInlinePairs([]byte(*x))
	if err != nil {
		return false, err
	}
	found := false
	kept := pairs[:0]
	for _, pair := range pairs {
		if pair.key == key {
			found = true
			continue
		}
		kept = append(kept, pair)
	}
	if !found {
		return false, nil
	}
	encoded, err := serializeInlinePairs(kept)
	if err != nil {
		return false, err
	}
	*x = encoded
	return true, nil
}
