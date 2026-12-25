package osxl

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/cespare/xxhash/v2"
)

func writeUint32(h interface{ Write([]byte) (int, error) }, v uint32) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	_, err := h.Write(b[:])
	return err
}

func writeUint64(h interface{ Write([]byte) (int, error) }, v uint64) error {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	_, err := h.Write(b[:])
	return err
}

func writeBytesWithLength(h interface{ Write([]byte) (int, error) }, b []byte) error {
	if err := checkUint32Length(len(b)); err != nil {
		return err
	}
	if err := writeUint32(h, uint32(len(b))); err != nil {
		return err
	}
	_, err := h.Write(b)
	return err
}

func writeStringWithLength(h interface{ Write([]byte) (int, error) }, s string) error {
	if err := checkUint32Length(len(s)); err != nil {
		return err
	}
	if err := writeUint32(h, uint32(len(s))); err != nil {
		return err
	}
	_, err := h.Write([]byte(s))
	return err
}

func sortedBytesKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func writeByteMap(h interface{ Write([]byte) (int, error) }, m map[string][]byte) error {
	keys := sortedBytesKeys(m)
	if err := checkUint32Length(len(keys)); err != nil {
		return err
	}
	if err := writeUint32(h, uint32(len(keys))); err != nil {
		return err
	}
	for _, key := range keys {
		if err := writeStringWithLength(h, key); err != nil {
			return err
		}
		if err := writeBytesWithLength(h, m[key]); err != nil {
			return err
		}
	}
	return nil
}

func writeStringMap(h interface{ Write([]byte) (int, error) }, m map[string]string) error {
	keys := sortedStringKeys(m)
	if err := checkUint32Length(len(keys)); err != nil {
		return err
	}
	if err := writeUint32(h, uint32(len(keys))); err != nil {
		return err
	}
	for _, key := range keys {
		if err := writeStringWithLength(h, key); err != nil {
			return err
		}
		if err := writeStringWithLength(h, m[key]); err != nil {
			return err
		}
	}
	return nil
}

// Signature computes the deterministic 4-byte logical version digest.
func Signature(v Version) ([4]byte, error) {
	var sig [4]byte
	if err := v.Validate(); err != nil {
		return sig, err
	}
	h := xxhash.New()
	_, _ = h.Write([]byte{byte(v.Type)})
	switch v.Type {
	case ObjectType:
		o := v.Object
		_, _ = h.Write(o.VersionID[:])
		_, _ = h.Write(o.DataDir[:])
		_ = writeUint64(h, uint64(o.ModTime))
		_ = writeUint64(h, uint64(o.Size))
		_, _ = h.Write([]byte{byte(o.ErasureAlgorithm)})
		_ = writeUint32(h, uint32(o.ErasureM))
		_ = writeUint32(h, uint32(o.ErasureN))
		_ = writeUint64(h, uint64(o.ErasureBlockSize))
		_, _ = h.Write([]byte{byte(o.BitrotChecksumAlgo)})
		if err := checkUint32Length(len(o.PartNumbers)); err != nil {
			return sig, err
		}
		_ = writeUint32(h, uint32(len(o.PartNumbers)))
		for i := range o.PartNumbers {
			if o.PartNumbers[i] <= 0 || o.PartNumbers[i] > maxPartNumber {
				return sig, fmt.Errorf("osxl: invalid part number %d", o.PartNumbers[i])
			}
			_ = writeUint32(h, uint32(o.PartNumbers[i]))
			_ = writeUint64(h, uint64(o.PartSizes[i]))
			_ = writeUint64(h, uint64(o.PartActualSizes[i]))
			if err := writeStringWithLength(h, o.PartETags[i]); err != nil {
				return sig, err
			}
		}
		if err := writeByteMap(h, o.MetaSys); err != nil {
			return sig, err
		}
		if err := writeStringMap(h, o.MetaUser); err != nil {
			return sig, err
		}
	case DeleteType:
		d := v.DeleteMarker
		_, _ = h.Write(d.VersionID[:])
		_ = writeUint64(h, uint64(d.ModTime))
		if err := writeByteMap(h, d.MetaSys); err != nil {
			return sig, err
		}
	}
	binary.BigEndian.PutUint32(sig[:], uint32(h.Sum64()))
	return sig, nil
}

// BuildHeader derives the fixed header, flags, blocks, and signature from the
// final logical payload and inline presence.
func BuildHeader(v Version, inline bool) (Header, error) {
	var h Header
	if err := v.Validate(); err != nil {
		return h, err
	}
	sig, err := Signature(v)
	if err != nil {
		return h, err
	}
	h.Signature = sig
	h.Type = v.Type
	switch v.Type {
	case ObjectType:
		o := v.Object
		h.VersionID = o.VersionID
		h.ModTime = o.ModTime
		h.DataBlocks = uint8(o.ErasureM)
		h.ParityBlocks = uint8(o.ErasureN)
		if inline {
			h.Flags = FlagInlineData
		} else if !(objectTransitionComplete(o) && !objectActiveRestore(o)) {
			h.Flags = FlagUsesDataDir
		}
	case DeleteType:
		d := v.DeleteMarker
		h.VersionID = d.VersionID
		h.ModTime = d.ModTime
		h.Flags = 0
		h.DataBlocks = 0
		h.ParityBlocks = 0
	}
	return h, nil
}

// CompareHeaders imposes newest-first canonical order.
func CompareHeaders(a, b Header) int {
	if a.ModTime != b.ModTime {
		if a.ModTime > b.ModTime {
			return -1
		}
		return 1
	}
	if a.Type != b.Type {
		if a.Type < b.Type {
			return -1
		}
		return 1
	}
	if c := bytes.Compare(a.Signature[:], b.Signature[:]); c != 0 {
		return -c
	}
	if c := bytes.Compare(a.VersionID[:], b.VersionID[:]); c != 0 {
		return -c
	}
	if a.Flags != b.Flags {
		if a.Flags > b.Flags {
			return -1
		}
		return 1
	}
	return 0
}

// SortEntries sorts entries newest-first in canonical order.
func SortEntries(entries []Entry) {
	sort.Slice(entries, func(i, j int) bool {
		return CompareHeaders(entries[i].Header, entries[j].Header) < 0
	})
}
