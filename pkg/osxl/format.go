package osxl

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/cespare/xxhash/v2"
)

const (
	magicString       = "OSXL"
	envelopeFixedSize = 16 // magic/version + L + checksum
	maxMsgpackDepth   = 64
	maxMsgpackItems   = 1_000_000
)

func maxIntValue() uint64 {
	return uint64(^uint(0) >> 1)
}

// IsFormat reports whether buf has a structurally valid OSXL 1.0 envelope.
func IsFormat(buf []byte) bool {
	_, _, err := splitEnvelope(buf)
	return err == nil
}

func splitEnvelope(buf []byte) (section, inline []byte, err error) {
	if len(buf) < envelopeFixedSize {
		return nil, nil, errors.New("osxl: truncated envelope")
	}
	if string(buf[:4]) != magicString {
		return nil, nil, fmt.Errorf("osxl: unknown magic %q", buf[:4])
	}
	major := binary.LittleEndian.Uint16(buf[4:6])
	minor := binary.LittleEndian.Uint16(buf[6:8])
	if major != FormatMajor || minor != FormatMinor {
		return nil, nil, fmt.Errorf("osxl: unsupported version %d.%d", major, minor)
	}
	length := binary.BigEndian.Uint32(buf[8:12])
	if length < 4 {
		return nil, nil, errors.New("osxl: indexed section shorter than versionCount")
	}
	end := uint64(16) + uint64(length)
	if end > uint64(len(buf)) {
		return nil, nil, errors.New("osxl: truncated indexed section or checksum")
	}
	sectionStart := 12
	sectionEnd := int(uint64(sectionStart) + uint64(length))
	inlineStart := int(end)
	return buf[sectionStart:sectionEnd], buf[inlineStart:], nil
}

// TrimData removes trailing inline data from a structurally framed OSXL buffer
// in O(1). It intentionally does not validate the checksum or indexed entries;
// Load performs those semantic checks.
func TrimData(buf []byte) []byte {
	if len(buf) < envelopeFixedSize || string(buf[:4]) != magicString {
		return buf
	}
	if binary.LittleEndian.Uint16(buf[4:6]) != FormatMajor || binary.LittleEndian.Uint16(buf[6:8]) != FormatMinor {
		return buf
	}
	length := binary.BigEndian.Uint32(buf[8:12])
	if length < 4 {
		return buf
	}
	end := uint64(16) + uint64(length)
	if end > uint64(len(buf)) {
		return buf
	}
	return buf[:int(end)]
}

func checkUint32Length(n int) error {
	if uint64(n) > uint64(^uint32(0)) {
		return errors.New("osxl: length exceeds uint32")
	}
	return nil
}

// preflightMsgpack validates one complete MessagePack value without allocating
// collections. It bounds every nested array/map count and byte/string length
// against remaining input before a generated decoder can allocate.
func preflightMsgpack(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, errors.New("osxl: empty msgpack payload")
	}
	return scanMsgpack(buf, 0)
}

func scanMsgpack(buf []byte, depth int) (int, error) {
	if depth > maxMsgpackDepth {
		return 0, errors.New("osxl: msgpack nesting too deep")
	}
	if len(buf) == 0 {
		return 0, errors.New("osxl: truncated msgpack")
	}
	c := buf[0]
	switch {
	case c <= 0x7f, c >= 0xe0, c == 0xc0, c == 0xc2, c == 0xc3:
		return 1, nil
	case c == 0xc1:
		return 0, errors.New("osxl: reserved msgpack marker")
	case c >= 0x80 && c <= 0x8f:
		return scanMap(buf, uint64(c&0x0f), depth+1)
	case c >= 0x90 && c <= 0x9f:
		return scanArray(buf, uint64(c&0x0f), depth+1)
	case c >= 0xa0 && c <= 0xbf:
		return scanBytes(buf, int(c&0x1f), 1, 0)
	case c == 0xc4:
		if len(buf) < 2 {
			return 0, errors.New("osxl: truncated bin8")
		}
		return scanBytes(buf, int(buf[1]), 2, 0)
	case c == 0xc5:
		if len(buf) < 3 {
			return 0, errors.New("osxl: truncated bin16")
		}
		return scanBytes(buf, int(binary.BigEndian.Uint16(buf[1:3])), 3, 0)
	case c == 0xc6:
		if len(buf) < 5 {
			return 0, errors.New("osxl: truncated bin32")
		}
		return scanBytesLong(buf, uint64(binary.BigEndian.Uint32(buf[1:5])), 5)
	case c == 0xca:
		if len(buf) < 5 {
			return 0, errors.New("osxl: truncated float32")
		}
		return 5, nil
	case c == 0xcb:
		if len(buf) < 9 {
			return 0, errors.New("osxl: truncated float64")
		}
		return 9, nil
	case c == 0xcc:
		if len(buf) < 2 {
			return 0, errors.New("osxl: truncated uint8")
		}
		return 2, nil
	case c == 0xcd:
		if len(buf) < 3 {
			return 0, errors.New("osxl: truncated uint16")
		}
		return 3, nil
	case c == 0xce:
		if len(buf) < 5 {
			return 0, errors.New("osxl: truncated uint32")
		}
		return 5, nil
	case c == 0xcf:
		if len(buf) < 9 {
			return 0, errors.New("osxl: truncated uint64")
		}
		return 9, nil
	case c == 0xd0:
		if len(buf) < 2 {
			return 0, errors.New("osxl: truncated int8")
		}
		return 2, nil
	case c == 0xd1:
		if len(buf) < 3 {
			return 0, errors.New("osxl: truncated int16")
		}
		return 3, nil
	case c == 0xd2:
		if len(buf) < 5 {
			return 0, errors.New("osxl: truncated int32")
		}
		return 5, nil
	case c == 0xd3:
		if len(buf) < 9 {
			return 0, errors.New("osxl: truncated int64")
		}
		return 9, nil
	case c == 0xd9:
		if len(buf) < 2 {
			return 0, errors.New("osxl: truncated str8")
		}
		return scanBytes(buf, int(buf[1]), 2, 0)
	case c == 0xda:
		if len(buf) < 3 {
			return 0, errors.New("osxl: truncated str16")
		}
		return scanBytes(buf, int(binary.BigEndian.Uint16(buf[1:3])), 3, 0)
	case c == 0xdb:
		if len(buf) < 5 {
			return 0, errors.New("osxl: truncated str32")
		}
		return scanBytesLong(buf, uint64(binary.BigEndian.Uint32(buf[1:5])), 5)
	case c == 0xdc:
		if len(buf) < 3 {
			return 0, errors.New("osxl: truncated array16")
		}
		return scanArrayAt(buf, uint64(binary.BigEndian.Uint16(buf[1:3])), 3, depth+1)
	case c == 0xdd:
		if len(buf) < 5 {
			return 0, errors.New("osxl: truncated array32")
		}
		return scanArrayLong(buf, uint64(binary.BigEndian.Uint32(buf[1:5])), depth+1)
	case c == 0xde:
		if len(buf) < 3 {
			return 0, errors.New("osxl: truncated map16")
		}
		return scanMapAt(buf, uint64(binary.BigEndian.Uint16(buf[1:3])), 3, depth+1)
	case c == 0xdf:
		if len(buf) < 5 {
			return 0, errors.New("osxl: truncated map32")
		}
		return scanMapLong(buf, uint64(binary.BigEndian.Uint32(buf[1:5])), depth+1)
	default:
		// ext/fixext markers are not part of OSXL payloads.
		return 0, fmt.Errorf("osxl: unsupported msgpack marker 0x%x", c)
	}
}

func boundedCount(count uint64, minBytes uint64, available int) error {
	if count > maxMsgpackItems || count > maxIntValue() || count > uint64(available)/minBytes {
		return fmt.Errorf("osxl: msgpack collection count %d exceeds bounded input", count)
	}
	return nil
}

func scanArray(buf []byte, count uint64, depth int) (int, error) {
	return scanArrayAt(buf, count, 1, depth)
}

func scanArrayLong(buf []byte, count uint64, depth int) (int, error) {
	return scanArrayAt(buf, count, 5, depth)
}

func scanArrayAt(buf []byte, count uint64, header int, depth int) (int, error) {
	if len(buf) < header {
		return 0, errors.New("osxl: truncated array header")
	}
	if err := boundedCount(count, 1, len(buf)-header); err != nil {
		return 0, err
	}
	offset := header
	for i := uint64(0); i < count; i++ {
		used, err := scanMsgpack(buf[offset:], depth)
		if err != nil {
			return 0, err
		}
		offset += used
	}
	return offset, nil
}

func scanMap(buf []byte, count uint64, depth int) (int, error) {
	return scanMapAt(buf, count, 1, depth)
}

func scanMapLong(buf []byte, count uint64, depth int) (int, error) {
	return scanMapAt(buf, count, 5, depth)
}

func scanMapAt(buf []byte, count uint64, header int, depth int) (int, error) {
	if len(buf) < header {
		return 0, errors.New("osxl: truncated map header")
	}
	if err := boundedCount(count, 2, len(buf)-header); err != nil {
		return 0, err
	}
	offset := header
	for i := uint64(0); i < count; i++ {
		used, err := scanMsgpack(buf[offset:], depth)
		if err != nil {
			return 0, err
		}
		offset += used
		used, err = scanMsgpack(buf[offset:], depth)
		if err != nil {
			return 0, err
		}
		offset += used
	}
	return offset, nil
}

func scanBytes(buf []byte, length int, header int, extra int) (int, error) {
	if len(buf) < header+extra {
		return 0, errors.New("osxl: truncated binary/string header")
	}
	if length < 0 || length > len(buf)-header-extra {
		return 0, errors.New("osxl: truncated binary/string payload")
	}
	return header + extra + length, nil
}

func scanBytesLong(buf []byte, length uint64, header int) (int, error) {
	if length > maxIntValue() || length > uint64(len(buf)-header) {
		return 0, errors.New("osxl: truncated binary/string payload")
	}
	return header + int(length), nil
}

func decodeHeaderBytes(b []byte) (Header, error) {
	var h Header
	if len(b) != HeaderSize {
		return h, fmt.Errorf("osxl: header length %d != %d", len(b), HeaderSize)
	}
	copy(h.VersionID[:], b[0:16])
	h.ModTime = int64(binary.BigEndian.Uint64(b[16:24]))
	copy(h.Signature[:], b[24:28])
	h.Type = VersionType(b[28])
	h.Flags = Flags(b[29])
	h.DataBlocks = b[30]
	h.ParityBlocks = b[31]
	if reserved := binary.BigEndian.Uint16(b[32:34]); reserved != 0 {
		return h, fmt.Errorf("osxl: non-zero reserved header bytes 0x%x", reserved)
	}
	if err := validateHeaderShallow(h); err != nil {
		return h, err
	}
	return h, nil
}

func encodeHeaderBytes(h Header) [HeaderSize]byte {
	var b [HeaderSize]byte
	copy(b[0:16], h.VersionID[:])
	binary.BigEndian.PutUint64(b[16:24], uint64(h.ModTime))
	copy(b[24:28], h.Signature[:])
	b[28] = byte(h.Type)
	b[29] = byte(h.Flags)
	b[30] = h.DataBlocks
	b[31] = h.ParityBlocks
	// Reserved bytes remain zero.
	return b
}

func validateHeaderShallow(h Header) error {
	if !h.Type.valid() {
		return fmt.Errorf("osxl: invalid header type %d", h.Type)
	}
	if h.Flags&^knownFlags != 0 {
		return fmt.Errorf("osxl: unknown header flags 0x%x", h.Flags)
	}
	if h.Type == DeleteType {
		if h.Flags != 0 || h.DataBlocks != 0 || h.ParityBlocks != 0 {
			return errors.New("osxl: delete marker header must have zero flags and blocks")
		}
		return nil
	}
	if h.Flags&FlagInlineData != 0 && h.Flags&FlagUsesDataDir != 0 {
		return errors.New("osxl: inline and data-directory flags are mutually exclusive")
	}
	if h.DataBlocks == 0 || h.ParityBlocks == 0 || h.DataBlocks < h.ParityBlocks ||
		int(h.DataBlocks)+int(h.ParityBlocks) > maxErasureDrives {
		return fmt.Errorf("osxl: invalid header erasure blocks %d/%d", h.DataBlocks, h.ParityBlocks)
	}
	return nil
}

// Load validates the shallow OSXL envelope, indexed headers, canonical order,
// unique IDs, and inline membership without decoding payloads. Receiver state is
// replaced only after all checks succeed.
func (m *Meta) Load(buf []byte) error {
	section, inline, err := splitEnvelope(buf)
	if err != nil {
		return err
	}
	length := binary.BigEndian.Uint32(buf[8:12])
	checksum := binary.BigEndian.Uint32(buf[12+length : 16+length])
	if got := uint32(xxhash.Sum64(section)); got != checksum {
		return fmt.Errorf("osxl: checksum mismatch: got 0x%x want 0x%x", got, checksum)
	}
	if len(section) < 4 {
		return errors.New("osxl: missing versionCount")
	}
	versionCount := binary.BigEndian.Uint32(section[:4])
	remainingAfterCount := len(section) - 4
	capHint := uint64(remainingAfterCount) / (2 + HeaderSize + 4 + 1)
	if uint64(versionCount) < capHint {
		capHint = uint64(versionCount)
	}
	if capHint > uint64(maxIntValue()) {
		capHint = maxIntValue()
	}
	entries := make([]Entry, 0, int(capHint))
	seenIDs := make(map[[16]byte]struct{}, len(entries)+1)
	offset := 4
	var previous Header
	havePrevious := false
	for i := uint32(0); i < versionCount; i++ {
		if len(section)-offset < 2 {
			return errors.New("osxl: truncated header length")
		}
		headerLen := int(binary.BigEndian.Uint16(section[offset : offset+2]))
		offset += 2
		if headerLen != HeaderSize {
			return fmt.Errorf("osxl: invalid headerLen %d", headerLen)
		}
		if len(section)-offset < HeaderSize+4 {
			return errors.New("osxl: truncated header or payload length")
		}
		header, err := decodeHeaderBytes(section[offset : offset+HeaderSize])
		if err != nil {
			return err
		}
		offset += HeaderSize
		payloadLen := binary.BigEndian.Uint32(section[offset : offset+4])
		offset += 4
		if payloadLen == 0 {
			return errors.New("osxl: zero-length payload")
		}
		if uint64(payloadLen) > uint64(len(section)-offset) {
			return errors.New("osxl: truncated payload")
		}
		if _, exists := seenIDs[header.VersionID]; exists {
			return fmt.Errorf("osxl: duplicate version ID %x", header.VersionID)
		}
		seenIDs[header.VersionID] = struct{}{}
		if havePrevious && CompareHeaders(previous, header) >= 0 {
			return errors.New("osxl: entries are not in strict canonical order")
		}
		previous = header
		havePrevious = true
		payload := section[offset : offset+int(payloadLen)]
		offset += int(payloadLen)
		entries = append(entries, Entry{Header: header, Payload: payload})
	}
	if offset != len(section) {
		return errors.New("osxl: trailing bytes in indexed section")
	}
	data := InlineData(inline)
	if err := data.Validate(); err != nil {
		return err
	}
	inlineKeys, err := data.List()
	if err != nil {
		return err
	}
	inlineSet := make(map[string]struct{}, len(inlineKeys))
	for _, key := range inlineKeys {
		inlineSet[key] = struct{}{}
	}
	entryKeys := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		key := VersionKey(entry.Header.VersionID)
		entryKeys[key] = struct{}{}
		_, hasInline := inlineSet[key]
		flagged := entry.Header.Flags&FlagInlineData != 0
		if flagged != hasInline {
			return fmt.Errorf("osxl: inline membership disagrees with flags for %s", key)
		}
	}
	for key := range inlineSet {
		if _, ok := entryKeys[key]; !ok {
			return fmt.Errorf("osxl: orphan inline key %s", key)
		}
	}
	m.Entries = entries
	m.Data = append(InlineData(nil), inline...)
	return nil
}

// AppendTo serializes m into an independently owned buffer prefixed by dst.
// It validates shallow header/inline invariants and preserves payload bytes.
func (m *Meta) AppendTo(dst []byte) ([]byte, error) {
	if uint64(len(m.Entries)) > uint64(^uint32(0)) {
		return nil, errors.New("osxl: too many entries")
	}
	if err := m.Data.Validate(); err != nil {
		return nil, err
	}
	inlineKeys, err := m.Data.List()
	if err != nil {
		return nil, err
	}
	inlineSet := make(map[string]struct{}, len(inlineKeys))
	for _, key := range inlineKeys {
		inlineSet[key] = struct{}{}
	}
	entryKeys := make(map[string]struct{}, len(m.Entries))
	sectionLength := uint64(4)
	var previous Header
	for i, entry := range m.Entries {
		if err := validateHeaderShallow(entry.Header); err != nil {
			return nil, err
		}
		if len(entry.Payload) == 0 || uint64(len(entry.Payload)) > uint64(^uint32(0)) {
			return nil, errors.New("osxl: invalid payload length")
		}
		if _, exists := entryKeys[VersionKey(entry.Header.VersionID)]; exists {
			return nil, errors.New("osxl: duplicate version ID")
		}
		if i > 0 && CompareHeaders(previous, entry.Header) >= 0 {
			return nil, errors.New("osxl: entries are not in strict canonical order")
		}
		previous = entry.Header
		key := VersionKey(entry.Header.VersionID)
		entryKeys[key] = struct{}{}
		_, hasInline := inlineSet[key]
		if hasInline != (entry.Header.Flags&FlagInlineData != 0) {
			return nil, fmt.Errorf("osxl: inline membership disagrees with flags for %s", key)
		}
		sectionLength += 2 + HeaderSize + 4 + uint64(len(entry.Payload))
	}
	for key := range inlineSet {
		if _, ok := entryKeys[key]; !ok {
			return nil, fmt.Errorf("osxl: orphan inline key %s", key)
		}
	}
	if sectionLength > uint64(^uint32(0)) {
		return nil, errors.New("osxl: indexed section exceeds uint32")
	}
	total := uint64(len(dst)) + 12 + sectionLength + 4 + uint64(len(m.Data))
	if total > uint64(maxIntValue()) {
		return nil, errors.New("osxl: total metadata size overflows int")
	}
	out := make([]byte, 0, int(total))
	out = append(out, dst...)
	out = append(out, magicString...)
	out = binary.LittleEndian.AppendUint16(out, FormatMajor)
	out = binary.LittleEndian.AppendUint16(out, FormatMinor)
	out = binary.BigEndian.AppendUint32(out, uint32(sectionLength))
	sectionStart := len(out)
	out = binary.BigEndian.AppendUint32(out, uint32(len(m.Entries)))
	for _, entry := range m.Entries {
		out = binary.BigEndian.AppendUint16(out, HeaderSize)
		hb := encodeHeaderBytes(entry.Header)
		out = append(out, hb[:]...)
		out = binary.BigEndian.AppendUint32(out, uint32(len(entry.Payload)))
		out = append(out, entry.Payload...)
	}
	out = binary.BigEndian.AppendUint32(out, uint32(xxhash.Sum64(out[sectionStart:])))
	out = append(out, m.Data...)
	return out, nil
}

// LatestType returns the newest-first entry type without decoding any payload.
func (m Meta) LatestType() (VersionType, bool) {
	if len(m.Entries) == 0 {
		return 0, false
	}
	return m.Entries[0].Header.Type, true
}

// DecodeEntry validates one entry's bounded MessagePack payload, model, and
// exact header/signature binding.
func DecodeEntry(e Entry) (Version, error) {
	if err := validateHeaderShallow(e.Header); err != nil {
		return Version{}, err
	}
	used, err := preflightMsgpack(e.Payload)
	if err != nil {
		return Version{}, err
	}
	if used != len(e.Payload) {
		return Version{}, errors.New("osxl: trailing bytes after payload")
	}
	var version Version
	rest, err := version.UnmarshalMsg(e.Payload)
	if err != nil {
		return Version{}, fmt.Errorf("osxl: decode payload: %w", err)
	}
	if len(rest) != 0 {
		return Version{}, errors.New("osxl: trailing bytes after payload decode")
	}
	if err := version.Validate(); err != nil {
		return Version{}, err
	}
	expected, err := BuildHeader(version, e.Header.Flags&FlagInlineData != 0)
	if err != nil {
		return Version{}, err
	}
	if expected != e.Header {
		return Version{}, errors.New("osxl: entry header does not match payload and signature")
	}
	return version, nil
}

// EncodeVersion encodes a validated Version payload.
func EncodeVersion(v Version) ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	payload, err := v.MarshalMsg(nil)
	if err != nil {
		return nil, err
	}
	if err := checkUint32Length(len(payload)); err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, errors.New("osxl: empty encoded payload")
	}
	return payload, nil
}
