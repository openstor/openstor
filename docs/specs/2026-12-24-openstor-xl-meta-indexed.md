# OpenStor Indexed XL Metadata Format (`OSXL 1.0`) Specification

**Status:** Proposed — Phase 1 of `docs/specs/2026-12-24-openstor-server-modularization-spec.md` (supersedes `2026-12-24-openstor-xl-meta-v13-cleanroom.md`)  
**Date:** 2026-12-24  
**Repository:** `openstor/openstor` (Apache-2.0), leaf package `pkg/osxl`

## 1. Purpose and design principles

OpenStor is a greenfield object storage system with no legacy on-disk clusters to support inside the core server. Its erasure backend stores per-object metadata in `xl.meta`. The borrowed `XL2 1.2` format serializes all versions inside one flat MessagePack slice and still carries legacy JSON `xl.meta` v1 (`xlMetaV1Object` / `XLV1` / `LegacyType`) paths embedded inside the `cmd/` monolith.

This specification defines **OpenStor's single, native indexed `xl.meta` format (`OSXL 1.0`)** in a standalone Apache-2.0 leaf package **`pkg/osxl`** with zero dependency on `cmd/` or `internal/`, removing all legacy metadata formats (`XL2 1.0`–`1.2` and JSON `xl.meta` v1) from `openstor/openstor` in one step:

1. **One format, zero legacy baggage:** `OSXL 1.0` is the sole supported `xl.meta` format for both reads and writes in `openstor/openstor`. Legacy `XL2 1.0`–`1.2`, upstream `XL2 1.3`, and JSON `xl.meta` v1 (`xlMetaV1Object`, `LegacyType`, `XLV1`, `legacyDataDir`) are removed completely and rejected fail-closed. (Offline migration from existing MinIO deployments is handled by a separate standalone AGPLv3 tool that imports `github.com/openstor/openstor/pkg/osxl`.)
2. **Public leaf package (`pkg/osxl`):** Zero imports from `cmd/` or `internal/`, zero mutable globals, and zero new third-party dependencies (reuses existing direct `github.com/cespare/xxhash/v2` and `github.com/tinylib/msgp/msgp`). Serves as the single source of truth for both `openstor/openstor` and `openstor/migrator`.
3. **Indexed shallow model with lazy decoding:** `Load` validates outer framing and checksum, parses fixed 34-byte version headers, validates canonical header order and unique version IDs, and slices raw per-version payload bytes without decoding payloads. `DecodeEntry` binds a requested payload to its complete header; unmodified versions are rewritten byte-for-byte.
4. **Newest-first canonical order:** Entries are always stored newest-first and `Load` rejects non-canonical order or duplicate IDs (including duplicate all-zero `null` IDs), enabling O(1) latest-version lookup (`Entries()[0]`) and O(1) delete-marker detection (`LatestType()`) with zero payload decoding.
5. **No speculative fields or external compatibility baggage:** Only fields with concrete current OpenStor consumers exist. Exclude unused fields (`WrittenByVersion`, `PartIndices`, `FreeVersion`), multi-generation header versions, and upstream historical bug workarounds.
6. **Fail closed:** Unknown magic, unsupported major/minor versions, non-zero reserved header bits/flags, invalid version types, truncated sections, trailing bytes, oversized counts, invalid parallel part arrays, non-canonical entries, duplicate/orphan inline keys, and checksum mismatches all return explicit errors. No read path silently repairs metadata, and every failed `Load` leaves the receiver unchanged.

## 2. Scope

### In scope

- Create `pkg/osxl` implementing `OSXL 1.0` wire encoding/decoding, 34-byte fixed headers, deterministic 4-byte signatures, canonical ordering, `Version.Validate`, entry-bound decoding, `InlineData`, O(1) structural `TrimData`, and payload MessagePack codecs (`Object`, `DeleteMarker`, `Version`).
- Support exactly two version types: `ObjectType` (`1`) and `DeleteType` (`2`).
- Extract retained shared storage types (`StatInfo`, `ErasureInfo`, `BitrotAlgorithm`, `ObjectPartInfo`, `ChecksumInfo`) from `cmd/xl-storage-format-v1.go` into `cmd/storage-erasure-types.go` (staged for Phase 2 move to `internal/storage/types`).
- Delete `xlMetaV1Object`, `LegacyType`, `ObjectV1`, `AddLegacy`, `legacyDataDir`, `FileInfo.XLV1`, `ObjectInfo.Legacy`, `XL2 1.0`–`1.2` decoding, and obsolete legacy tests/fixtures (`cmd/xl-storage-format-v1*.go`, `cmd/xl-storage-format_test.go`, `cmd/testdata/xl.meta`).
- Replace the 1,424-line `cmd/xl-storage-format-v2.go` monolith with a thin `cmd` adapter bridging `cmd.FileInfo` <-> `osxl.Meta`, keeping all existing storage/erasure/healing/metacache behavior intact.

### Explicitly out of scope

- Backward compatibility with `XL2 1.0`–`1.2`, JSON `xl.meta` v1 (`XLV1`), or upstream MinIO `XL2 1.3` inside `openstor/openstor`.
- Unused schema fields (`WrittenByVersion`, `PartIndices`, `FreeVersion`) until a real OpenStor feature consumes them.
- Moving `metacache`, `fs`, `xlStorage`, or `erasure` out of `cmd/` (covered by Phases 2–5 of `docs/plans/2026-12-24-openstor-server-modularization-plan.md`).

## 3. Wire-format contract (`OSXL 1.0`)

All fixed-width multi-byte integers use the exact byte order specified below.

### 3.1 Outer envelope

| Offset | Size | Encoding | Field |
|---:|---:|---|---|
| 0 | 4 | ASCII | Magic `OSXL` (`[4]byte{'O', 'S', 'X', 'L'}`) |
| 4 | 2 | LE `uint16` | Major version (`1`) |
| 6 | 2 | LE `uint16` | Minor version (`0`) |
| 8 | 4 | BE `uint32` | Indexed metadata section length `L` in bytes |
| 12 | `L` | bytes | Indexed metadata section (§3.2) |
| 12 + `L` | 4 | BE `uint32` | Fixed 4-byte checksum: `uint32(xxhash.Sum64(buf[12 : 12+L]))` |
| 16 + `L` | var | bytes | Optional inline-data section (§3.5); empty when no version has inline data |

Validation rules on `Load`:

- `L >= 4` is required for the indexed section's `versionCount`; consequently the minimum valid length is 20 bytes. Shorter envelopes or sections are corrupt.
- Any magic other than `OSXL` (including `XL2 ` and JSON `{`) is rejected fail-closed.
- `major != 1` or `minor != 0` is rejected with an explicit unsupported-version error.
- All offset arithmetic uses checked `uint64` calculations; `16 + uint64(L) > uint64(len(buf))` is rejected as truncated before conversion to `int` or slicing.
- Checksum mismatch against `uint32(xxhash.Sum64(buf[12 : 12+L]))` (using `github.com/cespare/xxhash/v2`) is rejected before parsing entries.
- Entry, payload, map, and section lengths must fit their on-wire `uint16`/`uint32` fields. `AppendTo` rejects overflow rather than truncating a length.
- `Load` stages all entries and inline data in temporary state and assigns the receiver only after every shallow validation succeeds.

### 3.2 Indexed metadata section (`buf[12 : 12+L]`)

```text
versionCount  BE uint32
Repeated versionCount times (sorted newest-first per §3.4):
  headerLen   BE uint16   (must equal 34 in OSXL 1.0)
  header      34 bytes    (fixed binary header tuple, §3.3)
  payloadLen  BE uint32   (must be > 0)
  payload     [payloadLen]byte (MessagePack-encoded osxl.Version)
```

Validation rules:

- Any trailing unconsumed bytes after reading `versionCount` entries are rejected as corrupt.
- `headerLen != 34` is rejected in `OSXL 1.0`.
- `payloadLen == 0` or `payloadLen > remaining` is rejected as truncated/corrupt.
- Before allocating `make([]Entry, 0, capHint)`, cap initial capacity to `min(versionCount, len(section) / (2 + 34 + 4 + 1))` so a corrupt `versionCount` cannot trigger OOM.
- Apply equivalent bounded decoding to every nested payload and inline collection. Before any allocation, validate the declared array/map count against the platform `int` limit and a conservative bound derived from remaining bytes and the minimum encoded element/key-value size; validate every declared string/byte length against remaining input. Use a streaming/pre-scanning or custom bounded decoder—never call a generated decoder that allocates directly from an untrusted count before this preflight. This check applies to every part array, distribution, metadata map, and inline map.
- Entries must already be in strict canonical order (`CompareHeaders(previous, current) < 0`). `Load` never sorts an invalid input into apparent validity.
- Every `VersionID` must be unique across all entries, including the all-zero ID used for `null`.

### 3.3 Fixed 34-byte version header

| Offset | Size | Encoding | Field |
|---:|---:|---|---|
| 0 | 16 | `[16]byte` | `VersionID` (UUID bytes; all-zero represents `null` version) |
| 16 | 8 | BE `int64` | `ModTime` (Unix nanoseconds) |
| 24 | 4 | `[4]byte` | `Signature` (deterministic 4-byte logical digest, §3.4) |
| 28 | 1 | `uint8` | `Type` (`1` = `ObjectType`, `2` = `DeleteType`) |
| 29 | 1 | `uint8` | `Flags` bitmask |
| 30 | 1 | `uint8` | `DataBlocks` (`ErasureM` for `ObjectType`; `0` for `DeleteType`) |
| 31 | 1 | `uint8` | `ParityBlocks` (`ErasureN` for `ObjectType`; `0` for `DeleteType`) |
| 32 | 2 | BE `uint16` | `Reserved` (must be `0` in `OSXL 1.0`) |

Flags bitmask (`osxl.Flags`):

- `bit 0` (`1 << 0`, `FlagUsesDataDir`): set for `ObjectType` versions that store data on disk outside `xl.meta` (i.e., not inline-only and not fully transitioned without an active restore). Clear for `DeleteType`, inline-only objects, and fully transitioned objects without active restore.
- `bit 1` (`1 << 1`, `FlagInlineData`): set when the version's object bytes are stored inline in `Meta.Data`.
- Bits `2..7`: reserved, must be `0` in `OSXL 1.0` (rejected on decode if non-zero).

Validation rules:

- `Type` outside `{ObjectType (1), DeleteType (2)}` is rejected.
- `Reserved != 0` or unknown flag bits (`Flags &^ (FlagUsesDataDir | FlagInlineData) != 0`) are rejected.
- `DataBlocks` and `ParityBlocks` are validated to fit `uint8` on encode (at most 255 drives per erasure set).
- `DeleteType` has zero flags and zero data/parity blocks. `ObjectType` must have valid erasure geometry.
- `FlagInlineData` is set exactly when the canonical version key is present in `Meta.Data`, including a present zero-length value; presence, not `len(value)`, controls the flag. `FlagInlineData` and `FlagUsesDataDir` are mutually exclusive.
- For final payload state, `FlagUsesDataDir` is computed only as `v.Type == ObjectType && !inline && !(TransitionComplete && !activeRestore)`. A delete marker can never acquire the flag. Inside `pkg/osxl`, `activeRestore` means presence of the final case-insensitive `AmzRestore` key; the adapter must parse ongoing/expiry state and may clear that key only in a validated restore-expiry or explicit restore-replacement metadata stage. Ordinary transition completion must not unconditionally remove it.
- `DecodeEntry` recomputes the complete header from the decoded payload and the header's inline-presence bit, then requires equality of type, ID, modification time, flags, erasure blocks, and signature. `Meta.Load` separately checks inline-key membership without eagerly decoding payloads.

### 3.4 Deterministic signature and canonical ordering

#### Signature (`[4]byte`)

Each version header carries a deterministic 4-byte digest computed with `xxhash.New()` (`github.com/cespare/xxhash/v2`) over the **disk-independent** logical fields of `osxl.Version`. Per-disk fields (`ErasureIndex`, `ErasureDist`) are excluded so every drive in an erasure set produces the exact same 4-byte signature for the same logical version. `Signature` and `BuildHeader` call `Version.Validate` and return an error for invalid models, so parallel-array indexing cannot panic. Every map/string/slice length fed to the digest is checked to fit its `uint32` prefix.

Exact byte stream fed into `h := xxhash.New()`:

1. Write `byte(v.Type)`.
2. Switch on `v.Type`:
   - **`ObjectType`** (`o := v.Object`):
     - `o.VersionID[:]` (16 bytes)
     - `o.DataDir[:]` (16 bytes)
     - `o.ModTime` (BE `int64`)
     - `o.Size` (BE `int64`)
     - `byte(o.ErasureAlgorithm)` (1 byte)
     - `uint32(o.ErasureM)` (BE `uint32`)
     - `uint32(o.ErasureN)` (BE `uint32`)
     - `o.ErasureBlockSize` (BE `int64`)
     - `byte(o.BitrotChecksumAlgo)` (1 byte)
     - `uint32(len(o.PartNumbers))` (BE `uint32`), followed for each `i`:
       - `uint32(o.PartNumbers[i])` (BE `uint32`)
       - `o.PartSizes[i]` (BE `int64`)
       - `o.PartActualSizes[i]` (BE `int64`)
       - length-prefixed `o.PartETags[i]` (BE `uint32` length + UTF-8 bytes)
     - Sorted `o.MetaSys`: `uint32(len)` (BE `uint32`), then keys sorted lexicographically (UTF-8 byte order), each written as length-prefixed key + length-prefixed value bytes.
     - Sorted `o.MetaUser`: `uint32(len)` (BE `uint32`), then keys sorted lexicographically, each written as length-prefixed key + length-prefixed value string bytes.
   - **`DeleteType`** (`d := v.DeleteMarker`):
     - `d.VersionID[:]` (16 bytes)
     - `d.ModTime` (BE `int64`)
     - Sorted `d.MetaSys` (same length-prefixed sorted encoding).
3. Finalize: `binary.BigEndian.PutUint32(sig[:], uint32(h.Sum64()))`.

Nil maps and empty maps both write length `0`, eliminating nil-vs-empty signature drift.

#### Canonical version order (`CompareHeaders(a, b)`)

Entries in `osxl.Meta` are always stored **newest-first** and re-sorted before encoding. `CompareHeaders(a, b)` returns `< 0` if `a` precedes `b`:

1. `ModTime` descending (`a.ModTime > b.ModTime` precedes).
2. `Type` ascending (`ObjectType < DeleteType`).
3. `Signature` descending (`bytes.Compare(a.Signature[:], b.Signature[:]) > 0` precedes).
4. `VersionID` descending (`bytes.Compare(a.VersionID[:], b.VersionID[:]) > 0` precedes).
5. `Flags` descending (`a.Flags > b.Flags` precedes).

`SortEntries` is used only for newly constructed or atomically mutated metadata. `Load` rejects inputs that are not already strictly ordered and rejects duplicate IDs even when their full headers differ.

### 3.5 Inline data and `osxl.TrimData`

- Trailing inline data keeps the compact `osxl.InlineData` v1 format (`byte(1)` + exactly one MessagePack `map[string][]byte`). The key is the canonical lowercase UUID string, or `"null"` when `VersionID` is all zero. No `DataDir` aliases or fallback keys exist.
- `InlineData.Find(key string) ([]byte, bool)` returns both value and presence. A present empty value is distinct from an absent key; zero-byte inline objects therefore never fall back to a data directory.
- Inline parsing consumes the version byte and exactly one map, rejects trailing bytes, empty/non-canonical/duplicate keys, malformed values, and orphan keys with no matching entry. Its map count and every key/value length pass the bounded preflight in §3.2 before allocation. A key whose value is present but empty is valid. `FlagInlineData` must equal key presence for every entry, and every inline key must have an entry.
- `Meta.Load` never calls a repair routine or drops invalid entries. All inline mutation is staged with the associated entry mutation before flags and headers are rebuilt.
- `osxl.TrimData(buf []byte) []byte` trims trailing inline data in O(1) without hashing or decoding versions:
  - Validate `OSXL` magic, `major == 1`, `minor == 0`, `len(buf) >= 16`, and `L >= 4`.
  - Read `L = binary.BigEndian.Uint32(buf[8:12])` and use overflow-safe `uint64` bounds.
  - Compute `end := uint64(16) + uint64(L)`. If `end <= uint64(len(buf))`, return `buf[:int(end)]`; otherwise return `buf` unchanged. The checked bound precedes conversion to `int`, so neither `16+L` nor the slice index can wrap. Factor this arithmetic into a helper so the `MaxUint32-16` boundary is testable without allocating a 4 GiB buffer.
  - Only invalid outer framing/truncation guarantees unchanged input. `TrimData` deliberately does **not** validate the checksum, indexed entries, or inline map; the returned prefix retains the checksum and `Load` remains the mandatory semantic validation boundary.

### 3.6 Payload validation and atomic mutation

`Version.Validate()` runs before signature generation, payload encoding, and header construction. `DecodeEntry` first performs bounded MessagePack decoding and exact-consumption checks, then runs `Version.Validate()` before signature/header verification. No model validation is postponed until after an untrusted allocation. It requires:

- Exactly the union member selected by `Type` is present; the other member is absent.
- Positive `ModTime`, non-negative object/part/actual sizes, supported erasure and checksum algorithms, and valid erasure geometry/distribution.
- Positive, bounded, strictly increasing part numbers and equal non-nil lengths for `PartNumbers`, `PartSizes`, `PartActualSizes`, and `PartETags` whenever parts exist. `PartActualSizes` has no `omitempty` MessagePack tag; a missing field on decode is not a substitute for an empty parallel array.
- Map, string, ETag, and collection lengths representable by their wire prefixes, with checked arithmetic before allocation or signature writing.
- Exact MessagePack payload consumption: `DecodeEntry` rejects trailing bytes and then validates the decoded model.

`DecodeEntry(e Entry)` validates the payload and complete header/signature binding. `EncodeVersion` and `BuildHeader` reject invalid versions instead of emitting partial state. `BuildHeader(v, inline)` derives both flags from final inline presence and transition/restore metadata rather than accepting an independent caller-computed bitmask.

Adapter mutators (`AddVersion`, `UpdateObjectVersion`, and `DeleteVersion`) stage the changed payload, inline map, header, signature, and flags in temporary state. They rebuild the header only after the final payload and inline map are known, validate the staged entry with `DecodeEntry`, sort the staged entries, and commit the receiver only after all operations succeed. Untouched payload bytes remain byte-for-byte unchanged.

`AppendTo(dst)` enforces all section/count/payload `uint32` bounds with checked arithmetic and returns an independently owned buffer. It detects or prevents overlap with destination, loaded payload, and inline buffers (by cloning staged inputs before writing) so serialization cannot mutate or alias source state. It preserves untouched payload bytes rather than eagerly decoding all historical versions.

## 4. `pkg/osxl` API and `cmd/` adapter boundary

### 4.1 `pkg/osxl` exported surface

```go
package osxl

const (
	HeaderSize  = 34
	FormatMajor = 1
	FormatMinor = 0
)

type VersionType uint8

const (
	ObjectType VersionType = 1
	DeleteType VersionType = 2
)

type ErasureAlgo uint8

const (
	ReedSolomon ErasureAlgo = 1
)

type ChecksumAlgo uint8

const (
	HighwayHash ChecksumAlgo = 1
)

type Flags uint8

const (
	FlagUsesDataDir Flags = 1 << iota
	FlagInlineData
)

type Header struct {
	VersionID    [16]byte
	ModTime      int64
	Signature    [4]byte
	Type         VersionType
	Flags        Flags
	DataBlocks   uint8
	ParityBlocks uint8
}

type Entry struct {
	Header  Header
	Payload []byte
}

//msgp:ignore Meta
type Meta struct {
	Entries []Entry
	Data    InlineData
}

func IsFormat(buf []byte) bool
func TrimData(buf []byte) []byte
func (v Version) Validate() error
func Signature(v Version) ([4]byte, error)
func BuildHeader(v Version, inline bool) (Header, error)
func CompareHeaders(a, b Header) int
func SortEntries(entries []Entry)

func (m *Meta) Load(buf []byte) error
func (m *Meta) AppendTo(dst []byte) ([]byte, error)
func (m Meta) LatestType() (VersionType, bool)
func DecodeEntry(e Entry) (Version, error)
func EncodeVersion(v Version) ([]byte, error)
```

`Object`, `DeleteMarker`, and `Version` use exact MessagePack tags (`ID`, `DDir`, `EcAlgo`, `EcM`, `EcN`, `EcBSize`, `EcIndex`, `EcDist`, `CSumAlgo`, `PartNums`, `PartETags`, `PartSizes`, `PartASizes`, `Size`, `MTime`, `MetaSys`, `MetaUsr`, `Type`, `V2Obj`, `DelObj`). `PartASizes` is always encoded (no `omitempty`). `InlineData.Find` returns `([]byte, bool)` and the inline API exposes no read-path `Repair` operation.

### 4.2 Thin `cmd/` adapter (`cmd/xl-storage-format-v2.go`)

`cmd.xlMetaV2` wraps `osxl.Meta` and owns only server-domain mapping (`FileInfo`, `ErasureInfo`, `lifecycle.TransitionComplete`, `xhttp.AmzRestore`, `ReservedMetadataPrefixLower`, `nullVersionID`):

- `Load` / `AppendTo` / `latestVersionType` delegate directly to `osxl.Meta`.
- `ToFileInfo`, `ListVersions`, `AddVersion`, `UpdateObjectVersion`, `DeleteVersion`, and typed shared-data-dir counting operate lazily over `osxl.Meta.Entries` (newest-first) and preserve untouched entries' `Payload` bytes verbatim. The zero-caller `TotalSize` method and fail-open string UUID wrapper are not carried into the adapter.
- Requested or decoded invalid entries return `errFileCorrupt`, not `errFileNotFound`/`errFileVersionNotFound`. Latest-version reads do not eagerly decode corrupt historical payloads; explicit lookup and `ListVersions` fail closed on the entries they actually decode.
- Ordinary `WriteMetadata` creates metadata only after `errFileNotFound`. Existing empty, corrupt, or non-OSXL metadata returns `errFileCorrupt` and is never silently replaced. Ordinary `UpdateMetadata` and `RenameData` also reject existing invalid metadata as `errFileCorrupt` while retaining their valid-absence behavior. Ordinary `DeleteVersion` returns `errFileCorrupt` instead of recursively deleting the object directory. An explicit quorum-validated healing/repair path may replace bad metadata only from a verified good source; it is separate from ordinary writes.
- Transition local-data removal and restore metadata/data updates are distinct operations. Restore insertion uses the normal object write path; restore expiry and transition cleanup use the metadata/transition paths. Only the restore-expiry or explicit restore-replacement metadata stage may clear `AmzRestore`, after validating that operation. Ordinary transition completion, including `erasureObjects.PutObjectMetadata`, must not strip it. Every remove/clear call path is audited and decisions use final merged/stored metadata rather than absence from a caller's partial update map. Final `AmzRestore` presence determines whether local data remains eligible for cleanup.
- Inline removal for a completed transition without an active restore occurs inside `DeleteVersion` before final `BuildHeader`/signature/payload replacement. No caller mutates `Meta.Data` between that rebuild and `AppendTo`. Physical data-directory deletion remains after durable metadata commit and shared-reference checks.
- `MetaSys` and `MetaUser` are initialized before purge, replication, transition, or restore writes. Case-insensitive filtering of `AmzMetaUnencryptedContentLength` and `AmzMetaUnencryptedContentMD5` is retained.
- `xlMetaV2TrimData` delegates directly to `osxl.TrimData`; semantic consumers still call `Load`.

## 5. Acceptance criteria

1. `pkg/osxl` compiles and passes unfiltered `go test -race ./pkg/osxl` with zero imports from `cmd/` or `internal/` and zero new entries in `go.mod`.
2. All erasure writes emit valid `OSXL 1.0` bytes with deterministic newest-first ordering, 34-byte headers, and verified 4-byte XXHash64 checksums. Public OSXL 1.0 golden vectors pin the external disk-format contract independently of internal RPC tests.
3. Unknown magic (including legacy `XL2 1.0`–`1.2`, external `XL2 1.3`, and JSON `xl.meta` v1), bad major/minor, reserved bytes/flags, invalid types, `L < 4`, truncation, overflow, oversized counts/lengths, trailing garbage, checksum mismatches, unsorted entries, and duplicate IDs (including `null`) all fail closed without modifying the receiver.
4. Invalid unions, modification times, sizes, algorithms, geometry, missing/mismatched parallel part arrays (including omitted `PartActualSizes`), trailing payload bytes, and every header/payload/signature mismatch are rejected without panic. Tiny buffers declaring `0xffffffff` elements for every payload array/map and the inline map return ordinary errors without panic or large allocation; bounded decoding is proven independently of `Version.Validate`.
5. Two erasure disks with identical logical objects but different `ErasureIndex` and `ErasureDist` produce identical signatures. Mutating metadata, modification time, transition/restore state, or inline presence rebuilds all affected header fields atomically.
6. Inline tests cover duplicate/orphan/non-canonical keys, trailing bytes, present-empty versus absent data, zero-byte `null` objects, no DataDir fallback, no read-path repair, and exact flag/map agreement. `AppendTo` tests cover uint32 limits, destination/source overlap, and output independence.
7. `TrimData` tests cover O(1) behavior, `L < 4`, truncation, and integer bounds; its documentation and tests explicitly defer checksum/section validation to `Load`.
8. `ToFileInfo("", ...)` and `latestVersionType()` do not decode non-latest historical payloads. Requested corrupt entries return `errFileCorrupt`; latest reads still succeed with a corrupt older payload while explicit lookup and `ListVersions` fail closed.
9. Storage tests cover valid absence plus existing empty, bad-magic, bad-checksum, and invalid-payload metadata for `ReadVersion`, `WriteMetadata`, `UpdateMetadata`, `RenameData`, and `DeleteVersion`, asserting exact byte/tree preservation and `errFileCorrupt` for existing invalid input. Only an authenticated, quorum-validated healing path can restore known-good metadata; no ordinary writer can invoke it. Transition tests run through `PutObjectMetadata` and `DeleteObject` as well as the adapter and cover ongoing/unexpired/expired restore, restore replacement, transition completion with an existing restore, inline removal, final flags, shared data dirs, and physical deletion only after metadata commit.
10. Adapter tests prove nil-map safety and case-insensitive suppression of unencrypted content length/MD5 metadata. No `TotalSize`, fail-open UUID string wrapper, inline `Repair`, or DataDir inline fallback remains.
11. No residual `xlMetaV1Object`, `LegacyType`, `ObjectV1`, `AddLegacy`, `XLV1`, `ObjectInfo.Legacy`, `legacyDataDir`, or `XL2 ` format code remains anywhere in `cmd/`.
12. All OpenStor server tests (`xlStorage`, erasure, healing, versioning, inline replacement, lifecycle/transition, metacache) pass with `GOWORK=off` and unfiltered `-race` runs on every touched package.
