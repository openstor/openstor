// Package osxl implements OpenStor's indexed XL metadata format (OSXL 1.0).
package osxl

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// HeaderSize is the fixed OSXL 1.0 per-version header size in bytes.
	HeaderSize = 34
	// FormatMajor and FormatMinor identify the supported OSXL wire version.
	FormatMajor = 1
	FormatMinor = 0
)

// VersionType identifies an OSXL version entry.
type VersionType uint8

const (
	ObjectType VersionType = 1
	DeleteType VersionType = 2
)

func (t VersionType) valid() bool {
	return t == ObjectType || t == DeleteType
}

// ErasureAlgo identifies an erasure coding algorithm.
type ErasureAlgo uint8

const (
	ReedSolomon ErasureAlgo = 1
)

func (a ErasureAlgo) valid() bool {
	return a == ReedSolomon
}

// String returns the canonical persisted erasure algorithm name.
func (a ErasureAlgo) String() string {
	if a == ReedSolomon {
		return "reedsolomon"
	}
	return ""
}

// ChecksumAlgo identifies a bitrot checksum algorithm.
type ChecksumAlgo uint8

const (
	HighwayHash ChecksumAlgo = 1
)

func (a ChecksumAlgo) valid() bool {
	return a == HighwayHash
}

// Flags is the OSXL header flag bitmask.
type Flags uint8

const (
	FlagUsesDataDir Flags = 1 << iota
	FlagInlineData
)

const knownFlags = FlagUsesDataDir | FlagInlineData

// Header is the fixed 34-byte OSXL version header (Reserved is not stored in
// this in-memory value because it must be zero on the wire).
type Header struct {
	VersionID    [16]byte
	ModTime      int64
	Signature    [4]byte
	Type         VersionType
	Flags        Flags
	DataBlocks   uint8
	ParityBlocks uint8
}

// Entry is one shallow OSXL version entry: fixed header plus raw MessagePack
// payload bytes.
type Entry struct {
	Header  Header
	Payload []byte
}

// Object is the MessagePack payload for an ObjectType version.
type Object struct {
	VersionID          [16]byte          `msg:"ID"`
	DataDir            [16]byte          `msg:"DDir"`
	ErasureAlgorithm   ErasureAlgo       `msg:"EcAlgo"`
	ErasureM           int               `msg:"EcM"`
	ErasureN           int               `msg:"EcN"`
	ErasureBlockSize   int64             `msg:"EcBSize"`
	ErasureIndex       int               `msg:"EcIndex"`
	ErasureDist        []uint8           `msg:"EcDist"`
	BitrotChecksumAlgo ChecksumAlgo      `msg:"CSumAlgo"`
	PartNumbers        []int             `msg:"PartNums"`
	PartETags          []string          `msg:"PartETags"`
	PartSizes          []int64           `msg:"PartSizes"`
	PartActualSizes    []int64           `msg:"PartASizes"`
	Size               int64             `msg:"Size"`
	ModTime            int64             `msg:"MTime"`
	MetaSys            map[string][]byte `msg:"MetaSys,omitempty"`
	MetaUser           map[string]string `msg:"MetaUsr,omitempty"`
}

// DeleteMarker is the MessagePack payload for a DeleteType version.
type DeleteMarker struct {
	VersionID [16]byte          `msg:"ID"`
	ModTime   int64             `msg:"MTime"`
	MetaSys   map[string][]byte `msg:"MetaSys,omitempty"`
}

// Version is the union payload stored in an OSXL entry.
type Version struct {
	Type         VersionType   `msg:"Type"`
	Object       *Object       `msg:"V2Obj,omitempty"`
	DeleteMarker *DeleteMarker `msg:"DelObj,omitempty"`
}

const (
	maxPartNumber       = 10000
	maxErasureDrives    = 255
	transitionStatusKey = "x-openstor-internal-transition-status"
	transitionComplete  = "complete"
	amzRestoreHeader    = "x-amz-restore"
)

// Validate checks the complete logical payload model before any signature,
// header construction, encoding, or header binding operation.
func (v Version) Validate() error {
	if !v.Type.valid() {
		return fmt.Errorf("osxl: invalid version type %d", v.Type)
	}
	switch v.Type {
	case ObjectType:
		if v.Object == nil || v.DeleteMarker != nil {
			return errors.New("osxl: object version union must contain only Object")
		}
		return v.Object.Validate()
	case DeleteType:
		if v.DeleteMarker == nil || v.Object != nil {
			return errors.New("osxl: delete version union must contain only DeleteMarker")
		}
		if v.DeleteMarker.ModTime <= 0 {
			return errors.New("osxl: delete marker ModTime must be positive")
		}
		for key := range v.DeleteMarker.MetaSys {
			if len(key) > int(^uint32(0)) {
				return errors.New("osxl: delete marker metadata key too long")
			}
		}
		return nil
	}
	return fmt.Errorf("osxl: invalid version type %d", v.Type)
}

// Validate checks object payload invariants, including parallel arrays.
func (o Object) Validate() error {
	if o.ModTime <= 0 {
		return errors.New("osxl: object ModTime must be positive")
	}
	if o.Size < 0 {
		return errors.New("osxl: object size must be non-negative")
	}
	if !o.ErasureAlgorithm.valid() {
		return fmt.Errorf("osxl: invalid erasure algorithm %d", o.ErasureAlgorithm)
	}
	if !o.BitrotChecksumAlgo.valid() {
		return fmt.Errorf("osxl: invalid checksum algorithm %d", o.BitrotChecksumAlgo)
	}
	if o.ErasureM <= 0 || o.ErasureN <= 0 || o.ErasureM < o.ErasureN ||
		o.ErasureM > maxErasureDrives || o.ErasureN > maxErasureDrives ||
		o.ErasureM+o.ErasureN > maxErasureDrives {
		return fmt.Errorf("osxl: invalid erasure geometry %d/%d", o.ErasureM, o.ErasureN)
	}
	if o.ErasureBlockSize <= 0 {
		return errors.New("osxl: erasure block size must be positive")
	}
	if len(o.ErasureDist) != o.ErasureM+o.ErasureN {
		return fmt.Errorf("osxl: erasure distribution length %d != %d", len(o.ErasureDist), o.ErasureM+o.ErasureN)
	}
	seen := make([]bool, o.ErasureM+o.ErasureN)
	for _, value := range o.ErasureDist {
		if value == 0 || int(value) > len(seen) || seen[int(value)-1] {
			return fmt.Errorf("osxl: invalid erasure distribution value %d", value)
		}
		seen[int(value)-1] = true
	}
	n := len(o.PartNumbers)
	if n > maxPartNumber || len(o.PartETags) != n || len(o.PartSizes) != n || len(o.PartActualSizes) != n {
		return errors.New("osxl: parallel part arrays must have equal lengths")
	}
	// A present object with parts must carry non-nil parallel slices; zero-part
	// objects may use nil or empty slices but lengths still match.
	seenNumbers := make(map[int]struct{}, n)
	for i := 0; i < n; i++ {
		number := o.PartNumbers[i]
		if number <= 0 || number > maxPartNumber {
			return fmt.Errorf("osxl: invalid part number %d", number)
		}
		if _, exists := seenNumbers[number]; exists {
			return fmt.Errorf("osxl: duplicate part number %d", number)
		}
		seenNumbers[number] = struct{}{}
		if o.PartSizes[i] < 0 || o.PartActualSizes[i] < 0 {
			return errors.New("osxl: part sizes must be non-negative")
		}
		if len(o.PartETags[i]) > int(^uint32(0)) {
			return errors.New("osxl: part ETag too long")
		}
	}
	for _, key := range mapKeysBytes(o.MetaSys) {
		if len(key) > int(^uint32(0)) {
			return errors.New("osxl: metadata key too long")
		}
		if value := o.MetaSys[key]; len(value) > int(^uint32(0)) {
			return errors.New("osxl: metadata value too long")
		}
	}
	for key, value := range o.MetaUser {
		if len(key) > int(^uint32(0)) || len(value) > int(^uint32(0)) {
			return errors.New("osxl: user metadata too long")
		}
	}
	return nil
}

// mapKeysBytes is a tiny helper to avoid exposing map iteration in validation.
func mapKeysBytes(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	return keys
}

func hasCaseInsensitiveKey(m map[string]string, key string) bool {
	for candidate := range m {
		if strings.EqualFold(candidate, key) {
			return true
		}
	}
	return false
}

func hasCaseInsensitiveBytesKey(m map[string][]byte, key string) bool {
	for candidate := range m {
		if strings.EqualFold(candidate, key) {
			return true
		}
	}
	return false
}

func objectTransitionComplete(o *Object) bool {
	for key, value := range o.MetaSys {
		if strings.EqualFold(key, transitionStatusKey) && string(value) == transitionComplete {
			return true
		}
	}
	return false
}

func objectActiveRestore(o *Object) bool {
	return hasCaseInsensitiveKey(o.MetaUser, amzRestoreHeader)
}

// Meta is the shallow indexed metadata file model.
//
//msgp:ignore Meta
type Meta struct {
	Entries []Entry
	Data    InlineData
}
