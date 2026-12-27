package xlmeta

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/google/uuid"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/osxl"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// XLMetaV2 is the server-domain adapter over the OSXL 1.0 shallow metadata
// model. It keeps entries newest-first and preserves untouched payload bytes.
type XLMetaV2 struct {
	meta osxl.Meta
}

func TrimData(buf []byte) []byte {
	return osxl.TrimData(buf)
}

func (z XLMetaV2) cloneMeta() osxl.Meta {
	out := osxl.Meta{
		Entries: append([]osxl.Entry(nil), z.meta.Entries...),
		Data:    append(osxl.InlineData(nil), z.meta.Data...),
	}
	return out
}

func (z *XLMetaV2) Load(buf []byte) error {
	var staged osxl.Meta
	if err := staged.Load(buf); err != nil {
		return err
	}
	z.meta = staged
	return nil
}

func (z *XLMetaV2) AppendTo(dst []byte) ([]byte, error) {
	return z.meta.AppendTo(dst)
}

// loadTrimmed loads a metadata cache entry whose inline section was removed by
// osxl.TrimData. It accepts only structurally complete OSXL prefixes with no
// inline section; normal disk reads remain strict.
func (z *XLMetaV2) LoadTrimmed(buf []byte) error {
	if err := z.Load(buf); err == nil {
		return nil
	}
	if len(buf) < 16 || string(buf[:4]) != "OSXL" {
		return types.ErrFileCorrupt
	}
	if binary.LittleEndian.Uint16(buf[4:6]) != osxl.FormatMajor || binary.LittleEndian.Uint16(buf[6:8]) != osxl.FormatMinor {
		return types.ErrFileCorrupt
	}
	length := binary.BigEndian.Uint32(buf[8:12])
	if length < 4 || uint64(16)+uint64(length) != uint64(len(buf)) {
		return types.ErrFileCorrupt
	}
	section := buf[12 : 12+length]
	if uint32(xxhash.Sum64(section)) != binary.BigEndian.Uint32(buf[12+length:16+length]) {
		return types.ErrFileCorrupt
	}
	count := binary.BigEndian.Uint32(section[:4])
	offset := 4
	entries := make([]osxl.Entry, 0)
	for i := uint32(0); i < count; i++ {
		if len(section)-offset < 2 {
			return types.ErrFileCorrupt
		}
		hlen := int(binary.BigEndian.Uint16(section[offset : offset+2]))
		offset += 2
		if hlen != osxl.HeaderSize || len(section)-offset < hlen+4 {
			return types.ErrFileCorrupt
		}
		hb := section[offset : offset+hlen]
		offset += hlen
		if binary.BigEndian.Uint16(hb[32:34]) != 0 {
			return types.ErrFileCorrupt
		}
		var h osxl.Header
		copy(h.VersionID[:], hb[0:16])
		h.ModTime = int64(binary.BigEndian.Uint64(hb[16:24]))
		copy(h.Signature[:], hb[24:28])
		h.Type = osxl.VersionType(hb[28])
		h.Flags = osxl.Flags(hb[29])
		h.DataBlocks, h.ParityBlocks = hb[30], hb[31]
		plen := binary.BigEndian.Uint32(section[offset : offset+4])
		offset += 4
		if plen == 0 || uint64(plen) > uint64(len(section)-offset) {
			return types.ErrFileCorrupt
		}
		payload := section[offset : offset+int(plen)]
		offset += int(plen)
		entries = append(entries, osxl.Entry{Header: h, Payload: payload})
	}
	if offset != len(section) {
		return types.ErrFileCorrupt
	}
	z.meta = osxl.Meta{Entries: entries}
	return nil
}

func (z XLMetaV2) LatestVersionType() (osxl.VersionType, bool) {
	return z.meta.LatestType()
}

func (z *XLMetaV2) FindInlineData(key string) ([]byte, bool) {
	return z.meta.Data.Find(key)
}

func (z *XLMetaV2) replaceInlineData(key string, value []byte) error {
	return z.meta.Data.Replace(key, value)
}

func (z *XLMetaV2) removeInlineData(key string) {
	_, _ = z.meta.Data.Remove(key)
}

func (z *XLMetaV2) SharedDataDirCount(versionID [16]byte, dataDir [16]byte) (int, error) {
	if _, ok := z.meta.Data.Find(osxl.VersionKey(versionID)); ok {
		return 0, nil
	}
	count := 0
	for _, entry := range z.meta.Entries {
		if entry.Header.Type != osxl.ObjectType {
			continue
		}
		v, err := osxl.DecodeEntry(entry)
		if err != nil {
			return 0, types.ErrFileCorrupt
		}
		if v.Object.VersionID == versionID {
			continue
		}
		if string(v.Object.MetaSys[types.ReservedMetadataPrefixLower+"transition-status"]) == lifecycle.TransitionComplete {
			if _, restored := types.CaseInsensitiveMap(v.Object.MetaUser).Lookup(xhttp.AmzRestore); !restored {
				continue
			}
		}
		if v.Object.DataDir == dataDir {
			count++
		}
	}
	return count, nil
}

func NewXLMetaV2(fi types.FileInfo) (XLMetaV2, error) {
	var z XLMetaV2
	return z, z.AddVersion(fi)
}

func versionIDBytes(versionID string) (uuid.UUID, [16]byte, error) {
	var id [16]byte
	if versionID == "" || versionID == types.NullVersionID {
		return uuid.UUID{}, id, nil
	}
	uv, err := uuid.Parse(versionID)
	if err != nil {
		return uuid.UUID{}, id, err
	}
	copy(id[:], uv[:])
	return uv, id, nil
}

func dataDirBytes(dataDir string) ([16]byte, error) {
	var id [16]byte
	if dataDir == "" {
		return id, nil
	}
	dd, err := uuid.Parse(dataDir)
	if err != nil {
		return id, err
	}
	copy(id[:], dd[:])
	return id, nil
}

func fileInfoToVersion(fi types.FileInfo) (osxl.Version, [16]byte, error) {
	_, id, err := versionIDBytes(fi.VersionID)
	if err != nil {
		return osxl.Version{}, id, err
	}
	if fi.Deleted {
		version := osxl.Version{
			Type: osxl.DeleteType,
			DeleteMarker: &osxl.DeleteMarker{
				VersionID: id,
				ModTime:   fi.ModTime.UnixNano(),
				MetaSys:   make(map[string][]byte),
			},
		}
		if err := version.Validate(); err != nil {
			return osxl.Version{}, id, err
		}
		return version, id, nil
	}
	dd, err := dataDirBytes(fi.DataDir)
	if err != nil {
		return osxl.Version{}, id, err
	}
	obj := &osxl.Object{
		VersionID:          id,
		DataDir:            dd,
		ErasureAlgorithm:   osxl.ReedSolomon,
		ErasureM:           fi.Erasure.DataBlocks,
		ErasureN:           fi.Erasure.ParityBlocks,
		ErasureBlockSize:   fi.Erasure.BlockSize,
		ErasureIndex:       fi.Erasure.Index,
		ErasureDist:        make([]uint8, len(fi.Erasure.Distribution)),
		BitrotChecksumAlgo: osxl.HighwayHash,
		PartNumbers:        make([]int, len(fi.Parts)),
		PartETags:          make([]string, len(fi.Parts)),
		PartSizes:          make([]int64, len(fi.Parts)),
		PartActualSizes:    make([]int64, len(fi.Parts)),
		Size:               fi.Size,
		ModTime:            fi.ModTime.UnixNano(),
		MetaSys:            make(map[string][]byte),
		MetaUser:           make(map[string]string, len(fi.Metadata)),
	}
	for i := range fi.Erasure.Distribution {
		obj.ErasureDist[i] = uint8(fi.Erasure.Distribution[i])
	}
	for i := range fi.Parts {
		obj.PartNumbers[i] = fi.Parts[i].Number
		obj.PartETags[i] = fi.Parts[i].ETag
		obj.PartSizes[i] = fi.Parts[i].Size
		obj.PartActualSizes[i] = fi.Parts[i].ActualSize
	}
	for k, v := range fi.Metadata {
		if strings.HasPrefix(strings.ToLower(k), types.ReservedMetadataPrefixLower) {
			obj.MetaSys[k] = []byte(v)
		} else {
			obj.MetaUser[k] = v
		}
	}
	if fi.TransitionStatus != "" {
		obj.MetaSys[types.ReservedMetadataPrefixLower+"transition-status"] = []byte(fi.TransitionStatus)
	}
	version := osxl.Version{Type: osxl.ObjectType, Object: obj}
	if err := version.Validate(); err != nil {
		return osxl.Version{}, id, err
	}
	return version, id, nil
}

func versionToFileInfo(version osxl.Version, volume, path string) (types.FileInfo, error) {
	switch version.Type {
	case osxl.ObjectType:
		o := version.Object
		versionID := ""
		var zero [16]byte
		if !bytes.Equal(o.VersionID[:], zero[:]) {
			versionID = uuid.UUID(o.VersionID).String()
		}
		fi := types.FileInfo{
			Volume:    volume,
			Name:      path,
			Size:      o.Size,
			ModTime:   time.Unix(0, o.ModTime).UTC(),
			VersionID: versionID,
		}
		fi.DataDir = uuid.UUID(o.DataDir).String()
		fi.Parts = make([]types.ObjectPartInfo, len(o.PartNumbers))
		for i := range fi.Parts {
			fi.Parts[i] = types.ObjectPartInfo{
				Number:     o.PartNumbers[i],
				Size:       o.PartSizes[i],
				ETag:       o.PartETags[i],
				ActualSize: o.PartActualSizes[i],
			}
		}
		fi.Erasure.Checksums = make([]types.ChecksumInfo, len(o.PartSizes))
		for i := range fi.Parts {
			fi.Erasure.Checksums[i].PartNumber = fi.Parts[i].Number
			if o.BitrotChecksumAlgo != osxl.HighwayHash {
				return types.FileInfo{}, types.ErrFileCorrupt
			}
			fi.Erasure.Checksums[i].Algorithm = types.HighwayHash256S
			fi.Erasure.Checksums[i].Hash = []byte{}
		}
		fi.Metadata = make(map[string]string, len(o.MetaUser)+len(o.MetaSys))
		for k, v := range o.MetaUser {
			if types.Equals(k, xhttp.AmzMetaUnencryptedContentLength, xhttp.AmzMetaUnencryptedContentMD5) {
				continue
			}
			fi.Metadata[k] = v
		}
		for k, v := range o.MetaSys {
			switch {
			case types.Equals(k, types.ReservedMetadataPrefixLower+"transition-status"):
				fi.TransitionStatus = string(v)
			case types.Equals(k, types.VersionPurgeStatusKey):
				fi.VersionPurgeStatus = types.VersionPurgeStatusType(string(v))
			case strings.HasPrefix(strings.ToLower(k), types.ReservedMetadataPrefixLower):
				fi.Metadata[k] = string(v)
			}
		}
		fi.Erasure.Algorithm = o.ErasureAlgorithm.String()
		fi.Erasure.Index = o.ErasureIndex
		fi.Erasure.BlockSize = o.ErasureBlockSize
		fi.Erasure.DataBlocks = o.ErasureM
		fi.Erasure.ParityBlocks = o.ErasureN
		fi.Erasure.Distribution = make([]int, len(o.ErasureDist))
		for i := range o.ErasureDist {
			fi.Erasure.Distribution[i] = int(o.ErasureDist[i])
		}
		return fi, nil
	case osxl.DeleteType:
		d := version.DeleteMarker
		versionID := ""
		var zero [16]byte
		if !bytes.Equal(d.VersionID[:], zero[:]) {
			versionID = uuid.UUID(d.VersionID).String()
		}
		fi := types.FileInfo{
			Volume:    volume,
			Name:      path,
			ModTime:   time.Unix(0, d.ModTime).UTC(),
			VersionID: versionID,
			Deleted:   true,
		}
		for k, v := range d.MetaSys {
			switch {
			case types.Equals(k, xhttp.AmzBucketReplicationStatus):
				fi.DeleteMarkerReplicationStatus = string(v)
			case types.Equals(k, types.VersionPurgeStatusKey):
				fi.VersionPurgeStatus = types.VersionPurgeStatusType(string(v))
			}
		}
		return fi, nil
	}
	return types.FileInfo{}, types.ErrFileCorrupt
}

func (z *XLMetaV2) AddVersion(fi types.FileInfo) error {
	if err := types.ValidateStorageFileInfo(fi, true); err != nil {
		return err
	}
	staged := z.cloneMeta()
	version, id, err := fileInfoToVersion(fi)
	if err != nil {
		return err
	}
	inlineKey := osxl.VersionKey(id)
	if version.Type == osxl.ObjectType {
		o := version.Object
		if len(fi.Data) > 0 || fi.Size == 0 {
			if err := staged.Data.Replace(inlineKey, fi.Data); err != nil {
				return err
			}
		} else {
			preserveInline := false
			for _, entry := range staged.Entries {
				if entry.Header.VersionID != id {
					continue
				}
				old, err := osxl.DecodeEntry(entry)
				if err != nil {
					return types.ErrFileCorrupt
				}
				if old.Type != osxl.ObjectType || old.Object == nil || old.Object.VersionID != id ||
					old.Object.DataDir != o.DataDir || old.Object.Size != o.Size ||
					len(old.Object.PartNumbers) != len(o.PartNumbers) || len(old.Object.PartSizes) != len(o.PartSizes) {
					break
				}
				preserveInline = true
				for i := range o.PartNumbers {
					if old.Object.PartNumbers[i] != o.PartNumbers[i] || old.Object.PartSizes[i] != o.PartSizes[i] {
						preserveInline = false
						break
					}
				}
				break
			}
			if !preserveInline {
				_, _ = staged.Data.Remove(inlineKey)
			}
		}
	}
	_, inline := staged.Data.Find(inlineKey)
	header, err := osxl.BuildHeader(version, inline)
	if err != nil {
		return err
	}
	payload, err := osxl.EncodeVersion(version)
	if err != nil {
		return err
	}
	entry := osxl.Entry{Header: header, Payload: payload}
	if version.Type == osxl.ObjectType && fi.VersionID == "" && checksum.NullUploadIdentity(fi.Metadata[checksum.UploadIdentityMetadataKey]) {
		for _, existing := range staged.Entries {
			if existing.Header.VersionID != id {
				continue
			}
			current, err := osxl.DecodeEntry(existing)
			if err != nil {
				return types.ErrFileCorrupt
			}
			if current.Type == osxl.ObjectType && current.Object != nil && current.Object.ModTime > version.Object.ModTime &&
				!checksum.SameUploadIdentity(fi.Metadata[checksum.UploadIdentityMetadataKey], string(current.Object.MetaSys[checksum.UploadIdentityMetadataKey])) {
				return types.ErrConditionalRequestConflict
			}
		}
	}
	replaced := false
	for i := range staged.Entries {
		if staged.Entries[i].Header.VersionID == id {
			staged.Entries[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		staged.Entries = append(staged.Entries, entry)
	}
	osxl.SortEntries(staged.Entries)
	if _, err := osxl.DecodeEntry(entry); err != nil {
		return err
	}
	z.meta = staged
	return nil
}

func (z *XLMetaV2) UpdateObjectVersion(fi types.FileInfo) error {
	return z.UpdateObjectVersionWithDeletions(fi, nil)
}

// UpdateObjectVersionWithDeletions applies a typed metadata patch without
// changing the stable FileInfo tuple layout.
func (z *XLMetaV2) UpdateObjectVersionWithDeletions(fi types.FileInfo, deleteMetadataKeys []string) error {
	_, id, err := versionIDBytes(fi.VersionID)
	if err != nil {
		return err
	}
	staged := z.cloneMeta()
	found := -1
	for i := range staged.Entries {
		if staged.Entries[i].Header.VersionID == id {
			found = i
			break
		}
	}
	if found < 0 {
		return types.ErrFileVersionNotFound
	}
	version, err := osxl.DecodeEntry(staged.Entries[found])
	if err != nil {
		return types.ErrFileCorrupt
	}
	if version.Type != osxl.ObjectType {
		return types.ErrMethodNotAllowed
	}
	o := version.Object
	if o.MetaSys == nil {
		o.MetaSys = make(map[string][]byte)
	}
	if o.MetaUser == nil {
		o.MetaUser = make(map[string]string)
	}
	for k, v := range fi.Metadata {
		if strings.HasPrefix(strings.ToLower(k), types.ReservedMetadataPrefixLower) {
			// Empty reserved values can be meaningful markers (for example,
			// encrypted-multipart), not deletion tombstones.
			o.MetaSys[k] = []byte(v)
		} else {
			if v == "" {
				delete(o.MetaUser, k)
				continue
			}
			o.MetaUser[k] = v
		}
	}
	for _, key := range deleteMetadataKeys {
		delete(o.MetaSys, key)
		delete(o.MetaUser, key)
	}
	if fi.TransitionStatus != "" {
		o.MetaSys[types.ReservedMetadataPrefixLower+"transition-status"] = []byte(fi.TransitionStatus)
		_, restored := types.CaseInsensitiveMap(fi.Metadata).Lookup(xhttp.AmzRestore)
		if fi.TransitionStatus == lifecycle.TransitionComplete && !restored {
			// Preserve an active stored restore header; ordinary transition
			// completion must not strip it.
			if _, existing := types.CaseInsensitiveMap(o.MetaUser).Lookup(xhttp.AmzRestore); !existing {
				RemoveRestoreHeader(o.MetaUser)
			}
		}
	}
	if !fi.ModTime.IsZero() {
		o.ModTime = fi.ModTime.UnixNano()
	}
	_, inline := staged.Data.Find(osxl.VersionKey(id))
	header, err := osxl.BuildHeader(version, inline)
	if err != nil {
		return err
	}
	payload, err := osxl.EncodeVersion(version)
	if err != nil {
		return err
	}
	entry := osxl.Entry{Header: header, Payload: payload}
	if _, err := osxl.DecodeEntry(entry); err != nil {
		return err
	}
	staged.Entries[found] = entry
	osxl.SortEntries(staged.Entries)
	z.meta = staged
	return nil
}

type workEntry struct {
	entry   osxl.Entry
	version osxl.Version
	dirty   bool
}

func decodeWorkEntries(meta osxl.Meta) ([]workEntry, error) {
	out := make([]workEntry, len(meta.Entries))
	for i, entry := range meta.Entries {
		version, err := osxl.DecodeEntry(entry)
		if err != nil {
			return nil, types.ErrFileCorrupt
		}
		out[i] = workEntry{entry: entry, version: version}
	}
	return out, nil
}

func countSharedDataDir(work []workEntry, versionID [16]byte, dataDir [16]byte) int {
	count := 0
	for i := range work {
		v := work[i].version
		if v.Type != osxl.ObjectType {
			continue
		}
		if v.Object.VersionID == versionID {
			continue
		}
		if string(v.Object.MetaSys[types.ReservedMetadataPrefixLower+"transition-status"]) == lifecycle.TransitionComplete {
			if _, restored := types.CaseInsensitiveMap(v.Object.MetaUser).Lookup(xhttp.AmzRestore); !restored {
				continue
			}
		}
		if v.Object.DataDir == dataDir {
			count++
		}
	}
	return count
}

func (z *XLMetaV2) DeleteVersion(fi types.FileInfo) (string, bool, error) {
	if fi.VersionID == types.NullVersionID {
		fi.VersionID = ""
	}
	_, id, err := versionIDBytes(fi.VersionID)
	if err != nil {
		return "", false, types.ErrFileVersionNotFound
	}
	staged := z.cloneMeta()
	work, err := decodeWorkEntries(staged)
	if err != nil {
		return "", false, err
	}
	removeVersionID := id

	var ventry osxl.Version
	if fi.Deleted {
		ventry = osxl.Version{
			Type: osxl.DeleteType,
			DeleteMarker: &osxl.DeleteMarker{
				VersionID: id,
				ModTime:   fi.ModTime.UnixNano(),
				MetaSys:   make(map[string][]byte),
			},
		}
		if fi.DeleteMarkerReplicationStatus != "" {
			ventry.DeleteMarker.MetaSys[xhttp.AmzBucketReplicationStatus] = []byte(fi.DeleteMarkerReplicationStatus)
		}
		if !fi.VersionPurgeStatus.Empty() {
			ventry.DeleteMarker.MetaSys[types.VersionPurgeStatusKey] = []byte(fi.VersionPurgeStatus)
		}
		if err := ventry.Validate(); err != nil {
			return "", false, errors.New("internal error: invalid version entry generated")
		}
	}
	updateVersion := false
	if fi.VersionPurgeStatus.Empty() && (fi.DeleteMarkerReplicationStatus == "REPLICA" || fi.DeleteMarkerReplicationStatus == "") {
		updateVersion = fi.MarkDeleted
	} else {
		if fi.Deleted && fi.VersionPurgeStatus != types.Complete {
			if !fi.VersionPurgeStatus.Empty() || fi.DeleteMarkerReplicationStatus != "" {
				updateVersion = true
			}
		}
		if !fi.VersionPurgeStatus.Empty() && fi.VersionPurgeStatus != types.Complete {
			updateVersion = true
		}
	}

	finalize := func(work []workEntry) ([]osxl.Entry, error) {
		entries := make([]osxl.Entry, 0, len(work))
		for _, item := range work {
			if !item.dirty {
				entries = append(entries, item.entry)
				continue
			}
			key := osxl.VersionKey(objectID(item.version))
			inline := false
			if item.version.Type == osxl.ObjectType {
				_, inline = staged.Data.Find(key)
			}
			header, err := osxl.BuildHeader(item.version, inline)
			if err != nil {
				return nil, err
			}
			payload, err := osxl.EncodeVersion(item.version)
			if err != nil {
				return nil, err
			}
			entry := osxl.Entry{Header: header, Payload: payload}
			if _, err := osxl.DecodeEntry(entry); err != nil {
				return nil, err
			}
			entries = append(entries, entry)
		}
		osxl.SortEntries(entries)
		return entries, nil
	}

	for i := range work {
		v := work[i].version
		switch v.Type {
		case osxl.DeleteType:
			if v.DeleteMarker.VersionID == id {
				if updateVersion {
					if len(v.DeleteMarker.MetaSys) == 0 {
						v.DeleteMarker.MetaSys = make(map[string][]byte)
					}
					delete(v.DeleteMarker.MetaSys, xhttp.AmzBucketReplicationStatus)
					delete(v.DeleteMarker.MetaSys, types.VersionPurgeStatusKey)
					if fi.DeleteMarkerReplicationStatus != "" {
						v.DeleteMarker.MetaSys[xhttp.AmzBucketReplicationStatus] = []byte(fi.DeleteMarkerReplicationStatus)
					}
					if !fi.VersionPurgeStatus.Empty() {
						v.DeleteMarker.MetaSys[types.VersionPurgeStatusKey] = []byte(fi.VersionPurgeStatus)
					}
					work[i].version, work[i].dirty = v, true
				} else {
					work = append(work[:i], work[i+1:]...)
					if fi.MarkDeleted && (fi.VersionPurgeStatus.Empty() || fi.VersionPurgeStatus != types.Complete) {
						work = append(work, workEntry{version: ventry, dirty: true})
					}
				}
				entries, err := finalize(work)
				if err != nil {
					return "", false, err
				}
				staged.Entries = entries
				z.meta = staged
				return "", len(entries) == 0, nil
			}
		case osxl.ObjectType:
			if v.Object.VersionID == id && updateVersion {
				if v.Object.MetaSys == nil {
					v.Object.MetaSys = make(map[string][]byte)
				}
				v.Object.MetaSys[types.VersionPurgeStatusKey] = []byte(fi.VersionPurgeStatus)
				work[i].version, work[i].dirty = v, true
				entries, err := finalize(work)
				if err != nil {
					return "", false, err
				}
				staged.Entries = entries
				z.meta = staged
				return "", len(entries) == 0, nil
			}
		}
	}

	for i := range work {
		v := work[i].version
		if v.Type != osxl.ObjectType || v.Object.VersionID != id {
			continue
		}
		if fi.TransitionStatus != "" {
			if v.Object.MetaSys == nil {
				v.Object.MetaSys = make(map[string][]byte)
			}
			for k, val := range fi.Metadata {
				if strings.HasPrefix(strings.ToLower(k), types.ReservedMetadataPrefixLower) {
					v.Object.MetaSys[k] = []byte(val)
				}
			}
			v.Object.MetaSys[types.ReservedMetadataPrefixLower+"transition-status"] = []byte(fi.TransitionStatus)
			if fi.TransitionStatus == lifecycle.TransitionComplete {
				if _, restored := types.CaseInsensitiveMap(fi.Metadata).Lookup(xhttp.AmzRestore); !restored {
					// Keep an existing stored restore header; only remove when
					// explicitly cleared by a validated restore-expiry stage.
					if _, existing := types.CaseInsensitiveMap(v.Object.MetaUser).Lookup(xhttp.AmzRestore); !existing {
						RemoveRestoreHeader(v.Object.MetaUser)
					}
				}
			}
			work[i].version, work[i].dirty = v, true
			if countSharedDataDir(work, v.Object.VersionID, v.Object.DataDir) > 0 {
				entries, err := finalize(work)
				if err != nil {
					return "", false, err
				}
				staged.Entries = entries
				z.meta = staged
				return "", false, nil
			}
			if fi.TransitionStatus == lifecycle.TransitionComplete {
				// Transition complete without an active restore removes inline
				// data before the header is rebuilt. Pending transition keeps it.
				_, _ = staged.Data.Remove(osxl.VersionKey(removeVersionID))
			}
			entries, err := finalize(work)
			if err != nil {
				return "", false, err
			}
			staged.Entries = entries
			z.meta = staged
			return uuid.UUID(v.Object.DataDir).String(), false, nil
		}
		dataDir := v.Object.DataDir
		shared := countSharedDataDir(work, v.Object.VersionID, dataDir)
		work = append(work[:i], work[i+1:]...)
		// The removed version's inline payload is keyed by its own version ID
		// and is never shared with another version.
		_, _ = staged.Data.Remove(osxl.VersionKey(v.Object.VersionID))
		if shared > 0 || fi.Deleted {
			if fi.Deleted {
				work = append(work, workEntry{version: ventry, dirty: true})
			}
		}
		entries, err := finalize(work)
		if err != nil {
			return "", false, err
		}
		staged.Entries = entries
		z.meta = staged
		if shared > 0 {
			return "", len(entries) == 0, nil
		}
		return uuid.UUID(dataDir).String(), len(entries) == 0, nil
	}
	if fi.Deleted {
		work = append(work, workEntry{version: ventry, dirty: true})
		entries, err := finalize(work)
		if err != nil {
			return "", false, err
		}
		staged.Entries = entries
		z.meta = staged
		return "", false, nil
	}
	return "", false, types.ErrFileVersionNotFound
}

func objectID(v osxl.Version) [16]byte {
	if v.Type == osxl.ObjectType && v.Object != nil {
		return v.Object.VersionID
	}
	if v.Type == osxl.DeleteType && v.DeleteMarker != nil {
		return v.DeleteMarker.VersionID
	}
	return [16]byte{}
}

func (z XLMetaV2) ListVersions(volume, path string) ([]types.FileInfo, time.Time, error) {
	if len(z.meta.Entries) == 0 {
		return nil, time.Time{}, types.ErrFileNotFound
	}
	versions := make([]types.FileInfo, 0, len(z.meta.Entries))
	for _, entry := range z.meta.Entries {
		version, err := osxl.DecodeEntry(entry)
		if err != nil {
			return nil, time.Time{}, types.ErrFileCorrupt
		}
		fi, err := versionToFileInfo(version, volume, path)
		if err != nil {
			return nil, time.Time{}, err
		}
		versions = append(versions, fi)
	}
	for i := range versions {
		versions[i].NumVersions = len(versions)
		if i > 0 {
			versions[i].SuccessorModTime = versions[i-1].ModTime
		}
	}
	versions[0].IsLatest = true
	return versions, versions[0].ModTime, nil
}

func (z XLMetaV2) ToFileInfo(volume, path, versionID string) (fi types.FileInfo, err error) {
	_, id, parseErr := versionIDBytes(versionID)
	if parseErr != nil {
		return types.FileInfo{}, types.ErrFileVersionNotFound
	}
	if versionID == "" {
		if len(z.meta.Entries) == 0 {
			return types.FileInfo{}, types.ErrFileNotFound
		}
		version, err := osxl.DecodeEntry(z.meta.Entries[0])
		if err != nil {
			return types.FileInfo{}, types.ErrFileCorrupt
		}
		fi, err := versionToFileInfo(version, volume, path)
		if err != nil {
			return fi, err
		}
		fi.IsLatest = true
		fi.NumVersions = len(z.meta.Entries)
		return fi, nil
	}
	for i, entry := range z.meta.Entries {
		if entry.Header.VersionID != id {
			continue
		}
		version, err := osxl.DecodeEntry(entry)
		if err != nil {
			return types.FileInfo{}, types.ErrFileCorrupt
		}
		fi, err := versionToFileInfo(version, volume, path)
		if err != nil {
			return fi, err
		}
		fi.IsLatest = i == 0
		fi.NumVersions = len(z.meta.Entries)
		if i > 0 {
			fi.SuccessorModTime = time.Unix(0, z.meta.Entries[i-1].Header.ModTime).UTC()
		}
		return fi, nil
	}
	return types.FileInfo{}, types.ErrFileVersionNotFound
}

// Entries returns a copy of the metadata entry slice.
func (z XLMetaV2) Entries() []osxl.Entry {
	return append([]osxl.Entry(nil), z.meta.Entries...)
}

// InlineData returns a copy of the inline data section.
func (z XLMetaV2) InlineData() osxl.InlineData {
	return append(osxl.InlineData(nil), z.meta.Data...)
}
