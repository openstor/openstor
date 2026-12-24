/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package metacache

import (
	"bytes"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/openstor/openstor/internal/storage/xlmeta"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/osxl"
)

// Entry is an object or a directory within an unknown bucket.
type Entry struct {
	// name is the full name of the object including prefixes
	Name string
	// Metadata. If none is present it is not an object but only a prefix.
	// Entries without metadata will only be present in non-recursive scans.
	Metadata []byte

	// cached contains the metadata if decoded.
	Cached *types.FileInfo
}

// isDir returns if the entry is representing a prefix directory.
func (e Entry) IsDir() bool {
	return len(e.Metadata) == 0
}

// isObject returns if the entry is representing an object.
func (e Entry) IsObject() bool {
	return len(e.Metadata) > 0
}

// hasPrefix returns whether an entry has a specific prefix
func (e Entry) HasPrefix(s string) bool {
	return strings.HasPrefix(e.Name, s)
}

// likelyMatches returns if the entries match by comparing name and metadata length.
func (e *Entry) LikelyMatches(other *Entry) bool {
	// This should reject 99%
	if len(e.Metadata) != len(other.Metadata) || e.Name != other.Name {
		return false
	}
	return true
}

// matches returns if the entries match by comparing their latest version fileinfo.
func (e *Entry) Matches(other *Entry, bucket string) bool {
	if e == nil && other == nil {
		return true
	}
	if e == nil || other == nil {
		return false
	}

	// This should reject 99%
	if len(e.Metadata) != len(other.Metadata) || e.Name != other.Name {
		return false
	}

	eFi, eErr := e.FileInfo(bucket)
	oFi, oErr := other.FileInfo(bucket)
	if eErr != nil || oErr != nil {
		return eErr == oErr
	}

	return eFi.ModTime.Equal(oFi.ModTime) && eFi.Size == oFi.Size && eFi.VersionID == oFi.VersionID
}

// isInDir returns whether the entry is in the dir when considering the separator.
func (e Entry) IsInDir(dir, separator string) bool {
	if len(dir) == 0 {
		// Root
		idx := strings.Index(e.Name, separator)
		return idx == -1 || idx == len(e.Name)-len(separator)
	}
	ext := strings.TrimPrefix(e.Name, dir)
	if len(ext) != len(e.Name) {
		idx := strings.Index(ext, separator)
		// If separator is not found or is last entry, ok.
		return idx == -1 || idx == len(ext)-len(separator)
	}
	return false
}

// isLatestDeletemarker returns whether the latest version is a delete marker.
// If metadata is NOT versioned false will always be returned.
// If v2 and UNABLE to load metadata true will be returned.
func (e *Entry) IsLatestDeletemarker() bool {
	if e.Cached != nil {
		return e.Cached.Deleted
	}
	if !osxl.IsFormat(e.Metadata) {
		return false
	}
	var xlMeta xlmeta.XLMetaV2
	if err := xlMeta.LoadTrimmed(e.Metadata); err != nil {
		return true
	}
	typ, ok := xlMeta.LatestVersionType()
	if !ok {
		return true
	}
	return typ == osxl.DeleteType
}

// fileInfo returns the decoded metadata.
// If entry is a directory it is returned as that.
// If versioned the latest version will be returned.
func (e *Entry) FileInfo(bucket string) (*types.FileInfo, error) {
	if e.IsDir() {
		return &types.FileInfo{
			Volume: bucket,
			Name:   e.Name,
			Mode:   uint32(os.ModeDir),
		}, nil
	}
	if e.Cached == nil {
		fi, err := xlmeta.GetFileInfoFromCache(e.Metadata, bucket, e.Name, "", false)
		if err != nil {
			return nil, err
		}
		e.Cached = &fi
	}
	return e.Cached, nil
}

// fileInfoVersions returns the metadata as FileInfoVersions.
// If entry is a directory it is returned as that.
func (e *Entry) FileInfoVersions(bucket string) (types.FileInfoVersions, error) {
	if e.IsDir() {
		return types.FileInfoVersions{
			Volume: bucket,
			Name:   e.Name,
			Versions: []types.FileInfo{
				{
					Volume: bucket,
					Name:   e.Name,
					Mode:   uint32(os.ModeDir),
				},
			},
		}, nil
	}
	return xlmeta.GetFileInfoVersionsFromCache(e.Metadata, bucket, e.Name)
}

// Entries is a slice of Cache entries.
type Entries []Entry

// less function for sorting.
func (m Entries) less(i, j int) bool {
	return m[i].Name < m[j].Name
}

// sort entries by name.
// m is sorted and a sorted metadata object is returned.
// Changes to m will also be reflected in the returned object.
func (m Entries) Sort() EntriesSorted {
	if m.IsSorted() {
		return EntriesSorted{Entries: m}
	}
	sort.Slice(m, m.less)
	return EntriesSorted{Entries: m}
}

// isSorted returns whether the objects are sorted.
// This is usually orders of magnitude faster than actually sorting.
func (m Entries) IsSorted() bool {
	return sort.SliceIsSorted(m, m.less)
}

// shallowClone will create a shallow clone of the array objects,
// but object metadata will not be cloned.
func (m Entries) ShallowClone() Entries {
	dst := make(Entries, len(m))
	copy(dst, m)
	return dst
}

type MetadataResolutionParams struct {
	DirQuorum int    // Number if disks needed for a directory to 'exist'.
	ObjQuorum int    // Number of disks needed for an object to 'exist'.
	Bucket    string // Name of the bucket. Used for generating cached fileinfo.
}

func (m Entries) Resolve(r *MetadataResolutionParams) (selected *Entry, ok bool) {
	if len(m) == 0 {
		return nil, false
	}

	dirExists := 0
	objExists := 0
	var selFIV *types.FileInfo
	for i := range m {
		entry := &m[i]
		if entry.Name == "" {
			continue
		}
		if entry.IsDir() {
			dirExists++
			selected = entry
			continue
		}

		// Get new entry metadata
		fiv, err := entry.FileInfo(r.Bucket)
		if err != nil {
			continue
		}

		objExists++
		if selFIV == nil {
			selected = entry
			selFIV = fiv
			continue
		}

		if selected.Matches(entry, r.Bucket) {
			continue
		}
	}

	if selected == nil {
		return nil, false
	}

	if selected.IsDir() && dirExists < r.DirQuorum {
		return nil, false
	} else if !selected.IsDir() && objExists < r.ObjQuorum {
		return nil, false
	}
	return selected, true
}

// firstFound returns the first found and the number of set entries.
func (m Entries) FirstFound() (first *Entry, n int) {
	for _, entry := range m {
		if entry.Name != "" {
			n++
			if first == nil {
				first = &entry
			}
		}
	}
	return first, n
}

// names will return all names in order.
// Since this allocates it should not be used in critical functions.
func (m Entries) Names() []string {
	res := make([]string, 0, len(m))
	for _, obj := range m {
		res = append(res, obj.Name)
	}
	return res
}

// EntriesSorted contains Cache entries that are sorted.
type EntriesSorted struct {
	Entries Entries
	// list id is not serialized
	ListID string
}

// writeTo will write all objects to the provided output.
//
//nolint:unused
func (m EntriesSorted) writeTo(writer io.Writer) error {
	w := NewWriter(writer, 1<<20)
	if err := w.Write(m.Entries...); err != nil {
		w.Close()
		return err
	}
	return w.Close()
}

// shallowClone will create a shallow clone of the array objects,
// but object metadata will not be cloned.
func (m EntriesSorted) ShallowClone() EntriesSorted {
	// We have value receiver so we already have a copy.
	m.Entries = m.Entries.ShallowClone()
	return m
}

// iterate the entries in order.
// If the iterator function returns iterating stops.
//
//nolint:unused
func (m *EntriesSorted) Iterate(fn func(entry Entry) (cont bool)) {
	if m == nil {
		return
	}
	for _, o := range m.Entries {
		if !fn(o) {
			return
		}
	}
}

// ObjectInfoConverter converts decoded file metadata to an ObjectInfo using
// caller-owned bucket versioning and storage-class configuration.
type ObjectInfoConverter func(fi types.FileInfo, bucket, object string) types.ObjectInfo

func convertObjectInfo(convert ObjectInfoConverter, fi types.FileInfo, bucket, object string) types.ObjectInfo {
	if convert != nil {
		return convert(fi, bucket, object)
	}
	return xlmeta.ToObjectInfo(fi, bucket, object, xlmeta.ToObjectInfoOptions{})
}

// FileInfoVersions converts the metadata to FileInfoVersions where possible.
// Metadata that cannot be decoded is skipped.
func (m *EntriesSorted) FileInfoVersions(bucket, prefix, delimiter, afterV string, convert ObjectInfoConverter) (versions []types.ObjectInfo) {
	versions = make([]types.ObjectInfo, 0, m.Len())
	prevPrefix := ""
	for _, entry := range m.Entries {
		if entry.IsObject() {
			if delimiter != "" {
				idx := strings.Index(strings.TrimPrefix(entry.Name, prefix), delimiter)
				if idx >= 0 {
					idx = len(prefix) + idx + len(delimiter)
					currPrefix := entry.Name[:idx]
					if currPrefix == prevPrefix {
						continue
					}
					prevPrefix = currPrefix
					versions = append(versions, types.ObjectInfo{
						IsDir:  true,
						Bucket: bucket,
						Name:   currPrefix,
					})
					continue
				}
			}

			fiv, err := entry.FileInfoVersions(bucket)
			if err != nil {
				continue
			}

			fiVersions := fiv.Versions
			if afterV != "" {
				vidMarkerIdx := fiv.FindVersionIndex(afterV)
				if vidMarkerIdx >= 0 {
					fiVersions = fiVersions[vidMarkerIdx+1:]
				}
				afterV = ""
			}

			for _, version := range fiVersions {
				versions = append(versions, convertObjectInfo(convert, version, bucket, entry.Name))
			}

			continue
		}

		if entry.IsDir() {
			if delimiter == "" {
				continue
			}
			idx := strings.Index(strings.TrimPrefix(entry.Name, prefix), delimiter)
			if idx < 0 {
				continue
			}
			idx = len(prefix) + idx + len(delimiter)
			currPrefix := entry.Name[:idx]
			if currPrefix == prevPrefix {
				continue
			}
			prevPrefix = currPrefix
			versions = append(versions, types.ObjectInfo{
				IsDir:  true,
				Bucket: bucket,
				Name:   currPrefix,
			})
		}
	}

	return versions
}

// fileInfoVersions converts the metadata to FileInfoVersions where possible.
// Metadata that cannot be decoded is skipped.
// FileInfos converts the metadata to ObjectInfo values where possible.
// Metadata that cannot be decoded is skipped.
func (m *EntriesSorted) FileInfos(bucket, prefix, delimiter string, convert ObjectInfoConverter) (objects []types.ObjectInfo) {
	objects = make([]types.ObjectInfo, 0, m.Len())
	prevPrefix := ""
	for _, entry := range m.Entries {
		if entry.IsObject() {
			if delimiter != "" {
				idx := strings.Index(strings.TrimPrefix(entry.Name, prefix), delimiter)
				if idx >= 0 {
					idx = len(prefix) + idx + len(delimiter)
					currPrefix := entry.Name[:idx]
					if currPrefix == prevPrefix {
						continue
					}
					prevPrefix = currPrefix
					objects = append(objects, types.ObjectInfo{
						IsDir:  true,
						Bucket: bucket,
						Name:   currPrefix,
					})
					continue
				}
			}

			fi, err := entry.FileInfo(bucket)
			if err == nil {
				objects = append(objects, convertObjectInfo(convert, *fi, bucket, entry.Name))
			}
			continue
		}
		if entry.IsDir() {
			if delimiter == "" {
				continue
			}
			idx := strings.Index(strings.TrimPrefix(entry.Name, prefix), delimiter)
			if idx < 0 {
				continue
			}
			idx = len(prefix) + idx + len(delimiter)
			currPrefix := entry.Name[:idx]
			if currPrefix == prevPrefix {
				continue
			}
			prevPrefix = currPrefix
			objects = append(objects, types.ObjectInfo{
				IsDir:  true,
				Bucket: bucket,
				Name:   currPrefix,
			})
		}
	}

	return objects
}

// forwardTo will truncate m so only entries that are s or after is in the list.
func (m *EntriesSorted) ForwardTo(s string) {
	if s == "" {
		return
	}
	idx := sort.Search(len(m.Entries), func(i int) bool {
		return m.Entries[i].Name >= s
	})
	m.Entries = m.Entries[idx:]
}

// forwardPast will truncate m so only entries that are after s is in the list.
func (m *EntriesSorted) ForwardPast(s string) {
	if s == "" {
		return
	}
	idx := sort.Search(len(m.Entries), func(i int) bool {
		return m.Entries[i].Name > s
	})
	m.Entries = m.Entries[idx:]
}

// merge will merge other into m.
// If the same entries exists in both and metadata matches only one is added,
// otherwise the entry from m will be placed first.
// Operation time is expected to be O(n+m).
func (m *EntriesSorted) Merge(other EntriesSorted, limit int) {
	merged := make(Entries, 0, m.Len()+other.Len())
	a := m.All()
	b := other.All()
	for len(a) > 0 && len(b) > 0 {
		if a[0].Name == b[0].Name && bytes.Equal(a[0].Metadata, b[0].Metadata) {
			// Same, discard one.
			merged = append(merged, a[0])
			a = a[1:]
			b = b[1:]
		} else if a[0].Name < b[0].Name {
			merged = append(merged, a[0])
			a = a[1:]
		} else {
			merged = append(merged, b[0])
			b = b[1:]
		}
		if limit > 0 && len(merged) >= limit {
			break
		}
	}
	// Append anything left.
	if limit < 0 || len(merged) < limit {
		merged = append(merged, a...)
		merged = append(merged, b...)
	}
	m.Entries = merged
}

// filter allows selective filtering with the provided function.
//
//nolint:unused
func (m *EntriesSorted) Filter(fn func(entry *Entry) bool) {
	dst := m.Entries[:0]
	for _, o := range m.Entries {
		if fn(&o) {
			dst = append(dst, o)
		}
	}
	m.Entries = dst
}

// filterPrefix will filter m to only contain entries with the specified prefix.
func (m *EntriesSorted) FilterPrefix(s string) {
	if s == "" {
		return
	}
	m.ForwardTo(s)
	for i, o := range m.Entries {
		if !o.HasPrefix(s) {
			m.Entries = m.Entries[:i]
			break
		}
	}
}

// filterObjectsOnly will remove prefix directories.
// Order is preserved, but the underlying slice is modified.
func (m *EntriesSorted) FilterObjectsOnly() {
	dst := m.Entries[:0]
	for _, o := range m.Entries {
		if !o.IsDir() {
			dst = append(dst, o)
		}
	}
	m.Entries = dst
}

// filterPrefixesOnly will remove objects.
// Order is preserved, but the underlying slice is modified.
func (m *EntriesSorted) FilterPrefixesOnly() {
	dst := m.Entries[:0]
	for _, o := range m.Entries {
		if o.IsDir() {
			dst = append(dst, o)
		}
	}
	m.Entries = dst
}

// filterRecursiveEntries will keep entries only with the prefix that doesn't contain separator.
// This can be used to remove recursive listings.
// To return root elements only set prefix to an empty string.
// Order is preserved, but the underlying slice is modified.
func (m *EntriesSorted) FilterRecursiveEntries(prefix, separator string) {
	dst := m.Entries[:0]
	if prefix != "" {
		m.ForwardTo(prefix)
		for _, o := range m.Entries {
			ext := strings.TrimPrefix(o.Name, prefix)
			if len(ext) != len(o.Name) {
				if !strings.Contains(ext, separator) {
					dst = append(dst, o)
				}
			}
		}
	} else {
		// No prefix, simpler
		for _, o := range m.Entries {
			if !strings.Contains(o.Name, separator) {
				dst = append(dst, o)
			}
		}
	}
	m.Entries = dst
}

// truncate the number of entries to maximum n.
func (m *EntriesSorted) Truncate(n int) {
	if m == nil {
		return
	}
	if len(m.Entries) > n {
		m.Entries = m.Entries[:n]
	}
}

// len returns the number of objects and prefix dirs in m.
func (m *EntriesSorted) Len() int {
	if m == nil {
		return 0
	}
	return len(m.Entries)
}

// entries returns the underlying objects as is currently represented.
func (m *EntriesSorted) All() Entries {
	if m == nil {
		return nil
	}
	return m.Entries
}

// deduplicate entries in the list.
// If compareMeta is set it will be used to resolve conflicts.
// The function should return whether the existing entry should be replaced with other.
// If no compareMeta is provided duplicates may be left.
// This is indicated by the returned boolean.
func (m *EntriesSorted) Deduplicate(compareMeta func(existing, other *Entry) (replace bool)) (dupesLeft bool) {
	dst := m.Entries[:0]
	for j := range m.Entries {
		found := false
		obj := &m.Entries[j]
		for i := len(dst) - 1; i >= 0; i++ {
			existing := &dst[i]
			if existing.Name != obj.Name {
				break
			}

			// Use given resolution function first if any.
			if compareMeta != nil {
				if compareMeta(existing, obj) {
					dst[i] = *obj
				}
				found = true
				break
			}
			if obj.LikelyMatches(existing) {
				found = true
				break
			}

			// Matches, move on.
			dupesLeft = true
			continue
		}
		if !found {
			dst = append(dst, *obj)
		}
	}
	m.Entries = dst
	return dupesLeft
}
