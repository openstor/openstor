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

package types

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/cespare/xxhash/v2"
	"github.com/klauspost/compress/zstd"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/madmin"
	"github.com/tinylib/msgp/msgp"
)

//go:generate msgp -file $GOFILE

// DataUsageHash is the hash type used.
type DataUsageHash string

// SizeHistogram is a size histogram.
type SizeHistogram [DataUsageBucketLen]uint64

//msgp:tuple DataUsageEntry
type DataUsageEntry struct {
	Children DataUsageHashMap
	// These fields do no include any children.
	Size             int64
	Objects          uint64
	ObjSizes         SizeHistogram
	ReplicationStats ReplicationStats
}

//msgp:tuple ReplicationStats
type ReplicationStats struct {
	PendingSize          uint64
	ReplicatedSize       uint64
	FailedSize           uint64
	ReplicaSize          uint64
	FailedCount          uint64
	PendingCount         uint64
	MissedThresholdSize  uint64
	AfterThresholdSize   uint64
	MissedThresholdCount uint64
	AfterThresholdCount  uint64
}

//msgp:tuple DataUsageEntryV2
type DataUsageEntryV2 struct {
	// These fields do no include any children.
	Size     int64
	Objects  uint64
	ObjSizes SizeHistogram
	Children DataUsageHashMap
}

//msgp:tuple DataUsageEntryV3
type DataUsageEntryV3 struct {
	// These fields do no include any children.
	Size                   int64
	ReplicatedSize         uint64
	ReplicationPendingSize uint64
	ReplicationFailedSize  uint64
	ReplicaSize            uint64
	Objects                uint64
	ObjSizes               SizeHistogram
	Children               DataUsageHashMap
}

// DataUsageCache contains a cache of data usage entries latest version 4.
type DataUsageCache struct {
	Info  DataUsageCacheInfo
	Cache map[string]DataUsageEntry
	Disks []string
}

// DataUsageCacheV2 contains a cache of data usage entries version 2.
type DataUsageCacheV2 struct {
	Info  DataUsageCacheInfo
	Disks []string
	Cache map[string]DataUsageEntryV2
}

// DataUsageCache contains a cache of data usage entries version 3.
type DataUsageCacheV3 struct {
	Info  DataUsageCacheInfo
	Disks []string
	Cache map[string]DataUsageEntryV3
}

//msgp:ignore DataUsageEntryInfo
type DataUsageEntryInfo struct {
	Name   string
	Parent string
	Entry  DataUsageEntry
}

type DataUsageCacheInfo struct {
	// Name of the bucket. Also root element.
	Name       string
	NextCycle  uint32
	LastUpdate time.Time
	// indicates if the disk is being healed and scanner
	// should skip healing the disk
	SkipHealing bool
	BloomFilter []byte               `msg:"BloomFilter,omitempty"`
	LifeCycle   *lifecycle.Lifecycle `msg:"-"`
}

func (e *DataUsageEntry) AddSizes(summary SizeSummary) {
	e.Size += summary.TotalSize
	e.ReplicationStats.ReplicatedSize += uint64(summary.ReplicatedSize)
	e.ReplicationStats.FailedSize += uint64(summary.FailedSize)
	e.ReplicationStats.PendingSize += uint64(summary.PendingSize)
	e.ReplicationStats.ReplicaSize += uint64(summary.ReplicaSize)
	e.ReplicationStats.PendingCount += uint64(summary.PendingCount)
	e.ReplicationStats.FailedCount += uint64(summary.FailedCount)

}

// merge other data usage entry into this, excluding children.
func (e *DataUsageEntry) Merge(other DataUsageEntry) {
	e.Objects += other.Objects
	e.Size += other.Size
	e.ReplicationStats.PendingSize += other.ReplicationStats.PendingSize
	e.ReplicationStats.FailedSize += other.ReplicationStats.FailedSize
	e.ReplicationStats.ReplicatedSize += other.ReplicationStats.ReplicatedSize
	e.ReplicationStats.ReplicaSize += other.ReplicationStats.ReplicaSize
	e.ReplicationStats.PendingCount += other.ReplicationStats.PendingCount
	e.ReplicationStats.FailedCount += other.ReplicationStats.FailedCount

	for i, v := range other.ObjSizes[:] {
		e.ObjSizes[i] += v
	}
}

// mod returns true if the hash mod cycles == cycle.
// If cycles is 0 false is always returned.
// If cycles is 1 true is always returned (as expected).
func (h DataUsageHash) Mod(cycle uint32, cycles uint32) bool {
	if cycles <= 1 {
		return cycles == 1
	}
	return uint32(xxhash.Sum64String(string(h)))%cycles == cycle%cycles
}

// addChildString will add a child based on its name.
// If it already exists it will not be added again.
func (e *DataUsageEntry) AddChildString(name string) {
	e.AddChild(HashPath(name))
}

// addChild will add a child based on its hash.
// If it already exists it will not be added again.
func (e *DataUsageEntry) AddChild(hash DataUsageHash) {
	if _, ok := e.Children[hash.Key()]; ok {
		return
	}
	if e.Children == nil {
		e.Children = make(DataUsageHashMap, 1)
	}
	e.Children[hash.Key()] = struct{}{}
}

// find a path in the cache.
// Returns nil if not found.
func (d *DataUsageCache) Find(path string) *DataUsageEntry {
	due, ok := d.Cache[HashPath(path).Key()]
	if !ok {
		return nil
	}
	return &due
}

// findChildrenCopy returns a copy of the children of the supplied hash.
func (d *DataUsageCache) FindChildrenCopy(h DataUsageHash) DataUsageHashMap {
	ch := d.Cache[h.String()].Children
	res := make(DataUsageHashMap, len(ch))
	for k := range ch {
		res[k] = struct{}{}
	}
	return res
}

// Returns nil if not found.
//
//nolint:unused
func (d *DataUsageCache) SubCache(path string) DataUsageCache {
	dst := DataUsageCache{Info: DataUsageCacheInfo{
		Name:        path,
		LastUpdate:  d.Info.LastUpdate,
		BloomFilter: d.Info.BloomFilter,
	}}
	dst.CopyWithChildren(d, DataUsageHash(HashPath(path).Key()), nil)
	return dst
}

func (d *DataUsageCache) DeleteRecursive(h DataUsageHash) {
	if existing, ok := d.Cache[h.String()]; ok {
		// Delete first if there should be a loop.
		delete(d.Cache, h.Key())
		for child := range existing.Children {
			d.DeleteRecursive(DataUsageHash(child))
		}
	}
}

// replaceRootChild will replace the child of root in d with the root of 'other'.
//
//nolint:unused
func (d *DataUsageCache) ReplaceRootChild(other DataUsageCache) {
	otherRoot := other.Root()
	if otherRoot == nil {
		return
	}
	thisRoot := d.Root()
	if thisRoot == nil {
		return
	}
	thisRootHash := d.RootHash()
	otherRootHash := other.RootHash()
	if thisRootHash == otherRootHash {
		return
	}
	d.DeleteRecursive(other.RootHash())
	d.CopyWithChildren(&other, other.RootHash(), &thisRootHash)
}

// keepBuckets will keep only the buckets specified specified by delete all others.
func (d *DataUsageCache) KeepBuckets(b []BucketInfo) {
	lu := make(map[DataUsageHash]struct{})
	for _, v := range b {
		lu[HashPath(v.Name)] = struct{}{}
	}
	d.KeepRootChildren(lu)
}

// keepRootChildren will keep the root children specified by delete all others.
func (d *DataUsageCache) KeepRootChildren(list map[DataUsageHash]struct{}) {
	if d.Root() == nil {
		return
	}
	rh := d.RootHash()
	for k := range d.Cache {
		h := DataUsageHash(k)
		if h == rh {
			continue
		}
		if _, ok := list[h]; !ok {
			delete(d.Cache, k)
			d.DeleteRecursive(h)
		}
	}
}

// dui converts the flattened version of the path to madmin.DataUsageInfo.
// As a side effect d will be flattened, use a clone if this is not ok.
func (d *DataUsageCache) DUI(path string, buckets []BucketInfo) madmin.DataUsageInfo {
	e := d.Find(path)
	if e == nil {
		// No entry found, return empty.
		return madmin.DataUsageInfo{}
	}
	flat := d.Flatten(*e)
	return madmin.DataUsageInfo{
		LastUpdate:              d.Info.LastUpdate,
		ObjectsTotalCount:       flat.Objects,
		ObjectsTotalSize:        uint64(flat.Size),
		ReplicatedSize:          flat.ReplicationStats.ReplicatedSize,
		ReplicationFailedSize:   flat.ReplicationStats.FailedSize,
		ReplicationPendingSize:  flat.ReplicationStats.PendingSize,
		ReplicaSize:             flat.ReplicationStats.ReplicaSize,
		ReplicationPendingCount: flat.ReplicationStats.PendingCount,
		ReplicationFailedCount:  flat.ReplicationStats.FailedCount,
		BucketsCount:            uint64(len(e.Children)),
		BucketsUsage:            d.BucketsUsageInfo(buckets),
	}
}

// replace will add or replace an entry in the cache.
// If a parent is specified it will be added to that if not already there.
// If the parent does not exist, it will be added.
func (d *DataUsageCache) Replace(path, parent string, e DataUsageEntry) {
	hash := HashPath(path)
	if d.Cache == nil {
		d.Cache = make(map[string]DataUsageEntry, 100)
	}
	d.Cache[hash.Key()] = e
	if parent != "" {
		phash := HashPath(parent)
		p := d.Cache[phash.Key()]
		p.AddChild(hash)
		d.Cache[phash.Key()] = p
	}
}

// replaceHashed add or replaces an entry to the cache based on its hash.
// If a parent is specified it will be added to that if not already there.
// If the parent does not exist, it will be added.
func (d *DataUsageCache) ReplaceHashed(hash DataUsageHash, parent *DataUsageHash, e DataUsageEntry) {
	if d.Cache == nil {
		d.Cache = make(map[string]DataUsageEntry, 100)
	}
	d.Cache[hash.Key()] = e
	if parent != nil {
		p := d.Cache[parent.Key()]
		p.AddChild(hash)
		d.Cache[parent.Key()] = p
	}
}

// copyWithChildren will copy entry with hash from src if it exists along with any children.
// If a parent is specified it will be added to that if not already there.
// If the parent does not exist, it will be added.
func (d *DataUsageCache) CopyWithChildren(src *DataUsageCache, hash DataUsageHash, parent *DataUsageHash) {
	if d.Cache == nil {
		d.Cache = make(map[string]DataUsageEntry, 100)
	}
	e, ok := src.Cache[hash.String()]
	if !ok {
		return
	}
	d.Cache[hash.Key()] = e
	for ch := range e.Children {
		if ch == hash.Key() {
			return
		}
		d.CopyWithChildren(src, DataUsageHash(ch), &hash)
	}
	if parent != nil {
		p := d.Cache[parent.Key()]
		p.AddChild(hash)
		d.Cache[parent.Key()] = p
	}
}

// StringAll returns a detailed string representation of all entries in the cache.
func (d *DataUsageCache) StringAll() string {
	s := fmt.Sprintf("info:%+v\n", d.Info)
	for k, v := range d.Cache {
		s += fmt.Sprintf("\t%v: %+v\n", k, v)
	}
	return strings.TrimSpace(s)
}

// String returns a human readable representation of the string.
func (h DataUsageHash) String() string {
	return string(h)
}

// String returns a human readable representation of the string.
func (h DataUsageHash) Key() string {
	return string(h)
}

// flatten all children of the root into the root element and return it.
func (d *DataUsageCache) Flatten(root DataUsageEntry) DataUsageEntry {
	for id := range root.Children {
		e := d.Cache[id]
		if len(e.Children) > 0 {
			e = d.Flatten(e)
		}
		root.Merge(e)
	}
	root.Children = nil
	return root
}

// add a size to the histogram.
func (h *SizeHistogram) Add(size int64) {
	// Fetch the histogram interval corresponding
	// to the passed object size.
	for i, interval := range ObjectsHistogramIntervals {
		if size >= interval.Start && size <= interval.End {
			h[i]++
			break
		}
	}
}

// toMap returns the map to a map[string]uint64.
func (h *SizeHistogram) ToMap() map[string]uint64 {
	res := make(map[string]uint64, DataUsageBucketLen)
	for i, count := range h {
		res[ObjectsHistogramIntervals[i].Name] = count
	}
	return res
}

// bucketsUsageInfo returns the buckets usage info as a map, with
// key as bucket name
func (d *DataUsageCache) BucketsUsageInfo(buckets []BucketInfo) map[string]madmin.BucketUsageInfo {
	var dst = make(map[string]madmin.BucketUsageInfo, len(buckets))
	for _, bucket := range buckets {
		e := d.Find(bucket.Name)
		if e == nil {
			continue
		}
		flat := d.Flatten(*e)
		dst[bucket.Name] = madmin.BucketUsageInfo{
			Size:                    uint64(flat.Size),
			ObjectsCount:            flat.Objects,
			ReplicationPendingSize:  flat.ReplicationStats.PendingSize,
			ReplicatedSize:          flat.ReplicationStats.ReplicatedSize,
			ReplicationFailedSize:   flat.ReplicationStats.FailedSize,
			ReplicationPendingCount: flat.ReplicationStats.PendingCount,
			ReplicationFailedCount:  flat.ReplicationStats.FailedCount,
			ReplicaSize:             flat.ReplicationStats.ReplicaSize,
			ObjectSizesHistogram:    flat.ObjSizes.ToMap(),
		}
	}
	return dst
}

// bucketUsageInfo returns the buckets usage info.
// If not found all values returned are zero values.
func (d *DataUsageCache) BucketUsageInfo(bucket string) madmin.BucketUsageInfo {
	e := d.Find(bucket)
	if e == nil {
		return madmin.BucketUsageInfo{}
	}
	flat := d.Flatten(*e)
	return madmin.BucketUsageInfo{
		Size:                    uint64(flat.Size),
		ObjectsCount:            flat.Objects,
		ReplicationPendingSize:  flat.ReplicationStats.PendingSize,
		ReplicationPendingCount: flat.ReplicationStats.PendingCount,
		ReplicatedSize:          flat.ReplicationStats.ReplicatedSize,
		ReplicationFailedSize:   flat.ReplicationStats.FailedSize,
		ReplicationFailedCount:  flat.ReplicationStats.FailedCount,
		ReplicaSize:             flat.ReplicationStats.ReplicaSize,
		ObjectSizesHistogram:    flat.ObjSizes.ToMap(),
	}
}

// sizeRecursive returns the path as a flattened entry.
//
//nolint:unused
func (d *DataUsageCache) SizeRecursive(path string) *DataUsageEntry {
	root := d.Find(path)
	if root == nil || len(root.Children) == 0 {
		return root
	}
	flat := d.Flatten(*root)
	return &flat
}

// root returns the root of the cache.
func (d *DataUsageCache) Root() *DataUsageEntry {
	return d.Find(d.Info.Name)
}

// rootHash returns the root of the cache.
func (d *DataUsageCache) RootHash() DataUsageHash {
	return HashPath(d.Info.Name)
}

// clone returns a copy of the cache with no references to the existing.
func (d *DataUsageCache) Clone() DataUsageCache {
	clone := DataUsageCache{
		Info:  d.Info,
		Cache: make(map[string]DataUsageEntry, len(d.Cache)),
	}
	for k, v := range d.Cache {
		clone.Cache[k] = v
	}
	return clone
}

// merge root of other into d.
// children of root will be flattened before being merged.
// Last update time will be set to the last updated.
func (d *DataUsageCache) Merge(other DataUsageCache) {
	existingRoot := d.Root()
	otherRoot := other.Root()
	if existingRoot == nil && otherRoot == nil {
		return
	}
	if otherRoot == nil {
		return
	}
	if existingRoot == nil {
		*d = other.Clone()
		return
	}
	if other.Info.LastUpdate.After(d.Info.LastUpdate) {
		d.Info.LastUpdate = other.Info.LastUpdate
	}
	existingRoot.Merge(*otherRoot)
	eHash := d.RootHash()
	for key := range otherRoot.Children {
		entry := other.Cache[key]
		flat := other.Flatten(entry)
		existing := d.Cache[key]
		// If not found, merging simply adds.
		existing.Merge(flat)
		d.ReplaceHashed(DataUsageHash(key), &eHash, existing)
	}
}

type objectIO interface {
	GetObjectNInfo(ctx context.Context, bucket, object string, rs *HTTPRangeSpec, h http.Header, lockType LockType, opts ObjectOptions) (reader *GetObjectReader, err error)
	PutObject(ctx context.Context, bucket, object string, data *PutObjReader, opts ObjectOptions) (objInfo ObjectInfo, err error)
}

// load the cache content with name from openstorMetaBackgroundOpsBucket.
// Only backend errors are returned as errors.
// If the object is not found or unable to deserialize d is cleared and nil error is returned.
func (d *DataUsageCache) Load(ctx context.Context, store objectIO, name string) error {
	r, err := store.GetObjectNInfo(ctx, DataUsageBucket, name, nil, http.Header{}, ReadLock, ObjectOptions{})
	if err != nil {
		switch err.(type) {
		case ObjectNotFound:
		case BucketNotFound:
		case InsufficientReadQuorum:
		default:
			return ToObjectErr(err, DataUsageBucket, name)
		}
		*d = DataUsageCache{}
		return nil
	}
	defer r.Close()
	if err := d.Deserialize(r); err != nil {
		*d = DataUsageCache{}
	}
	return nil
}

// save the content of the cache to openstorMetaBackgroundOpsBucket with the provided name.
func (d *DataUsageCache) Save(ctx context.Context, store objectIO, name string) error {
	pr, pw := io.Pipe()
	go func() {
		pw.CloseWithError(d.SerializeTo(pw))
	}()
	defer pr.Close()

	r, err := hash.NewReader(pr, -1, "", "", -1)
	if err != nil {
		return err
	}

	_, err = store.PutObject(ctx,
		DataUsageBucket,
		name,
		NewPutObjReader(r),
		ObjectOptions{})
	if IsErrBucketNotFound(err) {
		return nil
	}
	return err
}

// dataUsageCacheVer indicates the cache version.
// Bumping the cache version will drop data from previous versions
// and write new data with the new version.
const (
	dataUsageCacheVerV4 = 4
	dataUsageCacheVerV3 = 3
	dataUsageCacheVerV2 = 2
	dataUsageCacheVerV1 = 1
)

// serialize the contents of the cache.
func (d *DataUsageCache) SerializeTo(dst io.Writer) error {
	// Add version and compress.
	_, err := dst.Write([]byte{dataUsageCacheVerV4})
	if err != nil {
		return err
	}
	enc, err := zstd.NewWriter(dst,
		zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithWindowSize(1<<20),
		zstd.WithEncoderConcurrency(2))
	if err != nil {
		return err
	}
	mEnc := msgp.NewWriter(enc)
	err = d.EncodeMsg(mEnc)
	if err != nil {
		return err
	}
	err = mEnc.Flush()
	if err != nil {
		return err
	}
	err = enc.Close()
	if err != nil {
		return err
	}
	return nil
}

// deserialize the supplied byte slice into the cache.
func (d *DataUsageCache) Deserialize(r io.Reader) error {
	var b [1]byte
	n, _ := r.Read(b[:])
	if n != 1 {
		return io.ErrUnexpectedEOF
	}
	switch b[0] {
	case dataUsageCacheVerV1:
		return errors.New("cache version deprecated (will autoupdate)")
	case dataUsageCacheVerV2:
		// Zstd compressed.
		dec, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(2))
		if err != nil {
			return err
		}
		defer dec.Close()

		dold := &DataUsageCacheV2{}
		if err = dold.DecodeMsg(msgp.NewReader(dec)); err != nil {
			return err
		}
		d.Info = dold.Info
		d.Disks = dold.Disks
		d.Cache = make(map[string]DataUsageEntry, len(dold.Cache))
		for k, v := range dold.Cache {
			d.Cache[k] = DataUsageEntry{
				Size:     v.Size,
				Objects:  v.Objects,
				ObjSizes: v.ObjSizes,
				Children: v.Children,
			}
		}
		return nil
	case dataUsageCacheVerV3:
		// Zstd compressed.
		dec, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(2))
		if err != nil {
			return err
		}
		defer dec.Close()
		dold := &DataUsageCacheV3{}
		if err = dold.DecodeMsg(msgp.NewReader(dec)); err != nil {
			return err
		}
		d.Info = dold.Info
		d.Disks = dold.Disks
		d.Cache = make(map[string]DataUsageEntry, len(dold.Cache))
		for k, v := range dold.Cache {
			d.Cache[k] = DataUsageEntry{
				Size:     v.Size,
				Objects:  v.Objects,
				ObjSizes: v.ObjSizes,
				Children: v.Children,
				ReplicationStats: ReplicationStats{
					ReplicatedSize: v.ReplicatedSize,
					ReplicaSize:    v.ReplicaSize,
					FailedSize:     v.ReplicationFailedSize,
					PendingSize:    v.ReplicationPendingSize,
				},
			}
		}
		return nil
	case dataUsageCacheVerV4:
		// Zstd compressed.
		dec, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(2))
		if err != nil {
			return err
		}
		defer dec.Close()

		return d.DecodeMsg(msgp.NewReader(dec))
	}
	return fmt.Errorf("DataUsageCache: unknown version: %d", int(b[0]))
}

func hashPathCutSet() string {
	if DataUsageRoot != string(filepath.Separator) {
		return DataUsageRoot + string(filepath.Separator)
	}
	return DataUsageRoot
}

// HashPath calculates a hash of the provided string.
func HashPath(data string) DataUsageHash {
	if data != DataUsageRoot {
		data = strings.Trim(data, hashPathCutSet())
	}
	return DataUsageHash(path.Clean(data))
}

//msgp:ignore DataUsageHashMap
type DataUsageHashMap map[string]struct{}

// DecodeMsg implements msgp.Decodable
func (z *DataUsageHashMap) DecodeMsg(dc *msgp.Reader) (err error) {
	var zb0002 uint32
	zb0002, err = dc.ReadArrayHeader()
	if err != nil {
		err = msgp.WrapError(err)
		return
	}
	*z = make(DataUsageHashMap, zb0002)
	for i := uint32(0); i < zb0002; i++ {
		{
			var zb0003 string
			zb0003, err = dc.ReadString()
			if err != nil {
				err = msgp.WrapError(err)
				return
			}
			(*z)[zb0003] = struct{}{}
		}
	}
	return
}

// EncodeMsg implements msgp.Encodable
func (z DataUsageHashMap) EncodeMsg(en *msgp.Writer) (err error) {
	err = en.WriteArrayHeader(uint32(len(z)))
	if err != nil {
		err = msgp.WrapError(err)
		return
	}
	for zb0004 := range z {
		err = en.WriteString(zb0004)
		if err != nil {
			err = msgp.WrapError(err, zb0004)
			return
		}
	}
	return
}

// MarshalMsg implements msgp.Marshaler
func (z DataUsageHashMap) MarshalMsg(b []byte) (o []byte, err error) {
	o = msgp.Require(b, z.Msgsize())
	o = msgp.AppendArrayHeader(o, uint32(len(z)))
	for zb0004 := range z {
		o = msgp.AppendString(o, zb0004)
	}
	return
}

// UnmarshalMsg implements msgp.Unmarshaler
func (z *DataUsageHashMap) UnmarshalMsg(bts []byte) (o []byte, err error) {
	var zb0002 uint32
	zb0002, bts, err = msgp.ReadArrayHeaderBytes(bts)
	if err != nil {
		err = msgp.WrapError(err)
		return
	}
	*z = make(DataUsageHashMap, zb0002)
	for i := uint32(0); i < zb0002; i++ {
		{
			var zb0003 string
			zb0003, bts, err = msgp.ReadStringBytes(bts)
			if err != nil {
				err = msgp.WrapError(err)
				return
			}
			(*z)[zb0003] = struct{}{}
		}
	}
	o = bts
	return
}

// Msgsize returns an upper bound estimate of the number of bytes occupied by the serialized message
func (z DataUsageHashMap) Msgsize() (s int) {
	s = msgp.ArrayHeaderSize
	for zb0004 := range z {
		s += msgp.StringPrefixSize + len(zb0004)
	}
	return
}
