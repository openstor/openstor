/*
 * MinIO Cloud Storage, (C) 2016, 2017, 2018 MinIO, Inc.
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

package xl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"sync"

	humanize "github.com/dustin/go-humanize"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/color"
	xioutil "github.com/openstor/openstor/pkg/ioutil"
	"github.com/openstor/openstor/pkg/madmin"
	"github.com/openstor/openstor/pkg/sync/errgroup"
)

const (
	// Represents Erasure backend.
	formatBackendErasure = "xl"

	// FormatErasureV1.Erasure.Version - version '1'.
	FormatErasureVersionV1 = "1"

	// FormatErasureV2.Erasure.Version - version '2'.
	FormatErasureVersionV2 = "2"

	// FormatErasureV3.Erasure.Version - version '3'.
	FormatErasureVersionV3 = "3"

	// Distribution algorithm used, legacy
	FormatErasureVersionV2DistributionAlgoV1 = "CRCMOD"

	// Distributed algorithm used, with N/2 default parity
	FormatErasureVersionV3DistributionAlgoV2 = "SIPMOD"

	// Distributed algorithm used, with EC:4 default parity
	FormatErasureVersionV3DistributionAlgoV3 = "SIPMOD+PARITY"
)

// Offline disk UUID represents an offline disk.
const OfflineDiskUUID = "ffffffff-ffff-ffff-ffff-ffffffffffff"

// Used to detect the version of "xl" format.
type FormatErasureVersionDetect struct {
	Erasure struct {
		Version string `json:"version"`
	} `json:"xl"`
}

// Represents the V1 backend disk structure version
// under `.openstor.sys` and actual data namespace.
// FormatErasureV1 - structure holds format config version '1'.
type FormatErasureV1 struct {
	types.FormatMetaV1
	Erasure struct {
		Version string `json:"version"` // Version of 'xl' format.
		Disk    string `json:"disk"`    // Disk field carries assigned disk uuid.
		// JBOD field carries the input disk order generated the first
		// time when fresh disks were supplied.
		JBOD []string `json:"jbod"`
	} `json:"xl"` // Erasure field holds xl format.
}

// Represents the V2 backend disk structure version
// under `.openstor.sys` and actual data namespace.
// FormatErasureV2 - structure holds format config version '2'.
// The V2 format to support "large bucket" support where a bucket
// can span multiple erasure sets.
type FormatErasureV2 struct {
	types.FormatMetaV1
	Erasure struct {
		Version string `json:"version"` // Version of 'xl' format.
		This    string `json:"this"`    // This field carries assigned disk uuid.
		// Sets field carries the input disk order generated the first
		// time when fresh disks were supplied, it is a two dimensional
		// array second dimension represents list of disks used per set.
		Sets [][]string `json:"sets"`
		// Distribution algorithm represents the hashing algorithm
		// to pick the right set index for an object.
		DistributionAlgo string `json:"distributionAlgo"`
	} `json:"xl"`
}

// FormatErasureV3 struct is same as FormatErasureV2 struct except that FormatErasureV3.Erasure.Version is "3" indicating
// the simplified multipart backend which is a flat hierarchy now.
// In .openstor.sys/multipart we have:
// sha256(bucket/object)/uploadID/[xl.meta, part.1, part.2 ....]
type FormatErasureV3 struct {
	types.FormatMetaV1
	Erasure struct {
		Version string `json:"version"` // Version of 'xl' format.
		This    string `json:"this"`    // This field carries assigned disk uuid.
		// Sets field carries the input disk order generated the first
		// time when fresh disks were supplied, it is a two dimensional
		// array second dimension represents list of disks used per set.
		Sets [][]string `json:"sets"`
		// Distribution algorithm represents the hashing algorithm
		// to pick the right set index for an object.
		DistributionAlgo string `json:"distributionAlgo"`
	} `json:"xl"`
}

func (f *FormatErasureV3) Clone() *FormatErasureV3 {
	b, err := json.Marshal(f)
	if err != nil {
		panic(err)
	}
	var dst FormatErasureV3
	if err = json.Unmarshal(b, &dst); err != nil {
		panic(err)
	}
	return &dst
}

// Returns formatErasure.Erasure.Version
func NewFormatErasureV3(numSets int, setLen int) *FormatErasureV3 {
	format := &FormatErasureV3{}
	format.Version = types.FormatMetaVersionV1
	format.Format = formatBackendErasure
	format.ID = types.MustGetUUID()
	format.Erasure.Version = FormatErasureVersionV3
	format.Erasure.DistributionAlgo = FormatErasureVersionV3DistributionAlgoV3
	format.Erasure.Sets = make([][]string, numSets)

	for i := 0; i < numSets; i++ {
		format.Erasure.Sets[i] = make([]string, setLen)
		for j := 0; j < setLen; j++ {
			format.Erasure.Sets[i][j] = types.MustGetUUID()
		}
	}
	return format
}

// Returns format Erasure version after reading `format.json`, returns
// successfully the version only if the backend is Erasure.
func FormatGetBackendErasureVersion(formatPath string) (string, error) {
	meta := &types.FormatMetaV1{}
	b, err := xioutil.ReadFile(formatPath)
	if err != nil {
		return "", err
	}
	if err = json.Unmarshal(b, meta); err != nil {
		return "", err
	}
	if meta.Version != types.FormatMetaVersionV1 {
		return "", fmt.Errorf(`format.Version expected: %s, got: %s`, types.FormatMetaVersionV1, meta.Version)
	}
	if meta.Format != formatBackendErasure {
		return "", fmt.Errorf(`found backend type %s, expected %s`, meta.Format, formatBackendErasure)
	}
	// Erasure backend found, proceed to detect version.
	format := &FormatErasureVersionDetect{}
	if err = json.Unmarshal(b, format); err != nil {
		return "", err
	}
	return format.Erasure.Version, nil
}

// Migrates all previous versions to latest version of `format.json`,
// this code calls migration in sequence, such as V1 is migrated to V2
// first before it V2 migrates to V3.n
func FormatErasureMigrate(export string) error {
	formatPath := types.PathJoin(export, types.OpenStorMetaBucket, types.FormatConfigFile)
	version, err := FormatGetBackendErasureVersion(formatPath)
	if err != nil {
		return fmt.Errorf("Disk %s: %w", export, err)
	}
	switch version {
	case FormatErasureVersionV1:
		if err = FormatErasureMigrateV1ToV2(export, version); err != nil {
			return fmt.Errorf("Disk %s: %w", export, err)
		}
		// Migrate successful v1 => v2, proceed to v2 => v3
		version = FormatErasureVersionV2
		fallthrough
	case FormatErasureVersionV2:
		if err = FormatErasureMigrateV2ToV3(export, version); err != nil {
			return fmt.Errorf("Disk %s: %w", export, err)
		}
		// Migrate successful v2 => v3, v3 is latest
		// version = formatXLVersionV3
		fallthrough
	case FormatErasureVersionV3:
		// v3 is the latest version, return.
		return nil
	}
	return fmt.Errorf(`Disk %s: unknown format version %s`, export, version)
}

// Migrates version V1 of format.json to version V2 of format.json,
// migration fails upon any error.
func FormatErasureMigrateV1ToV2(export, version string) error {
	if version != FormatErasureVersionV1 {
		return fmt.Errorf(`format version expected %s, found %s`, FormatErasureVersionV1, version)
	}

	formatPath := types.PathJoin(export, types.OpenStorMetaBucket, types.FormatConfigFile)

	formatV1 := &FormatErasureV1{}
	b, err := xioutil.ReadFile(formatPath)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(b, formatV1); err != nil {
		return err
	}

	formatV2 := &FormatErasureV2{}
	formatV2.Version = types.FormatMetaVersionV1
	formatV2.Format = formatBackendErasure
	formatV2.Erasure.Version = FormatErasureVersionV2
	formatV2.Erasure.DistributionAlgo = FormatErasureVersionV2DistributionAlgoV1
	formatV2.Erasure.This = formatV1.Erasure.Disk
	formatV2.Erasure.Sets = make([][]string, 1)
	formatV2.Erasure.Sets[0] = make([]string, len(formatV1.Erasure.JBOD))
	copy(formatV2.Erasure.Sets[0], formatV1.Erasure.JBOD)

	b, err = json.Marshal(formatV2)
	if err != nil {
		return err
	}
	return os.WriteFile(formatPath, b, 0644)
}

// Migrates V2 for format.json to V3 (Flat hierarchy for multipart)
func FormatErasureMigrateV2ToV3(export, version string) error {
	if version != FormatErasureVersionV2 {
		return fmt.Errorf(`format version expected %s, found %s`, FormatErasureVersionV2, version)
	}

	formatPath := types.PathJoin(export, types.OpenStorMetaBucket, types.FormatConfigFile)
	formatV2 := &FormatErasureV2{}
	b, err := xioutil.ReadFile(formatPath)
	if err != nil {
		return err
	}
	err = json.Unmarshal(b, formatV2)
	if err != nil {
		return err
	}

	if err = types.RemoveAll(types.PathJoin(export, types.OpenStorMetaMultipartBucket)); err != nil {
		return err
	}

	if err = types.MkdirAll(types.PathJoin(export, types.OpenStorMetaMultipartBucket), 0755); err != nil {
		return err
	}

	// format-V2 struct is exactly same as format-V1 except that version is "3"
	// which indicates the simplified multipart backend.
	formatV3 := FormatErasureV3{}

	formatV3.Version = formatV2.Version
	formatV3.Format = formatV2.Format
	formatV3.Erasure = formatV2.Erasure

	formatV3.Erasure.Version = FormatErasureVersionV3

	b, err = json.Marshal(formatV3)
	if err != nil {
		return err
	}
	return os.WriteFile(formatPath, b, 0644)
}

// CountErrs - count a specific error.
func CountErrs(errs []error, err error) int {
	var i = 0
	for _, err1 := range errs {
		if err1 == err {
			i++
		}
	}
	return i
}

// Does all errors indicate we need to initialize all disks?.
func ShouldInitErasureDisks(errs []error) bool {
	return CountErrs(errs, types.ErrUnformattedDisk) == len(errs)
}

// Check if unformatted disks are equal to write quorum.
func QuorumUnformattedDisks(errs []error) bool {
	return CountErrs(errs, types.ErrUnformattedDisk) >= (len(errs)/2)+1
}

// LoadFormatErasureAll - load all format config from all input disks in parallel.
func LoadFormatErasureAll(storageDisks []types.StorageAPI, heal bool) ([]*FormatErasureV3, []error) {
	// Initialize list of errors.
	g := errgroup.WithNErrs(len(storageDisks))

	// Initialize format configs.
	var formats = make([]*FormatErasureV3, len(storageDisks))

	// Load format from each disk in parallel
	for index := range storageDisks {
		index := index
		g.Go(func() error {
			if storageDisks[index] == nil {
				return types.ErrDiskNotFound
			}
			format, err := LoadFormatErasure(storageDisks[index])
			if err != nil {
				return err
			}
			formats[index] = format
			if !heal {
				// If no healing required, make the disks valid and
				// online.
				storageDisks[index].SetDiskID(format.Erasure.This)
			}
			return nil
		}, index)
	}

	// Return all formats and errors if any.
	return formats, g.Wait()
}

func newHealingTracker(disk types.StorageAPI) *types.HealingTracker {
	diskID, _ := disk.GetDiskID()
	h := types.HealingTracker{
		Disk:     disk,
		ID:       diskID,
		Path:     disk.String(),
		Endpoint: disk.Endpoint().String(),
		Started:  types.UTCNow(),
	}
	h.PoolIndex, h.SetIndex, h.DiskIndex = disk.GetDiskLoc()
	return &h
}

func (rt *Runtime) saveHealingTracker(ctx context.Context, h *types.HealingTracker) error {
	if h.PoolIndex < 0 || h.SetIndex < 0 || h.DiskIndex < 0 {
		if rt.Deps.LookupDiskLoc != nil {
			h.PoolIndex, h.SetIndex, h.DiskIndex = rt.Deps.LookupDiskLoc(h.ID)
		}
	}
	h.LastUpdate = types.UTCNow()
	htrackerBytes, err := h.MarshalMsg(nil)
	if err != nil {
		return err
	}
	if rt.UpdateHealingTracker != nil {
		rt.UpdateHealingTracker(h)
	}
	return h.Disk.WriteAll(ctx, types.OpenStorMetaBucket,
		types.PathJoin(types.BucketMetaPrefix, types.SlashSeparator, types.HealingTrackerFilename),
		htrackerBytes)
}

func (rt *Runtime) SaveFormatErasure(disk types.StorageAPI, format *FormatErasureV3, heal bool) error {
	if disk == nil || format == nil {
		return types.ErrDiskNotFound
	}

	diskID := format.Erasure.This

	if err := MakeFormatErasureMetaVolumes(disk); err != nil {
		return err
	}

	// Marshal and write to disk.
	formatBytes, err := json.Marshal(format)
	if err != nil {
		return err
	}

	tmpFormat := types.MustGetUUID()

	// Purge any existing temporary file, okay to ignore errors here.
	defer disk.Delete(context.TODO(), types.OpenStorMetaBucket, tmpFormat, false)

	// write to unique file.
	if err = disk.WriteAll(context.TODO(), types.OpenStorMetaBucket, tmpFormat, formatBytes); err != nil {
		return err
	}

	// Rename file `uuid.json` --> `format.json`.
	if err = disk.RenameFile(context.TODO(), types.OpenStorMetaBucket, tmpFormat, types.OpenStorMetaBucket, types.FormatConfigFile); err != nil {
		return err
	}

	disk.SetDiskID(diskID)
	if heal {
		ctx := context.Background()
		ht := newHealingTracker(disk)
		return rt.saveHealingTracker(ctx, ht)
	}
	return nil
}

func IsHiddenDirectories(vols ...types.VolInfo) bool {
	for _, vol := range vols {
		switch vol.Name {
		case types.OpenStorMetaBucket, ".openstor", ".snapshot", "lost+found", "$RECYCLE.BIN", "System Volume Information":
			continue
		}
		return false
	}
	return true
}

// LoadFormatErasure - loads format.json from disk.
func LoadFormatErasure(disk types.StorageAPI) (format *FormatErasureV3, err error) {
	buf, err := disk.ReadAll(context.TODO(), types.OpenStorMetaBucket, types.FormatConfigFile)
	if err != nil {
		// 'file not found' and 'volume not found' as
		// same. 'volume not found' usually means its a fresh disk.
		if err == types.ErrFileNotFound || err == types.ErrVolumeNotFound {
			var vols []types.VolInfo
			vols, err = disk.ListVols(context.TODO())
			if err != nil {
				return nil, err
			}
			if !IsHiddenDirectories(vols...) {
				// 'format.json' not found, but we found user data, reject such disks.
				return nil, fmt.Errorf("some unexpected files '%v' found on %s: %w",
					vols, disk, types.ErrCorruptedFormat)
			}
			// No other data found, its a fresh disk.
			return nil, types.ErrUnformattedDisk
		}
		return nil, err
	}

	// Try to decode format json into formatConfigV1 struct.
	format = &FormatErasureV3{}
	if err = json.Unmarshal(buf, format); err != nil {
		return nil, err
	}

	// Success.
	return format, nil
}

// Valid formatErasure basic versions.
func CheckFormatErasureValue(formatErasure *FormatErasureV3, disk types.StorageAPI) error {
	// Validate format version and format type.
	if formatErasure.Version != types.FormatMetaVersionV1 {
		return fmt.Errorf("Unsupported version of backend format [%s] found on %s", formatErasure.Version, disk)
	}
	if formatErasure.Format != formatBackendErasure {
		return fmt.Errorf("Unsupported backend format [%s] found on %s", formatErasure.Format, disk)
	}
	if formatErasure.Erasure.Version != FormatErasureVersionV3 {
		return fmt.Errorf("Unsupported Erasure backend format found [%s] on %s", formatErasure.Erasure.Version, disk)
	}
	return nil
}

// Check all format values.
func (rt *Runtime) CheckFormatErasureValues(formats []*FormatErasureV3, disks []types.StorageAPI, setDriveCount int) error {
	for i, formatErasure := range formats {
		if formatErasure == nil {
			continue
		}
		if err := CheckFormatErasureValue(formatErasure, disks[i]); err != nil {
			return err
		}
		if len(formats) != len(formatErasure.Erasure.Sets)*len(formatErasure.Erasure.Sets[0]) {
			return fmt.Errorf("%s disk is already being used in another erasure deployment. (Number of disks specified: %d but the number of disks found in the %s disk's format.json: %d)",
				disks[i], len(formats), humanize.Ordinal(i+1), len(formatErasure.Erasure.Sets)*len(formatErasure.Erasure.Sets[0]))
		}
		// Only if custom erasure drive count is set, verify if the
		// set_drive_count was manually set - we need to honor what is
		// present on the drives.
		if rt.CustomErasureDriveCount && len(formatErasure.Erasure.Sets[0]) != setDriveCount {
			return fmt.Errorf("%s disk is already formatted with %d drives per erasure set. This cannot be changed to %d, please revert your OPENSTOR_ERASURE_SET_DRIVE_COUNT setting", disks[i], len(formatErasure.Erasure.Sets[0]), setDriveCount)
		}
	}
	return nil
}

// Get Deployment ID for the Erasure sets from format.json.
// This need not be in quorum. Even if one of the format.json
// file has this value, we assume it is valid.
// If more than one format.json's have different id, it is considered a corrupt
// backend format.
func FormatErasureGetDeploymentID(refFormat *FormatErasureV3, formats []*FormatErasureV3) (string, error) {
	var deploymentID string
	for _, format := range formats {
		if format == nil || format.ID == "" {
			continue
		}
		if reflect.DeepEqual(format.Erasure.Sets, refFormat.Erasure.Sets) {
			// Found an ID in one of the format.json file
			// Set deploymentID for the first time.
			if deploymentID == "" {
				deploymentID = format.ID
			} else if deploymentID != format.ID {
				// DeploymentID found earlier doesn't match with the
				// current format.json's ID.
				return "", fmt.Errorf("Deployment IDs do not match expected %s, got %s: %w",
					deploymentID, format.ID, types.ErrCorruptedFormat)
			}
		}
	}
	return deploymentID, nil
}

// FormatErasureFixDeploymentID - Add deployment id if it is not present.
func (rt *Runtime) FormatErasureFixDeploymentID(_ types.Endpoints, storageDisks []types.StorageAPI, refFormat *FormatErasureV3) (err error) {
	// Attempt to load all `format.json` from all disks.
	formats, _ := LoadFormatErasureAll(storageDisks, false)
	for index := range formats {
		// If the Erasure sets do not match, set those formats to nil,
		// We do not have to update the ID on those format.json file.
		if formats[index] != nil && !reflect.DeepEqual(formats[index].Erasure.Sets, refFormat.Erasure.Sets) {
			formats[index] = nil
		}
	}

	refFormat.ID, err = FormatErasureGetDeploymentID(refFormat, formats)
	if err != nil {
		return err
	}

	// If ID is set, then some other node got the lock
	// before this node could and generated an ID
	// for the deployment. No need to generate one.
	if refFormat.ID != "" {
		return nil
	}

	// ID is generated for the first time,
	// We set the ID in all the formats and update.
	refFormat.ID = types.MustGetUUID()
	for _, format := range formats {
		if format != nil {
			format.ID = refFormat.ID
		}
	}
	// Deployment ID needs to be set on all the disks.
	// Save `format.json` across all disks.
	return rt.SaveFormatErasureAll(rt.context(), storageDisks, formats)

}

// Update only the valid local disks which have not been updated before.
func (rt *Runtime) FormatErasureFixLocalDeploymentID(endpoints types.Endpoints, storageDisks []types.StorageAPI, refFormat *FormatErasureV3) error {
	// If this server was down when the deploymentID was updated
	// then we make sure that we update the local disks with the deploymentID.

	// Initialize errs to collect errors inside go-routine.
	g := errgroup.WithNErrs(len(storageDisks))

	for index := range storageDisks {
		index := index
		g.Go(func() error {
			if endpoints[index].IsLocal && storageDisks[index] != nil && storageDisks[index].IsOnline() {
				format, err := LoadFormatErasure(storageDisks[index])
				if err != nil {
					// Disk can be offline etc.
					// ignore the errors seen here.
					return nil
				}
				if format.ID != "" {
					return nil
				}
				if !reflect.DeepEqual(format.Erasure.Sets, refFormat.Erasure.Sets) {
					return nil
				}
				format.ID = refFormat.ID
				// Heal the drive if we fixed its deployment ID.
				if err := rt.SaveFormatErasure(storageDisks[index], format, true); err != nil {
					rt.logIf(rt.context(), err)
					return fmt.Errorf("Unable to save format.json, %w", err)
				}
			}
			return nil
		}, index)
	}
	for _, err := range g.Wait() {
		if err != nil {
			return err
		}
	}
	return nil
}

// Get backend Erasure format in quorum `format.json`.
func GetFormatErasureInQuorum(formats []*FormatErasureV3) (*FormatErasureV3, error) {
	formatHashes := make([]string, len(formats))
	for i, format := range formats {
		if format == nil {
			continue
		}
		h := sha256.New()
		for _, set := range format.Erasure.Sets {
			for _, diskID := range set {
				h.Write([]byte(diskID))
			}
		}
		formatHashes[i] = hex.EncodeToString(h.Sum(nil))
	}

	formatCountMap := make(map[string]int)
	for _, hash := range formatHashes {
		if hash == "" {
			continue
		}
		formatCountMap[hash]++
	}

	maxHash := ""
	maxCount := 0
	for hash, count := range formatCountMap {
		if count > maxCount {
			maxCount = count
			maxHash = hash
		}
	}

	if maxCount < len(formats)/2 {
		return nil, types.ErrErasureReadQuorum
	}

	for i, hash := range formatHashes {
		if hash == maxHash {
			format := formats[i].Clone()
			format.Erasure.This = ""
			return format, nil
		}
	}

	return nil, types.ErrErasureReadQuorum
}

func FormatErasureV3Check(reference *FormatErasureV3, format *FormatErasureV3) error {
	tmpFormat := format.Clone()
	this := tmpFormat.Erasure.This
	tmpFormat.Erasure.This = ""
	if len(reference.Erasure.Sets) != len(format.Erasure.Sets) {
		return fmt.Errorf("Expected number of sets %d, got %d", len(reference.Erasure.Sets), len(format.Erasure.Sets))
	}

	// Make sure that the sets match.
	for i := range reference.Erasure.Sets {
		if len(reference.Erasure.Sets[i]) != len(format.Erasure.Sets[i]) {
			return fmt.Errorf("Each set should be of same size, expected %d got %d",
				len(reference.Erasure.Sets[i]), len(format.Erasure.Sets[i]))
		}
		for j := range reference.Erasure.Sets[i] {
			if reference.Erasure.Sets[i][j] != format.Erasure.Sets[i][j] {
				return fmt.Errorf("UUID on positions %d:%d do not match with, expected %s got %s: (%w)",
					i, j, reference.Erasure.Sets[i][j], format.Erasure.Sets[i][j], types.ErrInconsistentDisk)
			}
		}
	}

	// Make sure that the diskID is found in the set.
	for i := 0; i < len(tmpFormat.Erasure.Sets); i++ {
		for j := 0; j < len(tmpFormat.Erasure.Sets[i]); j++ {
			if this == tmpFormat.Erasure.Sets[i][j] {
				return nil
			}
		}
	}
	return fmt.Errorf("Disk ID %s not found in any disk sets %s", this, format.Erasure.Sets)
}

// Initializes meta volume only on local storage disks.
func InitErasureMetaVolumesInLocalDisks(storageDisks []types.StorageAPI, formats []*FormatErasureV3) error {

	// Compute the local disks eligible for meta volumes (re)initialization
	disksToInit := make([]types.StorageAPI, 0, len(storageDisks))
	for index := range storageDisks {
		if formats[index] == nil || storageDisks[index] == nil || !storageDisks[index].IsLocal() {
			// Ignore create meta volume on disks which are not found or not local.
			continue
		}
		disksToInit = append(disksToInit, storageDisks[index])
	}

	// Initialize errs to collect errors inside go-routine.
	g := errgroup.WithNErrs(len(disksToInit))

	// Initialize all disks in parallel.
	for index := range disksToInit {
		// Initialize a new index variable in each loop so each
		// goroutine will return its own instance of index variable.
		index := index
		g.Go(func() error {
			return MakeFormatErasureMetaVolumes(disksToInit[index])
		}, index)
	}

	// Return upon first error.
	for _, err := range g.Wait() {
		if err == nil {
			continue
		}
		return types.ToObjectErr(err, types.OpenStorMetaBucket)
	}

	// Return success here.
	return nil
}

// SaveUnformattedFormat - populates `format.json` on unformatted disks.
// also adds `.healing.bin` on the disks which are being actively healed.
func (rt *Runtime) SaveUnformattedFormat(_ context.Context, storageDisks []types.StorageAPI, formats []*FormatErasureV3) error {
	for index, format := range formats {
		if format == nil {
			continue
		}
		if err := rt.SaveFormatErasure(storageDisks[index], format, true); err != nil {
			return err
		}
	}
	return nil
}

// SaveFormatErasureAll - populates `format.json` on disks in its order.
func (rt *Runtime) SaveFormatErasureAll(ctx context.Context, storageDisks []types.StorageAPI, formats []*FormatErasureV3) error {
	g := errgroup.WithNErrs(len(storageDisks))

	// Write `format.json` to all disks.
	for index := range storageDisks {
		index := index
		g.Go(func() error {
			if formats[index] == nil {
				return types.ErrDiskNotFound
			}
			return rt.SaveFormatErasure(storageDisks[index], formats[index], false)
		}, index)
	}

	writeQuorum := types.GetWriteQuorum(len(storageDisks))
	// Wait for the routines to finish.
	return types.ReduceWriteQuorumErrs(ctx, g.Wait(), nil, writeQuorum)
}

// relinquishes the underlying connection for all storage disks.
func CloseStorageDisks(storageDisks []types.StorageAPI) {
	for _, disk := range storageDisks {
		if disk == nil {
			continue
		}
		disk.Close()
	}
}

func (rt *Runtime) InitStorageDisksWithErrorsWithoutHealthCheck(endpoints types.Endpoints) ([]types.StorageAPI, []error) {
	// Bootstrap disks.
	storageDisks := make([]types.StorageAPI, len(endpoints))
	g := errgroup.WithNErrs(len(endpoints))
	for index := range endpoints {
		index := index
		g.Go(func() (err error) {
			storageDisks[index], err = rt.Deps.NewStorageAPI(endpoints[index], false)
			return err
		}, index)
	}
	return storageDisks, g.Wait()
}

// Initialize storage disks for each endpoint.
// Errors are returned for each endpoint with matching index.
func (rt *Runtime) InitStorageDisksWithErrors(endpoints types.Endpoints) ([]types.StorageAPI, []error) {
	// Bootstrap disks.
	storageDisks := make([]types.StorageAPI, len(endpoints))
	g := errgroup.WithNErrs(len(endpoints))
	for index := range endpoints {
		index := index
		g.Go(func() (err error) {
			storageDisks[index], err = rt.Deps.NewStorageAPI(endpoints[index], true)
			return err
		}, index)
	}
	return storageDisks, g.Wait()
}

// FormatErasureV3ThisEmpty - find out if '.This' field is empty
// in any of the input `formats`, if yes return true.
func FormatErasureV3ThisEmpty(formats []*FormatErasureV3) bool {
	for _, format := range formats {
		if format == nil {
			continue
		}
		// NOTE: This code is specifically needed when migrating version
		// V1 to V2 to V3, in a scenario such as this we only need to handle
		// single sets since we never used to support multiple sets in releases
		// with V1 format version.
		if len(format.Erasure.Sets) > 1 {
			continue
		}
		if format.Erasure.This == "" {
			return true
		}
	}
	return false
}

// FixFormatErasureV3 - fix format Erasure configuration on all disks.
func (rt *Runtime) FixFormatErasureV3(storageDisks []types.StorageAPI, endpoints types.Endpoints, formats []*FormatErasureV3) error {
	g := errgroup.WithNErrs(len(formats))
	for i := range formats {
		i := i
		g.Go(func() error {
			if formats[i] == nil || !endpoints[i].IsLocal {
				return nil
			}
			// NOTE: This code is specifically needed when migrating version
			// V1 to V2 to V3, in a scenario such as this we only need to handle
			// single sets since we never used to support multiple sets in releases
			// with V1 format version.
			if len(formats[i].Erasure.Sets) > 1 {
				return nil
			}
			if formats[i].Erasure.This == "" {
				formats[i].Erasure.This = formats[i].Erasure.Sets[0][i]
				// Heal the drive if drive has .This empty.
				if err := rt.SaveFormatErasure(storageDisks[i], formats[i], true); err != nil {
					return err
				}
			}
			return nil
		}, i)
	}
	for _, err := range g.Wait() {
		if err != nil {
			return err
		}
	}
	return nil

}

// InitFormatErasure - save Erasure format configuration on all disks.
func (rt *Runtime) InitFormatErasure(ctx context.Context, storageDisks []types.StorageAPI, setCount, setDriveCount int, deploymentID, distributionAlgo string, sErrs []error) (*FormatErasureV3, error) {
	format := NewFormatErasureV3(setCount, setDriveCount)
	formats := make([]*FormatErasureV3, len(storageDisks))
	wantAtMost := ECDrivesNoConfig(setDriveCount)

	for i := 0; i < setCount; i++ {
		hostCount := make(map[string]int, setDriveCount)
		for j := 0; j < setDriveCount; j++ {
			disk := storageDisks[i*setDriveCount+j]
			newFormat := format.Clone()
			newFormat.Erasure.This = format.Erasure.Sets[i][j]
			if distributionAlgo != "" {
				newFormat.Erasure.DistributionAlgo = distributionAlgo
			}
			if deploymentID != "" {
				newFormat.ID = deploymentID
			}
			hostCount[disk.Hostname()]++
			formats[i*setDriveCount+j] = newFormat
		}
		if len(hostCount) > 0 {
			var once sync.Once
			for host, count := range hostCount {
				if count > wantAtMost {
					if host == "" {
						host = "local"
					}
					once.Do(func() {
						if len(hostCount) == 1 {
							return
						}
						rt.info(" * Set %v:", i+1)
						for j := 0; j < setDriveCount; j++ {
							disk := storageDisks[i*setDriveCount+j]
							rt.info("   - Drive: %s", disk.String())
						}
					})
					rt.info(color.Yellow("WARNING:")+" Host %v has more than %v drives of set. "+
						"A host failure will result in data becoming unavailable.", host, wantAtMost)
				}
			}
		}
	}

	// Mark all root disks down
	rt.MarkRootDisksAsDown(storageDisks, sErrs)

	// Save formats `format.json` across all disks.
	if err := rt.SaveFormatErasureAll(ctx, storageDisks, formats); err != nil {
		return nil, err
	}

	return GetFormatErasureInQuorum(formats)
}

// ECDrivesNoConfig returns the erasure coded drives in a set if no config has been set.
// It will attempt to read it from env variable and fall back to drives/2.
func ECDrivesNoConfig(setDriveCount int) int {
	sc, _ := storageclass.LookupConfig(config.KVS{}, setDriveCount)
	ecDrives := sc.GetParityForSC(storageclass.STANDARD)
	if ecDrives <= 0 {
		ecDrives = types.GetDefaultParityBlocks(setDriveCount)
	}
	return ecDrives
}

// Make Erasure backend meta volumes.
func MakeFormatErasureMetaVolumes(disk types.StorageAPI) error {
	if disk == nil {
		return types.ErrDiskNotFound
	}
	// Attempt to create OpenStor internal buckets.
	return disk.MakeVolBulk(context.TODO(), types.OpenStorMetaBucket, types.OpenStorMetaTmpBucket, types.OpenStorMetaMultipartBucket, types.OpenStorMetaTmpDeletedBucket, types.DataUsageBucket, types.OpenStorMetaTmpBucket+"-old")
}

// Initialize a new set of set formats which will be written to all disks.
func NewHealFormatSets(refFormat *FormatErasureV3, setCount, setDriveCount int, _ []*FormatErasureV3, errs []error) [][]*FormatErasureV3 {
	newFormats := make([][]*FormatErasureV3, setCount)
	for i := range refFormat.Erasure.Sets {
		newFormats[i] = make([]*FormatErasureV3, setDriveCount)
	}
	for i := range refFormat.Erasure.Sets {
		for j := range refFormat.Erasure.Sets[i] {
			if errors.Is(errs[i*setDriveCount+j], types.ErrUnformattedDisk) {
				newFormats[i][j] = &FormatErasureV3{}
				newFormats[i][j].ID = refFormat.ID
				newFormats[i][j].Format = refFormat.Format
				newFormats[i][j].Version = refFormat.Version
				newFormats[i][j].Erasure.This = refFormat.Erasure.Sets[i][j]
				newFormats[i][j].Erasure.Sets = refFormat.Erasure.Sets
				newFormats[i][j].Erasure.Version = refFormat.Erasure.Version
				newFormats[i][j].Erasure.DistributionAlgo = refFormat.Erasure.DistributionAlgo
			}
		}
	}
	return newFormats
}

// FormatsToDrivesInfo builds drive heal-state information from disk formats.
func FormatsToDrivesInfo(endpoints types.Endpoints, formats []*FormatErasureV3, sErrs []error) (beforeDrives []madmin.HealDriveInfo) {
	beforeDrives = make([]madmin.HealDriveInfo, len(endpoints))
	for i, format := range formats {
		drive := endpoints.GetString(i)
		state := madmin.DriveStateCorrupt
		switch {
		case format != nil:
			state = madmin.DriveStateOk
		case sErrs[i] == types.ErrUnformattedDisk:
			state = madmin.DriveStateMissing
		case sErrs[i] == types.ErrDiskNotFound:
			state = madmin.DriveStateOffline
		}
		uuid := ""
		if format != nil {
			uuid = format.Erasure.This
		}
		beforeDrives[i] = madmin.HealDriveInfo{UUID: uuid, Endpoint: drive, State: state}
	}
	return beforeDrives
}

// GetHealDiskInfos fetches disk info for healing.
func GetHealDiskInfos(storageDisks []types.StorageAPI, errs []error) ([]types.DiskInfo, []error) {
	infos := make([]types.DiskInfo, len(storageDisks))
	g := errgroup.WithNErrs(len(storageDisks))
	for index := range storageDisks {
		index := index
		g.Go(func() error {
			if errs[index] != nil && errs[index] != types.ErrUnformattedDisk {
				return errs[index]
			}
			if storageDisks[index] == nil {
				return types.ErrDiskNotFound
			}
			var err error
			infos[index], err = storageDisks[index].DiskInfo(context.TODO())
			return err
		}, index)
	}
	return infos, g.Wait()
}

func isTestSetup(infos []types.DiskInfo, errs []error) bool {
	rootDiskCount := 0
	for i := range errs {
		if errs[i] == nil || errs[i] == types.ErrUnformattedDisk {
			if infos[i].RootDisk {
				rootDiskCount++
			}
		}
	}
	return rootDiskCount >= len(infos)/2+1
}

// MarkRootDisksAsDown marks root disks down so they are not healed.
func (rt *Runtime) MarkRootDisksAsDown(storageDisks []types.StorageAPI, errs []error) {
	infos, errs := GetHealDiskInfos(storageDisks, errs)
	if !isTestSetup(infos, errs) {
		for i := range storageDisks {
			if storageDisks[i] != nil && infos[i].RootDisk {
				rt.info("Disk `%s` the same as the system root disk.\n"+
					"Disk will not be used. Please supply a separate disk and restart the server.",
					storageDisks[i].String())
				storageDisks[i] = nil
			}
		}
	}
}
