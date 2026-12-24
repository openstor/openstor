package cmd

import (
	"github.com/google/uuid"
	"github.com/openstor/openstor/pkg/osxl"
)

func getFileInfoVersions(xlMetaBuf []byte, volume, path string) (FileInfoVersions, error) {
	if !osxl.IsFormat(xlMetaBuf) {
		return FileInfoVersions{}, errFileCorrupt
	}
	var xlMeta xlMetaV2
	if err := xlMeta.Load(xlMetaBuf); err != nil {
		return FileInfoVersions{}, errFileCorrupt
	}
	versions, latestModTime, err := xlMeta.ListVersions(volume, path)
	if err != nil {
		return FileInfoVersions{}, err
	}
	return FileInfoVersions{
		Volume:        volume,
		Name:          path,
		Versions:      versions,
		LatestModTime: latestModTime,
	}, nil
}

func getFileInfo(xlMetaBuf []byte, volume, path, versionID string, data bool) (FileInfo, error) {
	if !osxl.IsFormat(xlMetaBuf) {
		return FileInfo{}, errFileCorrupt
	}
	var xlMeta xlMetaV2
	if err := xlMeta.Load(xlMetaBuf); err != nil {
		return FileInfo{}, errFileCorrupt
	}
	fi, err := xlMeta.ToFileInfo(volume, path, versionID)
	if err != nil || !data {
		return fi, err
	}
	keyID := fi.VersionID
	if keyID == "" {
		keyID = nullVersionID
	}
	if value, ok := xlMeta.findInlineData(osxl.VersionKey(versionIDBytesForKey(keyID))); ok {
		fi.Data = value
	}
	return fi, nil
}

func versionIDBytesForKey(versionID string) [16]byte {
	var id [16]byte
	if versionID == "" || versionID == nullVersionID {
		return id
	}
	u, err := uuid.Parse(versionID)
	if err != nil {
		return id
	}
	copy(id[:], u[:])
	return id
}

// getXLDiskLoc returns the pool/set/disk id if it can be located in the object layer.
func getXLDiskLoc(diskID string) (poolIdx, setIdx, diskIdx int) {
	if api := newObjectLayerFn(); api != nil {
		if ep, ok := api.(*erasureServerPools); ok {
			if pool, set, disk, err := ep.getPoolAndSet(diskID); err == nil {
				return pool, set, disk
			}
		}
	}
	return -1, -1, -1
}

func getFileInfoVersionsFromCache(xlMetaBuf []byte, volume, path string) (FileInfoVersions, error) {
	if !osxl.IsFormat(xlMetaBuf) {
		return FileInfoVersions{}, errFileCorrupt
	}
	var xlMeta xlMetaV2
	if err := xlMeta.loadTrimmed(xlMetaBuf); err != nil {
		return FileInfoVersions{}, err
	}
	versions, latestModTime, err := xlMeta.ListVersions(volume, path)
	if err != nil {
		return FileInfoVersions{}, err
	}
	return FileInfoVersions{Volume: volume, Name: path, Versions: versions, LatestModTime: latestModTime}, nil
}

func getFileInfoFromCache(xlMetaBuf []byte, volume, path, versionID string, data bool) (FileInfo, error) {
	if !osxl.IsFormat(xlMetaBuf) {
		return FileInfo{}, errFileCorrupt
	}
	var xlMeta xlMetaV2
	if err := xlMeta.loadTrimmed(xlMetaBuf); err != nil {
		return FileInfo{}, err
	}
	fi, err := xlMeta.ToFileInfo(volume, path, versionID)
	if err != nil || !data {
		return fi, err
	}
	keyID := fi.VersionID
	if keyID == "" {
		keyID = nullVersionID
	}
	if value, ok := xlMeta.findInlineData(osxl.VersionKey(versionIDBytesForKey(keyID))); ok {
		fi.Data = value
	}
	return fi, nil
}
