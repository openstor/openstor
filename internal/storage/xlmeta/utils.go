package xlmeta

import (
	"github.com/google/uuid"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/osxl"
)

func GetFileInfoVersions(xlMetaBuf []byte, volume, path string) (types.FileInfoVersions, error) {
	if !osxl.IsFormat(xlMetaBuf) {
		return types.FileInfoVersions{}, types.ErrFileCorrupt
	}
	var xlMeta XLMetaV2
	if err := xlMeta.Load(xlMetaBuf); err != nil {
		return types.FileInfoVersions{}, types.ErrFileCorrupt
	}
	versions, latestModTime, err := xlMeta.ListVersions(volume, path)
	if err != nil {
		return types.FileInfoVersions{}, err
	}
	return types.FileInfoVersions{
		Volume:        volume,
		Name:          path,
		Versions:      versions,
		LatestModTime: latestModTime,
	}, nil
}

func GetFileInfo(xlMetaBuf []byte, volume, path, versionID string, data bool) (types.FileInfo, error) {
	if !osxl.IsFormat(xlMetaBuf) {
		return types.FileInfo{}, types.ErrFileCorrupt
	}
	var xlMeta XLMetaV2
	if err := xlMeta.Load(xlMetaBuf); err != nil {
		return types.FileInfo{}, types.ErrFileCorrupt
	}
	fi, err := xlMeta.ToFileInfo(volume, path, versionID)
	if err != nil || !data {
		return fi, err
	}
	keyID := fi.VersionID
	if keyID == "" {
		keyID = types.NullVersionID
	}
	if value, ok := xlMeta.FindInlineData(osxl.VersionKey(VersionIDBytesForKey(keyID))); ok {
		fi.Data = value
	}
	return fi, nil
}

func VersionIDBytesForKey(versionID string) [16]byte {
	var id [16]byte
	if versionID == "" || versionID == types.NullVersionID {
		return id
	}
	u, err := uuid.Parse(versionID)
	if err != nil {
		return id
	}
	copy(id[:], u[:])
	return id
}

func GetFileInfoVersionsFromCache(xlMetaBuf []byte, volume, path string) (types.FileInfoVersions, error) {
	if !osxl.IsFormat(xlMetaBuf) {
		return types.FileInfoVersions{}, types.ErrFileCorrupt
	}
	var xlMeta XLMetaV2
	if err := xlMeta.LoadTrimmed(xlMetaBuf); err != nil {
		return types.FileInfoVersions{}, err
	}
	versions, latestModTime, err := xlMeta.ListVersions(volume, path)
	if err != nil {
		return types.FileInfoVersions{}, err
	}
	return types.FileInfoVersions{Volume: volume, Name: path, Versions: versions, LatestModTime: latestModTime}, nil
}

func GetFileInfoFromCache(xlMetaBuf []byte, volume, path, versionID string, data bool) (types.FileInfo, error) {
	if !osxl.IsFormat(xlMetaBuf) {
		return types.FileInfo{}, types.ErrFileCorrupt
	}
	var xlMeta XLMetaV2
	if err := xlMeta.LoadTrimmed(xlMetaBuf); err != nil {
		return types.FileInfo{}, err
	}
	fi, err := xlMeta.ToFileInfo(volume, path, versionID)
	if err != nil || !data {
		return fi, err
	}
	keyID := fi.VersionID
	if keyID == "" {
		keyID = types.NullVersionID
	}
	if value, ok := xlMeta.FindInlineData(osxl.VersionKey(VersionIDBytesForKey(keyID))); ok {
		fi.Data = value
	}
	return fi, nil
}
