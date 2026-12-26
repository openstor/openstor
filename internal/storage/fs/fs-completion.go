// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

const (
	fsCompletionStateVersion    = 1
	fsCompletionStateActive     = "active"
	fsCompletionStatePublishing = "publishing"
	fsCompletionStateCompleted  = "completed"
	fsCompletionMarkerFile      = "completion.pending"
	fsCompletedUploadDir        = "completed-multipart"
	fsCompletedRecordVersion    = 1
)

// fsMetaCompletionState is the durable FS multipart completion state stored in
// upload metadata. It distinguishes active uploads, publication-in-progress
// transactions, and completed uploads across crashes and restarts.
type fsMetaCompletionState struct {
	Version int    `json:"version"`
	State   string `json:"state"`
}

// fsCompletionMarker records an object publication transaction before the
// object data or metadata is replaced. Object reads fail closed while it exists.
type fsCompletionMarker struct {
	Version  int    `json:"version"`
	Bucket   string `json:"bucket"`
	Object   string `json:"object"`
	UploadID string `json:"uploadId"`
}

var errFSCompletionPending = errors.New("object completion publication is in progress")

func (m fsMetaV1) completionState() (string, error) {
	if m.Completion == nil {
		return fsCompletionStateActive, nil
	}
	if m.Completion.Version != fsCompletionStateVersion {
		return "", fmt.Errorf("unsupported FS completion state version %d", m.Completion.Version)
	}
	switch m.Completion.State {
	case fsCompletionStateActive, fsCompletionStatePublishing, fsCompletionStateCompleted:
		return m.Completion.State, nil
	default:
		return "", fmt.Errorf("unknown FS completion state %q", m.Completion.State)
	}
}

func (m *fsMetaV1) setCompletionState(state string) {
	m.Completion = &fsMetaCompletionState{Version: fsCompletionStateVersion, State: state}
}

func cloneFSMetaV1(m fsMetaV1) fsMetaV1 {
	cloned := m
	cloned.Meta = types.CloneMSS(m.Meta)
	if m.Parts != nil {
		cloned.Parts = append([]types.ObjectPartInfo(nil), m.Parts...)
	}
	if m.Completion != nil {
		completion := *m.Completion
		cloned.Completion = &completion
	}
	return cloned
}

func (fs *FSObjects) completionMarkerPath(bucket, object string) string {
	return types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fsCompletionMarkerFile)
}

func (fs *FSObjects) completionMarkerPending(ctx context.Context, bucket, object string) (bool, error) {
	if bucket == types.OpenStorMetaBucket {
		return false, nil
	}
	_, err := fs.fsStatFile(ctx, fs.completionMarkerPath(bucket, object))
	if err == nil {
		return true, nil
	}
	if err == types.ErrFileNotFound {
		return false, nil
	}
	return false, err
}

func (fs *FSObjects) writeCompletionMarker(ctx context.Context, bucket, object, uploadID string) error {
	data, err := json.Marshal(fsCompletionMarker{
		Version: 1, Bucket: bucket, Object: object, UploadID: uploadID,
	})
	if err != nil {
		return err
	}
	return writeFSMetadataAtomic(fs.completionMarkerPath(bucket, object), data)
}

func (fs *FSObjects) removeCompletionMarker(ctx context.Context, bucket, object string) error {
	if bucket == types.OpenStorMetaBucket {
		return nil
	}
	bucketMetaDir := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix)
	err := deleteFile(bucketMetaDir, fs.completionMarkerPath(bucket, object), false)
	if err == types.ErrFileNotFound {
		return nil
	}
	if err != nil {
		fs.logIf(ctx, err)
	}
	return err
}

// fsCompletedUploadRecord is a durable completion ledger entry independent of
// the residual upload directory. It guarantees a previously published upload
// can never be reclassified as active if its upload metadata is later reverted
// or replayed from a pre-publication snapshot.
type fsCompletedUploadRecord struct {
	Version  int    `json:"version"`
	Bucket   string `json:"bucket"`
	Object   string `json:"object"`
	UploadID string `json:"uploadId"`
	Identity string `json:"identity"`
}

func (fs *FSObjects) completedUploadRecordPath(bucket, object, uploadID string) string {
	shadir := types.SHA256Hash([]byte(types.PathJoin(bucket, object)))
	return types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, fsCompletedUploadDir, shadir, uploadID+".json")
}

func (fs *FSObjects) writeCompletedUploadRecord(bucket, object, uploadID string, identity checksum.UploadIdentity) error {
	identity.Completed = true
	encoded, err := checksum.EncodeUploadIdentity(identity)
	if err != nil {
		return err
	}
	data, err := json.Marshal(fsCompletedUploadRecord{
		Version: fsCompletedRecordVersion, Bucket: bucket, Object: object, UploadID: uploadID, Identity: encoded,
	})
	if err != nil {
		return err
	}
	return writeFSMetadataAtomic(fs.completedUploadRecordPath(bucket, object, uploadID), data)
}

func (fs *FSObjects) removeCompletedUploadRecord(ctx context.Context, bucket, object, uploadID string) error {
	baseDir := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, fsCompletedUploadDir)
	err := deleteFile(baseDir, fs.completedUploadRecordPath(bucket, object, uploadID), false)
	if err == types.ErrFileNotFound {
		return nil
	}
	if err != nil {
		fs.logIf(ctx, err)
	}
	return err
}

// rejectCompletedUploadRecord rejects uploads positively recorded in the
// durable completion ledger before any upload state mutation, even if a
// restored upload directory metadata snapshot still reports the upload active.
func (fs *FSObjects) rejectCompletedUploadRecord(bucket, object, uploadID string) error {
	_, found, err := fs.readCompletedUploadRecord(bucket, object, uploadID)
	if err != nil {
		return types.ToObjectErr(err, bucket, object, uploadID)
	}
	if found {
		return types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
	}
	return nil
}

func (fs *FSObjects) readCompletedUploadRecord(bucket, object, uploadID string) (checksum.UploadIdentity, bool, error) {
	raw, err := os.ReadFile(fs.completedUploadRecordPath(bucket, object, uploadID))
	if err != nil {
		if os.IsNotExist(err) {
			return checksum.UploadIdentity{}, false, nil
		}
		return checksum.UploadIdentity{}, false, types.ToFileErr(err)
	}
	var record fsCompletedUploadRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return checksum.UploadIdentity{}, true, err
	}
	if record.Version != fsCompletedRecordVersion || record.Bucket != bucket || record.Object != object || record.UploadID != uploadID {
		return checksum.UploadIdentity{}, true, fmt.Errorf("invalid completed upload record for %s/%s upload %s", bucket, object, uploadID)
	}
	identity, err := checksum.DecodeUploadIdentity(record.Identity)
	if err != nil {
		return checksum.UploadIdentity{}, true, err
	}
	if !identity.Completed || identity.UploadID != uploadID || identity.Bucket != bucket || identity.Object != object {
		return checksum.UploadIdentity{}, true, fmt.Errorf("completed upload record identity mismatch for %s/%s upload %s", bucket, object, uploadID)
	}
	return identity, true, nil
}

// publishCompletedMultipart commits a validated multipart object with a durable
// state machine. Publication-in-progress is recorded before any object file is
// touched, an object marker makes readers fail closed during the data/metadata
// swap, and ordinary failures restore the previous object generation and the
// active upload state. Once both data and metadata are published, the marker is
// removed and the completed upload identity resolves even if the process dies
// before the final COMPLETED upload marker is persisted.
func (fs *FSObjects) publishCompletedMultipart(ctx context.Context, bucket, object, uploadID, uploadMetaPath string, activeUploadBytes []byte, uploadMeta, objectMeta, completedUploadMeta fsMetaV1, appendFilePath string) (err error) {
	bucketMetaDir := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix)
	fsMetaPath := types.PathJoin(bucketMetaDir, bucket, object, fs.metaJSONFile)
	objectPath := types.PathJoin(fs.fsPath, bucket, object)
	tmpDir := types.PathJoin(fs.fsPath, types.OpenStorMetaTmpBucket, fs.fsUUID)
	backupPath := types.PathJoin(tmpDir, newUUID())

	var backupMetadata []byte
	hadMetadata := false
	if raw, readErr := os.ReadFile(fsMetaPath); readErr == nil {
		backupMetadata = raw
		hadMetadata = true
	} else if !os.IsNotExist(readErr) {
		return types.ToObjectErr(types.ToFileErr(readErr), bucket, object)
	}

	publishingMeta := cloneFSMetaV1(uploadMeta)
	publishingMeta.setCompletionState(fsCompletionStatePublishing)
	publishingBytes, err := json.Marshal(publishingMeta)
	if err != nil {
		return types.ToObjectErr(err, bucket, object, uploadID)
	}
	if err = writeFSMetadataAtomic(uploadMetaPath, publishingBytes); err != nil {
		return types.ToObjectErr(err, bucket, object, uploadID)
	}

	markerWritten := false
	ledgerWritten := false
	dataBackedUp := false
	dataBackupIsLink := false
	dataPublished := false
	metadataPublished := false
	freshObject := false
	published := false
	defer func() {
		if published {
			if dataBackedUp {
				if removeErr := fs.fsRemoveFile(ctx, backupPath); removeErr != nil && removeErr != types.ErrFileNotFound {
					fs.logIf(ctx, removeErr)
				}
			}
			return
		}
		if err == nil {
			return
		}
		var rollbackErr error
		if metadataPublished {
			if hadMetadata {
				if rerr := writeFSMetadataAtomic(fsMetaPath, backupMetadata); rerr != nil {
					rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore object metadata: %w", rerr))
				}
			} else {
				if rerr := fs.fsRemoveMeta(ctx, bucketMetaDir, fsMetaPath, tmpDir); rerr != nil && rerr != types.ErrFileNotFound {
					rollbackErr = errors.Join(rollbackErr, fmt.Errorf("remove fresh object metadata: %w", rerr))
				}
			}
		}
		switch {
		case dataPublished && dataBackedUp:
			if rerr := fs.fsRenameFile(ctx, backupPath, objectPath); rerr != nil {
				rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore previous object data: %w", rerr))
			} else {
				dataBackedUp = false
			}
		case dataPublished && freshObject:
			if rerr := fs.fsRemoveFile(ctx, objectPath); rerr != nil && rerr != types.ErrFileNotFound {
				rollbackErr = errors.Join(rollbackErr, fmt.Errorf("remove fresh object data: %w", rerr))
			}
		case !dataPublished && dataBackedUp:
			if dataBackupIsLink {
				if rerr := fs.fsRemoveFile(ctx, backupPath); rerr != nil && rerr != types.ErrFileNotFound {
					rollbackErr = errors.Join(rollbackErr, fmt.Errorf("remove object backup link: %w", rerr))
				} else {
					dataBackedUp = false
				}
			} else if rerr := fs.fsRenameFile(ctx, backupPath, objectPath); rerr != nil {
				rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore backed-up object data: %w", rerr))
			} else {
				dataBackedUp = false
			}
		}
		if ledgerWritten {
			if lerr := fs.removeCompletedUploadRecord(ctx, bucket, object, uploadID); lerr != nil {
				rollbackErr = errors.Join(rollbackErr, fmt.Errorf("remove completed upload record: %w", lerr))
			} else {
				ledgerWritten = false
			}
		}
		if rollbackErr != nil {
			err = errors.Join(err, fmt.Errorf("rollback completion publication: %w", rollbackErr))
			return
		}
		if restoreErr := writeFSMetadataAtomic(uploadMetaPath, activeUploadBytes); restoreErr != nil {
			err = errors.Join(err, fmt.Errorf("restore active upload state: %w", restoreErr))
			return
		}
		if markerWritten {
			if markerErr := fs.removeCompletionMarker(ctx, bucket, object); markerErr != nil {
				err = errors.Join(err, fmt.Errorf("remove completion marker: %w", markerErr))
				return
			}
			markerWritten = false
		}
		if dataBackedUp {
			if removeErr := fs.fsRemoveFile(ctx, backupPath); removeErr != nil && removeErr != types.ErrFileNotFound {
				fs.logIf(ctx, removeErr)
			}
		}
	}()

	if err = fs.writeCompletionMarker(ctx, bucket, object, uploadID); err != nil {
		return types.ToObjectErr(err, bucket, object)
	}
	markerWritten = true

	if fi, statErr := fs.fsStatFile(ctx, objectPath); statErr == nil {
		if !fi.IsDir() {
			if linkErr := os.Link(objectPath, backupPath); linkErr == nil {
				dataBackedUp = true
				dataBackupIsLink = true
			} else {
				if err = fs.fsRenameFile(ctx, objectPath, backupPath); err != nil {
					return types.ToObjectErr(err, bucket, object)
				}
				dataBackedUp = true
			}
		}
	} else if statErr == types.ErrFileNotFound {
		freshObject = true
	} else {
		err = types.ToObjectErr(statErr, bucket, object)
		return err
	}

	if err = fs.fsRenameFile(ctx, appendFilePath, objectPath); err != nil {
		return types.ToObjectErr(err, bucket, object)
	}
	dataPublished = true

	objectMetaBytes, err := json.Marshal(objectMeta)
	if err != nil {
		return types.ToObjectErr(err, bucket, object)
	}
	if err = writeFSMetadataAtomic(fsMetaPath, objectMetaBytes); err != nil {
		return types.ToObjectErr(err, bucket, object)
	}
	metadataPublished = true

	completedIdentity, identityFound, identityErr := multipart.Identity(completedUploadMeta.Meta, bucket, object, uploadID)
	if identityErr != nil {
		return types.ToObjectErr(identityErr, bucket, object, uploadID)
	}
	if identityFound {
		if !completedIdentity.Completed {
			return fmt.Errorf("completed upload identity is not marked completed for %s/%s upload %s", bucket, object, uploadID)
		}
		if err = fs.writeCompletedUploadRecord(bucket, object, uploadID, completedIdentity); err != nil {
			return types.ToObjectErr(err, bucket, object, uploadID)
		}
		ledgerWritten = true
	}

	if err = fs.removeCompletionMarker(ctx, bucket, object); err != nil {
		return types.ToObjectErr(err, bucket, object)
	}
	markerWritten = false
	published = true

	completedBytes, err := json.Marshal(completedUploadMeta)
	if err != nil {
		return types.ToObjectErr(err, bucket, object, uploadID)
	}
	if err = writeFSMetadataAtomic(uploadMetaPath, completedBytes); err != nil {
		return types.ToObjectErr(err, bucket, object, uploadID)
	}
	return nil
}
