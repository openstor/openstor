// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bucketpkg "github.com/openstor/openstor/internal/bucket"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
)

type transitionIntentFaultDisk struct {
	types.StorageAPI

	key        string
	failIntent bool
}

func (d transitionIntentFaultDisk) UpdateMetadata(ctx context.Context, bucket, key string, patch types.MetadataPatch) error {
	if d.failIntent && key == d.key && patch.FileInfo.Metadata[types.TransitionDeleteIntentKey] != "" {
		return types.ErrFaultyDisk
	}
	return d.StorageAPI.UpdateMetadata(ctx, bucket, key, patch)
}

func (d transitionIntentFaultDisk) DeleteVersion(ctx context.Context, bucket, key string, fi types.FileInfo, force bool) error {
	if !d.failIntent && key == d.key && fi.TransitionStatus == "" {
		return types.ErrFaultyDisk
	}
	return d.StorageAPI.DeleteVersion(ctx, bucket, key, fi, force)
}

func (d transitionIntentFaultDisk) DeleteVersions(ctx context.Context, bucket string, versions []types.FileInfo) []error {
	errs := make([]error, len(versions))
	for i, fi := range versions {
		errs[i] = d.DeleteVersion(ctx, bucket, fi.Name, fi, false)
	}
	return errs
}

type transitionIntentFaultLayer struct {
	types.ObjectLayer

	backend *xl.ErasureObjects
}

func (o transitionIntentFaultLayer) PutObjectMetadata(ctx context.Context, bucket, key string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	return o.backend.PutObjectMetadata(ctx, bucket, key, opts)
}

func (o transitionIntentFaultLayer) DeleteObject(ctx context.Context, bucket, key string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	return o.backend.DeleteObject(ctx, bucket, key, opts)
}

func (o transitionIntentFaultLayer) DeleteObjects(ctx context.Context, bucket string, objects []types.ObjectToDelete, opts types.ObjectOptions) ([]types.DeletedObject, []error) {
	names := make([]string, len(objects))
	for i, object := range objects {
		names[i] = types.EncodeDirObject(object.ObjectName)
	}
	lock := o.NewNSLock(bucket, names...)
	ctx, err := lock.GetLock(ctx, testApp.operationTimeout)
	if err != nil {
		errs := make([]error, len(objects))
		for i := range errs {
			errs[i] = err
		}
		return nil, errs
	}
	defer lock.Unlock()
	return o.backend.DeleteObjects(ctx, bucket, objects, opts)
}

func TestTransitionDeletionIntentRealErasureRecovery(t *testing.T) {
	for _, mode := range []string{"expiry-named", "expiry-null", "bulk-named"} {
		t.Run(mode, func(t *testing.T) {
			obj, targets, bucket := targetTestSetup(t)
			ctx := context.Background()
			var deletes atomic.Int32
			var deleted atomic.Bool
			const key = "old"
			data := []byte("small inline authority before an irreversible delete")
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodDelete:
					deletes.Add(1)
					deleted.Store(true)
					w.WriteHeader(http.StatusNoContent)
				case r.Method == http.MethodGet && r.URL.Query().Has("versioning"):
					w.Write([]byte(`<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`))
				case r.Method == http.MethodHead:
					if strings.HasSuffix(r.URL.Path, "/remote-key") {
						if deleted.Load() {
							w.Header().Set("X-Minio-Error-Code", "NoSuchVersion")
							w.WriteHeader(http.StatusNotFound)
							return
						}
						w.Header().Set("Content-Length", strconv.Itoa(len(data)))
						w.Header().Set("X-Amz-Meta-OpenStor-Transition-Id", "remote-key")
						w.Header().Set("X-Amz-Version-Id", "remote-version")
						w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
						w.Header().Set("ETag", `"remote-etag"`)
					}
					w.WriteHeader(http.StatusOK)
				default:
					w.WriteHeader(http.StatusNotImplemented)
				}
			}))
			t.Cleanup(server.Close)
			target := admin.BucketTarget{Endpoint: strings.TrimPrefix(server.URL, "http://"), TargetBucket: "destination", Label: "Delete", Type: admin.ILMService, Region: "us-east-1", Credentials: &auth.Credentials{AccessKey: testApp.activeCred.AccessKey, SecretKey: testApp.activeCred.SecretKey}}
			if err := targets.SetTarget(ctx, bucket, &target, false); err != nil {
				t.Fatal(err)
			}
			if mode != "expiry-null" {
				if err := testApp.bucketMetadataSys.Update(bucket, bucketVersioningConfig, bucketpkg.EnabledBucketVersioningConfig()); err != nil {
					t.Fatal(err)
				}
			}
			opts := types.ObjectOptions{Versioned: mode != "expiry-null", MTime: time.Now().Add(-30 * 24 * time.Hour)}
			oi, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), opts)
			if err != nil {
				t.Fatal(err)
			}
			ref := &types.TransitionedObject{ARN: target.Arn, Key: "remote-key", VersionID: "remote-version", StorageClass: "Delete"}
			if _, err = obj.DeleteObject(ctx, bucket, key, types.ObjectOptions{VersionID: oi.VersionID, TransitionStatus: lifecycle.TransitionPending, TransitionExpected: &oi, TransitionedObject: ref}); err != nil {
				t.Fatal(err)
			}
			// Failed intent persistence must keep the inline source intact and
			// must not dispatch even one irreversible remote DELETE.
			original := obj.(*xl.ErasureServerPools).ServerPools[0].Sets[0]
			faulty := *original
			wrap := func(failIntent bool) {
				disks := original.GetDisks()
				wrapped := append([]types.StorageAPI(nil), disks...)
				for i := 0; i < 3; i++ {
					wrapped[i] = transitionIntentFaultDisk{StorageAPI: disks[i], key: key, failIntent: failIntent}
				}
				faulty.DisksFn = func() []types.StorageAPI { return wrapped }
			}
			wrap(true)
			faultLayer := transitionIntentFaultLayer{ObjectLayer: obj, backend: &faulty}
			setObjectLayer(faultLayer)
			short, cancel := context.WithTimeout(ctx, 3*time.Second)
			_, err = faultLayer.DeleteObject(short, bucket, key, types.ObjectOptions{VersionID: oi.VersionID})
			cancel()
			if _, failedQuorum := err.(types.InsufficientWriteQuorum); !failedQuorum || deletes.Load() != 0 {
				t.Fatalf("intent quorum failed after remote mutation: err=%v deletes=%d", err, deletes.Load())
			}
			reader, err := obj.GetObjectNInfo(ctx, bucket, key, nil, http.Header{}, types.ReadLock, types.ObjectOptions{TransitionStatus: lifecycle.TransitionPending, VersionID: oi.VersionID})
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(reader)
			reader.Close()
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("failed intent quorum lost inline source: %q / %v", got, err)
			}
			setObjectLayer(obj)
			// Commit complete, demote the source, and queue an exact expiry.
			if _, err = obj.DeleteObject(ctx, bucket, key, types.ObjectOptions{VersionID: oi.VersionID, TransitionStatus: lifecycle.TransitionComplete, TransitionExpected: &oi, TransitionedObject: ref}); err != nil {
				t.Fatal(err)
			}
			if err = testApp.bucketMetadataSys.Update(bucket, bucketVersioningConfig, bucketpkg.EnabledBucketVersioningConfig()); err != nil {
				t.Fatal(err)
			}
			newData := []byte("newer version must survive")
			newer, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, bytes.NewReader(newData), int64(len(newData)), "", ""), types.ObjectOptions{Versioned: true, MTime: time.Now().Add(-10 * 24 * time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			version := oi.VersionID
			if version == "" {
				version = types.NullVersionID
			}
			fresh, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: version})
			if err != nil {
				t.Fatal(err)
			}
			if err = testApp.bucketMetadataSys.Update(bucket, bucketLifecycleConfig, []byte(`<LifecycleConfiguration><Rule><ID>expire-old</ID><Status>Enabled</Status><Filter><Prefix/></Filter><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>`)); err != nil {
				t.Fatal(err)
			}
			wrap(false)
			setObjectLayer(faultLayer)
			short, cancel = context.WithTimeout(ctx, 3*time.Second)
			if mode == "bulk-named" {
				_, errs := faultLayer.DeleteObjects(short, bucket, []types.ObjectToDelete{{ObjectName: key, VersionID: version}}, types.ObjectOptions{Versioned: true})
				err = errs[0]
			} else {
				if applyExpiryRule(short, faultLayer, fresh, false, true) {
					t.Fatal("failed local deletion quorum reported success")
				}
				err = nil
			}
			cancel()
			if mode == "bulk-named" && err == nil {
				t.Fatal("failed bulk deletion quorum reported success")
			}
			if deletes.Load() != 1 || !deleted.Load() {
				t.Fatalf("real remote DELETE was not acknowledged exactly once: %d", deletes.Load())
			}
			setObjectLayer(obj)
			fresh, err = obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: version})
			if err != nil {
				t.Fatal(err)
			}
			if pending, perr := transitionDeletionPending(fresh); !pending || perr != nil {
				t.Fatalf("failed local commit lost durable deletion intent: %+v / %v", fresh, perr)
			}
			// Metadata REPLACE on the same version must preserve the operation.
			copyInfo := fresh.Clone()
			copyInfo.MetadataOnly = true
			copyInfo.UserDefined = map[string]string{"description": "replacement metadata"}
			copied, err := obj.CopyObject(ctx, bucket, key, bucket, key, copyInfo, types.ObjectOptions{VersionID: version}, types.ObjectOptions{Versioned: true, VersionID: version})
			if err != nil {
				t.Fatal(err)
			}
			if pending, perr := transitionDeletionPending(copied); !pending || perr != nil {
				t.Fatalf("metadata replacement dropped delete intent: %v", perr)
			}
			if err = testApp.bucketMetadataSys.Update(bucket, bucketLifecycleConfig, nil); err != nil {
				t.Fatal(err)
			}
			savedTargets := testApp.bucketTargetSys
			testApp.bucketTargetSys = newTestBucketSys().Targets
			defer func() { testApp.bucketTargetSys = savedTargets }()
			fresh, err = obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: version})
			if err != nil {
				t.Fatal(err)
			}
			savedExpiry := testApp.expiryState
			testApp.expiryState = &bucketpkg.ExpiryState{ExpiryCh: make(chan bucketpkg.ExpiryTask, 1)}
			item := scannerItem{app: testApp, bucket: bucket, objectName: key}
			applied, size := item.applyLifecycle(ctx, obj, actionMeta{oi: fresh})
			var task bucketpkg.ExpiryTask
			select {
			case task = <-testApp.expiryState.ExpiryCh:
			default:
				testApp.expiryState = savedExpiry
				t.Fatal("restart scanner stranded durable deletion after rule removal")
			}
			testApp.expiryState = savedExpiry
			if !applied || size != fresh.Size || !task.VersionExpiry || task.ObjInfo.VersionID != fresh.VersionID {
				t.Fatalf("restart scanner queued wrong permanent identity/accounting: applied=%v size=%d task=%+v", applied, size, task)
			}
			if !applyExpiryRule(ctx, obj, task.ObjInfo, false, task.VersionExpiry) {
				t.Fatal("durable deletion did not finish without its removed rule")
			}
			if _, err = obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: version}); !types.IsErrVersionNotFound(err) {
				t.Fatalf("exact deleted version survived recovery: %v", err)
			}
			if _, err = obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: newer.VersionID}); err != nil {
				t.Fatalf("recovery deleted newer source version: %v", err)
			}
		})
	}
}
