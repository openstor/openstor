package server

import (
	"bytes"
	"context"
	"testing"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/replication"
)

func openServerMultiPoolFixture(t *testing.T) (*xl.ErasureServerPools, string) {
	t.Helper()
	savedObj, savedMeta, savedNotify, savedTargets := newObjectLayerFn(), testApp.bucketMetadataSys, testApp.notify, testApp.bucketTargetSys
	savedVersioning := testApp.bucketVersioningSys
	ctx, cancel := context.WithCancel(context.Background())
	var roots []string
	pools := types.EndpointServerPools{}
	for i := 0; i < 2; i++ {
		disks, err := getRandomDisks(4)
		if err != nil {
			cancel()
			removeRoots(roots)
			t.Fatal(err)
		}
		roots = append(roots, disks...)
		pools = append(pools, types.PoolEndpoints{SetCount: 1, DrivesPerSet: 4, Endpoints: mustGetNewEndpoints(disks...)})
	}
	obj, err := xl.NewServerPools(ctx, pools, cmdXLConfig(), cmdXLDeps())
	if err != nil {
		cancel()
		removeRoots(roots)
		t.Fatal(err)
	}
	poolsObj := obj.(*xl.ErasureServerPools)
	t.Cleanup(func() {
		_ = poolsObj.Shutdown(context.Background())
		cancel()
		removeRoots(roots)
		setObjectLayer(savedObj)
		testApp.bucketMetadataSys, testApp.notify, testApp.bucketTargetSys = savedMeta, savedNotify, savedTargets
		testApp.bucketVersioningSys = savedVersioning
	})
	setObjectLayer(poolsObj)
	syncTestCaps()
	bucketSys := newTestBucketSys()
	testApp.bucketMetadataSys, testApp.notify, testApp.bucketTargetSys = bucketSys.Metadata, nil, bucketSys.Targets
	testApp.bucketVersioningSys = bucketSys.Versioning
	const bucket = "replication-multipool-runtime"
	if err := poolsObj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	return poolsObj, bucket
}

func TestUpdateReplicationMetadataMultiPoolUsesNoLockOwningPool(t *testing.T) {
	if testing.Short() {
		t.Skip("multi-pool erasure fixture")
	}
	obj, bucket := openServerMultiPoolFixture(t)
	ctx := context.Background()
	key := "pool1-metadata"
	data := []byte("multipool metadata update")
	info, err := obj.ServerPools[1].PutObject(ctx, bucket, key, mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), types.ObjectOptions{
		Versioned: true,
		UserDefined: map[string]string{
			"x-amz-meta-keep":                "preserved",
			xhttp.AmzBucketReplicationStatus: replication.Pending.String(),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	updated := info.Clone()
	updated.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Completed.String()
	pool0Lock := obj.ServerPools[0].NewNSLock(bucket, key)
	if _, err := pool0Lock.GetLock(ctx, storagelock.NewDynamicTimeout(2*time.Second, 100*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	locked := true
	defer func() {
		if locked {
			pool0Lock.Unlock()
		}
	}()
	done := make(chan error, 1)
	go func() {
		done <- testApp.bucket.Deps().UpdateReplicationMetadata(ctx, obj, bucket, key, updated, true)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server multi-pool replication metadata callback failed while pool0 lock held: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server multi-pool replication metadata callback timed out")
	}
	locked = false
	pool0Lock.Unlock()
	stored, err := obj.ServerPools[1].GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: info.VersionID})
	if err != nil {
		t.Fatal(err)
	}
	if stored.UserDefined[xhttp.AmzBucketReplicationStatus] != replication.Completed.String() || stored.UserDefined["x-amz-meta-keep"] != "preserved" {
		t.Fatalf("pool1 object metadata after callback = %#v", stored.UserDefined)
	}
	if _, err := obj.ServerPools[0].GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: info.VersionID}); !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
		t.Fatalf("pool0 object unexpectedly created or updated: %v", err)
	}
}
