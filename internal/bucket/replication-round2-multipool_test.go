package bucket

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	openstorgo "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor-sdk/v8/pkg/credentials"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/logger"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/bandwidth"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/dsync"
	hashpkg "github.com/openstor/openstor/pkg/hash"
)

func openReplicationMultiPoolXL(t *testing.T) *xl.ErasureServerPools {
	t.Helper()
	ctx := context.Background()
	var pools types.EndpointServerPools
	for pool := 0; pool < 2; pool++ {
		var endpoints types.Endpoints
		for drive := 0; drive < 4; drive++ {
			u := url.URL{Path: t.TempDir()}
			endpoints = append(endpoints, types.Endpoint{URL: &u, IsLocal: true})
		}
		pools = append(pools, types.PoolEndpoints{SetCount: 1, DrivesPerSet: 4, Endpoints: endpoints})
	}
	var rt *xl.Runtime
	cfg := xl.Config{
		Context:                ctx,
		OperationTimeout:       storagelock.NewDynamicTimeout(2*time.Second, 500*time.Millisecond),
		DeleteOperationTimeout: storagelock.NewDynamicTimeout(2*time.Second, 500*time.Millisecond),
		StorageClass:           new(storageclass.Store),
		LocalNodeName:          func() string { return "" },
		DefaultStorageClass:    "STANDARD",
		BucketVersioned:        func(string) bool { return true },
		BucketVersionSuspended: func(string) bool { return false },
	}
	localLocker := storagelock.NewLocalLocker("")
	deps := xl.Deps{
		NewStorageAPI: func(endpoint types.Endpoint, _ bool) (types.StorageAPI, error) {
			storage, err := xl.NewXLStorage(endpoint, rt)
			if err != nil {
				return nil, err
			}
			return xl.NewXLStorageDiskIDCheck(storage, rt), nil
		},
		NewLockAPI:      func(types.Endpoint) dsync.NetLocker { return rt.LocalLockServer },
		LocalLockServer: localLocker,
		SaveBucketMetadata: func(context.Context, types.ObjectLayer, string, types.BucketOptions) error {
			return nil
		},
		BucketMetadataTransactionKey: func(bucket string) string { return bucket },
		CheckListMultipartArgs:       func(context.Context, string, string, string, string, string, types.ObjectLayer) error { return nil },
		CheckNewMultipartArgs:        func(context.Context, string, string, types.ObjectLayer) error { return nil },
		CheckPutObjectPartArgs:       func(context.Context, string, string, types.ObjectLayer) error { return nil },
		CheckListPartsArgs:           func(context.Context, string, string, types.ObjectLayer) error { return nil },
		CheckAbortMultipartArgs:      func(context.Context, string, string, types.ObjectLayer) error { return nil },
		CheckCompleteMultipartArgs:   func(context.Context, string, string, types.ObjectLayer) error { return nil },
		CheckGetObjArgs:              func(context.Context, string, string) error { return nil },
		CheckPutObjectArgs: func(context.Context, string, string, interface {
			GetBucketInfo(context.Context, string) (types.BucketInfo, error)
		}) error {
			return nil
		},
		CheckDelObjArgs: func(context.Context, string, string) error { return nil },
		CheckDeletePreconditions: func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			if opts.MutationPrecondition != nil {
				return opts.MutationPrecondition(ctx, bucket, object, opts, get)
			}
			return nil
		},
		CleanupTransitionBeforeDelete: func(context.Context, types.ObjectInfo, types.ObjectOptions) error { return nil },
		CheckWritePreconditions: func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
			if opts.RequireNewObject {
				if err := types.RequireNewObject(ctx, bucket, object, func(ctx context.Context, bucket, object string) (types.ObjectInfo, error) {
					return get(ctx, bucket, object, types.ObjectOptions{NoLock: true})
				}); err != nil {
					return err
				}
			}
			if opts.MutationPrecondition != nil {
				return opts.MutationPrecondition(ctx, bucket, object, opts, get)
			}
			return nil
		},
		NewGetObjectReader: func(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
			var off, length int64
			var err error
			if rs != nil {
				off, length, err = rs.GetOffsetLength(oi.Size)
			} else {
				off, length = 0, oi.Size
			}
			if err != nil {
				for i := len(cleanUpFns) - 1; i >= 0; i-- {
					cleanUpFns[i]()
				}
				return nil, 0, 0, err
			}
			fn := func(input io.Reader, _ http.Header, _ types.CheckPreconditionFn, cFns ...func()) (*types.GetObjectReader, error) {
				all := append(append([]func(){}, cleanUpFns...), cFns...)
				if opts.CheckPrecondFn != nil && opts.CheckPrecondFn(oi) {
					for i := len(all) - 1; i >= 0; i-- {
						all[i]()
					}
					return nil, types.PreConditionFailed{}
				}
				return &types.GetObjectReader{ObjInfo: oi, PReader: input, CleanUpFns: all, Opts: opts}, nil
			}
			return fn, off, length, nil
		},
	}
	rt = xl.NewRuntime(cfg, deps)
	obj, err := xl.NewServerPools(ctx, pools, cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	poolsObj := obj.(*xl.ErasureServerPools)
	t.Cleanup(func() { _ = poolsObj.Shutdown(context.Background()) })
	return poolsObj
}

func newMultiPoolReplicationTestFixture(t *testing.T, target *replicationFakeTarget) (*replicationTestFixture, *xl.ErasureServerPools) {
	t.Helper()
	if target == nil {
		target = newReplicationFakeTarget()
	}
	ctx := context.Background()
	poolsObj := openReplicationMultiPoolXL(t)
	const bucket = "source-bucket"
	const dest = "dest-bucket"
	if err := poolsObj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(target)
	t.Cleanup(server.Close)
	f := &replicationTestFixture{target: target, server: server, bucket: bucket, dest: dest}
	monitor := bandwidth.NewMonitor(ctx, nil)
	t.Cleanup(monitor.Stop)
	sys, err := NewSys(ctx, Deps{
		ObjectLayer:      poolsObj,
		Context:          ctx,
		Logger:           logger.NewRuntime(),
		IsErasure:        true,
		BandwidthMonitor: monitor,
		OperationTimeout: storagelock.NewDynamicTimeout(2*time.Second, 500*time.Millisecond),
		UpdateReplicationMetadata: func(ctx context.Context, api types.ObjectLayer, b, object string, oi types.ObjectInfo, _ bool) error {
			f.updateMu.Lock()
			f.updated = append(f.updated, types.CloneMSS(oi.UserDefined))
			f.updateMu.Unlock()
			z, ok := api.(*xl.ErasureServerPools)
			if !ok {
				return nil
			}
			return z.UpdateObjectReplicationMetadata(ctx, b, object, oi)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.sys = sys
	roleARN := "arn:openstor:replication::acct:" + f.dest
	replicationXML := `<ReplicationConfiguration><Role>` + roleARN + `</Role><Rule><ID>r</ID><Status>Enabled</Status><Priority>1</Priority><DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication><DeleteReplication><Status>Disabled</Status></DeleteReplication><Filter><Prefix></Prefix></Filter><Destination><Bucket>arn:aws:s3:::` + f.dest + `</Bucket></Destination></Rule></ReplicationConfiguration>`
	meta := NewBucketMetadata(f.bucket)
	meta.ReplicationConfigXML = []byte(replicationXML)
	meta.ObjectLockConfigXML = EnabledBucketObjectLockConfig()
	meta.VersioningConfigXML = EnabledBucketVersioningConfig()
	if err := meta.parseAllConfigs(nil); err != nil {
		t.Fatal(err)
	}
	meta.bucketTargetConfig = &admin.BucketTargets{Targets: []admin.BucketTarget{{
		Arn: roleARN, Type: admin.ReplicationService, SourceBucket: f.bucket, TargetBucket: f.dest,
		Endpoint: server.URL, Credentials: &auth.Credentials{AccessKey: "target", SecretKey: "targetsecret"},
	}}}
	sys.Metadata.Set(f.bucket, meta)
	client, err := openstorgo.New(server.URL, &openstorgo.Options{
		Creds:        credentials.NewStaticV4("target", "targetsecret", ""),
		Secure:       false,
		Region:       "us-east-1",
		BucketLookup: openstorgo.BucketLookupPath,
		MaxRetries:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	sys.Targets.arnRemotesMap[roleARN] = &TargetClient{Client: client, bucket: f.dest, config: meta.bucketTargetConfig.Targets[0]}
	return f, poolsObj
}

func r2PutPoolObject(t *testing.T, pools *xl.ErasureServerPools, poolIdx int, bucket, key string, data []byte, versionID string, versioned bool) types.ObjectInfo {
	t.Helper()
	sum := md5.Sum(data)
	hr, err := hashpkg.NewReader(bytes.NewReader(data), int64(len(data)), hex.EncodeToString(sum[:]), "", int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	info, err := pools.ServerPools[poolIdx].PutObject(context.Background(), bucket, key, types.NewPutObjReader(hr), types.ObjectOptions{
		Versioned: versioned, VersionID: versionID,
		UserDefined: map[string]string{
			"content-type":                   "text/plain",
			"x-amz-meta-key":                 "value",
			xhttp.AmzBucketReplicationStatus: replication.Pending.String(),
		},
	})
	if err != nil {
		t.Fatalf("put pool %d object: %v", poolIdx, err)
	}
	return info
}

func TestReplicationModernMultiPoolFinalUpdateUsesOwningPoolLock(t *testing.T) {
	f, pools := newMultiPoolReplicationTestFixture(t, nil)
	ctx := context.Background()
	data := []byte("multi pool final update")

	t.Run("pool0-final-update-completes-without-self-deadlock", func(t *testing.T) {
		key := "pool0-final"
		info := r2PutPoolObject(t, pools, 0, f.bucket, key, data, "", true)
		update := info.Clone()
		update.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Completed.String()
		if err := f.sys.updateReplicationMetadataLocked(ctx, pools, f.bucket, key, update, true); err != nil {
			t.Fatalf("pool0 final update failed (self-deadlock/timeout): %v", err)
		}
		stored, err := pools.GetObjectInfo(ctx, f.bucket, key, types.ObjectOptions{VersionID: info.VersionID})
		if err != nil {
			t.Fatal(err)
		}
		if stored.UserDefined[xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
			t.Fatalf("pool0 final status = %q", stored.UserDefined[xhttp.AmzBucketReplicationStatus])
		}
	})

	t.Run("pool1-final-update-ignores-pool0-lock", func(t *testing.T) {
		key := "pool1-final"
		info := r2PutPoolObject(t, pools, 1, f.bucket, key, data, "", true)
		update := info.Clone()
		update.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Completed.String()
		pool0Lock := pools.ServerPools[0].NewNSLock(f.bucket, key)
		if _, err := pool0Lock.GetLock(ctx, storagelock.NewDynamicTimeout(2*time.Second, 100*time.Millisecond)); err != nil {
			t.Fatalf("acquire pool0 lock: %v", err)
		}
		locked := true
		defer func() {
			if locked {
				pool0Lock.Unlock()
			}
		}()
		done := make(chan error, 1)
		go func() { done <- f.sys.updateReplicationMetadataLocked(ctx, pools, f.bucket, key, update, true) }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("pool1 final update used wrong pool lock: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("pool1 final update timed out while pool0 lock held")
		}
		locked = false
		pool0Lock.Unlock()
		stored, err := pools.ServerPools[1].GetObjectInfo(ctx, f.bucket, key, types.ObjectOptions{VersionID: info.VersionID})
		if err != nil {
			t.Fatal(err)
		}
		if stored.UserDefined[xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
			t.Fatalf("pool1 final status = %q", stored.UserDefined[xhttp.AmzBucketReplicationStatus])
		}
		if _, err := pools.ServerPools[0].GetObjectInfo(ctx, f.bucket, key, types.ObjectOptions{VersionID: info.VersionID}); !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
			t.Fatalf("pool0 unexpectedly contains replicated object: %v", err)
		}
	})
}

func TestReplicationModernMultiPoolReplicationAndConcurrentReplacement(t *testing.T) {
	t.Run("final-verification-and-update-on-owning-pool", func(t *testing.T) {
		f, pools := newMultiPoolReplicationTestFixture(t, nil)
		ctx := context.Background()
		key := "pool1-replicate"
		data := []byte("pool1 replicated payload")
		info := r2PutPoolObject(t, pools, 1, f.bucket, key, data, "", true)
		if _, err := pools.ServerPools[0].GetObjectInfo(ctx, f.bucket, key, types.ObjectOptions{VersionID: info.VersionID}); !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
			t.Fatalf("fixture unexpectedly put object in pool0: %v", err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.sys.ReplicateObject(ctx, types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, pools)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("multi-pool replication timed out during final verification/update")
		}
		stored, err := pools.ServerPools[1].GetObjectInfo(ctx, f.bucket, key, types.ObjectOptions{VersionID: info.VersionID})
		if err != nil {
			t.Fatal(err)
		}
		if stored.UserDefined[xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
			t.Fatalf("multi-pool replication final status = %q updates=%+v", stored.UserDefined[xhttp.AmzBucketReplicationStatus], f.updated)
		}
		if _, err := pools.ServerPools[0].GetObjectInfo(ctx, f.bucket, key, types.ObjectOptions{VersionID: info.VersionID}); !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
			t.Fatalf("multi-pool replication created wrong-pool object: %v", err)
		}
	})

	t.Run("concurrent-replacement-rejects-stale-completion", func(t *testing.T) {
		target := newReplicationFakeTarget()
		target.block = make(chan struct{})
		target.started = make(chan struct{})
		f, pools := newMultiPoolReplicationTestFixture(t, target)
		var releaseOnce bool
		release := func() {
			if !releaseOnce {
				releaseOnce = true
				close(target.block)
			}
		}
		defer release()
		ctx := context.Background()
		key := "pool1-concurrent"
		original := []byte("original replicated bytes")
		info := r2PutPoolObject(t, pools, 1, f.bucket, key, original, "", true)
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.sys.ReplicateObject(ctx, types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, pools)
		}()
		select {
		case <-target.started:
		case <-time.After(10 * time.Second):
			t.Fatal("replication never reached destination")
		}
		replacement := []byte("replacement bytes changed")
		sum := md5.Sum(replacement)
		hr, err := hashpkg.NewReader(bytes.NewReader(replacement), int64(len(replacement)), hex.EncodeToString(sum[:]), "", int64(len(replacement)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pools.ServerPools[1].PutObject(ctx, f.bucket, key, types.NewPutObjReader(hr), types.ObjectOptions{
			Versioned: true, VersionID: info.VersionID, MTime: info.ModTime.Add(time.Hour),
			UserDefined: map[string]string{
				"content-type":                   "text/plain",
				"x-amz-meta-key":                 "replacement",
				xhttp.AmzBucketReplicationStatus: replication.Pending.String(),
			},
		}); err != nil {
			release()
			<-done
			t.Fatalf("replace same multi-pool version: %v", err)
		}
		release()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("replication did not finish after replacement")
		}
		for _, metadata := range f.updated {
			if metadata[xhttp.AmzBucketReplicationStatus] == replication.Completed.String() {
				t.Fatalf("stale multi-pool snapshot marked COMPLETED after replacement: %+v", metadata)
			}
		}
		stored, err := pools.ServerPools[1].GetObjectInfo(ctx, f.bucket, key, types.ObjectOptions{VersionID: info.VersionID})
		if err != nil {
			t.Fatal(err)
		}
		if stored.ETag != hex.EncodeToString(sum[:]) {
			t.Fatalf("replacement object was overwritten: etag=%q", stored.ETag)
		}
		if stored.UserDefined[xhttp.AmzBucketReplicationStatus] == replication.Completed.String() {
			t.Fatalf("replacement object inherited stale COMPLETED status: %#v", stored.UserDefined)
		}
		_ = strings.TrimSpace
	})
}
