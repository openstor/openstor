// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package adminapi

import (
	"reflect"
	"unsafe"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
)

func newTestBucketSys() *bucketpkg.Sys {
	sys, err := newBucketSys()
	if err != nil {
		panic(err)
	}
	serverState.bucket = sys
	globalBucketMetadataSys = sys.Metadata
	globalPolicySys = sys.Policy
	globalLifecycleSys = sys.Lifecycle
	globalBucketSSEConfigSys = sys.SSEConfig
	globalBucketObjectLockSys = sys.ObjectLock
	globalBucketQuotaSys = sys.Quota
	globalBucketVersioningSys = sys.Versioning
	globalBucketTargetSys = sys.Targets
	globalReplicationPool = sys.Replication
	globalReplicationStats = sys.ReplicationStats
	globalExpiryState = sys.Expiry
	globalTransitionState = sys.Transition
	return sys
}

func testBucketField[T any](obj any, name string) *T {
	v := reflect.ValueOf(obj).Elem().FieldByName(name)
	if !v.IsValid() {
		panic("missing bucket field " + name)
	}
	return (*T)(unsafe.Pointer(v.UnsafeAddr()))
}
func testBucketMetadataMap(sys *bucketpkg.BucketMetadataSys) map[string]bucketpkg.BucketMetadata {
	return *testBucketField[map[string]bucketpkg.BucketMetadata](sys, "metadataMap")
}
