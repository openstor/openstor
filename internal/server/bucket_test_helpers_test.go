// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package server

import (
	"reflect"
	"unsafe"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
)

func newTestBucketSys() *bucketpkg.Sys {
	syncTestCaps()
	sys, err := testApp.newBucketSys()
	if err != nil {
		panic(err)
	}
	testApp.bucket = sys
	testApp.bucketMetadataSys = sys.Metadata
	testApp.policySys = sys.Policy
	testApp.lifecycleSys = sys.Lifecycle
	testApp.bucketSSEConfigSys = sys.SSEConfig
	testApp.bucketObjectLockSys = sys.ObjectLock
	testApp.bucketQuotaSys = sys.Quota
	testApp.bucketVersioningSys = sys.Versioning
	testApp.bucketTargetSys = sys.Targets
	testApp.replicationPool = sys.Replication
	testApp.replicationStats = sys.ReplicationStats
	testApp.expiryState = sys.Expiry
	testApp.transitionState = sys.Transition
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
