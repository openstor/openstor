// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package server

import "github.com/openstor/openstor/internal/config/storageclass"

var globalStorageClass storageclass.Store

func testSetStorageClass(cfg storageclass.Config) {
	globalStorageClass.Update(cfg)
	snap := currentRuntimeConfig().Snapshot()
	snap.StorageClass = cfg
	if _, err := currentRuntimeConfig().Apply(snap); err != nil {
		panic(err)
	}
}

func testStorageClassSnapshot() storageclass.Config {
	return globalStorageClass.Snapshot()
}
