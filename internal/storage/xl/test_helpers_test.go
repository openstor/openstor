/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"context"
	"crypto/sha256"
	"net/url"
	"os"
	"sync/atomic"
	"time"

	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
)

var testSuffixCounter uint64

func testNextSuffix() string {
	n := atomic.AddUint64(&testSuffixCounter, 1)
	return types.MustGetUUID() + "-" + string(rune('a'+n%26))
}

func testRuntime() *Runtime {
	sc := new(storageclass.Store)
	var rt *Runtime
	deps := Deps{
		NewStorageAPI: func(ep types.Endpoint, _ bool) (types.StorageAPI, error) {
			if ep.IsLocal {
				s, err := NewXLStorage(ep, rt)
				if err != nil {
					return nil, err
				}
				return NewXLStorageDiskIDCheck(s, rt), nil
			}
			return nil, types.ErrDiskNotFound
		},
	}
	rt = NewRuntime(Config{
		Context:           context.Background(),
		StorageClass:      sc,
		ScannerSleeper:    NewDynamicSleeper(10, 10*time.Second),
		ScannerCycle:      &SafeDuration{},
		DataUpdateTracker: NewDataUpdateTracker(nil, false),
	}, deps)
	rt.DataUpdateTracker.rt = rt
	return rt
}

func getTestRoot() (string, error) {
	return os.MkdirTemp(os.TempDir(), "api-")
}

func getRandomDisks(n int) ([]string, error) {
	var disks []string
	for i := 0; i < n; i++ {
		path, err := os.MkdirTemp(os.TempDir(), "openstor-")
		if err != nil {
			for _, d := range disks {
				os.RemoveAll(d)
			}
			return nil, err
		}
		disks = append(disks, path)
	}
	return disks, nil
}

func mustGetNewEndpoints(args ...string) (endpoints types.Endpoints) {
	for _, arg := range args {
		u := url.URL{Path: arg}
		endpoints = append(endpoints, types.Endpoint{URL: &u, IsLocal: true})
	}
	return endpoints
}

func removeRoots(roots []string) {
	for _, root := range roots {
		os.RemoveAll(root)
	}
}

const volume = "success-vol"

func testIsDirEmpty(dir string) bool {
	return (&XLStorage{rt: testRuntime()}).isDirEmpty(dir)
}

func getSHA256Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

var _ = metacache.Entry{}
