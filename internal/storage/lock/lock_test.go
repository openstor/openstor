/*
 * MinIO Cloud Storage, (C) 2016, 2019 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package lock

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/openstor/openstor/pkg/dsync"
)

func TestGetSource(t *testing.T) {
	currentSource := func() string { return getSource(2) }
	gotSource := currentSource()
	expectedSource := "[lock_test.go:31:TestGetSource()]"
	if gotSource != expectedSource {
		t.Errorf("expected : %s, got : %s", expectedSource, gotSource)
	}
}

func TestLocalLockerRemoveEntry(t *testing.T) {
	ll := NewLocalLocker("")
	now := time.Now().UTC()
	lockRequesterInfo1 := LockRequesterInfo{
		Owner: "owner", Writer: true, UID: "0123-4567",
		Timestamp: now, TimeLastRefresh: now,
	}
	lockRequesterInfo2 := LockRequesterInfo{
		Owner: "owner", Writer: true, UID: "89ab-cdef",
		Timestamp: now, TimeLastRefresh: now,
	}
	ll.lockMap["name"] = []LockRequesterInfo{lockRequesterInfo1, lockRequesterInfo2}
	lri := ll.lockMap["name"]
	if ll.removeEntry("name", dsync.LockArgs{Owner: "owner", UID: "unknown-uid"}, &lri) {
		t.Errorf("Expected %#v, got %#v", false, true)
	}
	if !ll.removeEntry("name", dsync.LockArgs{Owner: "owner", UID: "0123-4567"}, &lri) {
		t.Errorf("Expected %#v, got %#v", true, false)
	} else if gotLri := ll.lockMap["name"]; !reflect.DeepEqual([]LockRequesterInfo{lockRequesterInfo2}, gotLri) {
		t.Errorf("Expected %#v, got %#v", []LockRequesterInfo{lockRequesterInfo2}, gotLri)
	}
	if !ll.removeEntry("name", dsync.LockArgs{Owner: "owner", UID: "89ab-cdef"}, &lri) {
		t.Errorf("Expected %#v, got %#v", true, false)
	} else if gotLri := ll.lockMap["name"]; !reflect.DeepEqual([]LockRequesterInfo(nil), gotLri) {
		t.Errorf("Expected %#v, got %#v", []LockRequesterInfo(nil), gotLri)
	}
}

func TestNSLockRace(t *testing.T) {
	t.Skip("long test skip it")
	ctx := context.Background()
	for i := 0; i < 10000; i++ {
		nsLk := NewNSLockMap(false)
		if !nsLk.lock(ctx, "volume", "path", "source", "opsID", false, time.Second) {
			t.Fatal("failed to acquire lock")
		}
		lk2ch := make(chan struct{})
		go func() {
			defer close(lk2ch)
			nsLk.lock(ctx, "volume", "path", "source", "opsID", false, 1*time.Millisecond)
		}()
		time.Sleep(1 * time.Millisecond)
		nsLk.unlock("volume", "path", false)
		nsLk.lockMapMutex.Lock()
		lk3ch := make(chan bool)
		go func() { lk3ch <- nsLk.lock(ctx, "volume", "path", "source", "opsID", false, 0) }()
		lk4ch := make(chan bool)
		go func() { lk4ch <- nsLk.lock(ctx, "volume", "path", "source", "opsID", false, 0) }()
		nsLk.lockMapMutex.Unlock()
		<-lk2ch
		lk3ok := <-lk3ch
		lk4ok := <-lk4ch
		if lk3ok && lk4ok {
			t.Fatalf("multiple locks acquired; iteration=%d, lk3=%t, lk4=%t", i, lk3ok, lk4ok)
		}
	}
}
