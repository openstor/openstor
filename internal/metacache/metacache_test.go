/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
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

package metacache

import (
	"testing"
	"time"
)

var metaCacheTestsetTimestamp = time.Now()

var metaCacheTestset = []Cache{
	0: {
		ID:           "case-1-normal",
		Bucket:       "bucket",
		Root:         "folder/prefix",
		Recursive:    false,
		Status:       ScanStateSuccess,
		FileNotFound: false,
		Error:        "",
		Started:      metaCacheTestsetTimestamp,
		Ended:        metaCacheTestsetTimestamp.Add(time.Minute),
		LastUpdate:   metaCacheTestsetTimestamp.Add(time.Minute),
		LastHandout:  metaCacheTestsetTimestamp,
		StartedCycle: 10,
		EndedCycle:   10,
		DataVersion:  streamVersion,
	},
	1: {
		ID:           "case-2-recursive",
		Bucket:       "bucket",
		Root:         "folder/prefix",
		Recursive:    true,
		Status:       ScanStateSuccess,
		FileNotFound: false,
		Error:        "",
		Started:      metaCacheTestsetTimestamp,
		Ended:        metaCacheTestsetTimestamp.Add(time.Minute),
		LastUpdate:   metaCacheTestsetTimestamp.Add(time.Minute),
		LastHandout:  metaCacheTestsetTimestamp,
		StartedCycle: 10,
		EndedCycle:   10,
		DataVersion:  streamVersion,
	},
	2: {
		ID:           "case-3-older",
		Bucket:       "bucket",
		Root:         "folder/prefix",
		Recursive:    false,
		Status:       ScanStateSuccess,
		FileNotFound: true,
		Error:        "",
		Started:      metaCacheTestsetTimestamp.Add(-time.Minute),
		Ended:        metaCacheTestsetTimestamp,
		LastUpdate:   metaCacheTestsetTimestamp,
		LastHandout:  metaCacheTestsetTimestamp,
		StartedCycle: 10,
		EndedCycle:   10,
		DataVersion:  streamVersion,
	},
	3: {
		ID:           "case-4-error",
		Bucket:       "bucket",
		Root:         "folder/prefix",
		Recursive:    false,
		Status:       ScanStateError,
		FileNotFound: false,
		Error:        "an error lol",
		Started:      metaCacheTestsetTimestamp.Add(-20 * time.Minute),
		Ended:        metaCacheTestsetTimestamp.Add(-20 * time.Minute),
		LastUpdate:   metaCacheTestsetTimestamp.Add(-20 * time.Minute),
		LastHandout:  metaCacheTestsetTimestamp.Add(-20 * time.Minute),
		StartedCycle: 10,
		EndedCycle:   10,
		DataVersion:  streamVersion,
	},
	4: {
		ID:           "case-5-noupdate",
		Bucket:       "bucket",
		Root:         "folder/prefix",
		Recursive:    false,
		Status:       ScanStateStarted,
		FileNotFound: false,
		Error:        "",
		Started:      metaCacheTestsetTimestamp.Add(-time.Minute),
		Ended:        time.Time{},
		LastUpdate:   metaCacheTestsetTimestamp.Add(-time.Minute),
		LastHandout:  metaCacheTestsetTimestamp,
		StartedCycle: 10,
		EndedCycle:   10,
		DataVersion:  streamVersion,
	},
	5: {
		ID:           "case-6-404notfound",
		Bucket:       "bucket",
		Root:         "folder/notfound",
		Recursive:    true,
		Status:       ScanStateSuccess,
		FileNotFound: true,
		Error:        "",
		Started:      metaCacheTestsetTimestamp,
		Ended:        metaCacheTestsetTimestamp.Add(time.Minute),
		LastUpdate:   metaCacheTestsetTimestamp.Add(time.Minute),
		LastHandout:  metaCacheTestsetTimestamp,
		StartedCycle: 10,
		EndedCycle:   10,
		DataVersion:  streamVersion,
	},
	6: {
		ID:           "case-7-oldcycle",
		Bucket:       "bucket",
		Root:         "folder/prefix",
		Recursive:    true,
		Status:       ScanStateSuccess,
		FileNotFound: false,
		Error:        "",
		Started:      metaCacheTestsetTimestamp.Add(-10 * time.Minute),
		Ended:        metaCacheTestsetTimestamp.Add(-8 * time.Minute),
		LastUpdate:   metaCacheTestsetTimestamp.Add(-8 * time.Minute),
		LastHandout:  metaCacheTestsetTimestamp,
		StartedCycle: 6,
		EndedCycle:   8,
		DataVersion:  streamVersion,
	},
	7: {
		ID:           "case-8-running",
		Bucket:       "bucket",
		Root:         "folder/running",
		Recursive:    false,
		Status:       ScanStateStarted,
		FileNotFound: false,
		Error:        "",
		Started:      metaCacheTestsetTimestamp.Add(-1 * time.Minute),
		Ended:        time.Time{},
		LastUpdate:   metaCacheTestsetTimestamp.Add(-1 * time.Minute),
		LastHandout:  metaCacheTestsetTimestamp,
		StartedCycle: 10,
		EndedCycle:   0,
		DataVersion:  streamVersion,
	},
	8: {
		ID:           "case-8-finished-a-week-ago",
		Bucket:       "bucket",
		Root:         "folder/finished",
		Recursive:    false,
		Status:       ScanStateSuccess,
		FileNotFound: false,
		Error:        "",
		Started:      metaCacheTestsetTimestamp.Add(-7 * 24 * time.Hour),
		Ended:        metaCacheTestsetTimestamp.Add(-7 * 24 * time.Hour),
		LastUpdate:   metaCacheTestsetTimestamp.Add(-7 * 24 * time.Hour),
		LastHandout:  metaCacheTestsetTimestamp.Add(-7 * 24 * time.Hour),
		StartedCycle: 10,
		EndedCycle:   10,
		DataVersion:  streamVersion,
	},
}

func Test_baseDirFromPrefix(t *testing.T) {
	tests := []struct {
		Name   string
		prefix string
		want   string
	}{
		{
			Name:   "root",
			prefix: "object.ext",
			want:   "",
		},
		{
			Name:   "rootdotslash",
			prefix: "./object.ext",
			want:   "",
		},
		{
			Name:   "rootslash",
			prefix: "/",
			want:   "",
		},
		{
			Name:   "folder",
			prefix: "prefix/",
			want:   "prefix/",
		},
		{
			Name:   "folderobj",
			prefix: "prefix/obj.ext",
			want:   "prefix/",
		},
		{
			Name:   "folderfolderobj",
			prefix: "prefix/prefix2/obj.ext",
			want:   "prefix/prefix2/",
		},
		{
			Name:   "folderfolder",
			prefix: "prefix/prefix2/",
			want:   "prefix/prefix2/",
		},
	}
	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			if got := BaseDirFromPrefix(tt.prefix); got != tt.want {
				t.Errorf("BaseDirFromPrefix() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_metacache_canBeReplacedBy(t *testing.T) {
	testAgainst := Cache{
		ID:           "case-1-modified",
		Bucket:       "bucket",
		Root:         "folder/prefix",
		Recursive:    true,
		Status:       ScanStateSuccess,
		FileNotFound: false,
		Error:        "",
		Started:      metaCacheTestsetTimestamp.Add(time.Minute),
		Ended:        metaCacheTestsetTimestamp.Add(2 * time.Minute),
		LastUpdate:   metaCacheTestsetTimestamp.Add(2 * time.Minute),
		LastHandout:  metaCacheTestsetTimestamp.Add(time.Minute),
		StartedCycle: 10,
		EndedCycle:   10,
		DataVersion:  streamVersion,
	}
	wantResults := []bool{0: true, 1: true, 2: true, 3: true, 4: true, 5: false, 6: true, 7: false, 8: false}

	for i, tt := range metaCacheTestset {
		t.Run(tt.ID, func(t *testing.T) {
			var want bool
			if i >= len(wantResults) {
				t.Logf("no expected result for test #%d", i)
			} else {
				want = wantResults[i]
			}
			// Add an hour, otherwise it will never be replaced.
			// We operated on a copy.
			tt.LastHandout = tt.LastHandout.Add(-2 * time.Hour)
			tt.LastUpdate = tt.LastHandout.Add(-2 * time.Hour)
			got := tt.CanBeReplacedBy(&testAgainst)
			if got != want {
				t.Errorf("#%d: want %v, got %v", i, want, got)
			}
		})
	}
}

func Test_metacache_finished(t *testing.T) {
	wantResults := []bool{0: true, 1: true, 2: true, 3: true, 4: false, 5: true, 6: true, 7: false, 8: true}

	for i, tt := range metaCacheTestset {
		t.Run(tt.ID, func(t *testing.T) {
			var want bool
			if i >= len(wantResults) {
				t.Logf("no expected result for test #%d", i)
			} else {
				want = wantResults[i]
			}

			got := tt.Finished()
			if got != want {
				t.Errorf("#%d: want %v, got %v", i, want, got)
			}
		})
	}
}

func Test_metacache_worthKeeping(t *testing.T) {
	wantResults := []bool{0: true, 1: true, 2: true, 3: false, 4: false, 5: true, 6: false, 7: false, 8: false}

	for i, tt := range metaCacheTestset {
		t.Run(tt.ID, func(t *testing.T) {
			var want bool
			if i >= len(wantResults) {
				t.Logf("no expected result for test #%d", i)
			} else {
				want = wantResults[i]
			}

			got := tt.WorthKeeping(7 + dataUsageUpdateDirCycles)
			if got != want {
				t.Errorf("#%d: want %v, got %v", i, want, got)
			}
		})
	}
}
