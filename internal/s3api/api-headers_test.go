/*
 * MinIO Cloud Storage, (C) 2015, 2016, 2017 MinIO, Inc.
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

package s3api

import (
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestNewRequestID(t *testing.T) {
	// Ensure that it returns an alphanumeric result of length 16.
	var id = mustGetRequestID(types.UTCNow())

	if len(id) != 16 {
		t.Fail()
	}

	var e rune
	for _, char := range id {
		e = rune(char)

		// Ensure that it is alphanumeric, in this case, between 0-9 and A-Z.
		if !(('0' <= e && e <= '9') || ('A' <= e && e <= 'Z')) {
			t.Fail()
		}
	}
}

func TestValidateChecksumStateLogicalSize(t *testing.T) {
	state := checksum.PartState{Parts: []checksum.PartChecksum{{Number: 1, Size: 4}, {Number: 2, Size: 6}}}
	if err := validateChecksumStateLogicalSize(state, 10); err != nil {
		t.Fatalf("valid size failed: %v", err)
	}
	for _, tc := range []struct {
		name  string
		state checksum.PartState
		size  int64
	}{
		{name: "negative logical size", state: state, size: -1},
		{name: "negative part size", state: checksum.PartState{Parts: []checksum.PartChecksum{{Number: 1, Size: -1}}}, size: 0},
		{name: "overflow", state: checksum.PartState{Parts: []checksum.PartChecksum{{Number: 1, Size: 6}, {Number: 2, Size: 5}}}, size: 10},
		{name: "total mismatch", state: checksum.PartState{Parts: []checksum.PartChecksum{{Number: 1, Size: 4}}}, size: 5},
	} {
		if err := validateChecksumStateLogicalSize(tc.state, tc.size); err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
}
