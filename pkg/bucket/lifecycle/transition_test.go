/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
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

package lifecycle

import (
	"encoding/xml"
	"fmt"
	"strings"
	"testing"
	"time"
)

// appropriate errors on validation
func TestTransitionDate(t *testing.T) {
	testCases := []struct {
		inputXML    string
		expectedErr error
	}{
		{ // Transition with non-zero UTC offset
			inputXML:    `<Transition><Date>2030-01-01T00:00:00+01:00</Date><StorageClass>GLACIER</StorageClass></Transition>`,
			expectedErr: errTransitionDateNotMidnight,
		},
		{ // Transition with negative non-zero UTC offset
			inputXML:    `<Transition><Date>2030-01-01T00:00:00-05:00</Date><StorageClass>GLACIER</StorageClass></Transition>`,
			expectedErr: errTransitionDateNotMidnight,
		},
		{ // Transition with zero offset but not midnight
			inputXML:    `<Transition><Date>2030-01-01T00:00:01+00:00</Date><StorageClass>GLACIER</StorageClass></Transition>`,
			expectedErr: errTransitionDateNotMidnight,
		},
	}
	for i, tc := range testCases {
		t.Run(fmt.Sprintf("Test %d", i+1), func(t *testing.T) {
			var transition Transition
			err := xml.Unmarshal([]byte(tc.inputXML), &transition)
			if err != tc.expectedErr {
				t.Fatalf("%d: Expected %v but got %v", i+1, tc.expectedErr, err)
			}
		})
	}

	// Midnight GMT dates with a numeric zero offset are accepted,
	// normalized to UTC and round-trip with a canonical Z suffix.
	zeroOffsetTestCases := []struct {
		dateStr string
	}{
		{"2030-01-01T00:00:00Z"},
		{"2030-01-01T00:00:00+00:00"},
		{"2030-01-01T00:00:00-00:00"},
	}
	midnightUTC := time.Date(2030, time.January, 1, 0, 0, 0, 0, time.UTC)
	for i, tc := range zeroOffsetTestCases {
		t.Run(fmt.Sprintf("Test %d", i+1), func(t *testing.T) {
			var transition Transition
			inputXML := fmt.Sprintf("<Transition><Date>%s</Date><StorageClass>GLACIER</StorageClass></Transition>", tc.dateStr)
			if err := xml.Unmarshal([]byte(inputXML), &transition); err != nil {
				t.Fatalf("%d: %v", i+1, err)
			}
			if !transition.Date.Equal(midnightUTC) {
				t.Fatalf("%d: expected %v but got %v", i+1, midnightUTC, transition.Date.Time)
			}
			if transition.Date.Location() != time.UTC {
				t.Fatalf("%d: expected location UTC but got %v", i+1, transition.Date.Location())
			}
			b, err := xml.Marshal(transition)
			if err != nil {
				t.Fatalf("%d: %v", i+1, err)
			}
			if !strings.Contains(string(b), "<Date>2030-01-01T00:00:00Z</Date>") {
				t.Fatalf("%d: expected canonical UTC date in %s", i+1, b)
			}
			var transition2 Transition
			if err := xml.Unmarshal(b, &transition2); err != nil {
				t.Fatalf("%d: %v", i+1, err)
			}
			if !transition2.Date.Equal(midnightUTC) {
				t.Fatalf("%d: expected %v after round-trip but got %v", i+1, midnightUTC, transition2.Date.Time)
			}
		})
	}
}
