// Copyright (c) 2026 OpenStor contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package migration

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// FormatErasureV3 is the target backend format.json document.
type FormatErasureV3 struct {
	Version string          `json:"version"`
	Format  string          `json:"format"`
	ID      string          `json:"id"`
	XL      FormatErasureXL `json:"xl"`
}

// FormatErasureXL is the target erasure topology section.
type FormatErasureXL struct {
	Version          string     `json:"version"`
	This             string     `json:"this"`
	Sets             [][]string `json:"sets"`
	DistributionAlgo string     `json:"distributionAlgo"`
}

// DecodeFormatJSON strictly decodes and validates a target format.json.
func DecodeFormatJSON(data []byte) (FormatErasureV3, error) {
	var out FormatErasureV3
	if err := decodeStrictJSON(data, &out); err != nil {
		return out, fmt.Errorf("migration: decode format.json: %w", err)
	}
	if err := out.Validate(); err != nil {
		return FormatErasureV3{}, err
	}
	return out, nil
}

// EncodeFormatJSON validates and encodes a target format.json.
func EncodeFormatJSON(in FormatErasureV3) ([]byte, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(in)
}

// Validate checks the target format document representation.
func (f FormatErasureV3) Validate() error {
	if f.Version != "1" {
		return fmt.Errorf("migration: format version %q is unsupported", f.Version)
	}
	if f.Format != "xl" {
		return fmt.Errorf("migration: format %q is unsupported", f.Format)
	}
	if _, err := uuid.Parse(f.ID); err != nil {
		return fmt.Errorf("migration: invalid deployment id: %w", err)
	}
	if f.XL.Version != "3" {
		return fmt.Errorf("migration: xl version %q is unsupported", f.XL.Version)
	}
	if len(f.XL.Sets) == 0 {
		return errors.New("migration: format has no erasure sets")
	}
	switch f.XL.DistributionAlgo {
	case "SIPMOD+PARITY", "SIPMOD", "CRCMOD":
	default:
		return fmt.Errorf("migration: distribution algorithm %q is unsupported", f.XL.DistributionAlgo)
	}
	seen := make(map[string]struct{})
	for _, set := range f.XL.Sets {
		if len(set) == 0 {
			return errors.New("migration: empty erasure set")
		}
		for _, id := range set {
			if _, err := uuid.Parse(id); err != nil {
				return fmt.Errorf("migration: invalid drive id %q: %w", id, err)
			}
			if _, ok := seen[id]; ok {
				return fmt.Errorf("migration: duplicate drive id %q", id)
			}
			seen[id] = struct{}{}
		}
	}
	if _, err := uuid.Parse(f.XL.This); err != nil {
		return fmt.Errorf("migration: invalid this drive id: %w", err)
	}
	if _, ok := seen[f.XL.This]; !ok {
		return fmt.Errorf("migration: this drive id %q is not in any set", f.XL.This)
	}
	return nil
}

// BackendEncryptedMarkerValue is the exact marker payload OpenStor requires in
// .openstor.sys/backend-encrypted when the target configuration backend is
// marked encrypted.
const BackendEncryptedMarkerValue = "encrypted"

// EncodeBackendEncryptedMarker returns the validated target marker payload.
func EncodeBackendEncryptedMarker() []byte {
	return []byte(BackendEncryptedMarkerValue)
}

// ValidateBackendEncryptedMarker rejects any marker payload other than the
// single target-persisted value.
func ValidateBackendEncryptedMarker(data []byte) error {
	if string(data) != BackendEncryptedMarkerValue {
		return errors.New("migration: invalid backend-encrypted marker payload")
	}
	return nil
}
