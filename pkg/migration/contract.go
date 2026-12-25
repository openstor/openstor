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

// Package migration is the target-owned public contract used by
// openstor/migrator. It strictly encodes, decodes, and validates OpenStor
// system documents and system-object layouts without importing migrator code
// or exposing a general server persistence framework.
package migration

import "fmt"

// TargetFormatVersion identifies the target migration contract implemented by
// this package.
const TargetFormatVersion = 1

// ContractInfo describes the compatibility contract pinned by the migrator.
type ContractInfo struct {
	TargetFormatVersion int
	OSXLMajor           int
	OSXLMinor           int
	Documents           []string
}

// Describe returns the current target contract description.
func Describe() ContractInfo {
	return ContractInfo{
		TargetFormatVersion: TargetFormatVersion,
		OSXLMajor:           1,
		OSXLMinor:           0,
		Documents: []string{
			"backend-encrypted",
			"bucket-metadata-v1",
			"format-erasure-v3",
			"iam-format-v1",
			"iam-group-v1",
			"iam-mapped-policy-v1",
			"iam-policy-json",
			"iam-user-identity-v1",
			"server-config-json",
			"system-object-osxl-v1",
		},
	}
}

// ValidateContractVersion rejects an incompatible migrator/target contract.
func ValidateContractVersion(version int) error {
	if version != TargetFormatVersion {
		return fmt.Errorf("migration: unsupported target contract version %d (want %d)", version, TargetFormatVersion)
	}
	return nil
}
