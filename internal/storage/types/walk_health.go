/*
 * MinIO Cloud Storage, (C) 2019, 2020 MinIO, Inc.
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

package types

// WalkDirOptions provides options for WalkDir operations.
type WalkDirOptions struct {
	Bucket         string
	BaseDir        string
	Recursive      bool
	ReportNotFound bool
	FilterPrefix   string
	ForwardTo      string
}

// HealObjectFn closure function heals the object.
type HealObjectFn func(bucket, object, versionID string) error

// HealthOptions takes input options to return specific information.
type HealthOptions struct {
	Maintenance bool
}

// HealthResult returns the current state of the system.
type HealthResult struct {
	Healthy       bool
	HealingDrives int
	PoolID, SetID int
	WriteQuorum   int
}
