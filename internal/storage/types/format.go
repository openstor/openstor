/*
 * MinIO Cloud Storage, (C) 2017 MinIO, Inc.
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

// FormatConfigFile is the backend format configuration file name.
const FormatConfigFile = "format.json"

// FormatMetaVersionV1 is the current format metadata version.
const FormatMetaVersionV1 = "1"

// FormatMetaV1 is the common envelope inherited by backend format structs.
type FormatMetaV1 struct {
	// Version of the format config.
	Version string `json:"version"`
	// Format indicates the backend format type, supports values 'xl' and 'fs'.
	Format string `json:"format"`
	// ID is the identifier for the openstor deployment.
	ID string `json:"id"`
}
