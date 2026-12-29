//go:build !linux
// +build !linux

/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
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
 *
 */

package adminapi

import (
	"context"
	health "github.com/openstor/openstor-sdk/v8/pkg/admin/health"
	"net/http"
	"runtime"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
)

func (a *Handler) GetLocalDiskHwInfo(_ context.Context, r *http.Request) health.ServerDiskHwInfo {
	addr := r.Host
	if a.proto.Capabilities.IsDistErasure {
		addr = a.proto.Config.LocalNodeName
	}

	return health.ServerDiskHwInfo{
		Addr:  addr,
		Error: "unsupported platform: " + runtime.GOOS,
	}
}

func (a *Handler) GetLocalOsInfo(_ context.Context, r *http.Request) health.ServerOsInfo {
	addr := r.Host
	if a.proto.Capabilities.IsDistErasure {
		addr = a.proto.Config.LocalNodeName
	}

	return health.ServerOsInfo{
		Addr:  addr,
		Error: "unsupported platform: " + runtime.GOOS,
	}
}
