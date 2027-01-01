/*
 * MinIO Cloud Storage, (C) 2015-2020 MinIO, Inc.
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

package server

import (
	"github.com/gofiber/fiber/v3"
	"github.com/openstor/openstor/internal/storage/types"
)

// configureS3ServerHandler registers S3, STS, internode REST, health and
// metrics routes on the S3 listener. Admin and Console are never mounted here.
func (rt *App) configureS3ServerHandler(endpointServerPools types.EndpointServerPools) (*fiber.App, error) {
	app := rt.s3.NewFiberApp()
	rt.s3.InstallMiddleware(app)

	if rt.isDistErasure {
		rt.registerDistErasureRoutersFiber(app, endpointServerPools)
	}

	rt.admin.RegisterHealthCheckRouterFiber(app)
	rt.admin.RegisterMetricsRouterFiber(app)
	rt.s3.RegisterRoutes(app)

	return app, nil
}
