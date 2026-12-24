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

// configureServerHandler registers all routers and middleware on a Fiber app.
func (rt *App) configureServerHandler(endpointServerPools types.EndpointServerPools) (*fiber.App, error) {
	app := rt.s3.NewFiberApp()
	rt.s3.InstallMiddleware(app)

	if rt.isDistErasure {
		rt.registerDistErasureRoutersFiber(app, endpointServerPools)
	}

	rt.admin.RegisterAdminRouterFiber(app, true, true)
	rt.admin.RegisterHealthCheckRouterFiber(app)
	rt.admin.RegisterMetricsRouterFiber(app)
	rt.s3.RegisterRoutes(app)

	return app, nil
}

// configureServerHandlers builds two separate Fiber apps: one for S3 traffic
// and one for the admin API. It is used when the operator opts
// into a dedicated management listener via --console-address. consoleApp is nil
// in single-port mode and the caller should fall back to configureServerHandler.
func (rt *App) configureServerHandlers(endpointServerPools types.EndpointServerPools) (s3App, consoleApp *fiber.App, err error) {
	if rt.consoleAddr == "" {
		s3App, err = rt.configureServerHandler(endpointServerPools)
		return s3App, nil, err
	}

	s3App = rt.s3.NewFiberApp()
	rt.s3.InstallMiddleware(s3App)
	if rt.isDistErasure {
		rt.registerDistErasureRoutersFiber(s3App, endpointServerPools)
	}
	rt.admin.RegisterHealthCheckRouterFiber(s3App)
	rt.admin.RegisterMetricsRouterFiber(s3App)
	rt.s3.RegisterRoutes(s3App)

	consoleApp = rt.s3.NewFiberApp()
	rt.s3.InstallMiddleware(consoleApp)
	rt.admin.RegisterAdminRouterFiber(consoleApp, true, true)
	rt.admin.RegisterHealthCheckRouterFiber(consoleApp)

	return s3App, consoleApp, nil
}
