/*
 * MinIO Cloud Storage, (C) 2018 MinIO, Inc.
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

package adminapi

import (
	"net/http"

	"github.com/openstor/openstor/internal/s3api"

	"github.com/gofiber/fiber/v3"
)

func (a *Handler) RegisterHealthCheckRouterFiber(app *fiber.App) {
	prefix := healthCheckPathPrefix

	a.registerHealthRoute(app, prefix+healthCheckClusterPath, []s3api.RouteRule{
		a.proto.BuildRouteRule([]string{http.MethodGet}, a.proto.ToOpenStorHandler(a.ClusterCheckHandler), false, false, nil),
	})
	a.registerHealthRoute(app, prefix+healthCheckClusterReadPath, []s3api.RouteRule{
		a.proto.BuildRouteRule([]string{http.MethodGet}, a.proto.ToOpenStorHandler(a.ClusterReadCheckHandler), false, false, nil),
	})
	a.registerHealthRoute(app, prefix+healthCheckLivenessPath, []s3api.RouteRule{
		a.proto.BuildRouteRule([]string{http.MethodGet, http.MethodHead}, a.proto.ToOpenStorHandler(a.LivenessCheckHandler), false, false, nil),
	})
	a.registerHealthRoute(app, prefix+healthCheckReadinessPath, []s3api.RouteRule{
		a.proto.BuildRouteRule([]string{http.MethodGet, http.MethodHead}, a.proto.ToOpenStorHandler(a.ReadinessCheckHandler), false, false, nil),
	})
}

func (a *Handler) registerHealthRoute(app *fiber.App, path string, rules []s3api.RouteRule) {
	app.All(path, func(c fiber.Ctx) error {
		matched, err := a.proto.DispatchRulesFiber(c, rules)
		if !matched {
			return a.proto.MethodNotAllowedHandlerFiber("Health")(c)
		}
		return err
	})
}
