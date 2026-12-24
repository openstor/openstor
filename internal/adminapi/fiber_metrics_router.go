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
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"
	"github.com/openstor/openstor/internal/s3api"
)

func (a *Handler) RegisterMetricsRouterFiber(app *fiber.App) {
	prefix := s3api.OpenStorReservedBucketPath
	register := func(path string, h fiber.Handler) {
		app.All(prefix+path, h)
	}
	switch a.getPrometheusAuthType() {
	case prometheusPublic:
		register(prometheusMetricsV2ClusterPath, adaptor.HTTPHandler(a.metricsServerHandler()))
		register(prometheusMetricsV2NodePath, adaptor.HTTPHandler(a.metricsNodeHandler()))
	default:
		register(prometheusMetricsV2ClusterPath, adaptor.HTTPHandler(a.AuthMiddleware(a.metricsServerHandler())))
		register(prometheusMetricsV2NodePath, adaptor.HTTPHandler(a.AuthMiddleware(a.metricsNodeHandler())))
	}
}
