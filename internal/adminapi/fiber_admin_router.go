/*
 * MinIO Cloud Storage, (C) 2016, 2017, 2018, 2019 MinIO, Inc.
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
	"strings"

	"github.com/openstor/openstor/internal/s3api"

	"github.com/gofiber/fiber/v3"
)

func (a *Handler) RegisterAdminRouterFiber(app *fiber.App, enableConfigOps, enableIAMOps bool) {
	adminAPI := a

	adminVersions := []string{adminAPIVersionPrefix}

	for _, adminVersion := range adminVersions {
		verPrefix := adminPathPrefix + adminVersion

		a.registerAdminRoute(app, verPrefix+"/service", []s3api.RouteRule{
			a.adminRule(http.MethodPost, adminAPI.ServiceHandler, false, map[string]string{"action": ".*"}),
		})
		a.registerAdminRoute(app, verPrefix+"/info", []s3api.RouteRule{
			a.adminRule(http.MethodGet, adminAPI.ServerInfoHandler, false, nil),
		})
		a.registerAdminRoute(app, verPrefix+"/storageinfo", []s3api.RouteRule{
			a.adminRule(http.MethodGet, adminAPI.StorageInfoHandler, false, nil),
		})
		a.registerAdminRoute(app, verPrefix+"/datausageinfo", []s3api.RouteRule{
			a.adminRule(http.MethodGet, adminAPI.DataUsageInfoHandler, false, nil),
		})

		if a.proto.Capabilities.IsDistErasure || a.proto.Capabilities.IsErasure {
			a.registerAdminHealRoutes(app, verPrefix, adminAPI)
			a.registerAdminRoute(app, verPrefix+"/background-heal/status", []s3api.RouteRule{
				a.adminRule(http.MethodPost, adminAPI.BackgroundHealStatusHandler, false, nil),
			})
		}

		a.registerAdminRoute(app, verPrefix+"/profiling/start", []s3api.RouteRule{
			a.adminRule(http.MethodPost, adminAPI.StartProfilingHandler, false, map[string]string{"profilerType": ".*"}),
		})
		a.registerAdminRoute(app, verPrefix+"/profiling/download", []s3api.RouteRule{
			a.adminRule(http.MethodGet, adminAPI.DownloadProfilingHandler, false, nil),
		})

		if enableConfigOps {
			a.registerAdminRoute(app, verPrefix+"/get-config-kv", []s3api.RouteRule{
				a.adminRule(http.MethodGet, adminAPI.GetConfigKVHandler, true, map[string]string{"key": ".*"}),
			})
			a.registerAdminRoute(app, verPrefix+"/set-config-kv", []s3api.RouteRule{
				a.adminRule(http.MethodPut, adminAPI.SetConfigKVHandler, true, nil),
			})
			a.registerAdminRoute(app, verPrefix+"/del-config-kv", []s3api.RouteRule{
				a.adminRule(http.MethodDelete, adminAPI.DelConfigKVHandler, true, nil),
			})
		}

		a.registerAdminRoute(app, verPrefix+"/help-config-kv", []s3api.RouteRule{
			a.adminRule(http.MethodGet, adminAPI.HelpConfigKVHandler, false, map[string]string{
				"subSys": ".*",
				"key":    ".*",
			}),
		})

		if enableConfigOps {
			a.registerAdminRoute(app, verPrefix+"/list-config-history-kv", []s3api.RouteRule{
				a.adminRule(http.MethodGet, adminAPI.ListConfigHistoryKVHandler, false, map[string]string{"count": "[0-9]+"}),
			})
			a.registerAdminRoute(app, verPrefix+"/clear-config-history-kv", []s3api.RouteRule{
				a.adminRule(http.MethodDelete, adminAPI.ClearConfigHistoryKVHandler, true, map[string]string{"restoreId": ".*"}),
			})
			a.registerAdminRoute(app, verPrefix+"/restore-config-history-kv", []s3api.RouteRule{
				a.adminRule(http.MethodPut, adminAPI.RestoreConfigHistoryKVHandler, true, map[string]string{"restoreId": ".*"}),
			})
			a.registerAdminRoute(app, verPrefix+"/config", []s3api.RouteRule{
				a.adminRule(http.MethodGet, adminAPI.GetConfigHandler, true, nil),
				a.adminRule(http.MethodPut, adminAPI.SetConfigHandler, true, nil),
			})
		}

		if enableIAMOps {
			a.registerAdminIAMRoutes(app, verPrefix, adminVersion, adminAPI)
		}

		if a.proto.Capabilities.IsDistErasure || a.proto.Capabilities.IsErasure {
			a.registerAdminRoute(app, verPrefix+"/get-bucket-quota", []s3api.RouteRule{
				a.adminRule(http.MethodGet, adminAPI.GetBucketQuotaConfigHandler, true, map[string]string{"bucket": ".*"}),
			})
			a.registerAdminRoute(app, verPrefix+"/set-bucket-quota", []s3api.RouteRule{
				a.adminRule(http.MethodPut, adminAPI.PutBucketQuotaConfigHandler, true, map[string]string{"bucket": ".*"}),
			})
			a.registerAdminRoute(app, verPrefix+"/list-remote-targets", []s3api.RouteRule{
				a.adminRule(http.MethodGet, adminAPI.ListRemoteTargetsHandler, true, map[string]string{
					"bucket": ".*",
					"type":   ".*",
				}),
			})
			a.registerAdminRoute(app, verPrefix+"/set-remote-target", []s3api.RouteRule{
				a.adminRule(http.MethodPut, adminAPI.SetRemoteTargetHandler, true, map[string]string{"bucket": ".*"}),
			})
			a.registerAdminRoute(app, verPrefix+"/remove-remote-target", []s3api.RouteRule{
				a.adminRule(http.MethodDelete, adminAPI.RemoveRemoteTargetHandler, true, map[string]string{
					"bucket": ".*",
					"arn":    ".*",
				}),
			})
		}

		if a.proto.Capabilities.IsDistErasure {
			a.registerAdminRoute(app, verPrefix+"/top/locks", []s3api.RouteRule{
				a.adminRule(http.MethodGet, adminAPI.TopLocksHandler, true, nil),
			})
			a.registerAdminRoute(app, verPrefix+"/force-unlock", []s3api.RouteRule{
				a.adminRule(http.MethodPost, adminAPI.ForceUnlockHandler, true, map[string]string{"paths": ".*"}),
			})
		}

		a.registerAdminRoute(app, verPrefix+"/trace", []s3api.RouteRule{
			a.adminStreamRule(http.MethodGet, adminAPI.TraceHandler, nil),
		})
		a.registerAdminRoute(app, verPrefix+"/log", []s3api.RouteRule{
			a.adminStreamRule(http.MethodGet, adminAPI.ConsoleLogHandler, nil),
		})

		{
			// HealthInfo streams partial results with a 5s keepalive and a deadline
			// of up to 1h; BandwidthMonitor is an unbounded event stream. Both must
			// use the streaming bridge so output is delivered incrementally, the
			// keepalive reaches the client, memory stays bounded, and (for
			// BandwidthMonitor) the handler terminates on client disconnect.
			a.registerAdminRoute(app, verPrefix+"/healthinfo", []s3api.RouteRule{
				a.adminStreamRule(http.MethodGet, adminAPI.HealthInfoHandler, nil),
			})
			a.registerAdminRoute(app, verPrefix+"/bandwidth", []s3api.RouteRule{
				a.adminStreamRule(http.MethodGet, adminAPI.BandwidthMonitorHandler, nil),
			})
		}
	}

	app.All(adminPathPrefix+"/*", func(c fiber.Ctx) error {
		if !strings.HasPrefix(c.Path(), adminPathPrefix) {
			return c.Next()
		}
		a.proto.WriteErrorResponseJSONFiber(c.Context(), c, s3api.APIError{
			Code:           "NoSuchKey",
			Description:    "The specified admin resource does not exist.",
			HTTPStatusCode: http.StatusNotFound,
		})
		return nil
	})
}

func (a *Handler) registerAdminHealRoutes(app *fiber.App, verPrefix string, adminAPI *Handler) {
	healRule := []s3api.RouteRule{
		a.adminStreamRule(http.MethodPost, adminAPI.HealHandler, nil),
	}
	a.registerAdminRoute(app, verPrefix+"/heal/", healRule)
	app.All(verPrefix+"/heal/:bucket", func(c fiber.Ctx) error {
		c.Locals(s3api.FiberBucketParam, c.Params("bucket"))
		matched, err := a.proto.DispatchRulesFiber(c, healRule)
		if !matched {
			return a.proto.MethodNotAllowedHandlerFiber("Admin")(c)
		}
		return err
	})
	app.All(verPrefix+"/heal/:bucket/*", func(c fiber.Ctx) error {
		c.Locals(s3api.FiberBucketParam, c.Params("bucket"))
		c.Locals(s3api.FiberPrefixParam, strings.TrimPrefix(c.Params("*"), "/"))
		matched, err := a.proto.DispatchRulesFiber(c, healRule)
		if !matched {
			return a.proto.MethodNotAllowedHandlerFiber("Admin")(c)
		}
		return err
	})
}

func (a *Handler) registerAdminIAMRoutes(app *fiber.App, verPrefix, adminVersion string, adminAPI *Handler) {
	a.registerAdminRoute(app, verPrefix+"/add-canned-policy", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.AddCannedPolicy, false, map[string]string{"name": ".*"}),
	})
	a.registerAdminRoute(app, verPrefix+"/accountinfo", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.AccountInfoHandler, false, nil),
	})
	if adminVersion == adminAPIVersionPrefix {
		a.registerAdminRoute(app, verPrefix+"/self-credentials", []s3api.RouteRule{
			a.adminRule(http.MethodGet, adminAPI.SelfCredentials, false, nil),
			a.adminRule(http.MethodPut, adminAPI.SelfCredentials, false, nil),
		})
	}
	a.registerAdminRoute(app, verPrefix+"/add-user", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.AddUser, true, map[string]string{"accessKey": ".*"}),
	})
	a.registerAdminRoute(app, verPrefix+"/set-user-status", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.SetUserStatus, true, map[string]string{
			"accessKey": ".*",
			"status":    ".*",
		}),
	})
	a.registerAdminRoute(app, verPrefix+"/add-service-account", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.AddServiceAccount, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/update-service-account", []s3api.RouteRule{
		a.adminRule(http.MethodPost, adminAPI.UpdateServiceAccount, true, map[string]string{"accessKey": ".*"}),
	})
	a.registerAdminRoute(app, verPrefix+"/info-service-account", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.InfoServiceAccount, true, map[string]string{"accessKey": ".*"}),
	})
	a.registerAdminRoute(app, verPrefix+"/list-service-accounts", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.ListServiceAccounts, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/delete-service-account", []s3api.RouteRule{
		a.adminRule(http.MethodDelete, adminAPI.DeleteServiceAccount, true, map[string]string{"accessKey": ".*"}),
	})

	a.registerAdminRoute(app, verPrefix+"/info-canned-policy", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.InfoCannedPolicy, true, map[string]string{"name": ".*"}),
	})
	a.registerAdminRoute(app, verPrefix+"/list-canned-policies", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.ListCannedPolicies, true, nil),
	})

	a.registerAdminRoute(app, verPrefix+"/remove-canned-policy", []s3api.RouteRule{
		a.adminRule(http.MethodDelete, adminAPI.RemoveCannedPolicy, true, map[string]string{"name": ".*"}),
	})
	a.registerAdminRoute(app, verPrefix+"/set-user-or-group-policy", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.SetPolicyForUserOrGroup, true, map[string]string{
			"policyName":  ".*",
			"userOrGroup": ".*",
			"isGroup":     "true|false",
		}),
	})
	a.registerAdminRoute(app, verPrefix+"/remove-user", []s3api.RouteRule{
		a.adminRule(http.MethodDelete, adminAPI.RemoveUser, true, map[string]string{"accessKey": ".*"}),
	})
	a.registerAdminRoute(app, verPrefix+"/iam-relationship-users", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.IAMRelationshipUsers, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/iam-relationship-service-accounts", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.IAMRelationshipServiceAccounts, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/iam-relationship-groups", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.IAMRelationshipGroups, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/iam-relationship-user-secret", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.IAMRelationshipUserSecret, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/iam-relationship-bindings", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.IAMRelationshipBindings, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/iam-relationships", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.IAMRelationships, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/iam-policy-bindings", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.IAMPolicyBindings, true, nil),
		a.adminRule(http.MethodPut, adminAPI.IAMPolicyBindings, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/iam-create", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.IAMCreate, true, nil),
		a.adminRule(http.MethodPut, adminAPI.IAMCreate, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/iam-user-secret", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.IAMUserSecret, true, nil),
		a.adminRule(http.MethodPut, adminAPI.IAMUserSecret, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/list-users", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.ListUsers, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/user-info", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.GetUserInfo, true, map[string]string{"accessKey": ".*"}),
	})
	a.registerAdminRoute(app, verPrefix+"/update-group-members", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.UpdateGroupMembers, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/group", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.GetGroup, true, map[string]string{"group": ".*"}),
	})
	a.registerAdminRoute(app, verPrefix+"/groups", []s3api.RouteRule{
		a.adminRule(http.MethodGet, adminAPI.ListGroups, true, nil),
	})
	a.registerAdminRoute(app, verPrefix+"/set-group-status", []s3api.RouteRule{
		a.adminRule(http.MethodPut, adminAPI.SetGroupStatus, true, map[string]string{
			"group":  ".*",
			"status": ".*",
		}),
	})
}

func (a *Handler) registerAdminRoute(app *fiber.App, routePath string, rules []s3api.RouteRule) {
	app.All(routePath, func(c fiber.Ctx) error {
		matched, err := a.proto.DispatchRulesFiber(c, rules)
		if !matched {
			return a.proto.MethodNotAllowedHandlerFiber("Admin")(c)
		}
		return err
	})
}

func (a *Handler) adminRule(method string, h func(http.ResponseWriter, *http.Request), traceHdrs bool, queries map[string]string) s3api.RouteRule {
	return a.proto.AdminRouteRule(method, h, traceHdrs, queries)
}

// adminStreamRule registers a long-lived streaming admin handler (e.g. the
// console log stream) through the streaming bridge so that per-write Flush is
// delivered to the client and client disconnects propagate back to the handler.
// skipTrace is set because the trace-all wrapper would otherwise buffer the
// entire (unbounded) streamed body whenever a trace subscriber is active.
func (a *Handler) adminStreamRule(method string, h func(http.ResponseWriter, *http.Request), queries map[string]string) s3api.RouteRule {
	return a.proto.AdminStreamRouteRule(method, h, queries)
}
