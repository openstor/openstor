/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package adminapi

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/openstor/openstor/internal/s3api"
)

type adminHTTPRoute struct {
	method       string
	path         string
	queries      map[string]string
	handler      http.HandlerFunc
	traceHeaders bool
	stream       bool
	heal         bool
}

type adminHTTPRouter struct {
	a      *Handler
	routes []adminHTTPRoute
	prefix string
}

func (a *Handler) adminHTTPRoute(method, path string, h func(http.ResponseWriter, *http.Request), traceHeaders bool, queries map[string]string) adminHTTPRoute {
	return adminHTTPRoute{method: method, path: path, queries: queries, handler: h, traceHeaders: traceHeaders}
}

func (a *Handler) adminHTTPStreamRoute(method, path string, h func(http.ResponseWriter, *http.Request), queries map[string]string) adminHTTPRoute {
	return adminHTTPRoute{method: method, path: path, queries: queries, handler: h, stream: true}
}

func (a *Handler) newAdminHTTPRouter(enableConfigOps, enableIAMOps bool) *adminHTTPRouter {
	verPrefix := adminPathPrefix + adminAPIVersionPrefix
	r := &adminHTTPRouter{a: a, prefix: adminPathPrefix}
	add := func(route adminHTTPRoute) {
		r.routes = append(r.routes, route)
	}
	add(a.adminHTTPRoute(http.MethodPost, verPrefix+"/service", a.ServiceHandler, false, map[string]string{"action": ".*"}))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/info", a.ServerInfoHandler, false, nil))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/storageinfo", a.StorageInfoHandler, false, nil))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/datausageinfo", a.DataUsageInfoHandler, false, nil))

	if a.proto.Capabilities.IsDistErasure || a.proto.Capabilities.IsErasure {
		heal := a.adminHTTPStreamRoute(http.MethodPost, verPrefix+"/heal/", a.HealHandler, nil)
		heal.heal = true
		add(heal)
		add(a.adminHTTPRoute(http.MethodPost, verPrefix+"/background-heal/status", a.BackgroundHealStatusHandler, false, nil))
	}

	add(a.adminHTTPRoute(http.MethodPost, verPrefix+"/profiling/start", a.StartProfilingHandler, false, map[string]string{"profilerType": ".*"}))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/profiling/download", a.DownloadProfilingHandler, false, nil))

	if enableConfigOps {
		add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/get-config-kv", a.GetConfigKVHandler, true, map[string]string{"key": ".*"}))
		add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/set-config-kv", a.SetConfigKVHandler, true, nil))
		add(a.adminHTTPRoute(http.MethodDelete, verPrefix+"/del-config-kv", a.DelConfigKVHandler, true, nil))
	}
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/help-config-kv", a.HelpConfigKVHandler, false, map[string]string{
		"subSys": ".*",
		"key":    ".*",
	}))
	if enableConfigOps {
		add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/list-config-history-kv", a.ListConfigHistoryKVHandler, false, map[string]string{"count": "[0-9]+"}))
		add(a.adminHTTPRoute(http.MethodDelete, verPrefix+"/clear-config-history-kv", a.ClearConfigHistoryKVHandler, true, map[string]string{"restoreId": ".*"}))
		add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/restore-config-history-kv", a.RestoreConfigHistoryKVHandler, true, map[string]string{"restoreId": ".*"}))
		add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/config", a.GetConfigHandler, true, nil))
		add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/config", a.SetConfigHandler, true, nil))
	}

	if enableIAMOps {
		r.addIAMRoutes(verPrefix)
	}

	if a.proto.Capabilities.IsDistErasure || a.proto.Capabilities.IsErasure {
		add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/get-bucket-quota", a.GetBucketQuotaConfigHandler, true, map[string]string{"bucket": ".*"}))
		add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/set-bucket-quota", a.PutBucketQuotaConfigHandler, true, map[string]string{"bucket": ".*"}))
		add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/list-remote-targets", a.ListRemoteTargetsHandler, true, map[string]string{
			"bucket": ".*",
			"type":   ".*",
		}))
		add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/set-remote-target", a.SetRemoteTargetHandler, true, map[string]string{"bucket": ".*"}))
		add(a.adminHTTPRoute(http.MethodDelete, verPrefix+"/remove-remote-target", a.RemoveRemoteTargetHandler, true, map[string]string{
			"bucket": ".*",
			"arn":    ".*",
		}))
	}
	if a.proto.Capabilities.IsDistErasure {
		add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/top/locks", a.TopLocksHandler, true, nil))
		add(a.adminHTTPRoute(http.MethodPost, verPrefix+"/force-unlock", a.ForceUnlockHandler, true, map[string]string{"paths": ".*"}))
	}
	add(a.adminHTTPStreamRoute(http.MethodGet, verPrefix+"/trace", a.TraceHandler, nil))
	add(a.adminHTTPStreamRoute(http.MethodGet, verPrefix+"/log", a.ConsoleLogHandler, nil))
	add(a.adminHTTPStreamRoute(http.MethodGet, verPrefix+"/healthinfo", a.HealthInfoHandler, nil))
	add(a.adminHTTPStreamRoute(http.MethodGet, verPrefix+"/bandwidth", a.BandwidthMonitorHandler, nil))
	add(a.adminHTTPRoute(http.MethodPost, verPrefix+"/revoke-tokens/self", a.RevokeTokensSelf, false, nil))
	add(a.adminHTTPRoute(http.MethodPost, verPrefix+"/revoke-tokens/*", a.RevokeTokensProvider, false, nil))

	return r
}

func (r *adminHTTPRouter) addIAMRoutes(verPrefix string) {
	a := r.a
	add := func(route adminHTTPRoute) { r.routes = append(r.routes, route) }
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/add-canned-policy", a.AddCannedPolicy, false, map[string]string{"name": ".*"}))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/accountinfo", a.AccountInfoHandler, false, nil))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/self-credentials", a.SelfCredentials, false, nil))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/self-credentials", a.SelfCredentials, false, nil))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/add-user", a.AddUser, true, map[string]string{"accessKey": ".*"}))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/set-user-status", a.SetUserStatus, true, map[string]string{
		"accessKey": ".*",
		"status":    ".*",
	}))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/add-service-account", a.AddServiceAccount, true, nil))
	add(a.adminHTTPRoute(http.MethodPost, verPrefix+"/update-service-account", a.UpdateServiceAccount, true, map[string]string{"accessKey": ".*"}))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/info-service-account", a.InfoServiceAccount, true, map[string]string{"accessKey": ".*"}))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/list-service-accounts", a.ListServiceAccounts, true, nil))
	add(a.adminHTTPRoute(http.MethodDelete, verPrefix+"/delete-service-account", a.DeleteServiceAccount, true, map[string]string{"accessKey": ".*"}))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/info-canned-policy", a.InfoCannedPolicy, true, map[string]string{"name": ".*"}))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/list-canned-policies", a.ListCannedPolicies, true, nil))
	add(a.adminHTTPRoute(http.MethodDelete, verPrefix+"/remove-canned-policy", a.RemoveCannedPolicy, true, map[string]string{"name": ".*"}))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/set-user-or-group-policy", a.SetPolicyForUserOrGroup, true, map[string]string{
		"policyName":  ".*",
		"userOrGroup": ".*",
		"isGroup":     "true|false",
	}))
	add(a.adminHTTPRoute(http.MethodDelete, verPrefix+"/remove-user", a.RemoveUser, true, map[string]string{"accessKey": ".*"}))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/iam-relationship-users", a.IAMRelationshipUsers, true, nil))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/iam-relationship-service-accounts", a.IAMRelationshipServiceAccounts, true, nil))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/iam-relationship-groups", a.IAMRelationshipGroups, true, nil))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/iam-relationship-user-secret", a.IAMRelationshipUserSecret, true, nil))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/iam-relationship-bindings", a.IAMRelationshipBindings, true, nil))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/iam-relationships", a.IAMRelationships, true, nil))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/iam-policy-bindings", a.IAMPolicyBindings, true, nil))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/iam-policy-bindings", a.IAMPolicyBindings, true, nil))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/iam-create", a.IAMCreate, true, nil))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/iam-create", a.IAMCreate, true, nil))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/iam-user-secret", a.IAMUserSecret, true, nil))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/iam-user-secret", a.IAMUserSecret, true, nil))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/list-users", a.ListUsers, true, nil))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/user-info", a.GetUserInfo, true, map[string]string{"accessKey": ".*"}))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/update-group-members", a.UpdateGroupMembers, true, nil))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/group", a.GetGroup, true, map[string]string{"group": ".*"}))
	add(a.adminHTTPRoute(http.MethodGet, verPrefix+"/groups", a.ListGroups, true, nil))
	add(a.adminHTTPRoute(http.MethodPut, verPrefix+"/set-group-status", a.SetGroupStatus, true, map[string]string{
		"group":  ".*",
		"status": ".*",
	}))
}

var adminQueryRegexCache sync.Map // map[string]*regexp.Regexp

func adminQueryMatches(r *http.Request, queries map[string]string) bool {
	values := r.URL.Query()
	for key, pattern := range queries {
		if pattern == "" {
			if !values.Has(key) {
				return false
			}
			continue
		}
		if !values.Has(key) {
			return false
		}
		if cached, ok := adminQueryRegexCache.Load(pattern); ok {
			if re, ok := cached.(*regexp.Regexp); ok && re != nil {
				if !re.MatchString(values.Get(key)) {
					return false
				}
				continue
			}
		}
		re, err := regexp.Compile("^(?:" + pattern + ")$")
		if err != nil {
			return false
		}
		adminQueryRegexCache.Store(pattern, re)
		if !re.MatchString(values.Get(key)) {
			return false
		}
	}
	return true
}

func (r *adminHTTPRouter) healVars(path string) (map[string]string, bool) {
	prefix := adminPathPrefix + adminAPIVersionPrefix + "/heal/"
	if !strings.HasPrefix(path, prefix) {
		return nil, false
	}
	rest := strings.TrimPrefix(path, prefix)
	if rest == "" {
		return map[string]string{}, true
	}
	parts := strings.SplitN(rest, "/", 2)
	vars := map[string]string{"bucket": parts[0]}
	if len(parts) == 2 {
		vars["prefix"] = parts[1]
	}
	return vars, true
}

func (r *adminHTTPRouter) resolveVars(route adminHTTPRoute, rq *http.Request) (map[string]string, bool) {
	reqPath := rq.URL.Path
	if strings.HasSuffix(route.path, "/*") {
		base := strings.TrimSuffix(route.path, "/*")
		if !strings.HasPrefix(reqPath, base+"/") {
			return nil, false
		}
		remainder := strings.TrimPrefix(reqPath, base+"/")
		if remainder == "" || strings.Contains(remainder, "/") {
			return nil, false
		}
		return map[string]string{"provider": remainder}, true
	}
	if route.heal {
		escaped := rq.URL.EscapedPath()
		if !strings.HasPrefix(escaped, adminPathPrefix+adminAPIVersionPrefix+"/heal/") {
			return nil, false
		}
		vars, _ := r.healVars(escaped)
		return vars, true
	}
	if reqPath != route.path {
		return nil, false
	}
	return map[string]string{}, true
}

// AdminHTTPHandler returns the native management-listener handler for the
// Admin v3 API. No Fiber adapter or S3 router is involved.
func (a *Handler) AdminHTTPHandler(enableConfigOps, enableIAMOps bool) http.Handler {
	return a.newAdminHTTPRouter(enableConfigOps, enableIAMOps)
}

func (r *adminHTTPRouter) ServeHTTP(w http.ResponseWriter, rq *http.Request) {
	a := r.a
	path := rq.URL.Path
	if !strings.HasPrefix(path, adminPathPrefix) {
		http.NotFound(w, rq)
		return
	}
	pathMatched := false
	methodMatched := false
	allowMethods := make(map[string]struct{})
	for _, route := range r.routes {
		vars, ok := r.resolveVars(route, rq)
		if !ok {
			continue
		}
		pathMatched = true
		allowMethods[route.method] = struct{}{}
		if route.method != rq.Method {
			continue
		}
		methodMatched = true
		if !adminQueryMatches(rq, route.queries) {
			continue
		}
		for key := range route.queries {
			if _, exists := vars[key]; !exists {
				vars[key] = rq.URL.Query().Get(key)
			}
		}
		req := a.proto.SetURLVarsOnRequest(rq, vars)
		h := route.handler
		if !route.stream {
			h = a.proto.TraceHTTPHandler(h, route.traceHeaders)
		}
		h(w, req)
		return
	}
	ctx := rq.Context()
	if methodMatched {
		// Path and HTTP method matched, but required query parameters were
		// missing or malformed: report 400 invalid argument, not 405.
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), rq.URL)
		return
	}
	if pathMatched {
		methods := make([]string, 0, len(allowMethods))
		for m := range allowMethods {
			methods = append(methods, m)
		}
		sort.Strings(methods)
		w.Header().Set("Allow", strings.Join(methods, ", "))
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrMethodNotAllowed), rq.URL)
		return
	}
	a.proto.WriteErrorResponseJSON(ctx, w, s3api.APIError{
		Code:           "NoSuchKey",
		Description:    "The specified admin resource does not exist.",
		HTTPStatusCode: http.StatusNotFound,
	}, rq.URL)
}

// HealthHTTPHandler returns the native management-listener handler for the
// retained health endpoints.
func (a *Handler) HealthHTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case healthCheckPathPrefix + healthCheckLivenessPath:
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				a.proto.WriteErrorResponseJSON(r.Context(), w, a.proto.APIErrorFor(s3api.ErrMethodNotAllowed), r.URL)
				return
			}
			a.LivenessCheckHandler(w, r)
		case healthCheckPathPrefix + healthCheckReadinessPath:
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				a.proto.WriteErrorResponseJSON(r.Context(), w, a.proto.APIErrorFor(s3api.ErrMethodNotAllowed), r.URL)
				return
			}
			a.ReadinessCheckHandler(w, r)
		case healthCheckPathPrefix + healthCheckClusterPath:
			if r.Method != http.MethodGet {
				a.proto.WriteErrorResponseJSON(r.Context(), w, a.proto.APIErrorFor(s3api.ErrMethodNotAllowed), r.URL)
				return
			}
			a.ClusterCheckHandler(w, r)
		case healthCheckPathPrefix + healthCheckClusterReadPath:
			if r.Method != http.MethodGet {
				a.proto.WriteErrorResponseJSON(r.Context(), w, a.proto.APIErrorFor(s3api.ErrMethodNotAllowed), r.URL)
				return
			}
			a.ClusterReadCheckHandler(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}
