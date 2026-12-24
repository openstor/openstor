/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package s3api

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/gofiber/fiber/v3"
	xjwt "github.com/openstor/openstor/internal/jwt"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/auth"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
	"github.com/openstor/openstor/pkg/madmin"
)

const (
	FiberBucketParam = fiberBucketParam
	FiberPrefixParam = fiberPrefixParam
)

func (s3 *Handler) NewContext(r *http.Request, w http.ResponseWriter, api string) context.Context {
	return s3.newContext(r, w, api)
}

func (s3 *Handler) WriteErrorResponse(ctx context.Context, w http.ResponseWriter, err APIError, reqURL *url.URL) {
	s3.writeErrorResponse(ctx, w, err, reqURL)
}

func (s3 *Handler) WriteErrorResponseJSON(ctx context.Context, w http.ResponseWriter, err APIError, reqURL *url.URL) {
	s3.writeErrorResponseJSON(ctx, w, err, reqURL)
}

func (s3 *Handler) WriteCustomErrorResponseJSON(ctx context.Context, w http.ResponseWriter, err APIError, errBody string, reqURL *url.URL) {
	s3.writeCustomErrorResponseJSON(ctx, w, err, errBody, reqURL)
}

func (s3 *Handler) WriteSuccessResponseJSON(w http.ResponseWriter, response []byte) {
	s3.writeSuccessResponseJSON(w, response)
}

func (s3 *Handler) WriteSuccessResponseXML(w http.ResponseWriter, response []byte) {
	s3.writeSuccessResponseXML(w, response)
}

func (s3 *Handler) WriteSuccessResponseHeadersOnly(w http.ResponseWriter) {
	s3.writeSuccessResponseHeadersOnly(w)
}

func (s3 *Handler) WriteSuccessNoContent(w http.ResponseWriter) {
	s3.writeSuccessNoContent(w)
}

func (s3 *Handler) WriteResponse(w http.ResponseWriter, statusCode int, response []byte, mType MimeType) {
	s3.writeResponse(w, statusCode, response, mType)
}

func (s3 *Handler) APIErrorFor(code APIErrorCode) APIError { return s3.errorCodes().ToAPIErr(code) }

func (s3 *Handler) APIErrorWithErr(code APIErrorCode, err error) APIError {
	return s3.errorCodes().ToAPIErrWithErr(code, err)
}

func (s3 *Handler) ToAPIError(ctx context.Context, err error) APIError {
	return s3.toAPIError(ctx, err)
}

func (s3 *Handler) ToAPIErrorCode(ctx context.Context, err error) APIErrorCode {
	return s3.toAPIErrorCode(ctx, err)
}

func (s3 *Handler) CheckAdminRequestAuth(ctx context.Context, r *http.Request, action iampolicy.AdminAction, region string) (auth.Credentials, APIErrorCode) {
	return s3.checkAdminRequestAuth(ctx, r, action, region)
}

func (s3 *Handler) ValidateAdminSignature(ctx context.Context, r *http.Request, region string) (auth.Credentials, map[string]interface{}, bool, APIErrorCode) {
	return s3.validateAdminSignature(ctx, r, region)
}

func (s3 *Handler) MustGetClaimsFromToken(r *http.Request) map[string]interface{} {
	return s3.mustGetClaimsFromToken(r)
}

func (s3 *Handler) GetConditionValues(r *http.Request, lc string, username string, claims map[string]interface{}) map[string][]string {
	return s3.getConditionValues(r, lc, username, claims)
}

func (s3 *Handler) URLVar(r *http.Request, key string) string { return s3.urlVar(r, key) }

func (s3 *Handler) URLVars(r *http.Request) map[string]string { return s3.urlVars(r) }

func (s3 *Handler) SetURLVarsOnRequest(r *http.Request, vars map[string]string) *http.Request {
	return s3.setURLVarsOnRequest(r, vars)
}

func (s3 *Handler) PathClean(p string) string { return s3.pathClean(p) }

func (s3 *Handler) UnescapePath(p string) (string, error) { return s3.unescapePath(p) }

func (s3 *Handler) ToOpenStorHandler(h func(http.ResponseWriter, *http.Request)) OpenStorHandler {
	return s3.toOpenStorHandler(h)
}

func (s3 *Handler) ToOpenStorStreamHandler(h func(http.ResponseWriter, *http.Request)) OpenStorHandler {
	return s3.toOpenStorStreamHandler(h)
}

func (s3 *Handler) WriteErrorResponseJSONFiber(ctx context.Context, c fiber.Ctx, err APIError) {
	s3.writeErrorResponseJSONFiber(ctx, c, err)
}

func (s3 *Handler) MethodNotAllowedHandlerFiber(api string) OpenStorHandler {
	return s3.methodNotAllowedHandlerFiber(api)
}

func (s3 *Handler) DispatchRulesFiber(c fiber.Ctx, rules []RouteRule) (bool, error) {
	for _, rule := range rules {
		if !s3.matches(rule, c) {
			continue
		}
		h := rule.handler
		if rule.apiName != "" {
			if rule.maxClients {
				h = s3.maxClientsFiber(rule.apiName, h)
			} else {
				h = s3.collectAPIStatsFiber(rule.apiName, h)
			}
		}
		if !rule.skipTrace {
			if rule.traceHeaders {
				h = s3.httpTraceHdrsFiber(h)
			} else {
				h = s3.httpTraceAllFiber(h)
			}
		}
		return true, h(c)
	}
	return false, nil
}

func (s3 *Handler) AdminRouteRule(method string, h func(http.ResponseWriter, *http.Request), traceHdrs bool, queries map[string]string) RouteRule {
	return s3.adminRouteRule(method, h, traceHdrs, queries)
}

func (s3 *Handler) AdminStreamRouteRule(method string, h func(http.ResponseWriter, *http.Request), queries map[string]string) RouteRule {
	return s3.adminStreamRouteRule(method, h, queries)
}

func (s3 *Handler) RegisterRouteGroup(app *fiber.App, routePath string, rules []RouteRule) {
	app.All(routePath, func(c fiber.Ctx) error {
		matched, err := s3.DispatchRulesFiber(c, rules)
		if !matched {
			return s3.MethodNotAllowedHandlerFiber("Admin")(c)
		}
		return err
	})
}

func (s3 *Handler) SetCommonHeaders(w http.ResponseWriter) { s3.setCommonHeaders(w) }

func (s3 *Handler) EncodeResponse(response interface{}) []byte { return s3.encodeResponse(response) }

func (s3 *Handler) EncodeResponseJSON(response interface{}) []byte {
	return s3.encodeResponseJSON(response)
}

func (s3 *Handler) GetAPIErrorResponse(ctx context.Context, err APIError, resource, requestID, deploymentID string) APIErrorResponse {
	return s3.getAPIErrorResponse(ctx, err, resource, requestID, deploymentID)
}

func (s3 *Handler) StartProfiler(profilerType string) (OpenStorProfiler, error) {
	return s3.startProfiler(profilerType)
}

func (s3 *Handler) GetProfileData() (map[string][]byte, error) { return s3.getProfileData() }

func (s3 *Handler) LoadAndResetRPCNetworkErrsCounter() uint64 {
	return s3.loadAndResetRPCNetworkErrsCounter()
}

func (s3 *Handler) ShouldProxy() bool { return s3.shouldProxy() }

func (s3 *Handler) NewObjectLayerFn() types.ObjectLayer { return s3.newObjectLayerFn() }

func (s3 *Handler) ReadConfigurationBody(ctx context.Context, r *http.Request, limit int64) ([]byte, error) {
	return s3.readConfigurationBody(ctx, r, limit)
}

func (s3 *Handler) ProxyRequestByToken(ctx context.Context, w http.ResponseWriter, r *http.Request, token string) (string, bool) {
	return s3.proxyRequestByToken(ctx, w, r, token)
}

func (s3 *Handler) ParseBucketQuota(bucket string, data []byte) (*madmin.BucketQuota, error) {
	return s3.parseBucketQuota(bucket, data)
}

func (s3 *Handler) LifecycleTransitionSupported(obj types.ObjectLayer) bool {
	return s3.lifecycleTransitionSupported(obj)
}

func (s3 *Handler) AuthenticateBearerRequest(req *http.Request) (*xjwt.MapClaims, bool, error) {
	return s3.authenticateBearerRequest(req)
}

func (s3 *Handler) ClusterDeadline() time.Duration { return s3.APIConfig.getClusterDeadline() }

func (s3 *Handler) SetEventStreamHeaders(w http.ResponseWriter) { s3.setEventStreamHeaders(w) }

func (s3 *Handler) BuildRouteRule(methods []string, h OpenStorHandler, traceHeaders, skipTrace bool, queries map[string]string) RouteRule {
	return RouteRule{methods: methods, queries: queries, handler: h, traceHeaders: traceHeaders, skipTrace: skipTrace}
}

func (s3 *Handler) ToServerHTTPStats() ServerHTTPStats {
	return s3.HTTPStats.toServerHTTPStats()
}

func (s3 *Handler) ToServerConnStats() ServerConnStats {
	return s3.ConnStats.toServerConnStats()
}
