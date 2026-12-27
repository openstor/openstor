/*
 * MinIO Cloud Storage, (C) 2016-2020 MinIO, Inc.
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

package s3api

import (
	"net/http"
	"regexp"

	"github.com/gofiber/fiber/v3"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

var (
	fiberAmzCopySourceRegex      = regexp.MustCompile(`.*?(/|%2F).*?`)
	fiberAmzSnowballExtractRegex = regexp.MustCompile(`(?i)^true$`)
	// SECURITY (CVE-2023-28434): anchor the full Content-Type value so the
	// post-policy route only matches when the media type is exactly
	// "multipart/form-data" (optionally followed by ;parameters). The previous
	// unanchored prefix pattern also matched values like
	// "multipart/form-data-evil", letting the router disagree with the
	// post-policy auth classification (isRequestPostPolicySignatureV4) and
	// enabling reserved/meta bucket protection bypass. Matches the strict
	// media-type check used in auth-handler.go. See minio/minio#16849.
	fiberMultipartFormRegex = regexp.MustCompile(`(?i)^multipart/form-data\s*(;.*)?$`)
)

func (s3 *Handler) notImplementedHandlerFiber(c fiber.Ctx) error {
	s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(ErrNotImplemented))
	return nil
}

func (s3 *Handler) queriesFromRejected(pairs []string) map[string]string {
	m := make(map[string]string, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		if i+1 < len(pairs) {
			m[pairs[i]] = pairs[i+1]
		} else {
			m[pairs[i]] = ""
		}
	}
	return m
}

func (s3 *Handler) rejectedRouteRule(r rejectedAPI) RouteRule {
	return RouteRule{
		methods: r.methods,
		queries: s3.queriesFromRejected(r.queries),
		// handler is already wrapped with stats + trace below; skipTrace avoids
		// dispatchRules adding a second trace wrapper (double trace publish).
		handler:   s3.collectAPIStatsFiber(r.api, s3.httpTraceAllFiber(s3.notImplementedHandlerFiber)),
		skipTrace: true,
	}
}

func (s3 *Handler) rejectedObjectAPIRules() []RouteRule {
	var rules []RouteRule
	for _, r := range rejectedAPIs {
		if r.path != "" {
			rules = append(rules, s3.rejectedRouteRule(r))
		}
	}
	return rules
}

func (s3 *Handler) rejectedBucketAPIRules() []RouteRule {
	var rules []RouteRule
	for _, r := range rejectedAPIs {
		if r.path == "" {
			rules = append(rules, s3.rejectedRouteRule(r))
		}
	}
	return rules
}

func (s3 *Handler) s3Route(methods []string, api string, traceHdrs bool, h func(http.ResponseWriter, *http.Request), queries map[string]string, headerRegex map[string]*regexp.Regexp) RouteRule {
	h = s3.guardUnsupportedObjectWriteConditions(api, h)
	// Archive extraction writes multiple keys and cannot apply one destination
	// condition to the whole archive. It shares the ordinary PUT statistics name.
	if api == "putobject" && headerRegex[xhttp.AmzSnowballExtract] != nil {
		h = s3.rejectObjectWriteConditions(api, h)
	}
	return RouteRule{
		methods:     methods,
		queries:     queries,
		headerRegex: headerRegex,
		// wrapS3Handler already applies stats + maxClients + trace; skipTrace
		// prevents dispatchRules from wrapping a second trace (double publish).
		handler:   s3.wrapS3Handler(api, traceHdrs, s3.toOpenStorHandler(h)),
		skipTrace: true,
	}
}

// s3RouteStream is like s3Route but bridges the handler with a streaming
// response writer, so large response bodies (e.g. GetObject) are streamed to
// the client instead of being fully buffered in memory.
func (s3 *Handler) s3RouteStream(methods []string, api string, traceHdrs bool, h func(http.ResponseWriter, *http.Request), queries map[string]string, headerRegex map[string]*regexp.Regexp) RouteRule {
	return RouteRule{
		methods:     methods,
		queries:     queries,
		headerRegex: headerRegex,
		handler:     s3.wrapS3Handler(api, traceHdrs, s3.toOpenStorStreamHandler(h)),
		skipTrace:   true,
	}
}

func (s3 *Handler) qm(pairs ...string) map[string]string {
	m := make(map[string]string, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		pattern := ""
		if i+1 < len(pairs) {
			pattern = pairs[i+1]
		}
		m[pairs[i]] = pattern
	}
	return m
}

func (s3 *Handler) objectS3APIRules(api *Handler) []RouteRule {
	return []RouteRule{
		s3.s3Route([]string{http.MethodHead}, "headobject", false, api.HeadObjectHandler, nil, nil),
		s3.s3Route([]string{http.MethodPut}, "copyobjectpart", false, api.CopyObjectPartHandler,
			s3.qm("partNumber", "[0-9]+", "uploadId", ".*"),
			map[string]*regexp.Regexp{xhttp.AmzCopySource: fiberAmzCopySourceRegex}),
		s3.s3Route([]string{http.MethodPut}, "putobjectpart", true, api.PutObjectPartHandler,
			s3.qm("partNumber", "[0-9]+", "uploadId", ".*"), nil),
		// The part marker selects GetPart before ListParts/GetObject. The
		// dispatch handler validates all required parameters and never falls
		// through; valid responses use the streaming bridge.
		s3.s3RouteStream([]string{http.MethodGet}, "getpart", true, api.GetPartHandler,
			s3.qm("part", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "listobjectparts", false, api.ListObjectPartsHandler,
			s3.qm("uploadId", ".*"), nil),
		s3.s3Route([]string{http.MethodPost}, "completemutipartupload", false, api.CompleteMultipartUploadHandler,
			s3.qm("uploadId", ".*"), nil),
		s3.s3Route([]string{http.MethodPost}, "newmultipartupload", false, api.NewMultipartUploadHandler,
			s3.qm("uploads", ""), nil),
		s3.s3Route([]string{http.MethodDelete}, "abortmultipartupload", false, api.AbortMultipartUploadHandler,
			s3.qm("uploadId", ".*"), nil),
		s3.s3Route([]string{http.MethodGet}, "getobjectacl", true, api.GetObjectACLHandler, s3.qm("acl", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putobjectacl", true, api.PutObjectACLHandler, s3.qm("acl", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getobjecttagging", true, api.GetObjectTaggingHandler, s3.qm("tagging", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putobjecttagging", true, api.PutObjectTaggingHandler, s3.qm("tagging", ""), nil),
		s3.s3Route([]string{http.MethodDelete}, "deleteobjecttagging", true, api.DeleteObjectTaggingHandler, s3.qm("tagging", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getobjectretention", false, api.GetObjectRetentionHandler, s3.qm("retention", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getobjectlegalhold", false, api.GetObjectLegalHoldHandler, s3.qm("legal-hold", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getobjectattributes", true, api.GetObjectAttributesHandler, s3.qm("attributes", ""), nil),
		s3.s3RouteStream([]string{http.MethodGet}, "getobject", true, api.GetObjectHandler, nil, nil),
		s3.s3Route([]string{http.MethodPut}, "copyobject", false, api.CopyObjectHandler, nil,
			map[string]*regexp.Regexp{xhttp.AmzCopySource: fiberAmzCopySourceRegex}),
		s3.s3Route([]string{http.MethodPut}, "putobjectreplicationretention", false, api.PutObjectReplicationRetentionHandler, s3.qm("replication-retention", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putobjectretention", false, api.PutObjectRetentionHandler, s3.qm("retention", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putobjectlegalhold", false, api.PutObjectLegalHoldHandler, s3.qm("legal-hold", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putobject", true, api.PutObjectExtractHandler, nil,
			map[string]*regexp.Regexp{xhttp.AmzSnowballExtract: fiberAmzSnowballExtractRegex}),
		s3.s3Route([]string{http.MethodPut}, "putobject", true, api.PutObjectHandler, nil, nil),
		s3.s3Route([]string{http.MethodDelete}, "deleteobject", false, api.DeleteObjectHandler, nil, nil),
		s3.s3Route([]string{http.MethodPost}, "restoreobject", false, api.PostRestoreObjectHandler, s3.qm("restore", ""), nil),
		// POST + multipart/form-data falling through to the object path is a
		// presigned post policy whose URL erroneously contains the object key.
		// Route it to PostPolicyBucketHandler so it can return MethodNotAllowed
		// (the handler rejects URLs whose resource path contains an object
		// name; see cmd/bucket-handlers.go). Without this rule the request
		// hits methodNotAllowedHandlerFiber's default branch and surfaces as
		// BadRequest, breaking mc's test_presigned_post_policy_error.
		s3.s3Route([]string{http.MethodPost}, "postpolicybucket", true, api.PostPolicyBucketHandler, nil,
			map[string]*regexp.Regexp{xhttp.ContentType: fiberMultipartFormRegex}),
	}
}

func (s3 *Handler) bucketS3APIRules(api *Handler) []RouteRule {
	return []RouteRule{
		s3.s3Route([]string{http.MethodGet}, "getbucketlocation", false, api.GetBucketLocationHandler, s3.qm("location", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketpolicy", false, api.GetBucketPolicyHandler, s3.qm("policy", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketlifecycle", false, api.GetBucketLifecycleHandler, s3.qm("lifecycle", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketencryption", false, api.GetBucketEncryptionHandler, s3.qm("encryption", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketobjectlockconfiguration", false, api.GetBucketObjectLockConfigHandler, s3.qm("object-lock", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketreplicationconfiguration", false, api.GetBucketReplicationConfigHandler, s3.qm("replication", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketversioning", false, api.GetBucketVersioningHandler, s3.qm("versioning", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketnotification", false, api.GetBucketNotificationHandler, s3.qm("notification", ""), nil),
		// listennotification is a long-lived event stream that writes keepalive
		// whitespace and relies on per-write Flush + client-disconnect detection.
		// It MUST use the streaming bridge: the buffered bridge would buffer the
		// (unbounded) body in memory, never deliver it, and never terminate.
		s3.s3RouteStream([]string{http.MethodGet}, "listennotification", false, api.ListenNotificationHandler, s3.qm("events", ".*"), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketacl", false, api.GetBucketACLHandler, s3.qm("acl", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putbucketacl", false, api.PutBucketACLHandler, s3.qm("acl", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketcors", false, api.GetBucketCorsHandler, s3.qm("cors", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketwebsite", false, api.GetBucketWebsiteHandler, s3.qm("website", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketaccelerate", false, api.GetBucketAccelerateHandler, s3.qm("accelerate", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketrequestpayment", false, api.GetBucketRequestPaymentHandler, s3.qm("requestPayment", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketlogging", false, api.GetBucketLoggingHandler, s3.qm("logging", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getbuckettagging", false, api.GetBucketTaggingHandler, s3.qm("tagging", ""), nil),
		s3.s3Route([]string{http.MethodDelete}, "deletebucketwebsite", false, api.DeleteBucketWebsiteHandler, s3.qm("website", ""), nil),
		s3.s3Route([]string{http.MethodDelete}, "deletebuckettagging", false, api.DeleteBucketTaggingHandler, s3.qm("tagging", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "listmultipartuploads", false, api.ListMultipartUploadsHandler, s3.qm("uploads", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "listobjectsv2M", false, api.ListObjectsV2MHandler, s3.qm("list-type", "2", "metadata", "true"), nil),
		s3.s3Route([]string{http.MethodGet}, "listobjectsv2", false, api.ListObjectsV2Handler, s3.qm("list-type", "2"), nil),
		s3.s3Route([]string{http.MethodGet}, "listobjectversions", false, api.ListObjectVersionsHandler, s3.qm("versions", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "getpolicystatus", false, api.GetBucketPolicyStatusHandler, s3.qm("policyStatus", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putbucketlifecycle", false, api.PutBucketLifecycleHandler, s3.qm("lifecycle", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putbucketreplicationconfiguration", false, api.PutBucketReplicationConfigHandler, s3.qm("replication", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putbucketencryption", false, api.PutBucketEncryptionHandler, s3.qm("encryption", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putbucketpolicy", false, api.PutBucketPolicyHandler, s3.qm("policy", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putbucketobjectlockconfig", false, api.PutBucketObjectLockConfigHandler, s3.qm("object-lock", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putbuckettagging", false, api.PutBucketTaggingHandler, s3.qm("tagging", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putbucketversioning", false, api.PutBucketVersioningHandler, s3.qm("versioning", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putbucketnotification", false, api.PutBucketNotificationHandler, s3.qm("notification", ""), nil),
		s3.s3Route([]string{http.MethodPut}, "putbucket", false, api.PutBucketHandler, nil, nil),
		s3.s3Route([]string{http.MethodHead}, "headbucket", false, api.HeadBucketHandler, nil, nil),
		s3.s3Route([]string{http.MethodPost}, "postpolicybucket", true, api.PostPolicyBucketHandler, nil,
			map[string]*regexp.Regexp{xhttp.ContentType: fiberMultipartFormRegex}),
		s3.s3Route([]string{http.MethodPost}, "deletemultipleobjects", false, api.DeleteMultipleObjectsHandler, s3.qm("delete", ""), nil),
		s3.s3Route([]string{http.MethodDelete}, "deletebucketpolicy", false, api.DeleteBucketPolicyHandler, s3.qm("policy", ""), nil),
		s3.s3Route([]string{http.MethodDelete}, "deletebucketreplicationconfiguration", false, api.DeleteBucketReplicationConfigHandler, s3.qm("replication", ""), nil),
		s3.s3Route([]string{http.MethodDelete}, "deletebucketlifecycle", false, api.DeleteBucketLifecycleHandler, s3.qm("lifecycle", ""), nil),
		s3.s3Route([]string{http.MethodDelete}, "deletebucketencryption", false, api.DeleteBucketEncryptionHandler, s3.qm("encryption", ""), nil),
		s3.s3Route([]string{http.MethodDelete}, "deletebucket", false, api.DeleteBucketHandler, nil, nil),
		s3.s3Route([]string{http.MethodGet}, "getbucketreplicationmetrics", false, api.GetBucketReplicationMetricsHandler, s3.qm("replication-metrics", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "listobjectsv1", false, api.ListObjectsV1Handler, nil, nil),
	}
}

func (s3 *Handler) rootS3APIRules(api *Handler) []RouteRule {
	return []RouteRule{
		// These are separate alternatives because route query keys are ANDed.
		// A bare continuation-token remains standard ListBuckets: token-only
		// ListDirectoryBuckets is inherently ambiguous and is not dispatched.
		s3.s3Route([]string{http.MethodGet}, "listdirectorybuckets", false, api.ListDirectoryBucketsHandler,
			s3.qm("max-directory-buckets", ""), nil),
		s3.s3Route([]string{http.MethodGet}, "listdirectorybuckets", false, api.ListDirectoryBucketsHandler,
			s3.qm("directory-buckets", ""), nil),
		// See bucketS3APIRules: listennotification must stream (see s3RouteStream).
		s3.s3RouteStream([]string{http.MethodGet}, "listennotification", false, api.ListenNotificationHandler, s3.qm("events", ".*"), nil),
		s3.s3Route([]string{http.MethodGet}, "listbuckets", false, api.ListBucketsHandler, nil, nil),
	}
}

func (s3 *Handler) makeS3DispatchHandler(rules []RouteRule) fiber.Handler {
	methodNotAllowed := s3.collectAPIStatsFiber("methodnotallowed", s3.httpTraceAllFiber(s3.methodNotAllowedHandlerFiber("S3")))
	return func(c fiber.Ctx) error {
		if matched, err := s3.dispatchRules(c, rules); matched {
			return err
		}
		return methodNotAllowed(c)
	}
}

// registerAPIRouterFiber registers S3 compatible APIs on a Fiber app.
func (s3 *Handler) registerAPIRouterFiber(app *fiber.App) {
	api := s3

	objectRules := append(s3.rejectedObjectAPIRules(), s3.objectS3APIRules(api)...)
	bucketRules := append(s3.rejectedBucketAPIRules(), s3.bucketS3APIRules(api)...)

	objectHandler := s3.makeS3DispatchHandler(objectRules)
	bucketDispatch := s3.makeS3DispatchHandler(bucketRules)
	rootDispatch := s3.makeS3DispatchHandler(s3.rootS3APIRules(api))

	notFoundHandler := s3.collectAPIStatsFiber("notfound", s3.httpTraceAllFiber(s3.errorResponseHandlerFiber))

	apiGroup := app.Group("", s3.vhostBucketMiddleware)
	apiGroup.Use(s3.s3PathDispatch(objectHandler, bucketDispatch))

	app.All("/", func(c fiber.Ctx) error {
		if s3.pathParamBucket(c) != "" {
			return bucketDispatch(c)
		}
		return rootDispatch(c)
	})
	app.All("//", rootDispatch)

	app.Use(notFoundHandler)
}
