/*
 * MinIO Cloud Storage, (C) 2015-2020 MinIO, Inc.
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
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	humanize "github.com/dustin/go-humanize"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/internal/xhttp/stats"
)

// GetPartHandler validates the ?part dispatch contract and reports the
// operation as unsupported without falling through to ListParts or GetObject.
func (s3 *Handler) GetPartHandler(w http.ResponseWriter, r *http.Request) {
	partNumber, err := strconv.ParseInt(r.URL.Query().Get(xhttp.PartNumber), 10, 64)
	if err != nil || partNumber < 1 || partNumber > types.MaxPartID || r.URL.Query().Get(xhttp.UploadID) == "" {
		s3.writeErrorResponse(r.Context(), w, s3.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	s3.notImplementedHandler(w, r)
}

// Adds limiting body size middleware

// Maximum allowed form data field values. 64MiB is a guessed practical value
// which is more than enough to accommodate any form data fields and headers.
const requestFormDataSize = 64 * humanize.MiByte

// The encoded budget covers the largest chunk header accepted by the streaming
// decoder for every decoded byte, plus multipart-form and final-trailer space.
// Decoded PUT and part limits are enforced independently by their handlers.
const requestMaxBodySize = globalMaxObjectSize*int64(maxLineLength+2) + requestFormDataSize

//nolint:unused
func (s3 *Handler) setRequestSizeLimitHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Restricting read data to a given maximum length
		r.Body = http.MaxBytesReader(w, r.Body, requestMaxBodySize)
		h.ServeHTTP(w, r)
	})
}

const (
	// Maximum size for http headers - See: https://docs.aws.amazon.com/AmazonS3/latest/dev/UsingMetadata.html
	maxHeaderSize = 8 * 1024
	// Maximum size for user-defined metadata - See: https://docs.aws.amazon.com/AmazonS3/latest/dev/UsingMetadata.html
	maxUserDataSize = 2 * 1024
)

// ServeHTTP restricts the size of the http header to 8 KB and the size
// of the user-defined metadata to 2 KB.
//
//nolint:unused
func (s3 *Handler) setRequestHeaderSizeLimitHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s3.isHTTPHeaderSizeTooLarge(r.Header) {
			s3.writeErrorResponse(r.Context(), w, s3.errorCodes().ToAPIErr(ErrMetadataTooLarge), r.URL)
			atomic.AddUint64(&s3.HTTPStats.rejectedRequestsHeader, 1)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// isHTTPHeaderSizeTooLarge returns true if the provided
// header is larger than 8 KB or the user-defined metadata
// is larger than 2 KB.
func (s3 *Handler) isHTTPHeaderSizeTooLarge(header http.Header) bool {
	var size, usersize int
	for key := range header {
		length := len(key) + len(header.Get(key))
		size += length
		for _, prefix := range userMetadataKeyPrefixes {
			if strings.HasPrefix(strings.ToLower(key), prefix) {
				usersize += length
				break
			}
		}
		if usersize > maxUserDataSize || size > maxHeaderSize {
			return true
		}
	}
	return false
}

// ReservedMetadataPrefix is the prefix of a metadata key which
// is reserved and for internal use only.
const (

	// LegacyReservedMetadataPrefixLower covers metadata persisted by upstream
	// MinIO releases prior to the OpenStor fork. Objects written by such peers
	// may still be replicated/restored into an OpenStor deployment, so the
	// internal codepath must keep recognizing them, but clients must never be
	// allowed to inject them.
	LegacyReservedMetadataPrefixLower = "x-minio-internal-"

	// userMetaWrappedReservedPrefix and userMetaWrappedLegacyReservedPrefix
	// catch the case where a malicious client wraps an internal key inside a
	// regular S3 user-metadata header (e.g. "X-Amz-Meta-X-OpenStor-Internal-...").
	// Without filtering these the SSE metadata-injection issue tracked as
	// GHSA-3rh2-v3gr-35p9 (upstream MinIO) is reachable: an authenticated user
	// can taint a freshly-uploaded object so that crypto.IsEncrypted reports
	// true while no real key was ever sealed, rendering the object permanently
	// unreadable.
	userMetaWrappedReservedPrefix       = "x-amz-meta-x-openstor-internal-"
	userMetaWrappedLegacyReservedPrefix = "x-amz-meta-x-minio-internal-"
)

// reservedMetadataPrefixesLower lists every header-name prefix (lower-cased)
// that is reserved for OpenStor internal bookkeeping. Any client request whose
// canonical or wrapped form starts with one of these prefixes must be rejected
// at the edge.
var reservedMetadataPrefixesLower = []string{types.ReservedMetadataPrefixLower, LegacyReservedMetadataPrefixLower,
	userMetaWrappedReservedPrefix,
	userMetaWrappedLegacyReservedPrefix,
}

// ServeHTTP fails if the request contains at least one reserved header which
// would be treated as metadata.
//
//nolint:unused
func (s3 *Handler) filterReservedMetadata(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s3.containsReservedMetadata(r.Header) {
			s3.writeErrorResponse(r.Context(), w, s3.errorCodes().ToAPIErr(ErrUnsupportedMetadata), r.URL)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// hasReservedMetadataPrefix reports whether key (case-insensitive) starts with
// any prefix that OpenStor reserves for its own internal metadata bookkeeping,
// including the "X-Amz-Meta-" wrapped forms used by the GHSA-3rh2-v3gr-35p9
// SSE metadata-injection attack.
func (s3 *Handler) hasReservedMetadataPrefix(key string) bool {
	lk := strings.ToLower(key)
	for _, p := range reservedMetadataPrefixesLower {
		if strings.HasPrefix(lk, p) {
			return true
		}
	}
	return false
}

// containsReservedMetadata returns true if the http.Header contains
// keys which are treated as metadata but are reserved for internal use
// and must not set by clients
func (s3 *Handler) containsReservedMetadata(header http.Header) bool {
	for key := range header {
		if s3.hasReservedMetadataPrefix(key) {
			return true
		}
	}
	return false
}

// Reserved bucket.
const (
	openstorReservedBucketPath = types.SlashSeparator + types.OpenStorReservedBucket
)

//nolint:unused
func (s3 *Handler) setRedirectHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s3.shouldProxy() || s3.guessIsRPCReq(r) ||
			s3.guessIsHealthCheckReq(r) || s3.guessIsMetricsReq(r) || s3.isAdminReq(r) {
			h.ServeHTTP(w, r)
			return
		}
		// if this server is still initializing, proxy the request
		// to any other online servers to avoid 503 for any incoming
		// API calls.
		if idx := s3.getOnlineProxyEndpointIdx(); idx >= 0 {
			s3.proxyRequest(context.TODO(), w, r, s3.Config.ProxyEndpoints[idx])
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (s3 *Handler) shouldProxy() bool {
	if s3.newObjectLayerFn() == nil {
		return true
	}
	return !s3.IAM.Initialized()
}

// guessIsHealthCheckReq - returns true if incoming request looks
// like healthcheck request
func (s3 *Handler) guessIsHealthCheckReq(req *http.Request) bool {
	if req == nil {
		return false
	}
	aType := s3.getRequestAuthType(req)
	return aType == authTypeAnonymous && (req.Method == http.MethodGet || req.Method == http.MethodHead) &&
		(req.URL.Path == healthCheckPathPrefix+healthCheckLivenessPath ||
			req.URL.Path == healthCheckPathPrefix+healthCheckReadinessPath ||
			req.URL.Path == healthCheckPathPrefix+healthCheckClusterPath ||
			req.URL.Path == healthCheckPathPrefix+healthCheckClusterReadPath)
}

// guessIsMetricsReq - returns true if incoming request looks
// like metrics request
func (s3 *Handler) guessIsMetricsReq(req *http.Request) bool {
	if req == nil {
		return false
	}
	aType := s3.getRequestAuthType(req)
	return (aType == authTypeAnonymous || aType == authTypeJWT) &&
		req.URL.Path == openstorReservedBucketPath+prometheusMetricsV2ClusterPath ||
		req.URL.Path == openstorReservedBucketPath+prometheusMetricsV2NodePath
}

// guessIsRPCReq identifies the retained inter-node REST namespaces. Legacy
// Web POST routes must not inherit the reserved-bucket exception.
func (s3 *Handler) guessIsRPCReq(req *http.Request) bool {
	if req == nil || req.Method != http.MethodPost {
		return false
	}
	if s3.Config.REST.IsInternalRESTPath != nil && s3.Config.REST.IsInternalRESTPath(req.URL.Path) {
		return true
	}
	if strings.HasPrefix(req.URL.Path, bootstrapRESTPrefix+types.SlashSeparator) {
		return true
	}
	return false
}

// Check to allow access to the reserved "bucket" `/openstor` for Admin
// API requests.
func (s3 *Handler) isAdminReq(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, adminPathPrefix)
}

// guessIsSTSReq identifies STS calls that bypass S3 bucket federation.
func (s3 *Handler) guessIsSTSReq(req *http.Request) bool {
	if req == nil {
		return false
	}
	return req.Method == http.MethodPost && req.URL.Path == types.SlashSeparator &&
		s3.getRequestAuthType(req) == authTypeSTS
}

// Adds verification for incoming paths.
//
//nolint:unused
func (s3 *Handler) setReservedBucketHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// For all other requests reject access to reserved buckets
		bucketName, _ := s3.request2BucketObjectName(r)
		if types.IsOpenStorReservedBucket(bucketName) || types.IsOpenStorMetaBucket(bucketName) {
			if !s3.guessIsRPCReq(r) && !s3.guessIsHealthCheckReq(r) && !s3.guessIsMetricsReq(r) && !s3.isAdminReq(r) {
				s3.writeErrorResponse(r.Context(), w, s3.errorCodes().ToAPIErr(ErrAllAccessDisabled), r.URL)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

// Supported Amz date formats.
var amzDateFormats = []string{
	time.RFC1123,
	time.RFC1123Z,
	iso8601Format,
	// Add new AMZ date formats here.
}

// Supported Amz date headers.
var amzDateHeaders = []string{
	"x-amz-date",
	"date",
}

// parseAmzDate - parses date string into supported amz date formats.
func (s3 *Handler) parseAmzDate(amzDateStr string) (amzDate time.Time, apiErr APIErrorCode) {
	for _, dateFormat := range amzDateFormats {
		amzDate, err := time.Parse(dateFormat, amzDateStr)
		if err == nil {
			return amzDate, ErrNone
		}
	}
	return time.Time{}, ErrMalformedDate
}

// parseAmzDateHeader - parses supported amz date headers, in
// supported amz date formats.
func (s3 *Handler) parseAmzDateHeader(req *http.Request) (time.Time, APIErrorCode) {
	for _, amzDateHeader := range amzDateHeaders {
		amzDateStr := req.Header.Get(amzDateHeader)
		if amzDateStr != "" {
			return s3.parseAmzDate(amzDateStr)
		}
	}
	// Date header missing.
	return time.Time{}, ErrMissingDateHeader
}

// setTimeValidityHandler to validate parsable time over http header
//
//nolint:unused
func (s3 *Handler) setTimeValidityHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aType := s3.getRequestAuthType(r)
		if aType == authTypeSigned || aType == authTypeStreamingSigned {
			// Verify if date headers are set, if not reject the request
			amzDate, errCode := s3.parseAmzDateHeader(r)
			if errCode != ErrNone {
				// All our internal APIs are sensitive towards Date
				// header, for all requests where Date header is not
				// present we will reject such clients.
				s3.writeErrorResponse(r.Context(), w, s3.errorCodes().ToAPIErr(errCode), r.URL)
				atomic.AddUint64(&s3.HTTPStats.rejectedRequestsTime, 1)
				return
			}
			// Verify if the request date header is shifted by less than globalMaxSkewTime parameter in the past
			// or in the future, reject request otherwise.
			curTime := types.UTCNow()
			if curTime.Sub(amzDate) > globalMaxSkewTime || amzDate.Sub(curTime) > globalMaxSkewTime {
				s3.writeErrorResponse(r.Context(), w, s3.errorCodes().ToAPIErr(ErrRequestTimeTooSkewed), r.URL)
				atomic.AddUint64(&s3.HTTPStats.rejectedRequestsTime, 1)
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

// setHttpStatsHandler sets a http Stats handler to gather HTTP statistics
//
//nolint:unused
func (s3 *Handler) setHTTPStatsHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Meters s3 connection stats.
		meteredRequest := &stats.IncomingTrafficMeter{ReadCloser: r.Body}
		meteredResponse := &stats.OutgoingTrafficMeter{ResponseWriter: w}

		// Execute the request
		r.Body = meteredRequest
		h.ServeHTTP(meteredResponse, r)

		if strings.HasPrefix(r.URL.Path, openstorReservedBucketPath) {
			s3.ConnStats.incInputBytes(meteredRequest.BytesCount())
			s3.ConnStats.incOutputBytes(meteredResponse.BytesCount())
		} else {
			s3.ConnStats.incS3InputBytes(meteredRequest.BytesCount())
			s3.ConnStats.incS3OutputBytes(meteredResponse.BytesCount())
		}
	})
}

// Bad path components to be rejected by the path validity handler.
const (
	dotdotComponent = ".."
	dotComponent    = "."
)

// Check if client is sending a malicious request.
func (s3 *Handler) hasMultipleAuth(r *http.Request) bool {
	authTypeCount := 0
	for _, hasValidAuth := range []func(*http.Request) bool{s3.isRequestSignatureV4, s3.isRequestPresignedSignatureV4, s3.isRequestJWT, s3.isRequestPostPolicySignatureV4} {
		if hasValidAuth(r) {
			authTypeCount++
		}
	}
	return authTypeCount > 1
}

// requestValidityHandler validates all the incoming paths for
// any malicious requests.
//
//nolint:unused
func (s3 *Handler) setRequestValidityHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Check for bad components in URL path.
		if types.HasBadPathComponent(r.URL.Path) {
			s3.writeErrorResponse(r.Context(), w, s3.errorCodes().ToAPIErr(ErrInvalidResourceName), r.URL)
			atomic.AddUint64(&s3.HTTPStats.rejectedRequestsInvalid, 1)
			return
		}
		// Check for bad components in URL query values.
		for _, vv := range r.URL.Query() {
			for _, v := range vv {
				if types.HasBadPathComponent(v) {
					s3.writeErrorResponse(r.Context(), w, s3.errorCodes().ToAPIErr(ErrInvalidResourceName), r.URL)
					atomic.AddUint64(&s3.HTTPStats.rejectedRequestsInvalid, 1)
					return
				}
			}
		}
		if s3.hasMultipleAuth(r) {
			s3.writeErrorResponse(r.Context(), w, s3.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
			atomic.AddUint64(&s3.HTTPStats.rejectedRequestsInvalid, 1)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// customHeaderHandler sets x-amz-request-id header.
// Previously, this value was set right before a response was sent to
// the client. So, logger and Error response XML were not using this
// value. This is set here so that this header can be logged as
// part of the log entry, Error response XML and auditing.
//
//nolint:unused
func (s3 *Handler) addCustomHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Set custom headers such as x-amz-request-id for each request.
		w.Header().Set(xhttp.AmzRequestID, s3.mustGetRequestID(types.UTCNow()))
		h.ServeHTTP(logger.NewResponseWriter(w), r)
	})
}

//nolint:unused
func (s3 *Handler) addSecurityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("X-XSS-Protection", "1; mode=block")                  // Prevents against XSS attacks
		header.Set("Content-Security-Policy", "block-all-mixed-content") // prevent mixed (HTTP / HTTPS content)
		h.ServeHTTP(w, r)
	})
}

// criticalErrorHandler handles critical server failures caused by
// `panic(logger.ErrCritical)` as done by `globalLogger.CriticalIf`.
//
// It should be always the first / highest HTTP handler.
//
//nolint:unused
type criticalErrorHandler struct {
	handler http.Handler
	s3h     *Handler
}

//nolint:unused
func (h criticalErrorHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if err := recover(); err == logger.ErrCritical { // handle
			h.s3h.writeErrorResponse(r.Context(), w, h.s3h.errorCodes().ToAPIErr(ErrInternalError), r.URL)
			return
		} else if err != nil {
			panic(err) // forward other panic calls
		}
	}()
	h.handler.ServeHTTP(w, r)
}

// sseTLSHandler enforces certain rules for SSE requests which are made / must be made over TLS.
func (s3 *Handler) setSSETLSHandler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Deny SSE-C requests if not made over TLS
		if !s3.Config.IsTLS && (crypto.SSEC.IsRequested(r.Header) || crypto.SSECopy.IsRequested(r.Header)) {
			if r.Method == http.MethodHead {
				s3.writeErrorResponseHeadersOnly(w, s3.errorCodes().ToAPIErr(ErrInsecureSSECustomerRequest))
			} else {
				s3.writeErrorResponse(r.Context(), w, s3.errorCodes().ToAPIErr(ErrInsecureSSECustomerRequest), r.URL)
			}
			return
		}
		h.ServeHTTP(w, r)
	})
}
