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

package s3api

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/gofiber/fiber/v3"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
)

// This file contains native Fiber re-implementations of the global middleware
// chain (originally net/http handlers in generic-handlers.go / auth-handler.go,
// listed in globalHandlers). Running them natively rather than through
// adaptor.HTTPMiddleware avoids materializing the request body: the adaptor's
// ConvertRequest -> PostBody copies the entire body into memory on the very
// first middleware, which defeated streaming uploads and inter-node REST data
// transfers. These native versions only inspect headers / URL, so the body
// stays a stream until the actual S3 (or REST) handler reads it.

// sharedRequestKey caches a non-buffering *http.Request for the duration of a
// request so the chain does not rebuild it per middleware.
type sharedRequestKey struct{}

// fiberSharedRequest returns a per-request *http.Request bridged from the Fiber
// context, built once and cached in Locals. The request body is wired to the
// fasthttp body stream (see fiberRequestBody) but is never read by the
// middleware chain, so no buffering occurs. Handlers and proxy paths build
// their own request instances and are the only readers of the body stream.
func (s3 *Handler) fiberSharedRequest(c fiber.Ctx) (*http.Request, error) {
	if v := c.Locals(sharedRequestKey{}); v != nil {
		return v.(*http.Request), nil
	}
	r, err := s3.fiberRequest(c)
	if err != nil {
		return nil, err
	}
	c.Locals(sharedRequestKey{}, r)
	return r, nil
}

// 1. filterReservedMetadata
func (s3 *Handler) filterReservedMetadataFiber(c fiber.Ctx) error {
	r, err := s3.fiberSharedRequest(c)
	if err != nil {
		return err
	}
	if s3.containsReservedMetadata(r.Header) {
		s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(ErrUnsupportedMetadata))
		return nil
	}
	return c.Next()
}

// 2. setSSETLSHandler
func (s3 *Handler) setSSETLSHandlerFiber(c fiber.Ctx) error {
	r, err := s3.fiberSharedRequest(c)
	if err != nil {
		return err
	}
	if !s3.Config.IsTLS && (crypto.SSEC.IsRequested(r.Header) || crypto.SSECopy.IsRequested(r.Header)) {
		if r.Method == http.MethodHead {
			s3.writeErrorResponseHeadersOnlyFiber(c, s3.errorCodes().ToAPIErr(ErrInsecureSSECustomerRequest))
		} else {
			s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(ErrInsecureSSECustomerRequest))
		}
		return nil
	}
	return c.Next()
}

// 3. setAuthHandler
func (s3 *Handler) setAuthHandlerFiber(c fiber.Ctx) error {
	r, err := s3.fiberSharedRequest(c)
	if err != nil {
		return err
	}
	aType := s3.getRequestAuthType(r)
	if s3.isSupportedS3AuthType(aType) {
		return c.Next()
	} else if aType == authTypeJWT {
		if _, _, authErr := s3.authenticateBearerRequest(r); authErr != nil {
			c.Status(http.StatusUnauthorized)
			return c.SendString(authErr.Error())
		}
		return c.Next()
	} else if aType == authTypeSTS {
		return c.Next()
	}
	s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(ErrSignatureVersionNotSupported))
	atomic.AddUint64(&s3.HTTPStats.rejectedRequestsAuth, 1)
	return nil
}

// 4. setTimeValidityHandler
func (s3 *Handler) setTimeValidityHandlerFiber(c fiber.Ctx) error {
	r, err := s3.fiberSharedRequest(c)
	if err != nil {
		return err
	}
	aType := s3.getRequestAuthType(r)
	if aType == authTypeSigned || aType == authTypeStreamingSigned {
		amzDate, errCode := s3.parseAmzDateHeader(r)
		if errCode != ErrNone {
			s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(errCode))
			atomic.AddUint64(&s3.HTTPStats.rejectedRequestsTime, 1)
			return nil
		}
		curTime := types.UTCNow()
		if curTime.Sub(amzDate) > globalMaxSkewTime || amzDate.Sub(curTime) > globalMaxSkewTime {
			s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(ErrRequestTimeTooSkewed))
			atomic.AddUint64(&s3.HTTPStats.rejectedRequestsTime, 1)
			return nil
		}
	}
	return c.Next()
}

// 6. setReservedBucketHandler
func (s3 *Handler) setReservedBucketHandlerFiber(c fiber.Ctx) error {
	r, err := s3.fiberSharedRequest(c)
	if err != nil {
		return err
	}
	bucketName, _ := s3.request2BucketObjectName(r)
	if types.IsOpenStorReservedBucket(bucketName) || types.IsOpenStorMetaBucket(bucketName) {
		if !s3.guessIsRPCReq(r) && !s3.guessIsHealthCheckReq(r) && !s3.guessIsMetricsReq(r) && !s3.isAdminReq(r) {
			s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(ErrAllAccessDisabled))
			return nil
		}
	}
	return c.Next()
}

// 8. setCrossDomainPolicy
func (s3 *Handler) setCrossDomainPolicyFiber(c fiber.Ctx) error {
	if c.Path() == crossDomainXMLEntity {
		return c.Send([]byte(crossDomainXML))
	}
	return c.Next()
}

// 9. setRequestHeaderSizeLimitHandler
func (s3 *Handler) setRequestHeaderSizeLimitHandlerFiber(c fiber.Ctx) error {
	r, err := s3.fiberSharedRequest(c)
	if err != nil {
		return err
	}
	if s3.isHTTPHeaderSizeTooLarge(r.Header) {
		s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(ErrMetadataTooLarge))
		atomic.AddUint64(&s3.HTTPStats.rejectedRequestsHeader, 1)
		return nil
	}
	return c.Next()
}

// 10. setRequestSizeLimitHandler is intentionally omitted: the equivalent body
// size cap is enforced by fiber's BodyLimit (set to requestMaxBodySize in
// newFiberApp), which rejects oversized bodies at the fasthttp layer. Wrapping
// the body with a MaxBytesReader here would force the stream to materialize.

// 11. setHTTPStatsHandler meters incoming/outgoing traffic. To preserve
// streaming it does not wrap the body with a metering ReadCloser (which would
// hold a reference forcing buffering); instead it approximates input bytes from
// Content-Length and output bytes from the response body length / Content-Length.
// For streamed responses the measurement is deferred to stream completion so it
// reflects the full transfer, matching the net/http metering window.
func (s3 *Handler) setHTTPStatsHandlerFiber(c fiber.Ctx) error {
	err := c.Next()

	inputBytes := int64(c.Request().Header.ContentLength())
	if inputBytes < 0 {
		inputBytes = 0
	}
	// Content-Length is -1 (clamped to 0 above) for chunked / aws-chunked
	// streaming-signature uploads. By the time c.Next() returns the handler has
	// consumed the request body, so prefer the actual number of bytes read,
	// which accurately reflects incoming traffic for those uploads.
	if read := s3.requestInputBytesRead(c); read > inputBytes {
		inputBytes = read
	}
	reserved := strings.HasPrefix(c.Path(), openstorReservedBucketPath)
	record := func(out int64) {
		if out < 0 {
			out = 0
		}
		if reserved {
			s3.ConnStats.incInputBytes(int(inputBytes))
			s3.ConnStats.incOutputBytes(int(out))
		} else {
			s3.ConnStats.incS3InputBytes(int(inputBytes))
			s3.ConnStats.incS3OutputBytes(int(out))
		}
	}

	if sc := s3.streamCompletionOf(c); sc != nil {
		outLen := int64(c.Response().Header.ContentLength())
		sc.add(func() { record(outLen) })
		return err
	}
	record(int64(len(c.Response().Body())))
	return err
}

// 12. setRequestValidityHandler
func (s3 *Handler) setRequestValidityHandlerFiber(c fiber.Ctx) error {
	r, err := s3.fiberSharedRequest(c)
	if err != nil {
		return err
	}
	if types.HasBadPathComponent(r.URL.Path) {
		s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(ErrInvalidResourceName))
		atomic.AddUint64(&s3.HTTPStats.rejectedRequestsInvalid, 1)
		return nil
	}
	for _, vv := range r.URL.Query() {
		for _, v := range vv {
			if types.HasBadPathComponent(v) {
				s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(ErrInvalidResourceName))
				atomic.AddUint64(&s3.HTTPStats.rejectedRequestsInvalid, 1)
				return nil
			}
		}
	}
	if s3.hasMultipleAuth(r) {
		s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(ErrInvalidRequest))
		atomic.AddUint64(&s3.HTTPStats.rejectedRequestsInvalid, 1)
		return nil
	}
	return c.Next()
}

// fiberForwardRequest proxies the current request to host via globalForwarder,
// streaming the body (no buffering). It clears any response headers set by the
// chain so far, mirroring the net/http handler.
func (s3 *Handler) fiberForwardRequest(c fiber.Ctx, host string) error {
	r, err := s3.fiberRequest(c)
	if err != nil {
		return err
	}
	r = s3.setURLVarsOnRequest(r, s3.allPathParams(c))
	r.URL.Scheme = "http"
	if s3.Config.IsTLS {
		r.URL.Scheme = "https"
	}
	r.URL.Host = host

	c.Response().Header.Reset()
	w := s3.newFiberResponseWriter(c)
	s3.Forwarder.ServeHTTP(w, r)
	w.finalize()
	return nil
}

// 16. setRedirectHandler
func (s3 *Handler) setRedirectHandlerFiber(c fiber.Ctx) error {
	r, err := s3.fiberSharedRequest(c)
	if err != nil {
		return err
	}
	if !s3.shouldProxy() || s3.guessIsRPCReq(r) ||
		s3.guessIsHealthCheckReq(r) || s3.guessIsMetricsReq(r) || s3.isAdminReq(r) {
		return c.Next()
	}
	// If this server is still initializing, proxy the request to any other
	// online server to avoid 503 for incoming API calls.
	if idx := s3.getOnlineProxyEndpointIdx(); idx >= 0 {
		return s3.fiberProxyRequest(c, s3.Config.ProxyEndpoints[idx])
	}
	return c.Next()
}

// fiberProxyRequest proxies the current request to the given proxy endpoint,
// streaming the body. proxyRequest clears the writer headers itself; we reset
// the fasthttp response header too so chain-set headers do not leak.
func (s3 *Handler) fiberProxyRequest(c fiber.Ctx, ep types.ProxyEndpoint) error {
	r, err := s3.fiberRequest(c)
	if err != nil {
		return err
	}
	r = s3.setURLVarsOnRequest(r, s3.allPathParams(c))
	c.Response().Header.Reset()
	w := s3.newFiberResponseWriter(c)
	s3.proxyRequest(context.TODO(), w, r, ep)
	w.finalize()
	return nil
}
