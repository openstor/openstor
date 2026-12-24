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
	"context"
	"fmt"
	"strconv"

	"github.com/gofiber/fiber/v3"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

func (s3 *Handler) writeResponseFiber(c fiber.Ctx, statusCode int, response []byte, mType MimeType) {
	s3.setCommonHeadersFiber(c)
	if mType != MimeNone {
		c.Set(xhttp.ContentType, string(mType))
	}
	c.Set(xhttp.ContentLength, strconv.Itoa(len(response)))
	c.Status(statusCode)
	if response != nil {
		_, _ = c.Write(response)
	}
}

//nolint:unused
func (s3 *Handler) writeSuccessResponseJSONFiber(c fiber.Ctx, response []byte) {
	s3.writeResponseFiber(c, fiber.StatusOK, response, MimeJSON)
}

//nolint:unused
func (s3 *Handler) writeSuccessResponseXMLFiber(c fiber.Ctx, response []byte) {
	s3.writeResponseFiber(c, fiber.StatusOK, response, MimeXML)
}

//nolint:unused
func (s3 *Handler) writeSuccessNoContentFiber(c fiber.Ctx) {
	s3.writeResponseFiber(c, fiber.StatusNoContent, nil, MimeNone)
}

//nolint:unused
func (s3 *Handler) writeRedirectSeeOtherFiber(c fiber.Ctx, location string) {
	c.Set(xhttp.Location, location)
	s3.writeResponseFiber(c, fiber.StatusSeeOther, nil, MimeNone)
}

//nolint:unused
func (s3 *Handler) writeSuccessResponseHeadersOnlyFiber(c fiber.Ctx) {
	s3.writeResponseFiber(c, fiber.StatusOK, nil, MimeNone)
}

func (s3 *Handler) writeErrorResponseFiber(ctx context.Context, c fiber.Ctx, err APIError) {
	reqURL := s3.requestURL(c)
	switch err.Code {
	case "SlowDown", "XOpenStorServerNotInitialized", "XOpenStorReadQuorum", "XOpenStorWriteQuorum":
		c.Set(xhttp.RetryAfter, "120")
	case "InvalidRegion":
		err.Description = fmt.Sprintf("Region does not match; expecting '%s'.", s3.Config.ServerRegion)
	case "AuthorizationHeaderMalformed":
		err.Description = fmt.Sprintf("The authorization header is malformed; the region is wrong; expecting '%s'.", s3.Config.ServerRegion)
	}

	errorResponse := s3.getAPIErrorResponse(ctx, err, reqURL.Path,
		s3.fiberRequestID(c), s3.Config.DeploymentID)
	encodedErrorResponse := s3.encodeResponse(errorResponse)
	s3.writeResponseFiber(c, err.HTTPStatusCode, encodedErrorResponse, MimeXML)
}

func (s3 *Handler) writeErrorResponseHeadersOnlyFiber(c fiber.Ctx, err APIError) {
	s3.writeResponseFiber(c, err.HTTPStatusCode, nil, MimeNone)
}

func (s3 *Handler) writeErrorResponseStringFiber(_ context.Context, c fiber.Ctx, err APIError) {
	s3.writeResponseFiber(c, err.HTTPStatusCode, []byte(err.Description), MimeNone)
}

func (s3 *Handler) writeErrorResponseJSONFiber(ctx context.Context, c fiber.Ctx, err APIError) {
	reqURL := s3.requestURL(c)
	errorResponse := s3.getAPIErrorResponse(ctx, err, reqURL.Path, s3.fiberRequestID(c), s3.Config.DeploymentID)
	encodedErrorResponse := s3.encodeResponseJSON(errorResponse)
	s3.writeResponseFiber(c, err.HTTPStatusCode, encodedErrorResponse, MimeJSON)
}

func (s3 *Handler) setCommonHeadersFiber(c fiber.Ctx) {
	c.Set(xhttp.ServerInfo, "OpenStor")
	if s3.conditionalWritesSupported() {
		c.Set(conditionalWritesHeader, "v1")
	}
	if s3.conditionalMatchWritesSupported() {
		c.Set(conditionalMatchWritesHeader, "v1")
	}
	if s3.conditionalCopyWritesSupported() {
		c.Set(conditionalCopyWritesHeader, "v1")
	}
	if s3.conditionalDeleteSupported() {
		c.Set(conditionalDeleteHeader, "v1")
	}
	if region := s3.Config.ServerRegion; region != "" {
		c.Set(xhttp.AmzBucketRegion, region)
	}
	c.Set(xhttp.AcceptRanges, "bytes")

	// Strip confidential encryption material from the response, mirroring the
	// net/http setCommonHeaders -> crypto.RemoveSensitiveHeaders behavior. Keep
	// these keys in sync with crypto.RemoveSensitiveHeaders. Operate on the
	// response pointer's header field directly (copying it into a local would
	// make Del a no-op).
	resp := c.Response()
	resp.Header.Del(xhttp.AmzServerSideEncryptionCustomerKey)
	resp.Header.Del(xhttp.AmzServerSideEncryptionCopyCustomerKey)
	resp.Header.Del(xhttp.AmzMetaUnencryptedContentLength)
	resp.Header.Del(xhttp.AmzMetaUnencryptedContentMD5)
}
