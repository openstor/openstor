/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package s3api

import (
	"net/http"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

func (s3 *Handler) criticalErrorHandlerFiber(c fiber.Ctx) error {
	defer func() {
		if err := recover(); err == logger.ErrCritical {
			s3.writeErrorResponseFiber(c.Context(), c, s3.errorCodes().ToAPIErr(ErrInternalError))
		} else if err != nil {
			panic(err)
		}
	}()
	return c.Next()
}

const s3CORSAllowHeaders = "Authorization, Content-Type, Content-MD5, Content-Length, Content-Disposition, Content-Encoding, Content-Language, Cache-Control, Expires, Range, If-Match, If-None-Match, If-Modified-Since, If-Unmodified-Since, X-Amz-Date, X-Amz-Security-Token, X-Amz-Content-Sha256, X-Amz-User-Agent, amz-sdk-invocation-id, amz-sdk-request, X-Amz-Acl, X-Amz-Bucket-Object-Lock-*, X-Amz-Copy-Source, X-Amz-Copy-Source-Range, X-Amz-Copy-Source-If-Match, X-Amz-Copy-Source-If-None-Match, X-Amz-Copy-Source-If-Modified-Since, X-Amz-Copy-Source-If-Unmodified-Since, X-Amz-Copy-Source-Version-Id, X-Amz-Metadata-Directive, X-Amz-Tagging, X-Amz-Tagging-Directive, X-Amz-Storage-Class, X-Amz-Website-Redirect-Location, X-Amz-Server-Side-Encryption, X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id, X-Amz-Server-Side-Encryption-Customer-Algorithm, X-Amz-Server-Side-Encryption-Customer-Key, X-Amz-Server-Side-Encryption-Customer-Key-Md5, X-Amz-Copy-Source-Server-Side-Encryption-Customer-Algorithm, X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key, X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key-Md5, X-Amz-Checksum-Algorithm, X-Amz-Checksum-Crc32, X-Amz-Checksum-Crc32C, X-Amz-Checksum-Crc64Nvme, X-Amz-Checksum-Sha1, X-Amz-Checksum-Sha256, X-Amz-Sdk-Checksum-Algorithm, X-Amz-Trailer, X-Amz-Decoded-Content-Length, X-Amz-Object-Lock-Mode, X-Amz-Object-Lock-Retain-Until-Date, X-Amz-Object-Lock-Legal-Hold, X-Amz-Object-Lock-Governance-Bypass, X-Amz-Bypass-Governance-Retention, X-Amz-Meta-*, X-Amz-Grant-Read, X-Amz-Grant-Write, X-Amz-Grant-Read-Acp, X-Amz-Grant-Write-Acp, X-Amz-Grant-Full-Control, X-Amz-Expected-Bucket-Owner, X-Amz-Request-Payer, X-Amz-Expires, X-Amz-SignedHeaders, X-Amz-Algorithm, X-Amz-Credential, X-Amz-Signature, X-Amz-If-None-Match, X-OpenStor-*"

const s3CORSExposeHeaders = "ETag, x-amz-request-id, x-amz-id-2, x-amz-version-id, x-amz-delete-marker, x-amz-object-lock-mode, x-amz-object-lock-retain-until-date, x-amz-object-lock-legal-hold, x-amz-expiration, x-amz-restore, x-amz-mp-parts-count, x-amz-copy-source-version-id, x-amz-tagging-count, x-amz-server-side-encryption, x-amz-bucket-region, x-amz-checksum-crc32, x-amz-checksum-crc32c, x-amz-checksum-crc64nvme, x-amz-checksum-sha1, x-amz-checksum-sha256, X-OpenStor-Conditional-Writes, X-OpenStor-Conditional-Match, X-OpenStor-Conditional-Copy, X-OpenStor-Conditional-Delete, Accept-Ranges, Content-Range, Content-Disposition"

// s3CORSExposePrefixes identifies concrete response header prefixes (such as
// user metadata x-amz-meta-*) that are exposed to the browser by enumerating the
// response's actual header names after the handler runs, since browsers do not
// treat a literal "x-amz-meta-*" entry as a wildcard.
var s3CORSExposePrefixes = []string{"x-amz-meta-", "x-amz-checksum-"}

// s3CORSAllowedExactHeaders is the lowercase set of concrete allowed request
// headers. Prefix-wildcard entries in s3CORSAllowHeaders are handled separately
// by s3CORSAllowedPrefixes because browsers do not treat "X-Amz-Meta-*" as a
// wildcard.
var s3CORSAllowedExactHeaders = func() map[string]bool {
	out := make(map[string]bool)
	for _, h := range strings.Split(s3CORSAllowHeaders, ",") {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.HasSuffix(h, "*") {
			continue
		}
		out[h] = true
	}
	return out
}()

var s3CORSAllowedPrefixes = []string{"x-amz-meta-", "x-amz-bucket-object-lock-", "x-openstor-"}

// s3CORSHeaderAllowed reports whether a requested header name is allowed either
// as a concrete name or via a server-side prefix rule.
func s3CORSHeaderAllowed(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	if s3CORSAllowedExactHeaders[lower] {
		return true
	}
	for _, prefix := range s3CORSAllowedPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func (s3 *Handler) corsMiddlewareFiber() fiber.Handler {
	allowedOrigin := s3.Config.ConsoleOrigin
	allowedMethods := map[string]bool{
		http.MethodGet: true, http.MethodPut: true, http.MethodHead: true,
		http.MethodPost: true, http.MethodDelete: true, http.MethodOptions: true,
	}
	return func(c fiber.Ctx) error {
		origin := c.Get(fiber.HeaderOrigin)
		if origin == "" || allowedOrigin == "" || origin != allowedOrigin {
			if c.Method() == fiber.MethodOptions && origin != "" {
				c.Status(http.StatusForbidden)
				return nil
			}
			return c.Next()
		}
		c.Response().Header.Add("Vary", "Origin")
		c.Set("Access-Control-Allow-Origin", origin)
		if c.Method() == fiber.MethodOptions {
			reqMethod := c.Get("Access-Control-Request-Method")
			if reqMethod == "" {
				reqMethod = http.MethodGet
			}
			if !allowedMethods[reqMethod] {
				c.Status(http.StatusForbidden)
				return nil
			}
			// Validate each requested header against the exact allow set and the
			// server-side prefix rules, then echo back the concrete allowed names.
			// Browsers do not treat "X-Amz-Meta-*" as a wildcard, so a literal
			// prefix pattern must never be returned verbatim.
			var allowHeaders []string
			for _, h := range strings.Split(c.Get("Access-Control-Request-Headers"), ",") {
				h = strings.TrimSpace(h)
				if h == "" {
					continue
				}
				if !s3CORSHeaderAllowed(h) {
					c.Status(http.StatusForbidden)
					return nil
				}
				allowHeaders = append(allowHeaders, h)
			}
			c.Set("Access-Control-Allow-Methods", "GET, PUT, HEAD, POST, DELETE, OPTIONS")
			if len(allowHeaders) > 0 {
				c.Set("Access-Control-Allow-Headers", strings.Join(allowHeaders, ", "))
			}
			c.Set("Access-Control-Max-Age", "600")
			c.Status(http.StatusNoContent)
			return nil
		}
		// Run the handler first so we can enumerate the concrete response headers
		// (including x-amz-meta-* and checksum headers) to expose.
		if err := c.Next(); err != nil {
			return err
		}
		expose := []string{s3CORSExposeHeaders}
		seen := make(map[string]bool)
		for _, h := range strings.Split(s3CORSExposeHeaders, ",") {
			seen[strings.ToLower(strings.TrimSpace(h))] = true
		}
		c.Response().Header.VisitAll(func(k, _ []byte) {
			key := strings.ToLower(string(k))
			if seen[key] {
				return
			}
			for _, prefix := range s3CORSExposePrefixes {
				if strings.HasPrefix(key, prefix) {
					seen[key] = true
					expose = append(expose, string(k))
					return
				}
			}
		})
		c.Set("Access-Control-Expose-Headers", strings.Join(expose, ", "))
		return nil
	}
}

func (s3 *Handler) addSecurityHeadersFiber(c fiber.Ctx) error {
	c.Set("X-XSS-Protection", "1; mode=block")
	c.Set("Content-Security-Policy", "block-all-mixed-content")
	return c.Next()
}

func (s3 *Handler) addCustomHeadersFiber(c fiber.Ctx) error {
	c.Set(xhttp.AmzRequestID, s3.mustGetRequestID(types.UTCNow()))
	return c.Next()
}

// Middleware returns the ordered S3 protocol middleware chain.
func (s3 *Handler) Middleware() []fiber.Handler {
	return []fiber.Handler{
		s3.filterReservedMetadataFiber,
		s3.setSSETLSHandlerFiber,
		s3.setAuthHandlerFiber,
		s3.setTimeValidityHandlerFiber,
		s3.setReservedBucketHandlerFiber,
		s3.setCrossDomainPolicyFiber,
		s3.setRequestHeaderSizeLimitHandlerFiber,
		s3.setHTTPStatsHandlerFiber,
		s3.setRequestValidityHandlerFiber,
		s3.addSecurityHeadersFiber,
		s3.addCustomHeadersFiber,
		s3.setRedirectHandlerFiber,
	}
}

// NewFiberApp constructs a Fiber application with S3 protocol defaults and
// configuration-body deadline middleware.
func (s3 *Handler) NewFiberApp() *fiber.App {
	app := fiber.New(fiber.Config{
		BodyLimit:         int(requestMaxBodySize),
		ReadBufferSize:    maxHeaderSize,
		UnescapePath:      false,
		ServerHeader:      "OpenStor",
		StreamRequestBody: true,
	})
	app.Server().HeaderReceived = s3.configurationRequestConfig
	app.Use(s3.configurationReadDeadlineFiber)
	return app
}

// InstallMiddleware installs the critical-error, CORS and S3 middleware chain.
func (s3 *Handler) InstallMiddleware(app *fiber.App) {
	app.Use(s3.criticalErrorHandlerFiber)
	app.Use(s3.corsMiddlewareFiber())
	for _, h := range s3.Middleware() {
		app.Use(h)
	}
}

// RegisterRoutes registers the STS and S3 routers on app.
func (s3 *Handler) RegisterRoutes(app *fiber.App) {
	s3.registerSTSRouterFiber(app)
	s3.registerAPIRouterFiber(app)
}
