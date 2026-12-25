/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package s3api

import (
	"net/http"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/wildcard"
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

func (s3 *Handler) corsMiddlewareFiber() fiber.Handler {
	commonS3Headers := []string{
		xhttp.Date,
		xhttp.ETag,
		xhttp.ServerInfo,
		xhttp.Connection,
		xhttp.AcceptRanges,
		xhttp.ContentRange,
		xhttp.ContentEncoding,
		xhttp.ContentLength,
		xhttp.ContentType,
		xhttp.ContentDisposition,
		xhttp.LastModified,
		xhttp.ContentLanguage,
		xhttp.CacheControl,
		xhttp.RetryAfter,
		xhttp.AmzBucketRegion,
		xhttp.Expires,
		xhttp.IfMatch,
		xhttp.IfNoneMatch,
		conditionalWritesHeader,
		conditionalMatchWritesHeader,
		conditionalCopyWritesHeader,
		conditionalDeleteHeader,
		"X-Amz*",
		"x-amz*",
		"*",
	}
	base := cors.New(cors.Config{
		AllowOriginsFunc: func(origin string) bool {
			for _, allowedOrigin := range s3.APIConfig.GetCorsAllowOrigins() {
				if wildcard.MatchSimple(allowedOrigin, origin) {
					return true
				}
			}
			return false
		},
		AllowMethods: []string{
			http.MethodGet,
			http.MethodPut,
			http.MethodHead,
			http.MethodPost,
			http.MethodDelete,
			http.MethodOptions,
			http.MethodPatch,
		},
		AllowHeaders:     commonS3Headers,
		ExposeHeaders:    commonS3Headers,
		AllowCredentials: true,
	})
	return func(c fiber.Ctx) error {
		if c.Method() == fiber.MethodOptions &&
			c.Get(fiber.HeaderOrigin) != "" &&
			c.Get(fiber.HeaderAccessControlRequestMethod) == "" {
			c.Request().Header.Set(fiber.HeaderAccessControlRequestMethod, http.MethodGet)
		}
		return base(c)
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
