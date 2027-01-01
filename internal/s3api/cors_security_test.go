// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package s3api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
)

func TestCorsPreflightValidatesConcreteHeaders(t *testing.T) {
	const origin = "https://console.example.com"
	h := currentHandler()
	h.Config.ConsoleOrigin = origin
	app := fiber.New()
	app.Use(h.corsMiddlewareFiber())
	app.Options("/*", func(c fiber.Ctx) error { return c.SendStatus(http.StatusOK) })

	// Allowed metadata header via server-side prefix rule is echoed concretely,
	// not as a literal "X-Amz-Meta-*" wildcard.
	req := httptest.NewRequest(http.MethodOptions, "/", nil)
	req.Header.Set("Origin", origin)
	req.Header.Set("Access-Control-Request-Method", http.MethodPut)
	req.Header.Set("Access-Control-Request-Headers", "Authorization, x-amz-meta-owner")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 preflight, got %d", resp.StatusCode)
	}
	allow := resp.Header.Get("Access-Control-Allow-Headers")
	if !strings.Contains(allow, "x-amz-meta-owner") || strings.Contains(strings.ToLower(allow), "*") {
		t.Fatalf("preflight allow-headers must be concrete names without wildcards: %q", allow)
	}

	// Disallowed custom header is rejected with 403.
	bad := httptest.NewRequest(http.MethodOptions, "/", nil)
	bad.Header.Set("Origin", origin)
	bad.Header.Set("Access-Control-Request-Method", http.MethodPut)
	bad.Header.Set("Access-Control-Request-Headers", "X-Evil-Header")
	badResp, err := app.Test(bad)
	if err != nil {
		t.Fatal(err)
	}
	defer badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed header, got %d", badResp.StatusCode)
	}
}

func TestBucketCorsWriteRoutesNotRegistered(t *testing.T) {
	src, err := os.ReadFile("fiber_api_router.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, forbidden := range []string{"putbucketcors", "deletebucketcors", "PutBucketCorsHandler", "DeleteBucketCorsHandler"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("unimplemented per-bucket CORS write route/handler %s must not be registered", forbidden)
		}
	}
	if !strings.Contains(text, `"getbucketcors"`) || !strings.Contains(text, "http.MethodGet") {
		t.Fatal("compatibility GET getbucketcors route expected on S3 listener")
	}
}
