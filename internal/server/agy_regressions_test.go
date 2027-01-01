package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConsoleStaticTrailingSlashDeepRouteServesSPA(t *testing.T) {
	_, _, management, cleanup := setupConsoleV3ServerFixture(t)
	defer cleanup()

	for _, target := range []string{
		"http://localhost/openstor/console/browser/my-bucket/path/",
		"http://localhost/openstor/console/some/deep/route/",
	} {
		rec := httptest.NewRecorder()
		management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusOK || !strings.Contains(strings.ToLower(rec.Body.String()), "<html") {
			t.Fatalf("trailing-slash deep route %s must serve SPA index, got %d", target, rec.Code)
		}
	}

	// Missing asset paths with extensions must still be 404, not SPA HTML.
	for _, target := range []string{
		"http://localhost/openstor/console/static/missing.js",
		"http://localhost/openstor/console/missing-style.css",
	} {
		rec := httptest.NewRecorder()
		management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("missing asset %s must return 404, got %d", target, rec.Code)
		}
	}
}

func TestOIDCBackchannelWrongMethodReturns405(t *testing.T) {
	_, _, management, cleanup := setupConsoleV3ServerFixture(t)
	defer cleanup()
	rec := httptest.NewRecorder()
	management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost"+oidcBackchannelPrefix+"default", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("backchannel GET must return 405 with Allow: POST, got %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
}
