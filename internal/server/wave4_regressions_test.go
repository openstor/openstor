package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
)

func TestOIDCRateClientIPOnlyTrustsValidatedImmediateProxyAndRightmostUntrusted(t *testing.T) {
	proxies, err := parseTrustedProxies("127.0.0.1/32,10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	app := &App{}
	app.management.trustedProxies = proxies

	// Untrusted direct client supplies XFF -> must ignore XFF and use RemoteAddr.
	r1 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	r1.RemoteAddr = "203.0.113.50:4444"
	r1.Header.Set("X-Forwarded-For", "198.51.100.1")
	if got := app.oidcRateClientIP(r1); got != "203.0.113.50" {
		t.Fatalf("untrusted source IP spoofed rate key via XFF: got %q", got)
	}

	// Trusted immediate proxy appends real client on the RIGHT; leftmost value was client-supplied.
	r2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	r2.RemoteAddr = "127.0.0.1:4444"
	r2.Header.Set("X-Forwarded-For", "198.51.100.200, 203.0.113.20")
	if got := app.oidcRateClientIP(r2); got != "203.0.113.20" {
		t.Fatalf("expected rightmost untrusted hop 203.0.113.20, got %q", got)
	}

	// Trusted proxy chain: client (198.51.100.99), intermediate trusted proxy (10.0.0.5), immediate proxy (127.0.0.1).
	r3 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	r3.RemoteAddr = "127.0.0.1:4444"
	r3.Header.Set("X-Forwarded-For", "198.51.100.99, 10.0.0.5")
	if got := app.oidcRateClientIP(r3); got != "198.51.100.99" {
		t.Fatalf("expected untrusted client after skipping trusted chain hops, got %q", got)
	}
}

func TestBackchannelRateLimitReturns429WithRetryAfter(t *testing.T) {
	rt := &App{}
	for i := 1; i <= 60; i++ {
		req := httptest.NewRequest(http.MethodPost, "http://localhost"+oidcBackchannelPrefix+"default", strings.NewReader("bad=1"))
		req.RemoteAddr = "198.51.100.10:50000"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		rt.serveOIDCBackchannelLogout(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d hit rate limit before 60/min", i)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "http://localhost"+oidcBackchannelPrefix+"default", strings.NewReader("bad=1"))
	req.RemoteAddr = "198.51.100.10:50000"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	rt.serveOIDCBackchannelLogout(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("61st BCL request expected 429 Retry-After:1 no-store, got %d hdr=%v", rec.Code, rec.Header())
	}
}

func TestParseOriginRejectsAmbiguousHostAndCompressesIPv6(t *testing.T) {
	u, err := parseOrigin("http://[0:0:0:0:0:0:0:1]:9001")
	if err != nil || u.Scheme+"://"+u.Host != "http://[::1]:9001" {
		t.Fatalf("expanded IPv6 not compressed: u=%v err=%v", u, err)
	}
	for _, bad := range []string{"https://127.1", "https://0x7f000001", "https://bücher.de"} {
		if _, err := parseOrigin(bad); err == nil {
			t.Fatalf("expected non-canonical host %q to be rejected (use IPv4 dotted quad or punycode)", bad)
		}
	}
	u2, err := parseOrigin("https://xn--bcher-kva.de")
	if err != nil || u2.Host != "xn--bcher-kva.de" {
		t.Fatalf("valid punycode origin rejected: %v", err)
	}
}

func TestConfiguredListenerOriginLowercasesHostnameAndConfigRetriableTimeout(t *testing.T) {
	t.Setenv("OPENSTOR_CONSOLE_PUBLIC_URL", "")
	t.Setenv("OPENSTOR_CONSOLE_S3_PUBLIC_URL", "")
	t.Setenv("OPENSTOR_CONSOLE_TRUSTED_PROXIES", "")
	app := &App{openStorAddr: "s3.Example.COM:9000", openStorPort: "9000", consoleAddr: "Console.Example.COM:9001", consolePort: "9001"}
	app.isTLS = true
	app.consoleIsTLS = true
	if err := app.loadManagementSettings(); err != nil {
		t.Fatalf("loadManagementSettings: %v", err)
	}
	if app.management.corsOrigin != "https://console.example.com:9001" || app.management.s3Origin != "https://s3.example.com:9000" {
		t.Fatalf("derived origins host not lowercased: %+v", app.management)
	}
	if !configRetriableErrors(storagelock.OperationTimedOut{}) {
		t.Fatal("OperationTimedOut must be retriable so transient provider lock timeout retries in Init")
	}
	_ = context.Background
}

func TestEmbeddedRootIconsServe200OnManagementListener(t *testing.T) {
	_, _, management, cleanup := setupConsoleV3ServerFixture(t)
	defer cleanup()
	for _, icon := range []string{"/openstor/console/icon16.png", "/openstor/console/icon32.png"} {
		rec := httptest.NewRecorder()
		management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost"+icon, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("embedded icon %s must return 200, got %d", icon, rec.Code)
		}
	}
}
