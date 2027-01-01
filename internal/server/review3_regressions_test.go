package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseOriginCanonicalizesLikeBrowserOrigin(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://Example.COM:443", "https://example.com"},
		{"http://127.0.0.1:80", "http://127.0.0.1"},
		{"http://[::1]:9001", "http://[::1]:9001"},
		{"http://[::1]:80", "http://[::1]"},
		{"https://Example.COM:8443/", "https://example.com:8443"},
	}
	for _, tc := range cases {
		u, err := parseOrigin(tc.in)
		if err != nil {
			t.Fatalf("parseOrigin(%q) error: %v", tc.in, err)
		}
		got := u.Scheme + "://" + u.Host
		if got != tc.want {
			t.Fatalf("parseOrigin(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestManagementSettingsHomogeneousHTTPAndCanonicalOrigins(t *testing.T) {
	// 1. Mixed loopback HTTP Console + HTTPS S3 must be rejected (spec + Console parity).
	t.Setenv("OPENSTOR_CONSOLE_PUBLIC_URL", "http://127.0.0.1:9001")
	t.Setenv("OPENSTOR_CONSOLE_S3_PUBLIC_URL", "https://127.0.0.1:9000")
	t.Setenv("OPENSTOR_CONSOLE_TRUSTED_PROXIES", "")
	app := &App{openStorAddr: "127.0.0.1:9000", openStorPort: "9000", consoleAddr: "127.0.0.1:9001", consolePort: "9001"}
	if err := app.loadManagementSettings(); err == nil {
		t.Fatal("mixed loopback-HTTP Console and HTTPS S3 must be rejected")
	}

	// 2. Explicit loopback binds without any env URL overrides must succeed on plain HTTP.
	t.Setenv("OPENSTOR_CONSOLE_PUBLIC_URL", "")
	t.Setenv("OPENSTOR_CONSOLE_S3_PUBLIC_URL", "")
	app2 := &App{openStorAddr: "127.0.0.1:9000", openStorPort: "9000", consoleAddr: "127.0.0.1:9001", consolePort: "9001"}
	if err := app2.loadManagementSettings(); err != nil {
		t.Fatalf("loopback binds with no env origins should work out of the box: %v", err)
	}
	if app2.management.adminOrigin != "http://127.0.0.1:9001" || app2.management.s3Origin != "http://127.0.0.1:9000" || app2.management.corsOrigin != "http://127.0.0.1:9001" {
		t.Fatalf("unexpected derived loopback origins: %+v", app2.management)
	}

	// 3. HTTPS origins with default :443 and mixed-case host canonicalize for CORS.
	t.Setenv("OPENSTOR_CONSOLE_PUBLIC_URL", "https://Console.Example.COM:443")
	t.Setenv("OPENSTOR_CONSOLE_S3_PUBLIC_URL", "https://S3.Example.COM:443")
	t.Setenv("OPENSTOR_CONSOLE_TRUSTED_PROXIES", "127.0.0.1/32")
	app3 := &App{openStorAddr: "127.0.0.1:9000", openStorPort: "9000", consoleAddr: "127.0.0.1:9001", consolePort: "9001"}
	if err := app3.loadManagementSettings(); err != nil {
		t.Fatalf("HTTPS behind trusted proxy settings failed: %v", err)
	}
	if app3.management.corsOrigin != "https://console.example.com" || app3.management.s3Origin != "https://s3.example.com" {
		t.Fatalf("origins not canonicalized for browser CORS: admin=%q s3=%q", app3.management.corsOrigin, app3.management.s3Origin)
	}
}

func TestOIDCRateLimitsUseForwardedClientIPUnderTrustedProxies(t *testing.T) {
	proxies, err := parseTrustedProxies("127.0.0.1/32")
	if err != nil || len(proxies) == 0 {
		t.Fatalf("parseTrustedProxies: %v", err)
	}
	app := &App{}
	app.management.trustedProxies = proxies

	for i := 1; i <= 31; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/openstor/console/api/oidc/authorize/default", nil)
		req.RemoteAddr = "127.0.0.1:40000"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("10.1.0.%d", i))
		if !app.allowOIDCAuthorize(req) {
			t.Fatalf("distinct forwarded client IP 10.1.0.%d wrongly blocked by shared proxy IP", i)
		}
	}
	// Client 10.1.0.1 has 1 request so far; 29 more reach limit 30, 31st rejected.
	for i := 0; i < 29; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/openstor/console/api/oidc/authorize/default", nil)
		req.RemoteAddr = "127.0.0.1:40000"
		req.Header.Set("X-Forwarded-For", "10.1.0.1")
		if !app.allowOIDCAuthorize(req) {
			t.Fatalf("request %d for 10.1.0.1 unexpectedly blocked before limit 30", i+2)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/openstor/console/api/oidc/authorize/default", nil)
	req.RemoteAddr = "127.0.0.1:40000"
	req.Header.Set("X-Forwarded-For", "10.1.0.1")
	if app.allowOIDCAuthorize(req) {
		t.Fatal("31st request from same forwarded client IP 10.1.0.1 must be rate limited")
	}
}
