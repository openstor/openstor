package server

import (
	"net"
	"net/http/httptest"
	"testing"
)

func TestOIDCRateClientIPParsesHostPortAndRightmostUntrustedHop(t *testing.T) {
	_, cidr, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	rt := &App{management: managementSettings{trustedProxies: []*net.IPNet{cidr}}}

	cases := []struct {
		name       string
		remoteAddr string
		xff        string
		want       string
	}{
		{"ipv4 hostport xff", "10.0.0.1:1234", "198.51.100.7:5678", "198.51.100.7"},
		{"ipv6 hostport xff", "10.0.0.1:1234", "[2001:db8::5]:443", "2001:db8::5"},
		{"chain skips trusted rightmost", "10.0.0.1:1234", "9.9.9.9:1, 198.51.100.9:8443, 10.0.0.2:80", "198.51.100.9"},
		{"untrusted direct peer ignores xff", "203.0.113.5:443", "1.1.1.1:80", "203.0.113.5"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/openstor/console/api/oidc/default/logout", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			if got := rt.oidcRateClientIP(req); got != tc.want {
				t.Fatalf("oidcRateClientIP = %q, want %q", got, tc.want)
			}
		})
	}
}
