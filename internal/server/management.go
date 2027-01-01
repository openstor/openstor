/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/config"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/certs"
	"github.com/openstor/openstor/pkg/env"
)

const consoleRuntimeConfigPath = "/openstor/console/runtime-config.json"

type managementSettings struct {
	adminOrigin            string
	corsOrigin             string
	s3Origin               string
	stsOrigin              string
	sessionDurationSeconds int
	trustedProxies         []*net.IPNet
	publicHost             string
}

type runtimeBootstrapResponse struct {
	AdminURL               string               `json:"adminUrl"`
	S3URL                  string               `json:"s3Url"`
	STSURL                 string               `json:"stsUrl"`
	SessionDurationSeconds int                  `json:"sessionDurationSeconds"`
	DeploymentID           string               `json:"deploymentId"`
	Region                 string               `json:"region"`
	Version                string               `json:"version"`
	ReleaseTag             string               `json:"releaseTag"`
	Capabilities           runtimeBootstrapCaps `json:"capabilities"`
}

type runtimeBootstrapCaps struct {
	FS                  bool                  `json:"fs"`
	Erasure             bool                  `json:"erasure"`
	DistributedErasure  bool                  `json:"distributedErasure"`
	MultiPool           bool                  `json:"multiPool"`
	ConditionalWrites   bool                  `json:"conditionalWrites"`
	LifecycleTransition bool                  `json:"lifecycleTransition"`
	OIDCProviders       []runtimeOIDCProvider `json:"oidcProviders,omitempty"`
}

type runtimeOIDCProvider struct {
	ProviderID  string `json:"provider_id"`
	DisplayName string `json:"display_name"`
}

func isLiteralLoopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func parseOrigin(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	if u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("public URL must be a plain origin without path, query, fragment or userinfo")
	}
	// Canonicalize origin like browser URL.origin: lowercase scheme and host,
	// strip scheme-default ports, and bracket bare IPv6 hosts so CORS exact-origin
	// string comparison always matches the browser's Origin header.
	u.Scheme = strings.ToLower(u.Scheme)
	hostname := strings.ToLower(u.Hostname())
	for _, r := range hostname {
		if r > 127 {
			return nil, errors.New("public URL host must be ASCII (use punycode for IDN names)")
		}
	}
	if parsedIP := net.ParseIP(hostname); parsedIP != nil {
		hostname = parsedIP.String()
	} else if isNumericDotHost(hostname) || isHexIPv4Shorthand(hostname) {
		return nil, errors.New("public URL IPv4 host must use full dotted-quad notation")
	}
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		u.Host = net.JoinHostPort(hostname, port)
	} else if strings.Contains(hostname, ":") {
		u.Host = "[" + hostname + "]"
	} else {
		u.Host = hostname
	}
	u.Path = ""
	return u, nil
}

func isHexIPv4Shorthand(host string) bool {
	if !(strings.HasPrefix(host, "0x") || strings.HasPrefix(host, "0X")) {
		return false
	}
	for _, r := range host[2:] {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return len(host) > 2
}

func isNumericDotHost(host string) bool {
	hasDigit := false
	for _, r := range host {
		if r >= '0' && r <= '9' {
			hasDigit = true
			continue
		}
		if r != '.' {
			return false
		}
	}
	return hasDigit
}

func urlPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func validateLoopbackHTTPOrigin(u *url.URL, listenerPort string, label string) error {
	if u == nil {
		return nil
	}
	if u.Scheme != "http" {
		return nil
	}
	if !isLiteralLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%s may use http only for a literal loopback host", label)
	}
	if listenerPort != "" && listenerPort != "0" && urlPort(u) != listenerPort {
		return fmt.Errorf("%s http loopback port must match the configured listener port %s", label, listenerPort)
	}
	return nil
}

func parseTrustedProxies(raw string) ([]*net.IPNet, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []*net.IPNet
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, errors.New("empty trusted proxy entry")
		}
		if _, ipNet, err := net.ParseCIDR(entry); err == nil {
			out = append(out, ipNet)
			continue
		}
		ip := net.ParseIP(entry)
		if ip == nil {
			return nil, fmt.Errorf("invalid trusted proxy %q", entry)
		}
		bits := 128
		if ip.To4() != nil {
			bits = 32
		}
		out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return out, nil
}

func parseConsoleSessionDuration() (int, error) {
	raw := strings.TrimSpace(env.Get(config.EnvConsoleSessionDuration, ""))
	if raw == "" {
		return config.DefaultConsoleSessionDurationSeconds, nil
	}
	seconds, err := strconv.Atoi(raw)
	if err != nil || seconds < config.MinConsoleSessionDurationSeconds || seconds > config.MaxConsoleSessionDurationSeconds {
		return 0, fmt.Errorf("%s must be an integer between %d and %d seconds", config.EnvConsoleSessionDuration, config.MinConsoleSessionDurationSeconds, config.MaxConsoleSessionDurationSeconds)
	}
	return seconds, nil
}

func (rt *App) configuredListenerOrigin(addr, port, scheme string, _ string) (string, error) {
	host := addr
	if h, p, err := net.SplitHostPort(addr); err == nil {
		host = h
		if p != "" {
			port = p
		}
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" || host == "0.0.0.0" || host == "::" {
		ips := sortIPs(rt.localIP4.ToSlice())
		if len(ips) > 0 {
			host = ips[0]
		} else {
			host = "127.0.0.1"
		}
	}
	if net.ParseIP(host) == nil && strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		if strings.Contains(host, ":") {
			return fmt.Sprintf("%s://[%s]", scheme, host), nil
		}
		return fmt.Sprintf("%s://%s", scheme, host), nil
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port)), nil
}

func (rt *App) loadManagementSettings() error {
	duration, err := parseConsoleSessionDuration()
	if err != nil {
		return err
	}
	proxies, err := parseTrustedProxies(env.Get(config.EnvConsoleTrustedProxies, ""))
	if err != nil {
		return err
	}

	consoleEnabled := rt.consoleAddr != "" || strings.TrimSpace(env.Get(config.EnvConsolePublicURL, "")) != ""
	s3Scheme := rt.getURLScheme(rt.isTLS)
	s3Origin := env.Get(config.EnvConsoleS3PublicURL, "")
	var s3URL *url.URL
	if strings.TrimSpace(s3Origin) != "" {
		s3URL, err = parseOrigin(s3Origin)
		if err != nil {
			return fmt.Errorf("%s: %w", config.EnvConsoleS3PublicURL, err)
		}
		s3Origin = s3URL.Scheme + "://" + s3URL.Host
	} else {
		s3Origin, err = rt.configuredListenerOrigin(rt.openStorAddr, rt.openStorPort, s3Scheme, "s3")
		if err != nil {
			return err
		}
		s3URL, _ = url.Parse(s3Origin)
	}
	if consoleEnabled || strings.TrimSpace(env.Get(config.EnvConsoleS3PublicURL, "")) != "" {
		if err := validateLoopbackHTTPOrigin(s3URL, rt.openStorPort, config.EnvConsoleS3PublicURL); err != nil {
			return err
		}
	}
	if !consoleEnabled {
		rt.management = managementSettings{s3Origin: s3Origin, stsOrigin: s3Origin, sessionDurationSeconds: duration, trustedProxies: proxies}
		return nil
	}

	adminOrigin := env.Get(config.EnvConsolePublicURL, "")
	var adminURL *url.URL
	if strings.TrimSpace(adminOrigin) != "" {
		adminURL, err = parseOrigin(adminOrigin)
		if err != nil {
			return fmt.Errorf("%s: %w", config.EnvConsolePublicURL, err)
		}
		adminOrigin = adminURL.Scheme + "://" + adminURL.Host
	} else if rt.consoleAddr != "" {
		consoleScheme := rt.getURLScheme(rt.isTLS || rt.consoleIsTLS)
		adminOrigin, err = rt.configuredListenerOrigin(rt.consoleAddr, rt.consolePort, consoleScheme, "console")
		if err != nil {
			return err
		}
		adminURL, _ = url.Parse(adminOrigin)
	} else {
		adminOrigin = s3Origin
		adminURL = s3URL
	}

	if adminURL != nil && adminURL.Scheme == "http" {
		if err := validateLoopbackHTTPOrigin(adminURL, rt.consolePort, config.EnvConsolePublicURL); err != nil {
			return err
		}
	}
	if (adminURL != nil && adminURL.Scheme == "http") || (s3URL != nil && s3URL.Scheme == "http") {
		// Spec: HTTP is allowed only when BOTH Console and S3/STS public endpoints
		// are literal loopback HTTP URLs (no mixed HTTP/HTTPS split origins).
		if adminURL == nil || s3URL == nil || adminURL.Scheme != "http" || s3URL.Scheme != "http" ||
			!isLiteralLoopbackHost(adminURL.Hostname()) || !isLiteralLoopbackHost(s3URL.Hostname()) {
			return errors.New("http is allowed only when both Console and S3/STS public endpoints are literal loopback URLs")
		}
	}

	if rt.consoleAddr != "" && adminURL != nil && adminURL.Scheme == "https" && !rt.consoleIsTLS && !rt.isTLS {
		if len(proxies) == 0 {
			return errors.New("non-TLS management listener requires direct TLS via --console-certs-dir/--certs-dir or explicit OPENSTOR_CONSOLE_TRUSTED_PROXIES")
		}
	}

	corsOrigin := ""
	if rt.consoleAddr != "" || strings.TrimSpace(env.Get(config.EnvConsolePublicURL, "")) != "" {
		corsOrigin = adminOrigin
	}
	rt.management = managementSettings{
		adminOrigin:            adminOrigin,
		corsOrigin:             corsOrigin,
		s3Origin:               s3Origin,
		stsOrigin:              s3Origin,
		sessionDurationSeconds: duration,
		trustedProxies:         proxies,
		publicHost: func() string {
			if adminURL != nil {
				return adminURL.Host
			}
			return ""
		}(),
	}
	return nil
}

func hostFromAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.Trim(addr, "[]")
	}
	return strings.Trim(host, "[]")
}

func (rt *App) managementTrustedAddress(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	for _, network := range rt.management.trustedProxies {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (rt *App) validateManagementProxyRequest(r *http.Request) bool {
	if len(rt.management.trustedProxies) == 0 {
		return true
	}
	if !rt.managementTrustedAddress(r.RemoteAddr) {
		return false
	}
	protoValues := r.Header.Values("X-Forwarded-Proto")
	if len(protoValues) != 1 || strings.TrimSpace(protoValues[0]) != "https" {
		return false
	}
	host := r.Host
	if forwarded := r.Header.Values("X-Forwarded-Host"); len(forwarded) > 0 {
		if len(forwarded) != 1 {
			return false
		}
		host = strings.TrimSpace(forwarded[0])
	}
	return rt.management.publicHost != "" && strings.EqualFold(host, rt.management.publicHost)
}

func (rt *App) runtimeBootstrap() runtimeBootstrapResponse {
	caps := runtimeBootstrapCaps{
		FS:                  rt.caps.IsFS,
		Erasure:             rt.caps.IsErasure,
		DistributedErasure:  rt.caps.IsDistErasure,
		MultiPool:           rt.caps.MultiPool,
		ConditionalWrites:   rt.caps.ConditionalWrites(),
		LifecycleTransition: rt.caps.LifecycleTransition(),
	}
	if providers := rt.iam.ActiveOIDCProviders(); len(providers) > 0 {
		for _, provider := range providers {
			caps.OIDCProviders = append(caps.OIDCProviders, runtimeOIDCProvider{ProviderID: provider, DisplayName: provider})
		}
	}
	return runtimeBootstrapResponse{
		AdminURL:               rt.management.adminOrigin,
		S3URL:                  rt.management.s3Origin,
		STSURL:                 rt.management.stsOrigin,
		SessionDurationSeconds: rt.management.sessionDurationSeconds,
		DeploymentID:           rt.deploymentID,
		Region:                 rt.serverRegion,
		Version:                rt.cfg.Version,
		ReleaseTag:             rt.cfg.ReleaseTag,
		Capabilities:           caps,
	}
}

func (rt *App) serveManagement() http.Handler {
	adminHandler := rt.admin.AdminHTTPHandler(true, true)
	healthHandler := rt.admin.HealthHTTPHandler()
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(xhttp.ServerInfo, "OpenStor")
		w.Header().Set(xhttp.AmzRequestID, fmt.Sprintf("%X", time.Now().UTC().UnixNano()))
		switch {
		case strings.HasPrefix(r.URL.Path, "/openstor/admin/"):
			adminHandler.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/openstor/health/"):
			healthHandler.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/openstor/console/api/oidc/"):
			rt.serveOIDC(w, r)
		case r.URL.Path == consoleRuntimeConfigPath:
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rt.runtimeBootstrap())
		case r.URL.Path == strings.TrimSuffix(consoleBasePath, "/") || strings.HasPrefix(r.URL.Path, consoleBasePath):
			rt.serveConsoleStatic(w, r)
		case r.URL.Path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			http.Redirect(w, r, consoleBasePath, http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})
	if len(rt.management.trustedProxies) == 0 {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil && !rt.validateManagementProxyRequest(r) {
			http.Error(w, "proxy validation failed", http.StatusBadRequest)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

type managementHTTPServer struct {
	srv      *http.Server
	listener net.Listener
}

func newManagementHTTPServer(addrs []string, handler http.Handler, getCert certs.GetCertificateFunc, baseCtx func(net.Listener) context.Context) (*managementHTTPServer, error) {
	if len(addrs) != 1 {
		return nil, errors.New("management listener requires exactly one address")
	}
	var tlsConfig *tls.Config
	if getCert != nil {
		tlsConfig = &tls.Config{
			PreferServerCipherSuites: true,
			MinVersion:               tls.VersionTLS12,
			GetCertificate:           getCert,
		}
	}
	ln, err := net.Listen("tcp", addrs[0])
	if err != nil {
		return nil, err
	}
	if tlsConfig != nil {
		ln = tls.NewListener(ln, tlsConfig)
	}
	srv := &http.Server{
		Handler:     handler,
		BaseContext: baseCtx,
		// Bound header reads and idle connections against slowloris while keeping
		// streaming Admin routes (e.g. Heal) free to stream without a body deadline.
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return &managementHTTPServer{srv: srv, listener: ln}, nil
}

func (s *managementHTTPServer) Start() error {
	err := s.srv.Serve(s.listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *managementHTTPServer) Shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), xhttp.DefaultShutdownTimeout)
	defer cancel()
	return s.srv.Shutdown(ctx)
}
