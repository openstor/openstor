/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package http

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/openstor/openstor/pkg/certs"
)

// DefaultHTTPTransportDialTimeout bounds dialing for internal HTTP transports.
const DefaultHTTPTransportDialTimeout = 5 * time.Second

// NewInternodeHTTPTransport returns a transport used between cluster peers.
func NewInternodeHTTPTransport(dns *DNSCache, tlsConfig *tls.Config, dialTimeout time.Duration) func() http.RoundTripper {
	if dialTimeout <= 0 {
		dialTimeout = DefaultHTTPTransportDialTimeout
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           DialContextWithDNSCache(dns, NewInternodeDialContext(dialTimeout)),
		MaxIdleConnsPerHost:   1024,
		WriteBufferSize:       32 << 10,
		ReadBufferSize:        32 << 10,
		IdleConnTimeout:       15 * time.Second,
		ResponseHeaderTimeout: 3 * time.Minute,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 15 * time.Second,
		TLSClientConfig:       tlsConfig,
		DisableCompression:    true,
	}
	return func() http.RoundTripper {
		return tr
	}
}

// NewCustomHTTPProxyTransport returns an HTTP/1.1 transport used for proxy requests.
func NewCustomHTTPProxyTransport(dns *DNSCache, tlsConfig *tls.Config, dialTimeout time.Duration) func() *http.Transport {
	if dialTimeout <= 0 {
		dialTimeout = DefaultHTTPTransportDialTimeout
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           DialContextWithDNSCache(dns, NewInternodeDialContext(dialTimeout)),
		MaxIdleConnsPerHost:   1024,
		WriteBufferSize:       16 << 10,
		ReadBufferSize:        16 << 10,
		IdleConnTimeout:       15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Minute,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 10 * time.Second,
		TLSClientConfig:       tlsConfig,
		DisableCompression:    true,
	}
	return func() *http.Transport {
		return tr
	}
}

func newCustomHTTPTransport(dns *DNSCache, tlsConfig *tls.Config, dialTimeout time.Duration) func() *http.Transport {
	if dialTimeout <= 0 {
		dialTimeout = DefaultHTTPTransportDialTimeout
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           DialContextWithDNSCache(dns, NewInternodeDialContext(dialTimeout)),
		MaxIdleConnsPerHost:   1024,
		WriteBufferSize:       16 << 10,
		ReadBufferSize:        16 << 10,
		IdleConnTimeout:       15 * time.Second,
		ResponseHeaderTimeout: 3 * time.Minute,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 10 * time.Second,
		TLSClientConfig:       tlsConfig,
		DisableCompression:    true,
	}
	return func() *http.Transport {
		return tr
	}
}

// NewHTTPTransport returns an internal HTTP transport.
func NewHTTPTransport(dns *DNSCache, rootCAs *x509.CertPool, timeout time.Duration) *http.Transport {
	tr := newCustomHTTPTransport(dns, &tls.Config{RootCAs: rootCAs}, DefaultHTTPTransportDialTimeout)()
	tr.ResponseHeaderTimeout = timeout
	return tr
}

// NewHTTPTransportWithClientCerts returns an internal HTTP transport with optional client certs.
func NewHTTPTransportWithClientCerts(dns *DNSCache, rootCAs *x509.CertPool, clientCert, clientKey string, logIf func(context.Context, error)) *http.Transport {
	transport := NewHTTPTransport(dns, rootCAs, 1*time.Minute)
	if clientCert != "" && clientKey != "" {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		c, err := certs.NewManager(ctx, clientCert, clientKey, tls.LoadX509KeyPair)
		if err != nil && logIf != nil {
			logIf(ctx, fmt.Errorf("failed to load client key and cert, please check your endpoint configuration: %s", err.Error()))
		}
		if c != nil {
			transport.TLSClientConfig.GetClientCertificate = c.GetClientCertificate
		}
	}
	return transport
}

// NewRemoteTargetHTTPTransport returns a transport used for remote targets.
func NewRemoteTargetHTTPTransport(rootCAs *x509.CertPool) *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConnsPerHost:   1024,
		WriteBufferSize:       16 << 10,
		ReadBufferSize:        16 << 10,
		IdleConnTimeout:       15 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{
			RootCAs: rootCAs,
		},
		DisableCompression: true,
	}
}
