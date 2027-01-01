/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v5"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	xjwt "github.com/openstor/openstor/internal/jwt"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/s3api"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

const (
	healthCheckPathPrefix   = s3api.OpenStorReservedBucketPath + "/health"
	healthCheckLivenessPath = "/live"
	unavailable             = "offline"
)

// dummyFileInfo implements os.FileInfo for synthetic zip entries.
type dummyFileInfo struct {
	name    string
	size    int64
	mode    os.FileMode
	modTime time.Time
	isDir   bool
	sys     interface{}
}

func (f dummyFileInfo) Name() string       { return f.name }
func (f dummyFileInfo) Size() int64        { return f.size }
func (f dummyFileInfo) Mode() os.FileMode  { return f.mode }
func (f dummyFileInfo) ModTime() time.Time { return f.modTime }
func (f dummyFileInfo) IsDir() bool        { return f.isDir }
func (f dummyFileInfo) Sys() interface{}   { return f.sys }

func (rt *App) newHTTPServerFn() *xhttp.Server {
	rt.objectLayerMu.RLock()
	defer rt.objectLayerMu.RUnlock()
	return rt.httpServer
}

func (rt *App) setHTTPServer(h *xhttp.Server) {
	rt.objectLayerMu.Lock()
	rt.httpServer = h
	rt.objectLayerMu.Unlock()
}

func (rt *App) setManagementHTTPServer(h *managementHTTPServer) {
	rt.objectLayerMu.Lock()
	rt.managementServer = h
	rt.objectLayerMu.Unlock()
}

func (rt *App) newManagementHTTPServerFn() *managementHTTPServer {
	rt.objectLayerMu.RLock()
	defer rt.objectLayerMu.RUnlock()
	return rt.managementServer
}

func (rt *App) shutdownAllHTTPServers() error {
	var errs []error
	if s := rt.newHTTPServerFn(); s != nil {
		if err := s.Shutdown(); err != nil {
			errs = append(errs, err)
		}
	}
	if s := rt.newManagementHTTPServerFn(); s != nil {
		if err := s.Shutdown(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return errors.Join(errs...)
}

func (rt *App) newObjectLayerFn() types.ObjectLayer {
	rt.objectLayerMu.RLock()
	defer rt.objectLayerMu.RUnlock()
	return rt.objectLayer
}

func (rt *App) setObjectLayer(o types.ObjectLayer) {
	rt.objectLayerMu.Lock()
	rt.objectLayer = o
	rt.objectLayerMu.Unlock()
}

func (rt *App) sendEvent(args notifypkg.EventArgs) {
	if rt.notify != nil {
		rt.notify.SendEvent(args)
	}
}

func (rt *App) getHostName(r *http.Request) string {
	if rt.isDistErasure {
		return rt.localNodeName
	}
	return r.Host
}

func (rt *App) newContext(r *http.Request, w http.ResponseWriter, api string) context.Context {
	if rt.s3 != nil {
		return rt.s3.NewContext(r, w, api)
	}
	return r.Context()
}

func (rt *App) newAuthToken(audience string) string {
	if rt.s3 != nil {
		return rt.s3.NewAuthToken(audience)
	}
	if !rt.activeCred.IsValid() {
		return ""
	}
	claims := xjwt.NewStandardClaims()
	claims.SetExpiry(types.UTCNow().Add(15 * time.Minute))
	claims.SetAccessKey(rt.activeCred.AccessKey)
	claims.SetAudience(audience)
	token, err := jwtgo.NewWithClaims(jwtgo.SigningMethodHS512, claims).SignedString([]byte(rt.activeCred.SecretKey))
	if err != nil {
		return ""
	}
	return token
}

func (rt *App) getURLScheme(tls bool) string {
	if tls {
		return "https"
	}
	return "http"
}

func (rt *App) getOpenStorMode() string {
	if rt.isDistErasure {
		return globalOpenStorModeDistErasure
	}
	if rt.isErasure {
		return globalOpenStorModeErasure
	}
	return globalOpenStorModeFS
}

func isFile(path string) bool {
	if fi, err := os.Stat(path); err == nil {
		return fi.Mode().IsRegular()
	}
	return false
}

func lcpSuffix(strs []string) string {
	return lcp(strs, false)
}

func lcp(strs []string, pre bool) string {
	if len(strs) == 0 {
		return ""
	}
	xfix := strs[0]
	if len(strs) == 1 {
		return xfix
	}
	for _, str := range strs[1:] {
		xfixl := len(xfix)
		strl := len(str)
		if xfixl == 0 || strl == 0 {
			return ""
		}
		maxl := xfixl
		if strl < maxl {
			maxl = strl
		}
		if pre {
			for i := 0; i < maxl; i++ {
				if xfix[i] != str[i] {
					xfix = xfix[:i]
					break
				}
			}
		} else {
			for i := 0; i < maxl; i++ {
				if xfix[xfixl-1-i] != str[strl-1-i] {
					xfix = xfix[xfixl-i:]
					break
				}
			}
		}
	}
	return xfix
}

func (rt *App) newHTTPTransport(timeout time.Duration) *http.Transport {
	return xhttp.NewHTTPTransport(rt.dnsCache, rt.rootCAs, timeout)
}

func (rt *App) NewHTTPTransport() *http.Transport {
	return rt.newHTTPTransport(1 * time.Minute)
}

func (rt *App) NewHTTPTransportWithClientCerts(clientCert, clientKey string) *http.Transport {
	return xhttp.NewHTTPTransportWithClientCerts(rt.dnsCache, rt.rootCAs, clientCert, clientKey, func(ctx context.Context, err error) {
		rt.logger.LogIf(ctx, err)
	})
}

func (rt *App) NewRemoteTargetHTTPTransport() *http.Transport {
	return xhttp.NewRemoteTargetHTTPTransport(rt.rootCAs)
}

func (rt *App) newCustomHTTPProxyTransport(tlsConfig *tls.Config, dialTimeout time.Duration) func() *http.Transport {
	return xhttp.NewCustomHTTPProxyTransport(rt.dnsCache, tlsConfig, dialTimeout)
}

func (rt *App) newInternodeHTTPTransport(tlsConfig *tls.Config, dialTimeout time.Duration) func() http.RoundTripper {
	return xhttp.NewInternodeHTTPTransport(rt.dnsCache, tlsConfig, dialTimeout)
}

func (rt *App) startProfiler(profilerType string) (s3api.OpenStorProfiler, error) {
	if rt.s3 == nil {
		return nil, errors.New("s3 handler not initialized")
	}
	return rt.s3.StartProfiler(profilerType)
}

func (rt *App) getProfileData() (map[string][]byte, error) {
	if rt.s3 == nil {
		return nil, errors.New("s3 handler not initialized")
	}
	return rt.s3.GetProfileData()
}

func (rt *App) toAdminAPIErr(ctx context.Context, err error) s3api.APIError {
	if rt.admin != nil {
		return rt.admin.ToAdminAPIErr(ctx, err)
	}
	if rt.s3 != nil {
		return rt.s3.ToAPIError(ctx, err)
	}
	return s3api.APIError{}
}

func (rt *App) toAdminAPIErrCode(ctx context.Context, err error) s3api.APIErrorCode {
	if rt.admin != nil {
		return rt.admin.ToAdminAPIErrCode(ctx, err)
	}
	if rt.s3 != nil {
		return rt.s3.ToAPIErrorCode(ctx, err)
	}
	return s3api.ErrNone
}

func (rt *App) mustTrace(entry interface{}, opts admin.ServiceTraceOpts) bool {
	if rt.admin != nil {
		return rt.admin.MustTrace(entry, opts)
	}
	return false
}

func toXLReplicationStats(stats bucketpkg.BucketReplicationStats) xl.BucketReplicationStats {
	return xl.BucketReplicationStats{
		PendingSize: stats.PendingSize, ReplicatedSize: stats.ReplicatedSize,
		ReplicaSize: stats.ReplicaSize, FailedSize: stats.FailedSize,
		PendingCount: stats.PendingCount, FailedCount: stats.FailedCount,
	}
}
