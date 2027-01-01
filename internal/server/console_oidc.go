/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/iam"
	authz "github.com/openstor/openstor/internal/iamauthz"
)

const (
	oidcAuthorizePrefix    = "/openstor/console/api/oidc/authorize/"
	oidcCallbackPath       = "/openstor/console/api/oidc/callback"
	oidcBackchannelPrefix  = "/openstor/console/api/oidc/backchannel-logout/"
	oidcTransactionTTL     = 5 * time.Minute
	oidcBackchannelMaxBody = 64 << 10
)

type oidcRateWindow struct {
	start time.Time
	count int
}

type oidcTransaction struct {
	providerID       string
	providerRevision string
	state            string
	nonce            string
	codeVerifier     string
	redirectURI      string
	redirectAfter    string
	expiresAt        time.Time
}

func randomURLToken(size int) (string, error) {
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func safeConsoleRedirect(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.Contains(raw, "\\") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" {
		return ""
	}
	return raw
}

func (rt *App) oidcCallbackURL() string {
	return strings.TrimRight(rt.management.adminOrigin, "/") + oidcCallbackPath
}

func (rt *App) serveOIDC(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasPrefix(r.URL.Path, oidcAuthorizePrefix):
		rt.serveOIDCAuthorize(w, r)
	case r.URL.Path == oidcCallbackPath:
		rt.serveOIDCCallback(w, r)
	case strings.HasPrefix(r.URL.Path, oidcBackchannelPrefix):
		rt.serveOIDCBackchannelLogout(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (rt *App) serveOIDCAuthorize(w http.ResponseWriter, r *http.Request) {
	if !rt.allowOIDCAuthorize(r) {
		http.Error(w, "too many authorization requests", http.StatusTooManyRequests)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	providerID := strings.TrimPrefix(r.URL.Path, oidcAuthorizePrefix)
	if providerID == "" || strings.Contains(providerID, "/") {
		http.NotFound(w, r)
		return
	}
	profile, revision, err := rt.iam.OIDCProviderProfile(providerID)
	if err != nil || profile.AuthEndpoint == "" || profile.TokenEndpoint == "" || profile.ClientID == "" || profile.Issuer == "" {
		http.Error(w, "OIDC provider unavailable", http.StatusServiceUnavailable)
		return
	}
	state, err := randomURLToken(32)
	if err != nil {
		http.Error(w, "failed to create OIDC transaction", http.StatusInternalServerError)
		return
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		http.Error(w, "failed to create OIDC transaction", http.StatusInternalServerError)
		return
	}
	verifier, err := randomURLToken(48)
	if err != nil {
		http.Error(w, "failed to create OIDC transaction", http.StatusInternalServerError)
		return
	}
	challengeBytes := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes[:])
	redirectAfter := safeConsoleRedirect(r.URL.Query().Get("redirect_after"))
	tx := &oidcTransaction{
		providerID: providerID, providerRevision: revision, state: state, nonce: nonce,
		codeVerifier: verifier, redirectURI: rt.oidcCallbackURL(), redirectAfter: redirectAfter,
		expiresAt: time.Now().UTC().Add(oidcTransactionTTL),
	}
	rt.oidcTxMu.Lock()
	if rt.oidcTransactions == nil {
		rt.oidcTransactions = make(map[string]*oidcTransaction)
	}
	now := time.Now().UTC()
	for key, existing := range rt.oidcTransactions {
		if !existing.expiresAt.After(now) {
			delete(rt.oidcTransactions, key)
		}
	}
	const maxOIDCTransactions = 4096
	if len(rt.oidcTransactions) >= maxOIDCTransactions {
		rt.oidcTxMu.Unlock()
		http.Error(w, "too many pending OIDC transactions", http.StatusTooManyRequests)
		return
	}
	authURL, err := url.Parse(profile.AuthEndpoint)
	if err != nil {
		rt.oidcTxMu.Unlock()
		http.Error(w, "invalid authorization endpoint", http.StatusServiceUnavailable)
		return
	}
	rt.oidcTransactions[state] = tx
	rt.oidcTxMu.Unlock()
	scopes := profile.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", profile.ClientID)
	q.Set("redirect_uri", tx.redirectURI)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	authURL.RawQuery = q.Encode()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

func (rt *App) consumeOIDCTransaction(state string) (*oidcTransaction, bool) {
	rt.oidcTxMu.Lock()
	defer rt.oidcTxMu.Unlock()
	tx, ok := rt.oidcTransactions[state]
	if !ok {
		return nil, false
	}
	delete(rt.oidcTransactions, state)
	if tx.expiresAt.Before(time.Now().UTC()) {
		return nil, false
	}
	return tx, true
}

func oidcError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"error": message})
}

func (rt *App) serveOIDCCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		oidcError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	q := r.URL.Query()
	if len(q["error"]) > 0 || q.Get("code") == "" || len(q["code"]) != 1 || q.Get("state") == "" || len(q["state"]) != 1 {
		oidcError(w, http.StatusBadRequest, "invalid OIDC callback parameters")
		return
	}
	tx, ok := rt.consumeOIDCTransaction(q.Get("state"))
	if !ok {
		oidcError(w, http.StatusBadRequest, "invalid or expired OIDC transaction")
		return
	}
	profile, currentRevision, err := rt.iam.OIDCProviderProfile(tx.providerID)
	if err != nil || currentRevision != tx.providerRevision {
		oidcError(w, http.StatusBadRequest, "OIDC provider configuration changed during login")
		return
	}
	if tx.redirectURI != rt.oidcCallbackURL() {
		oidcError(w, http.StatusBadRequest, "OIDC redirect binding mismatch")
		return
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", q.Get("code"))
	form.Set("redirect_uri", tx.redirectURI)
	form.Set("client_id", profile.ClientID)
	if profile.ClientSecret != "" {
		form.Set("client_secret", profile.ClientSecret)
	}
	form.Set("code_verifier", tx.codeVerifier)
	reqCtx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	tokenReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, profile.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		oidcError(w, http.StatusBadRequest, "unable to construct token request")
		return
	}
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenReq.Header.Set("Accept", "application/json")
	transport := rt.NewHTTPTransport()
	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(tokenReq)
	if err != nil {
		oidcError(w, http.StatusBadRequest, "OIDC token exchange failed")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		oidcError(w, http.StatusBadRequest, "OIDC token endpoint rejected the code")
		return
	}
	var tokenResp struct {
		IDToken string `json:"id_token"`
	}
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	if err := decoder.Decode(&tokenResp); err != nil || tokenResp.IDToken == "" {
		oidcError(w, http.StatusBadRequest, "OIDC token endpoint returned no valid ID token")
		return
	}
	// Use the same custom Root-CA transport for JWKS refreshes on unknown rotated
	// kids so browser OIDC login works after IdP key rotation with private CAs.
	validator := rt.oidcLoginValidator(profile, transport)
	claims, err := validator.ValidateWithNonce(tokenResp.IDToken, fmt.Sprintf("%d", rt.management.sessionDurationSeconds), tx.nonce)
	if err != nil {
		oidcError(w, http.StatusBadRequest, "ID token validation failed")
		return
	}
	iss, _ := claims["iss"].(string)
	sub, _ := claims["sub"].(string)
	if iss == "" || sub == "" || iss != profile.Issuer {
		oidcError(w, http.StatusBadRequest, "ID token identity claims are invalid")
		return
	}
	claimName := profile.ClaimPrefix + profile.ClaimName
	if claimName == "" {
		claimName = rt.openIDConfig.ClaimPrefix + rt.openIDConfig.ClaimName
	}
	if claimName == "" {
		claimName = "policy"
	}
	policySet, hasPolicy := authz.GetPoliciesFromClaims(claims, claimName)
	if !hasPolicy {
		oidcError(w, http.StatusBadRequest, "ID token is missing the required policy claim")
		return
	}
	policyName := rt.iam.CurrentPolicies(strings.Join(policySet.ToSlice(), ","))
	if policyName == "" {
		oidcError(w, http.StatusBadRequest, "ID token policy claim does not match configured policies")
		return
	}
	claims[claimName] = policyName
	if sid, ok := claims["sid"].(string); ok && sid != "" {
		claims[iam.ClaimSID] = sid
	}
	parent := iam.OIDCVirtualParent(iss, profile.ClientID, sub)
	cred, err := rt.s3.IssueOIDCWebIdentityCredentials(r.Context(), claims, policyName, parent, tx.providerID, tx.providerRevision)
	if err != nil {
		rt.logger.LogIf(rt.ctx, fmt.Errorf("OIDC credential issue failed: %w", err))
		oidcError(w, http.StatusBadRequest, "unable to issue temporary credentials")
		return
	}
	if rt.notify != nil {
		for _, nerr := range rt.notify.LoadUser(cred.AccessKey, true) {
			if nerr.Err != nil {
				rt.logger.LogIf(rt.ctx, nerr.Err)
			}
		}
	}
	frag := url.Values{}
	frag.Set("accessKey", cred.AccessKey)
	frag.Set("secretKey", cred.SecretKey)
	frag.Set("sessionToken", cred.SessionToken)
	frag.Set("expiration", cred.Expiration.UTC().Format(time.RFC3339))
	if tx.redirectAfter != "" {
		frag.Set("redirect", tx.redirectAfter)
	}
	callbackPage := strings.TrimRight(rt.management.adminOrigin, "/") + "/openstor/console/auth/oidc-callback/"
	http.Redirect(w, r, callbackPage+"#"+frag.Encode(), http.StatusSeeOther)
}

func normalizeOIDCRateIP(remoteAddr string) string {
	ip := remoteAddr
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		ip = host
	}
	ip = strings.Trim(ip, "[]")
	if parsed := net.ParseIP(ip); parsed != nil {
		ip = parsed.String()
	}
	return ip
}

func (rt *App) allowOIDCRateWindow(key string, limit int) bool {
	rt.oidcRateMu.Lock()
	defer rt.oidcRateMu.Unlock()
	if rt.oidcRate == nil {
		rt.oidcRate = make(map[string]oidcRateWindow)
	}
	now := time.Now().UTC()
	for k, window := range rt.oidcRate {
		if now.Sub(window.start) >= time.Minute {
			delete(rt.oidcRate, k)
		}
	}
	const maxOIDCRateKeys = 10000
	if _, exists := rt.oidcRate[key]; !exists && len(rt.oidcRate) >= maxOIDCRateKeys {
		return false
	}
	window := rt.oidcRate[key]
	if window.start.IsZero() {
		window.start = now
	}
	if window.count >= limit {
		return false
	}
	window.count++
	rt.oidcRate[key] = window
	return true
}

func (rt *App) oidcRateClientIP(r *http.Request) string {
	// Only trust forwarded client hops when the immediate peer is inside the
	// configured trusted proxy CIDRs (never direct TLS/untrusted clients). Walk
	// X-Forwarded-For right-to-left so client-supplied leftmost values appended
	// by a proxy are ignored in favor of the hop the proxy observed.
	remoteIPStr := normalizeOIDCRateIP(r.RemoteAddr)
	remoteIP := net.ParseIP(remoteIPStr)
	if remoteIP != nil && rt.ipInTrustedProxies(remoteIP) {
		xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
		if xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				cand := net.ParseIP(normalizeOIDCRateIP(strings.TrimSpace(parts[i])))
				if cand == nil {
					continue
				}
				if !rt.ipInTrustedProxies(cand) {
					return cand.String()
				}
			}
		}
	}
	return remoteIPStr
}

func (rt *App) ipInTrustedProxies(ip net.IP) bool {
	for _, cidr := range rt.management.trustedProxies {
		if cidr != nil && cidr.Contains(ip) {
			return true
		}
	}
	return false
}

func (rt *App) allowOIDCBackchannel(r *http.Request) bool {
	return rt.allowOIDCRateWindow("bcl:"+rt.oidcRateClientIP(r), 60)
}

func (rt *App) allowOIDCAuthorize(r *http.Request) bool {
	// Bound unauthenticated authorize requests per client IP so one client
	// cannot exhaust the global pending-transaction map.
	return rt.allowOIDCRateWindow("authorize:"+rt.oidcRateClientIP(r), 30)
}

func (rt *App) serveOIDCBackchannelLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if !rt.allowOIDCBackchannel(r) {
		w.Header().Set("Retry-After", "1")
		w.Header().Set("Cache-Control", "no-store")
		oidcError(w, http.StatusTooManyRequests, "logout rate limit exceeded")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		oidcError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	providerID := strings.TrimPrefix(r.URL.Path, oidcBackchannelPrefix)
	if providerID == "" || strings.Contains(providerID, "/") {
		oidcError(w, http.StatusBadRequest, "unknown OIDC provider")
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		oidcError(w, http.StatusBadRequest, "content type must be application/x-www-form-urlencoded")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, oidcBackchannelMaxBody)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) > oidcBackchannelMaxBody {
		oidcError(w, http.StatusBadRequest, "logout request body too large or unreadable")
		return
	}
	values, err := url.ParseQuery(string(body))
	if err != nil || len(values) != 1 || len(values["logout_token"]) != 1 || strings.TrimSpace(values["logout_token"][0]) == "" {
		oidcError(w, http.StatusBadRequest, "request must contain exactly one logout_token")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	revoked, duplicate, replayKey, replayExp, err := rt.iam.OIDCBackchannelLogout(ctx, providerID, values["logout_token"][0], time.Now().UTC())
	if errors.Is(err, iam.ErrLogoutInProgress) {
		w.Header().Set("Retry-After", "1")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"revoked": 0, "duplicate": false, "partial": true, "error": "logout in progress; retry"})
		return
	}
	var partialPurge *iam.PartialPurgeError
	if errors.As(err, &partialPurge) {
		// Transient local purge/storage failure: reservation already released in
		// registry, replay marker NOT committed. Return 503 so IdP retries.
		w.Header().Set("Retry-After", "1")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"revoked": len(revoked), "duplicate": false, "partial": true, "error": "local purge incomplete; retry"})
		return
	}
	if err != nil {
		oidcError(w, http.StatusBadRequest, "logout token validation or revocation failed")
		return
	}
	if duplicate {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"revoked": 0, "duplicate": true, "partial": false})
		return
	}
	type peerErr struct {
		Host string `json:"host"`
		Err  string `json:"error"`
	}
	// Reservation is owned by this request until commit or explicit release; a
	// panic during peer fan-out must never wedge logoutPending for this jti.
	peerSettled := false
	defer func() {
		if !peerSettled {
			rt.iam.ReleaseOIDCLogoutReplay(replayKey)
		}
	}()
	var peerErrors []peerErr
	if rt.notify != nil {
		revision := rt.iam.Revision()
		peerCtx, peerCancel := context.WithTimeout(ctx, 15*time.Second)
		defer peerCancel()
		for _, session := range revoked {
			for _, nerr := range rt.notify.InvalidateTempWithContext(peerCtx, session.AccessKey, session.SessionGeneration, revision) {
				if nerr.Err != nil {
					peerErrors = append(peerErrors, peerErr{Host: nerr.Host.String(), Err: nerr.Err.Error()})
				}
			}
		}
	}
	if len(peerErrors) > 0 {
		// Release the reservation so the logout can be retried, and report an
		// honest partial failure instead of a false success.
		rt.iam.ReleaseOIDCLogoutReplay(replayKey)
		peerSettled = true
		w.Header().Set("Retry-After", "1")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"revoked": len(revoked), "duplicate": false, "partial": true, "peerErrors": peerErrors,
		})
		return
	}
	// Commit the replay marker only after the peer invalidation succeeded.
	rt.iam.CommitOIDCLogoutReplay(replayKey, time.Now().UTC(), replayExp)
	peerSettled = true
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"revoked": len(revoked), "duplicate": false, "partial": false,
	})
}

// oidcLoginValidator returns a shared validator per provider profile so cached
// JWKS keys, single-flight refresh and cooldown persist across browser logins.
func (rt *App) oidcLoginValidator(profile openid.ProviderProfile, transport *http.Transport) *openid.JWT {
	raw, _ := json.Marshal(profile)
	sum := sha256.Sum256(raw)
	key := hex.EncodeToString(sum[:])
	rt.oidcValidatorsMu.Lock()
	defer rt.oidcValidatorsMu.Unlock()
	if rt.oidcValidators != nil {
		if v, ok := rt.oidcValidators[key]; ok {
			return v
		}
	}
	cfg := profile.ConfigWithTransport(transport)
	v := openid.NewJWT(cfg)
	if rt.oidcValidators == nil || len(rt.oidcValidators) >= 64 {
		rt.oidcValidators = make(map[string]*openid.JWT, 64)
	}
	rt.oidcValidators[key] = v
	return v
}
