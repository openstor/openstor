/*
 * MinIO Cloud Storage, (C) 2018-2019 MinIO, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package openid

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v5"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/pkg/env"
	xnet "github.com/openstor/openstor/pkg/net"
)

// Config - OpenID Config
// RSA authentication target arguments
type Config struct {
	JWKS struct {
		URL *xnet.URL `json:"url"`
	} `json:"jwks"`
	URL               *xnet.URL `json:"url,omitempty"`
	ClaimPrefix       string    `json:"claimPrefix,omitempty"`
	ClaimName         string    `json:"claimName,omitempty"`
	DiscoveryDoc      DiscoveryDoc
	ClientID          string
	ClientSecret      string
	publicKeys        map[string]crypto.PublicKey
	jwksKeys          []*JWKS
	allowedAlgorithms []string
	transport         *http.Transport
	closeRespFn       func(io.ReadCloser)
	mutex             *sync.Mutex
	fetchMu           *sync.Mutex
	lastRefreshNano   *atomic.Int64
}

var jwtInitMu sync.Mutex

var autoRefreshMinInterval = 10 * time.Second

// PopulatePublicKey - populates a new publickey from the JWKS URL explicitly
// (bypassing automatic refresh cooldown, e.g. startup/refresh-on-configure).
func (r *Config) PopulatePublicKey() error {
	return r.populatePublicKey(true)
}

// refreshPublicKeyAfterFailure refreshes JWKS after a token parse failure with
// a minimum interval between attempts and single-flight fetch serialization.
func (r *Config) refreshPublicKeyAfterFailure() error {
	return r.populatePublicKey(false)
}

func (r *Config) populatePublicKey(force bool) error {
	// Initialize pointer sync fields safely without holding them during I/O.
	jwtInitMu.Lock()
	if r.mutex == nil {
		r.mutex = &sync.Mutex{}
	}
	if r.fetchMu == nil {
		r.fetchMu = &sync.Mutex{}
	}
	if r.lastRefreshNano == nil {
		r.lastRefreshNano = &atomic.Int64{}
	}
	m := r.mutex
	fm := r.fetchMu
	lastNano := r.lastRefreshNano
	jwtInitMu.Unlock()

	// Single-flight serialization for JWKS HTTP fetches. Note: never hold m
	// (which guards publicKeys map reads) across network I/O so lookups never stall.
	fm.Lock()
	defer fm.Unlock()

	if r.JWKS.URL == nil || r.JWKS.URL.String() == "" {
		return nil
	}
	nowNano := time.Now().UnixNano()
	if !force {
		last := lastNano.Load()
		if last != 0 && nowNano-last < int64(autoRefreshMinInterval) {
			return nil
		}
	}
	// Stamp cooldown at completion (success or failure) so callers queued behind
	// fetchMu never re-fetch merely because the network call outlived the interval.
	defer func() { lastNano.Store(time.Now().UnixNano()) }()

	transport := r.transport
	if transport == nil {
		transport, _ = http.DefaultTransport.(*http.Transport)
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
	}
	resp, err := client.Get(r.JWKS.URL.String())
	if err != nil {
		return err
	}
	if r.closeRespFn != nil {
		defer r.closeRespFn(resp.Body)
	} else {
		defer resp.Body.Close()
	}
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}

	var jwk JWKS
	const maxJWKSBytes = 1 << 20
	if err = json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes+1)).Decode(&jwk); err != nil {
		return err
	}

	nextKeys := make(map[string]crypto.PublicKey, len(jwk.Keys))
	validKeys := make([]*JWKS, 0, len(jwk.Keys))
	for _, key := range jwk.Keys {
		if key == nil || key.Kid == "" {
			continue
		}
		pubKey, decErr := key.DecodePublicKey()
		if decErr != nil {
			return decErr
		}
		nextKeys[key.Kid] = pubKey
		validKeys = append(validKeys, key)
	}
	// Short exclusive swap only: readers never block behind network fetches.
	m.Lock()
	r.publicKeys = nextKeys
	r.jwksKeys = append([]*JWKS(nil), validKeys...)
	m.Unlock()
	return nil
}

// lookupPublicKey reads a signing key safely while PopulatePublicKey may replace
// the key map concurrently.
func (r *Config) lookupPublicKey(kid string) crypto.PublicKey {
	m := r.mutex
	if m == nil {
		return nil
	}
	m.Lock()
	defer m.Unlock()
	if r.publicKeys == nil {
		return nil
	}
	return r.publicKeys[kid]
}

// UnmarshalJSON - decodes JSON data.
func (r *Config) UnmarshalJSON(data []byte) error {
	// subtype to avoid recursive call to UnmarshalJSON()
	type subConfig Config
	var sr subConfig

	if err := json.Unmarshal(data, &sr); err != nil {
		return err
	}

	ar := Config(sr)
	if ar.JWKS.URL == nil || ar.JWKS.URL.String() == "" {
		*r = ar
		return nil
	}

	*r = ar
	return nil
}

// JWT - rs client grants provider details.
type JWT struct {
	Config
}

// GetDefaultExpiration - returns the bounded temporary-session duration.
// Native AssumeRole and WebIdentity share a 3600 second default and a hard
// 900..43200 second range with no hidden clamp.
func GetDefaultExpiration(dsecs string) (time.Duration, error) {
	defaultExpiryDuration := time.Duration(3600) * time.Second
	if dsecs != "" {
		expirySecs, err := strconv.ParseInt(dsecs, 10, 64)
		if err != nil {
			return 0, auth.ErrInvalidDuration
		}
		if expirySecs < 900 || expirySecs > 43200 {
			return 0, auth.ErrInvalidDuration
		}
		defaultExpiryDuration = time.Duration(expirySecs) * time.Second
	}
	return defaultExpiryDuration, nil
}

func updateClaimsExpiry(dsecs string, claims map[string]interface{}) error {
	expValue, ok := claims["exp"]
	if !ok || expValue == "" || expValue == nil {
		return ErrTokenExpired
	}
	expAt, err := auth.ExpToInt64(expValue)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tokenLifetime := time.Unix(expAt, 0).UTC().Sub(now)
	if tokenLifetime <= 0 {
		return ErrTokenExpired
	}
	requested, err := GetDefaultExpiration(dsecs)
	if err != nil {
		return err
	}
	if tokenLifetime < requested {
		requested = tokenLifetime
	}
	expiry := now.Add(requested).Unix()
	claims["exp"] = expiry
	return nil
}

// Validate - validates the access token.
func (p *JWT) Validate(token, dsecs string) (map[string]interface{}, error) {
	validMethods := effectiveMethods(p.allowedAlgorithms)
	// A nil/empty WithValidMethods disables method checking in golang-jwt; never
	// parse a token when the configured algorithm policy has no supported method.
	if len(validMethods) == 0 {
		return nil, errors.New("no supported token signing algorithm configured")
	}
	keyFuncCallback := func(jwtToken *jwtgo.Token) (any, error) {
		kid, ok := jwtToken.Header["kid"].(string)
		if !ok {
			return nil, fmt.Errorf("Invalid kid value %v", jwtToken.Header["kid"])
		}
		key := p.lookupPublicKey(kid)
		if key == nil {
			return nil, errors.New("unknown signing key")
		}
		return key, nil
	}
	parseOptions := []jwtgo.ParserOption{
		jwtgo.WithValidMethods(validMethods),
		jwtgo.WithExpirationRequired(),
	}
	var claims jwtgo.MapClaims
	_, err := jwtgo.ParseWithClaims(token, &claims, keyFuncCallback, parseOptions...)
	if err != nil {
		// Expired tokens never need JWKS refresh. Other failures refresh keys with
		// single-flight + cooldown and never block key lookups during HTTP I/O.
		if errors.Is(err, jwtgo.ErrTokenExpired) {
			return nil, err
		}
		if refreshErr := p.refreshPublicKeyAfterFailure(); refreshErr != nil {
			return nil, err
		}
		// Preserve the algorithm allowlist when retrying with refreshed keys.
		_, err = jwtgo.ParseWithClaims(token, &claims, keyFuncCallback, parseOptions...)
		if err != nil {
			return nil, err
		}
	}

	if err = p.validateIssuerAndAudience(claims); err != nil {
		return nil, err
	}
	if err = updateClaimsExpiry(dsecs, claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// Exported token claim validation error values.
var (
	ErrInvalidIssuer   = errors.New("invalid token issuer")
	ErrInvalidAudience = errors.New("invalid token audience")
	ErrInvalidNonce    = errors.New("invalid token nonce")
)

func (p *JWT) expectedIssuer() string {
	if p.DiscoveryDoc.Issuer != "" {
		return p.DiscoveryDoc.Issuer
	}
	if p.URL != nil {
		return p.URL.String()
	}
	return ""
}

func (p *JWT) validateIssuerAndAudience(claims jwtgo.MapClaims) error {
	expectedIssuer := p.expectedIssuer()
	if expectedIssuer == "" {
		return ErrInvalidIssuer
	}
	iss, _ := claims["iss"].(string)
	if iss != expectedIssuer {
		return ErrInvalidIssuer
	}
	if p.ClientID == "" {
		return ErrInvalidAudience
	}
	var audiences []string
	switch aud := claims["aud"].(type) {
	case string:
		audiences = []string{aud}
	case []interface{}:
		for _, item := range aud {
			s, ok := item.(string)
			if !ok {
				return ErrInvalidAudience
			}
			audiences = append(audiences, s)
		}
	case []string:
		audiences = append(audiences, aud...)
	default:
		return ErrInvalidAudience
	}
	found := false
	for _, aud := range audiences {
		if aud == p.ClientID {
			found = true
			break
		}
	}
	if !found {
		return ErrInvalidAudience
	}
	if azpRaw, exists := claims["azp"]; exists {
		azp, ok := azpRaw.(string)
		if !ok || azp != p.ClientID {
			return ErrInvalidAudience
		}
	} else if len(audiences) > 1 {
		return ErrInvalidAudience
	}
	return nil
}

// ValidateWithNonce validates an ID token and requires the expected nonce.
func (p *JWT) ValidateWithNonce(token, dsecs, nonce string) (map[string]interface{}, error) {
	claims, err := p.Validate(token, dsecs)
	if err != nil {
		return nil, err
	}
	got, _ := claims["nonce"].(string)
	if nonce == "" || got != nonce {
		return nil, ErrInvalidNonce
	}
	return claims, nil
}

// ID returns the provider name and authentication type.
func (p *JWT) ID() ID {
	return "jwt"
}

// OpenID keys and envs.
const (
	JwksURL      = "jwks_url"
	ConfigURL    = "config_url"
	ClaimName    = "claim_name"
	ClaimPrefix  = "claim_prefix"
	ClientID     = "client_id"
	ClientSecret = "client_secret"
	Scopes       = "scopes"

	EnvIdentityOpenIDClientID     = "OPENSTOR_IDENTITY_OPENID_CLIENT_ID"
	EnvIdentityOpenIDClientSecret = "OPENSTOR_IDENTITY_OPENID_CLIENT_SECRET"
	EnvIdentityOpenIDJWKSURL      = "OPENSTOR_IDENTITY_OPENID_JWKS_URL"
	EnvIdentityOpenIDURL          = "OPENSTOR_IDENTITY_OPENID_CONFIG_URL"
	EnvIdentityOpenIDClaimName    = "OPENSTOR_IDENTITY_OPENID_CLAIM_NAME"
	EnvIdentityOpenIDClaimPrefix  = "OPENSTOR_IDENTITY_OPENID_CLAIM_PREFIX"
	EnvIdentityOpenIDScopes       = "OPENSTOR_IDENTITY_OPENID_SCOPES"
)

// DiscoveryDoc - parses the output from openid-configuration
// for example https://accounts.google.com/.well-known/openid-configuration
type DiscoveryDoc struct {
	Issuer                           string   `json:"issuer,omitempty"`
	AuthEndpoint                     string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint                    string   `json:"token_endpoint,omitempty"`
	UserInfoEndpoint                 string   `json:"userinfo_endpoint,omitempty"`
	RevocationEndpoint               string   `json:"revocation_endpoint,omitempty"`
	JwksURI                          string   `json:"jwks_uri,omitempty"`
	ResponseTypesSupported           []string `json:"response_types_supported,omitempty"`
	SubjectTypesSupported            []string `json:"subject_types_supported,omitempty"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported,omitempty"`
	ScopesSupported                  []string `json:"scopes_supported,omitempty"`
	TokenEndpointAuthMethods         []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	ClaimsSupported                  []string `json:"claims_supported,omitempty"`
	CodeChallengeMethodsSupported    []string `json:"code_challenge_methods_supported,omitempty"`
}

func parseDiscoveryDoc(u *xnet.URL, transport *http.Transport, closeRespFn func(io.ReadCloser)) (DiscoveryDoc, error) {
	d := DiscoveryDoc{}
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return d, err
	}
	clnt := http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
	}
	resp, err := clnt.Do(req)
	if err != nil {
		clnt.CloseIdleConnections()
		return d, err
	}
	if closeRespFn != nil {
		defer closeRespFn(resp.Body)
	} else {
		defer resp.Body.Close()
	}
	if resp.StatusCode != http.StatusOK {
		return d, errors.New(resp.Status)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	if err = dec.Decode(&d); err != nil {
		return d, err
	}
	return d, nil
}

// DefaultKVS - default config for OpenID config
var (
	DefaultKVS = config.KVS{
		config.KV{
			Key:   ConfigURL,
			Value: "",
		},
		config.KV{
			Key:   ClientID,
			Value: "",
		},
		config.KV{
			Key:   ClaimName,
			Value: iampolicy.PolicyName,
		},
		config.KV{
			Key:   ClaimPrefix,
			Value: "",
		},
		config.KV{
			Key:   Scopes,
			Value: "",
		},
		config.KV{
			Key:   JwksURL,
			Value: "",
		},
		config.KV{
			Key:   ClientSecret,
			Value: "",
		},
	}
)

// Enabled returns if jwks is enabled.
func Enabled(kvs config.KVS) bool {
	return kvs.Get(JwksURL) != ""
}

// LookupConfig lookup jwks from config, override with any ENVs.
func LookupConfig(kvs config.KVS, transport *http.Transport, closeRespFn func(io.ReadCloser)) (c Config, err error) {
	if err = config.CheckValidKeys(config.IdentityOpenIDSubSys, kvs, DefaultKVS); err != nil {
		return c, err
	}

	jwksURL := env.Get(EnvIdentityOpenIDJWKSURL, kvs.Get(JwksURL))

	c = Config{
		ClaimName:       env.Get(EnvIdentityOpenIDClaimName, kvs.Get(ClaimName)),
		ClaimPrefix:     env.Get(EnvIdentityOpenIDClaimPrefix, kvs.Get(ClaimPrefix)),
		publicKeys:      make(map[string]crypto.PublicKey),
		ClientID:        env.Get(EnvIdentityOpenIDClientID, kvs.Get(ClientID)),
		ClientSecret:    env.Get(EnvIdentityOpenIDClientSecret, kvs.Get(ClientSecret)),
		transport:       transport,
		closeRespFn:     closeRespFn,
		mutex:           &sync.Mutex{}, // allocate for copying
		fetchMu:         &sync.Mutex{},
		lastRefreshNano: &atomic.Int64{},
	}

	configURL := env.Get(EnvIdentityOpenIDURL, kvs.Get(ConfigURL))
	if configURL != "" {
		c.URL, err = xnet.ParseHTTPURL(configURL)
		if err != nil {
			return c, err
		}
		c.DiscoveryDoc, err = parseDiscoveryDoc(c.URL, transport, closeRespFn)
		if err != nil {
			return c, err
		}
	}

	if scopeList := env.Get(EnvIdentityOpenIDScopes, kvs.Get(Scopes)); scopeList != "" {
		var scopes []string
		for _, scope := range strings.Split(scopeList, ",") {
			scope = strings.TrimSpace(scope)
			if scope == "" {
				return c, config.Errorf("empty scope value is not allowed '%s', please refer to our documentation", scopeList)
			}
			scopes = append(scopes, scope)
		}
		// Replace the discovery document scopes by client customized scopes.
		c.DiscoveryDoc.ScopesSupported = scopes
	}

	if c.ClaimName == "" {
		c.ClaimName = iampolicy.PolicyName
	}

	if jwksURL == "" {
		// Fallback to discovery document jwksURL
		jwksURL = c.DiscoveryDoc.JwksURI
	}

	if jwksURL == "" {
		return c, nil
	}

	c.JWKS.URL, err = xnet.ParseHTTPURL(jwksURL)
	if err != nil {
		return c, err
	}

	if err = c.PopulatePublicKey(); err != nil {
		return c, err
	}

	return c, nil
}

// NewJWT - initialize new jwt authenticator.
func NewJWT(c Config) *JWT {
	return &JWT{c}
}

// ProviderProfile is the serializable validation and browser-flow snapshot of
// one provider configuration revision.
type ProviderProfile struct {
	ProviderID        string   `json:"providerId"`
	Issuer            string   `json:"issuer"`
	ClientID          string   `json:"clientId"`
	ClientSecret      string   `json:"clientSecret,omitempty"`
	AuthEndpoint      string   `json:"authorizationEndpoint,omitempty"`
	TokenEndpoint     string   `json:"tokenEndpoint,omitempty"`
	JWKSURL           string   `json:"jwksUrl,omitempty"`
	Scopes            []string `json:"scopes,omitempty"`
	ClaimName         string   `json:"claimName,omitempty"`
	ClaimPrefix       string   `json:"claimPrefix,omitempty"`
	AllowedAlgorithms []string `json:"allowedAlgorithms,omitempty"`
	JWKS              *JWKS    `json:"jwks,omitempty"`
	Revision          string   `json:"revision,omitempty"`
}

// KeySet returns the static JWKS public keys embedded in the profile.
func (p *ProviderProfile) KeySet() map[string]crypto.PublicKey {
	keys := make(map[string]crypto.PublicKey)
	if p.JWKS == nil {
		return keys
	}
	for _, key := range p.JWKS.Keys {
		if key == nil {
			continue
		}
		if decoded, err := key.DecodePublicKey(); err == nil {
			keys[key.Kid] = decoded
		}
	}
	return keys
}

// ProviderProfile snapshots the validation settings of this Config for providerID.
func (r *Config) ProviderProfile(providerID string) ProviderProfile {
	issuer := r.DiscoveryDoc.Issuer
	if issuer == "" && r.URL != nil {
		issuer = r.URL.String()
	}
	profile := ProviderProfile{
		ProviderID:    providerID,
		Issuer:        issuer,
		ClientID:      r.ClientID,
		ClientSecret:  r.ClientSecret,
		AuthEndpoint:  r.DiscoveryDoc.AuthEndpoint,
		TokenEndpoint: r.DiscoveryDoc.TokenEndpoint,
		Scopes:        append([]string(nil), r.DiscoveryDoc.ScopesSupported...),
		ClaimName:     r.ClaimName,
		ClaimPrefix:   r.ClaimPrefix,
	}
	if r.JWKS.URL != nil {
		profile.JWKSURL = r.JWKS.URL.String()
	}
	if len(r.allowedAlgorithms) > 0 {
		profile.AllowedAlgorithms = append([]string(nil), r.allowedAlgorithms...)
	} else if len(r.DiscoveryDoc.IDTokenSigningAlgValuesSupported) > 0 {
		profile.AllowedAlgorithms = append([]string(nil), r.DiscoveryDoc.IDTokenSigningAlgValuesSupported...)
	}
	if len(r.jwksKeys) > 0 {
		profile.JWKS = &JWKS{Keys: append([]*JWKS(nil), r.jwksKeys...)}
	}
	return profile
}

// Config reconstructs a validation-only Config snapshot from the profile.
func (p ProviderProfile) Config() Config {
	return p.ConfigWithTransport(nil)
}

// ConfigWithTransport reconstructs a Config snapshot using the supplied HTTP
// transport for JWKS fetches (for example a transport carrying custom root CAs).
func (p ProviderProfile) ConfigWithTransport(transport *http.Transport) Config {
	defaultTransport, _ := http.DefaultTransport.(*http.Transport)
	if transport == nil {
		transport = defaultTransport
	}
	cfg := Config{
		ClientID:        p.ClientID,
		ClientSecret:    p.ClientSecret,
		ClaimName:       p.ClaimName,
		ClaimPrefix:     p.ClaimPrefix,
		publicKeys:      p.KeySet(),
		mutex:           &sync.Mutex{},
		fetchMu:         &sync.Mutex{},
		lastRefreshNano: &atomic.Int64{},
		transport:       transport,
		closeRespFn:     func(body io.ReadCloser) { _ = body.Close() },
		DiscoveryDoc: DiscoveryDoc{
			Issuer:                           p.Issuer,
			AuthEndpoint:                     p.AuthEndpoint,
			TokenEndpoint:                    p.TokenEndpoint,
			JwksURI:                          p.JWKSURL,
			ScopesSupported:                  append([]string(nil), p.Scopes...),
			IDTokenSigningAlgValuesSupported: append([]string(nil), p.AllowedAlgorithms...),
		},
		allowedAlgorithms: append([]string(nil), p.AllowedAlgorithms...),
	}
	if p.JWKSURL != "" {
		if u, err := xnet.ParseHTTPURL(p.JWKSURL); err == nil {
			cfg.JWKS.URL = u
		}
	}
	if p.JWKS != nil {
		cfg.jwksKeys = append([]*JWKS(nil), p.JWKS.Keys...)
	}
	return cfg
}

var defaultTokenMethods = []string{
	"RS256", "RS384", "RS512", "ES256", "ES384", "ES512",
	"RS3256", "RS3384", "RS3512", "ES3256", "ES3384", "ES3512",
}

func effectiveMethods(configured []string) []string {
	if len(configured) == 0 {
		return defaultTokenMethods
	}
	allowed := make(map[string]bool, len(defaultTokenMethods))
	for _, m := range defaultTokenMethods {
		allowed[m] = true
	}
	var out []string
	for _, m := range configured {
		if allowed[m] {
			out = append(out, m)
		}
	}
	// A nonempty configured list with no supported intersection must fail closed,
	// not fall back to the broader default allowlist.
	return out
}

// ValidateLogoutToken validates an OIDC Back-Channel Logout 1.0 token.
func (p *JWT) ValidateLogoutToken(token string, now time.Time) (map[string]interface{}, error) {
	validMethods := effectiveMethods(p.allowedAlgorithms)
	if len(validMethods) == 0 {
		return nil, errors.New("no supported token signing algorithm configured")
	}
	const clockSkew = 60 * time.Second
	keyFuncCallback := func(jwtToken *jwtgo.Token) (any, error) {
		kid, ok := jwtToken.Header["kid"].(string)
		if !ok {
			return nil, fmt.Errorf("Invalid kid value %v", jwtToken.Header["kid"])
		}
		key := p.lookupPublicKey(kid)
		if key == nil {
			return nil, errors.New("unknown signing key")
		}
		return key, nil
	}
	parseOptions := []jwtgo.ParserOption{
		jwtgo.WithValidMethods(validMethods),
		jwtgo.WithExpirationRequired(),
		jwtgo.WithTimeFunc(func() time.Time { return now }),
		jwtgo.WithLeeway(clockSkew),
	}
	var claims jwtgo.MapClaims
	_, err := jwtgo.ParseWithClaims(token, &claims, keyFuncCallback, parseOptions...)
	if err != nil {
		if errors.Is(err, jwtgo.ErrTokenExpired) {
			return nil, err
		}
		if refreshErr := p.refreshPublicKeyAfterFailure(); refreshErr != nil {
			return nil, err
		}
		if _, err = jwtgo.ParseWithClaims(token, &claims, keyFuncCallback, parseOptions...); err != nil {
			return nil, err
		}
	}
	if err := p.validateIssuerAndAudience(claims); err != nil {
		return nil, err
	}
	if _, hasNonce := claims["nonce"]; hasNonce {
		return nil, errors.New("logout token must not contain nonce")
	}
	jti, _ := claims["jti"].(string)
	if strings.TrimSpace(jti) == "" {
		return nil, errors.New("logout token missing jti")
	}
	iatRaw, ok := claims["iat"]
	if !ok {
		return nil, errors.New("logout token missing iat")
	}
	iatUnix, err := auth.ExpToInt64(iatRaw)
	if err != nil {
		return nil, errors.New("logout token invalid iat")
	}
	expUnix, err := auth.ExpToInt64(claims["exp"])
	if err != nil {
		return nil, errors.New("logout token invalid exp")
	}
	const logoutTokenWindow = 15 * 60
	iat := time.Unix(iatUnix, 0).UTC()
	exp := time.Unix(expUnix, 0).UTC()
	if iat.After(now.Add(clockSkew)) || !exp.After(now.Add(-clockSkew)) {
		return nil, errors.New("logout token time outside accepted window")
	}
	if exp.Before(iat) || exp.Sub(iat) > logoutTokenWindow*time.Second {
		return nil, errors.New("logout token exp is not short-lived")
	}
	eventsRaw, ok := claims["events"]
	if !ok {
		return nil, errors.New("logout token missing events")
	}
	events, ok := eventsRaw.(map[string]interface{})
	if !ok {
		return nil, errors.New("logout token events must be a JSON object")
	}
	eventRaw, ok := events["http://schemas.openid.net/event/backchannel-logout"]
	if !ok {
		return nil, errors.New("logout token missing backchannel-logout event")
	}
	if _, ok := eventRaw.(map[string]interface{}); !ok {
		return nil, errors.New("logout token backchannel-logout event must be a JSON object")
	}
	sub, _ := claims["sub"].(string)
	sid, _ := claims["sid"].(string)
	if strings.TrimSpace(sub) == "" && strings.TrimSpace(sid) == "" {
		return nil, errors.New("logout token requires sub or sid")
	}
	return map[string]interface{}(claims), nil
}
