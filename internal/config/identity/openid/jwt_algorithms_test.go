// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package openid

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v5"
	xnet "github.com/openstor/openstor/pkg/net"
)

func TestEffectiveMethodsFailsClosedOnUnsupportedConfiguredAlgorithms(t *testing.T) {
	if got := effectiveMethods([]string{"PS256", "none"}); len(got) != 0 {
		t.Fatalf("unsupported configured algorithms must yield empty allowlist, got %v", got)
	}
	got := effectiveMethods([]string{"RS256", "PS256"})
	if len(got) != 1 || got[0] != "RS256" {
		t.Fatalf("expected intersection [RS256], got %v", got)
	}
	if got := effectiveMethods(nil); len(got) != len(defaultTokenMethods) {
		t.Fatalf("empty configured algorithms should use defaults, got %v", got)
	}
}

func TestJWTValidationRejectsUnsupportedAlgorithmPolicyEndToEnd(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &JWT{
		allowedAlgorithms: []string{"PS256"}, // unsupported by local validator
		publicKeys:        map[string]crypto.PublicKey{"kid-1": &key.PublicKey},
	}
	sign := func(alg *jwtgo.SigningMethodRSA, exp time.Time) string {
		tok := jwtgo.NewWithClaims(alg, jwtgo.MapClaims{
			"exp": exp.Unix(), "iss": "https://issuer.test", "sub": "user1",
			"events": map[string]interface{}{"http://schemas.openid.net/event/backchannel-logout": map[string]interface{}{}},
			"jti":    "jti-1", "iat": time.Now().Add(-time.Minute).Unix(),
		})
		tok.Header["kid"] = "kid-1"
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	rsToken := sign(jwtgo.SigningMethodRS256, time.Now().Add(time.Minute))
	if _, err := p.Validate(rsToken, "3600"); err == nil {
		t.Fatal("Validate accepted RS256 token under unsupported PS256-only policy")
	}
	if _, err := p.ValidateWithNonce(rsToken, "3600", ""); err == nil {
		t.Fatal("ValidateWithNonce accepted token under unsupported algorithm policy")
	}
	if _, err := p.ValidateLogoutToken(rsToken, time.Now()); err == nil {
		t.Fatal("ValidateLogoutToken accepted RS256 token under unsupported PS256-only policy")
	}
}

func TestJWKSRefreshIsRaceSafeAndDropsRevokedKeys(t *testing.T) {
	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	makeJWKS := func(keys ...*rsa.PrivateKey) string {
		entries := []map[string]string{}
		ids := []string{"key-one", "key-two"}
		for i, k := range keys {
			entries = append(entries, map[string]string{
				"kty": "RSA", "kid": ids[i],
				"n": base64.RawURLEncoding.EncodeToString(k.PublicKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}),
			})
		}
		b, _ := json.Marshal(map[string]interface{}{"keys": entries})
		return string(b)
	}

	var mu sync.RWMutex
	currentDoc := makeJWKS(key1, key2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		doc := currentDoc
		mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(doc))
	}))
	defer srv.Close()

	jwksURL, _ := xnet.ParseHTTPURL(srv.URL)
	cfg := Config{
		ClientID:    "client-1",
		mutex:       &sync.Mutex{},
		transport:   &http.Transport{},
		closeRespFn: func(b io.ReadCloser) { _ = b.Close() },
		publicKeys:  make(map[string]crypto.PublicKey),
	}
	cfg.JWKS.URL = jwksURL
	cfg.DiscoveryDoc.Issuer = "https://issuer.test"
	j := NewJWT(cfg)
	if err := j.PopulatePublicKey(); err != nil {
		t.Fatal(err)
	}

	signTok := func(key *rsa.PrivateKey, kid string) string {
		tok := jwtgo.NewWithClaims(jwtgo.SigningMethodRS256, jwtgo.MapClaims{
			"exp": time.Now().Add(time.Minute).Unix(), "iss": "https://issuer.test", "aud": "client-1", "sub": "u1",
			"iat": time.Now().Add(-time.Minute).Unix(), "jti": "jti-" + kid,
			"events": map[string]interface{}{"http://schemas.openid.net/event/backchannel-logout": map[string]interface{}{}},
		})
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	tok1 := signTok(key1, "key-one")
	tok2 := signTok(key2, "key-two")
	// Logout token from key2 while present should validate.
	if _, err := j.ValidateLogoutToken(tok2, time.Now()); err != nil {
		t.Fatalf("initial key-two logout token failed: %v", err)
	}

	// Concurrently validate tokens with wrong/unknown keys (forcing failed parse -> PopulatePublicKey
	// refresh) and rotate JWKS doc so key2 is revoked mid-flight.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(2)
		go func(id int) {
			defer wg.Done()
			for k := 0; k < 20; k++ {
				_, _ = j.Validate(tok1, "3600")
				_, _ = j.ValidateLogoutToken(tok1, time.Now())
			}
		}(g)
		go func(id int) {
			defer wg.Done()
			for k := 0; k < 10; k++ {
				mu.Lock()
				if k%2 == 0 {
					currentDoc = makeJWKS(key1)
				} else {
					currentDoc = makeJWKS(key1, key2)
				}
				mu.Unlock()
				_ = j.PopulatePublicKey()
			}
		}(g)
	}
	wg.Wait()

	// Final refresh to JWKS containing only key1: key2 must now be rejected.
	mu.Lock()
	currentDoc = makeJWKS(key1)
	mu.Unlock()
	if err := j.PopulatePublicKey(); err != nil {
		t.Fatal(err)
	}
	// Clear local token2 entry or attempt validation — Validate retries PopulatePublicKey on failure,
	// which still returns only key1, so key2 stays rejected.
	if _, err := j.Validate(tok2, "3600"); err == nil {
		t.Fatal("revoked key-two token still accepted after JWKS refresh removed key-two")
	}
	if _, err := j.Validate(tok1, "3600"); err != nil {
		t.Fatalf("still-valid key-one token rejected: %v", err)
	}
}
