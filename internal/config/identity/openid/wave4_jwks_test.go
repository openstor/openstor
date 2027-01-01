package openid

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v5"
	xnet "github.com/openstor/openstor/pkg/net"
)

func TestJWKSFetchDoesNotBlockLookupsAndRefreshIsThrottledAndSkipsExpired(t *testing.T) {
	key1, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	doc := func() []byte {
		entries := []map[string]string{{
			"kty": "RSA", "kid": "key-one",
			"n": base64.RawURLEncoding.EncodeToString(key1.PublicKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}),
		}}
		b, _ := json.Marshal(map[string]interface{}{"keys": entries})
		return b
	}()

	var hits atomic.Int32
	var slow atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if slow.Load() {
			time.Sleep(250 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc)
	}))
	defer srv.Close()

	jwksURL, err := xnet.ParseHTTPURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		ClientID:        "client-1",
		mutex:           &sync.Mutex{},
		fetchMu:         &sync.Mutex{},
		lastRefreshNano: &atomic.Int64{},
		transport:       http.DefaultTransport.(*http.Transport).Clone(),
		closeRespFn:     func(b io.ReadCloser) { _ = b.Close() },
		publicKeys:      make(map[string]crypto.PublicKey),
	}
	cfg.JWKS.URL = jwksURL
	cfg.DiscoveryDoc.Issuer = "https://issuer.test"
	j := NewJWT(cfg)
	if err := j.PopulatePublicKey(); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 JWKS hit after startup populate, got %d", hits.Load())
	}

	// 1. Slow network fetch in background must NOT block concurrent key lookups.
	slow.Store(true)
	doneFetch := make(chan error, 1)
	go func() {
		doneFetch <- j.PopulatePublicKey()
	}()
	// Give background goroutine time to enter HTTP GET sleep.
	time.Sleep(40 * time.Millisecond)
	for i := 0; i < 20; i++ {
		start := time.Now()
		k := j.lookupPublicKey("key-one")
		elapsed := time.Since(start)
		if k == nil {
			t.Fatal("lookupPublicKey lost key during refresh")
		}
		if elapsed > 80*time.Millisecond {
			t.Fatalf("lookupPublicKey blocked %v behind network fetch", elapsed)
		}
	}
	if err := <-doneFetch; err != nil {
		t.Fatalf("slow fetch failed: %v", err)
	}
	slow.Store(false)
	baseHits := hits.Load() // 2

	// 2. Automatic refreshes within cooldown window do not re-fetch JWKS repeatedly.
	for i := 0; i < 6; i++ {
		if err := j.refreshPublicKeyAfterFailure(); err != nil {
			t.Fatal(err)
		}
	}
	if got := hits.Load(); got != baseHits {
		t.Fatalf("cooldown failed: expected %d hits during 10s cooldown, got %d", baseHits, got)
	}

	// 3. Expired token validation failure must not trigger a JWKS HTTP request.
	// Override lastRefreshNano to 0 to prove expired check (not cooldown) prevents fetch.
	j.lastRefreshNano.Store(0)
	tokObj := jwtgo.NewWithClaims(jwtgo.SigningMethodRS256, jwtgo.MapClaims{
		"iss": "https://issuer.test", "aud": "client-1", "sub": "user",
		"exp": time.Now().Add(-time.Hour).Unix(), "iat": time.Now().Add(-2 * time.Hour).Unix(),
	})
	tokObj.Header["kid"] = "key-one"
	expiredTok, err := tokObj.SignedString(key1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Validate(expiredTok, "3600"); err == nil {
		t.Fatal("expired token unexpectedly validated")
	}
	if got := hits.Load(); got != baseHits {
		t.Fatalf("expired token validation triggered %d JWKS fetches", got-baseHits)
	}

	// 4. Non-expired bad-signature token triggers one throttled refresh.
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	badObj := jwtgo.NewWithClaims(jwtgo.SigningMethodRS256, jwtgo.MapClaims{
		"iss": "https://issuer.test", "aud": "client-1", "sub": "user",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
	})
	badObj.Header["kid"] = "key-one"
	badSigTok, err := badObj.SignedString(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Validate(badSigTok, "3600"); err == nil {
		t.Fatal("bad signature token unexpectedly validated")
	}
	if got := hits.Load(); got != baseHits+1 {
		t.Fatalf("expected 1 throttled refresh fetch on non-expired bad signature token, got %d new fetches", got-baseHits)
	}
	_ = context.Background
}
