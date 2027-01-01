package openid

import (
	"crypto"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/openstor/openstor/pkg/net"
)

func TestJWKSRefreshCooldownStampedAtCompletionPreventsSlowEndpointHerd(t *testing.T) {
	oldInterval := autoRefreshMinInterval
	autoRefreshMinInterval = 300 * time.Millisecond
	defer func() { autoRefreshMinInterval = oldInterval }()

	var hits atomic.Int32
	doc, _ := json.Marshal(map[string]interface{}{"keys": []interface{}{}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		// Slower than the 300ms cooldown window: a start-stamped cooldown would
		// expire before this fetch finishes, unleashing every queued caller.
		time.Sleep(600 * time.Millisecond)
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

	const callers = 6
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = j.refreshPublicKeyAfterFailure()
		}()
	}
	close(start)
	wg.Wait()

	if got := hits.Load(); got != 1 {
		t.Fatalf("slow JWKS endpoint caused serialized thundering herd: concurrent=%d jwks_http_hits=%d (expected 1 fetch, cooldown must be stamped at completion)", callers, got)
	}
}
