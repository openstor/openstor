package server

import (
	"net/http"
	"sync"
	"testing"

	"github.com/openstor/openstor/internal/config/identity/openid"
)

func TestOIDCLoginValidatorCacheReusesInstancePerProfile(t *testing.T) {
	rt := &App{}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	p := openid.ProviderProfile{Issuer: "https://issuer.test", ClientID: "cid-1", JWKSURL: "https://issuer.test/jwks"}
	v1 := rt.oidcLoginValidator(p, tr)
	if v1 == nil || v1 != rt.oidcLoginValidator(p, tr) {
		t.Fatal("expected cached login validator instance to be reused")
	}
	p2 := p
	p2.ClientID = "cid-2"
	if v3 := rt.oidcLoginValidator(p2, tr); v3 == v1 {
		t.Fatal("different profile must not reuse login validator")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = rt.oidcLoginValidator(p, tr) }()
	}
	wg.Wait()
}
