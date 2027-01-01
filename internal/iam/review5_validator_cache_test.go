package iam

import (
	"net/http"
	"sync"
	"testing"

	"github.com/openstor/openstor/internal/config/identity/openid"
)

func TestProviderValidatorCacheReusesInstanceAndIsRaceSafe(t *testing.T) {
	r := newOIDCProviderRegistry(nil)
	r.transport = http.DefaultTransport.(*http.Transport).Clone()
	rec := oidcProviderRecord{ID: "default", Revision: "rev-1", Enabled: true,
		Profile: openid.ProviderProfile{Issuer: "https://issuer.test", ClientID: "cid-1", JWKSURL: "https://issuer.test/jwks"}}
	v1 := r.validatorForRecord(rec)
	if v1 == nil || v1 != r.validatorForRecord(rec) {
		t.Fatal("expected cached *openid.JWT instance to be reused for identical profile")
	}
	rec2 := rec
	rec2.Profile.ClientID = "cid-2"
	if v2 := r.validatorForRecord(rec2); v2 == v1 {
		t.Fatal("different profile must not share cached validator instance")
	}

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = r.validatorForRecord(rec)
			_ = r.validatorForRecord(rec2)
		}()
	}
	wg.Wait()
}
