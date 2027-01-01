package adminapi

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestAdminHealWildcardPrefixPreserved(t *testing.T) {
	for _, tc := range []struct{ encoded, prefix string }{
		{"dir/object", "dir/object"},
		{"dir/a+b", "dir/a+b"},
		{"dir/a%2Bb", "dir/a+b"},
		{"dir/a%252Fb", "dir/a%2Fb"},
		{"dir/a%25b", "dir/a%b"},
	} {
		a := testAdminHandler()
		captured := false
		r := &adminHTTPRouter{a: a}
		r.routes = append(r.routes, adminHTTPRoute{
			method: http.MethodPost, path: "/openstor/admin/v3/heal/", heal: true,
			handler: func(w http.ResponseWriter, rq *http.Request) {
				vars := a.proto.URLVars(rq)
				hi, code := extractHealInitParams(vars, url.Values{mgmtClientToken: {"test"}}, nil)
				if code != ErrNone || hi.bucket != "mybucket" || hi.objPrefix != tc.prefix {
					t.Errorf("heal %s: bucket %q prefix %q code %v, want %q", tc.encoded, hi.bucket, hi.objPrefix, code, tc.prefix)
				}
				captured = true
				w.WriteHeader(http.StatusOK)
			},
		})
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/openstor/admin/v3/heal/mybucket/"+tc.encoded, nil))
		if !captured {
			t.Fatal("heal route did not dispatch")
		}
	}
}
