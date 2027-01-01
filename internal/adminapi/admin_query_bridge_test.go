package adminapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAdminNativeQueryValidationAndPathVars(t *testing.T) {
	for _, stream := range []bool{false, true} {
		a := testAdminHandler()
		r := &adminHTTPRouter{a: a}
		r.routes = append(r.routes, adminHTTPRoute{
			method: http.MethodPut, path: "/openstor/admin/v3/test",
			queries: map[string]string{"policyName": ".*", "userOrGroup": ".*", "isGroup": "true|false"},
			handler: func(w http.ResponseWriter, rq *http.Request) {
				if urlVar(rq, "policyName") != "readonly" || urlVar(rq, "userOrGroup") != "user-one" || urlVar(rq, "isGroup") != "false" {
					t.Error("declared query captures missing")
				}
				if urlVar(rq, "unexpected") != "" {
					t.Error("undeclared query was bridged")
				}
				w.WriteHeader(http.StatusOK)
			},
			stream: stream,
		})
		req := httptest.NewRequest(http.MethodPut, "/openstor/admin/v3/test?policyName=readonly&userOrGroup=user-one&isGroup=false&unexpected=ignored", nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("stream=%v status=%d", stream, rec.Code)
		}
	}
}

func TestAdminNativeQueryRejectsInvalidValues(t *testing.T) {
	a := testAdminHandler()
	r := &adminHTTPRouter{a: a}
	calls := 0
	r.routes = append(r.routes, adminHTTPRoute{
		method: http.MethodPut, path: "/openstor/admin/v3/test",
		queries: map[string]string{"isGroup": "true|false"},
		handler: func(w http.ResponseWriter, rq *http.Request) { calls++; w.WriteHeader(http.StatusOK) },
	})
	for _, value := range []string{"false", "invalid", "trueevil", "evilfalse", "truefalse"} {
		req := httptest.NewRequest(http.MethodPut, "/openstor/admin/v3/test?isGroup="+value, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if value == "false" && rec.Code != http.StatusOK {
			t.Fatal(rec.Code)
		}
		if value != "false" && rec.Code == http.StatusOK {
			t.Fatal("invalid query reached handler")
		}
	}
	if calls != 1 {
		t.Fatal("query validation bypassed")
	}
}
