package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
)

func TestManagementRootRedirectsToConsole(t *testing.T) {
	obj, fsDir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	savedObject := newObjectLayerFn()
	savedCred, savedNotify, savedIAM := testApp.activeCred, testApp.notify, testApp.iam
	t.Cleanup(func() {
		setObjectLayer(savedObject)
		testApp.activeCred, testApp.notify, testApp.iam = savedCred, savedNotify, savedIAM
	})
	setObjectLayer(obj)
	testApp.activeCred = auth.Credentials{AccessKey: "admin-root", SecretKey: "admin-root-secret"}
	testApp.notify = newTestNotifySys()
	testApp.iam = newTestIAMSystem()
	testApp.iam.InitStore(obj)
	testIAMEnsureLoaded(testApp.iam)
	testProtocolMu.Lock()
	if err := ensureTestProtocolHandlersLocked(); err != nil {
		testProtocolMu.Unlock()
		t.Fatal(err)
	}
	testProtocolMu.Unlock()
	handler := testApp.serveManagement()
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(method, "/", nil))
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/openstor/console/" {
			t.Errorf("%s /: want 302 to /openstor/console/, got %d Location %q", method, rec.Code, rec.Header().Get("Location"))
		}
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("POST /: want 404, got %d", rec.Code)
	}
}

func TestAdminRemovedPathsReturn404(t *testing.T) {
	obj, fsDir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	savedObject := newObjectLayerFn()
	savedCred, savedNotify, savedIAM := testApp.activeCred, testApp.notify, testApp.iam
	t.Cleanup(func() {
		setObjectLayer(savedObject)
		testApp.activeCred, testApp.notify, testApp.iam = savedCred, savedNotify, savedIAM
	})
	setObjectLayer(obj)
	testApp.activeCred = auth.Credentials{AccessKey: "admin-root", SecretKey: "admin-root-secret"}
	testApp.notify = newTestNotifySys()
	testApp.iam = newTestIAMSystem()
	testApp.iam.InitStore(obj)
	testIAMEnsureLoaded(testApp.iam)
	testProtocolMu.Lock()
	if err := ensureTestProtocolHandlersLocked(); err != nil {
		testProtocolMu.Unlock()
		t.Fatal(err)
	}
	testProtocolMu.Unlock()
	handler := testApp.serveManagement()
	for _, path := range []string{
		"/openstor/admin/v2/info",
		"/openstor/admin/v2/list-canned-policies",
		"/openstor/admin/v3/kms/key/create",
		"/openstor/admin/v3/kms/key/status",
		"/openstor/admin/v3/obdinfo",
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: want 404, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}
}
