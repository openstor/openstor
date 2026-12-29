// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

func setConsoleVersionPolicy(t *testing.T, user auth.Credentials, name, document string) {
	t.Helper()
	parsed, err := iampolicy.ParseConfig(strings.NewReader(document))
	if err != nil {
		t.Fatal(err)
	}
	if err = serverState.iam.SetPolicy(name, *parsed); err != nil {
		t.Fatal(err)
	}
	if err = serverState.iam.PolicyDBSet(user.AccessKey, name, false); err != nil {
		t.Fatal(err)
	}
}

func assertConsoleVersionDenied(t *testing.T, method string, response *httptest.ResponseRecorder) {
	t.Helper()
	if response.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d: %s", response.Code, response.Body.String())
	}
	if testResponseHeaderValues(response.Header(), xhttp.ETag) != "" || testResponseHeaderValues(response.Header(), xhttp.AmzVersionID) != "" || testResponseHeaderValues(response.Header(), xhttp.LastModified) != "" {
		t.Fatalf("denied read disclosed object headers: %v", response.Header())
	}
	if method == http.MethodGet {
		var apiError APIErrorResponse
		if err := xml.Unmarshal(response.Body.Bytes(), &apiError); err != nil || apiError.Code != "AccessDenied" {
			t.Fatalf("want AccessDenied, got %s", response.Body.String())
		}
	} else if response.Body.Len() != 0 {
		t.Fatalf("HEAD denial has a body: %s", response.Body.String())
	}
}
