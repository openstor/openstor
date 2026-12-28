// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"testing"

	xhttp "github.com/openstor/openstor/internal/xhttp"
)

func TestDecodedContentLength(t *testing.T) {
	for _, tc := range []struct {
		name     string
		authType authType
		length   int64
		header   string
		want     int64
		wantCode string
	}{
		{name: "ordinary", authType: authTypeSigned, length: 42, want: 42},
		{name: "streaming", authType: authTypeStreamingSigned, length: 0, header: "7", want: 7},
		{name: "missing", authType: authTypeSigned, length: -1, wantCode: "MissingContentLength"},
		{name: "streaming empty", authType: authTypeStreamingSigned, length: 0, header: "", wantCode: "MissingContentLength"},
		{name: "streaming malformed", authType: authTypeStreamingSigned, length: 0, header: "x", wantCode: "InternalError"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := newTestRequest(http.MethodPut, "http://openstor.test/bucket/object", tc.length, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.authType == authTypeSigned {
				r.Header.Set(xhttp.Authorization, "AWS4-HMAC-SHA256 Credential=test")
			}
			if tc.authType == authTypeStreamingSigned {
				r.Header.Set(xhttp.AmzContentSha256, streamingContentSHA256)
				r.Header.Set(xhttp.AmzDecodedContentLength, tc.header)
			}
			got, apiErr := currentHandler().decodedContentLength(context.Background(), r)
			if tc.wantCode == "" {
				if apiErr.Code != "" || got != tc.want {
					t.Fatalf("decodedContentLength() = %d / %+v, want %d", got, apiErr, tc.want)
				}
				return
			}
			if apiErr.Code != tc.wantCode {
				t.Fatalf("error code = %q, want %q", apiErr.Code, tc.wantCode)
			}
		})
	}
}
