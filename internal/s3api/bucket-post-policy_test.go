// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"net/url"
	"testing"
)

func TestValidPostRedirectURL(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{raw: "https://good.example/redirect", want: true},
		{raw: "http://good.example/redirect", want: true},
		{raw: "//evil.example", want: false},
		{raw: "javascript:alert(1)", want: false},
		{raw: "https://good.example/\\evil.example", want: false},
		{raw: "/relative/path", want: false},
	} {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := validPostRedirectURL(u); got != tc.want {
			t.Errorf("validPostRedirectURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}
