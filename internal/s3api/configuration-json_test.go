// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"testing"

	"github.com/openstor/openstor/internal/iam"

	"github.com/openstor/openstor/internal/storage/types"
)

func TestBucketConfigJSONEncoding(t *testing.T) {
	for _, value := range []string{`\ud800`, `\udc00`, `\ud800x`, `\ud800\u0041`, `\ud800\ud800`, "\xff"} {
		doc := []byte(`{"newSecretKey":"secret-` + value + `"}`)
		if types.ValidConfigurationJSONEncoding(doc) {
			t.Errorf("accepted a substituted JSON string %q", doc)
		}
		if _, err := iam.DecodeSelfCredentialSecret(doc); err == nil {
			t.Errorf("accepted a substituted secret %q", doc)
		}
	}
	for _, tc := range []struct{ wire, decoded string }{
		{`\ud83d\ude00`, "😀"},
		{`\ufffd`, "�"},
		{"�", "�"},
		{`\\ud800`, `\ud800`},
		{`\\udc00`, `\udc00`},
	} {
		doc := []byte(`{"newSecretKey":"secret-` + tc.wire + `"}`)
		if !types.ValidConfigurationJSONEncoding(doc) {
			t.Errorf("rejected a valid JSON string %q", doc)
		}
		secret, err := iam.DecodeSelfCredentialSecret(doc)
		if err != nil || secret != "secret-"+tc.decoded {
			t.Errorf("changed valid secret %q into %q: %v", doc, secret, err)
		}
	}
}
