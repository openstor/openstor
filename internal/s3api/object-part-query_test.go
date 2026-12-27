// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"net/url"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
)

func TestParseUploadPartQuery(t *testing.T) {
	query, code := parseUploadPartQuery(url.Values{"uploadId": {"u"}, "partNumber": {"1"}})
	if code != ErrNone || query.uploadID != "u" || query.partNumber != 1 {
		t.Fatalf("valid query = %+v / %v", query, code)
	}
	query, code = parseUploadPartQuery(url.Values{"uploadId": {""}, "partNumber": {"10000"}})
	if code != ErrNone || query.uploadID != "" || query.partNumber != types.MaxPartID {
		t.Fatalf("boundary query = %+v / %v", query, code)
	}
	for _, value := range []string{"", "0", "-1", "x"} {
		if _, code := parseUploadPartQuery(url.Values{"partNumber": {value}}); code != ErrInvalidPart {
			t.Fatalf("partNumber %q code = %v, want ErrInvalidPart", value, code)
		}
	}
	if _, code := parseUploadPartQuery(url.Values{"partNumber": {"10001"}}); code != ErrInvalidMaxParts {
		t.Fatalf("above max code = %v, want ErrInvalidMaxParts", code)
	}
}
