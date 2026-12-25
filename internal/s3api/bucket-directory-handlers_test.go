// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
)

type directoryBucketsWire struct {
	XMLName xml.Name
	Buckets struct {
		Bucket []Bucket `xml:"Bucket"`
	} `xml:"Buckets"`
	ContinuationToken string
}

func decodeDirectoryBucketsWire(t *testing.T, resp *http.Response) directoryBucketsWire {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var result directoryBucketsWire
	if err := xml.Unmarshal(body, &result); err != nil {
		t.Fatalf("decode directory response %q: %v", body, err)
	}
	return result
}

func TestModernRouteListDirectoryBucketsEmptyResult(t *testing.T) {
	obj := &modernRouteObjectLayer{buckets: []types.BucketInfo{{Name: "ordinary-bucket", Created: time.Unix(1, 0)}}}
	app, _ := newModernRouteApp(t, obj)
	for _, target := range []string{
		"/?max-directory-buckets=1",
		"/?directory-buckets",
	} {
		t.Run(target, func(t *testing.T) {
			resp := modernRouteRequest(t, app, http.MethodGet, target)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200; code = %q", resp.StatusCode, modernRouteErrorCode(t, resp))
			}
			result := decodeDirectoryBucketsWire(t, resp)
			if result.XMLName.Local != "ListAllMyDirectoryBucketsResult" {
				t.Fatalf("root = %q, want ListAllMyDirectoryBucketsResult", result.XMLName.Local)
			}
			if len(result.Buckets.Bucket) != 0 {
				t.Fatalf("directory result exposed ordinary buckets: %#v", result.Buckets.Bucket)
			}
			if result.ContinuationToken != "" {
				t.Fatalf("token = %q, want no token without a supplied token", result.ContinuationToken)
			}
		})
	}

	t.Run("//?max-directory-buckets=1", func(t *testing.T) {
		resp := modernRouteDoubleSlashRequest(t, app, "//?max-directory-buckets=1")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200; code = %q", resp.StatusCode, modernRouteErrorCode(t, resp))
		}
		result := decodeDirectoryBucketsWire(t, resp)
		if result.XMLName.Local != "ListAllMyDirectoryBucketsResult" || len(result.Buckets.Bucket) != 0 {
			t.Fatalf("double-slash root dispatch returned %#v", result)
		}
	})
}

func TestModernRouteListDirectoryBucketsValidation(t *testing.T) {
	app, _ := newModernRouteApp(t, &modernRouteObjectLayer{})
	for _, value := range []string{"-1", "1001", "nope", "9223372036854775808"} {
		t.Run("max="+value, func(t *testing.T) {
			resp := modernRouteRequest(t, app, http.MethodGet, "/?max-directory-buckets="+url.QueryEscape(value))
			assertModernRouteError(t, resp, http.StatusBadRequest, "InvalidArgument")
		})
	}
	for _, value := range []string{"0", "1000"} {
		t.Run("valid max="+value, func(t *testing.T) {
			resp := modernRouteRequest(t, app, http.MethodGet, "/?max-directory-buckets="+value)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200; code = %q", resp.StatusCode, modernRouteErrorCode(t, resp))
			}
		})
	}

	tooLong := strings.Repeat("t", 1025)
	resp := modernRouteRequest(t, app, http.MethodGet, "/?directory-buckets&continuation-token="+tooLong)
	assertModernRouteError(t, resp, http.StatusBadRequest, "InvalidArgument")
}

func TestModernRouteListDirectoryBucketsTerminalToken(t *testing.T) {
	app, _ := newModernRouteApp(t, &modernRouteObjectLayer{})
	target := "/?max-directory-buckets=0&continuation-token=terminal-token"
	for attempt := 0; attempt < 2; attempt++ {
		resp := modernRouteRequest(t, app, http.MethodGet, target)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("attempt %d status = %d, want 200; code = %q", attempt+1, resp.StatusCode, modernRouteErrorCode(t, resp))
		}
		result := decodeDirectoryBucketsWire(t, resp)
		if result.XMLName.Local != "ListAllMyDirectoryBucketsResult" || len(result.Buckets.Bucket) != 0 {
			t.Fatalf("attempt %d returned non-empty/wrong directory page: %#v", attempt+1, result)
		}
		// AWS echoes a supplied terminal token. The OpenStor SDK's no-progress
		// guard stops here instead of issuing an endless third request.
		if result.ContinuationToken != "terminal-token" {
			t.Fatalf("attempt %d token = %q, want supplied terminal token", attempt+1, result.ContinuationToken)
		}
	}
}
