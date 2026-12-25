// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/openstor/openstor/internal/storage/types"
)

type listBucketsWire struct {
	XMLName xml.Name
	Buckets struct {
		Bucket []Bucket `xml:"Bucket"`
	} `xml:"Buckets"`
	ContinuationToken string
	Prefix            string
}

func decodeListBucketsWire(t *testing.T, resp *http.Response) listBucketsWire {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var result listBucketsWire
	if err := xml.Unmarshal(body, &result); err != nil {
		t.Fatalf("decode ListBuckets response %q: %v", body, err)
	}
	return result
}

func listBucketsNames(result listBucketsWire) []string {
	names := make([]string, 0, len(result.Buckets.Bucket))
	for _, bucket := range result.Buckets.Bucket {
		names = append(names, bucket.Name)
	}
	return names
}

func newListBucketsPaginationApp(t *testing.T) (*fiber.App, *Handler) {
	t.Helper()
	obj := &modernRouteObjectLayer{buckets: []types.BucketInfo{
		{Name: "bucket-c", Created: time.Unix(3, 0)},
		{Name: "other", Created: time.Unix(4, 0)},
		{Name: "bucket-a", Created: time.Unix(1, 0)},
		{Name: "bucket-b", Created: time.Unix(2, 0)},
	}}
	return newModernRouteApp(t, obj)
}

func TestListBucketsPaginationStableOrderingAndNextToken(t *testing.T) {
	app, _ := newListBucketsPaginationApp(t)

	resp := modernRouteRequest(t, app, http.MethodGet, "/?max-buckets=2&prefix=bucket-")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first page status = %d; code = %q", resp.StatusCode, modernRouteErrorCode(t, resp))
	}
	first := decodeListBucketsWire(t, resp)
	if first.XMLName.Local != "ListAllMyBucketsResult" {
		t.Fatalf("root = %q, want ordinary ListAllMyBucketsResult", first.XMLName.Local)
	}
	if got := listBucketsNames(first); !reflect.DeepEqual(got, []string{"bucket-a", "bucket-b"}) {
		t.Fatalf("first page = %v, want [bucket-a bucket-b]", got)
	}
	if first.Prefix != "bucket-" || first.ContinuationToken == "" {
		t.Fatalf("first page prefix/token = %q/%q, want bucket- and a next token", first.Prefix, first.ContinuationToken)
	}

	resp = modernRouteRequest(t, app, http.MethodGet, "/?max-buckets=2&prefix=bucket-&continuation-token="+url.QueryEscape(first.ContinuationToken))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second page status = %d; code = %q", resp.StatusCode, modernRouteErrorCode(t, resp))
	}
	second := decodeListBucketsWire(t, resp)
	if got := listBucketsNames(second); !reflect.DeepEqual(got, []string{"bucket-c"}) {
		t.Fatalf("second page = %v, want [bucket-c]", got)
	}
	if second.ContinuationToken != "" {
		t.Fatalf("terminal page repeated next token %q", second.ContinuationToken)
	}
}

func TestListBucketsBareContinuationTokenUsesOrdinaryPagination(t *testing.T) {
	app, _ := newListBucketsPaginationApp(t)
	resp := modernRouteRequest(t, app, http.MethodGet, "/?max-buckets=1&prefix=bucket-")
	first := decodeListBucketsWire(t, resp)
	if first.ContinuationToken == "" {
		t.Fatal("first page has no continuation token")
	}

	// continuation-token alone is also a ListDirectoryBuckets parameter. It
	// must remain ordinary ListBuckets unless a directory marker/max is present.
	resp = modernRouteRequest(t, app, http.MethodGet, "/?prefix=bucket-&continuation-token="+url.QueryEscape(first.ContinuationToken))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d; code = %q", resp.StatusCode, modernRouteErrorCode(t, resp))
	}
	result := decodeListBucketsWire(t, resp)
	if result.XMLName.Local != "ListAllMyBucketsResult" {
		t.Fatalf("bare token routed to %q instead of ListAllMyBucketsResult", result.XMLName.Local)
	}
	if got := listBucketsNames(result); !reflect.DeepEqual(got, []string{"bucket-b", "bucket-c"}) {
		t.Fatalf("bare-token page = %v, want [bucket-b bucket-c]", got)
	}
	if result.ContinuationToken != "" {
		t.Fatalf("terminal default-size page returned token %q", result.ContinuationToken)
	}
}

func TestListBucketsPaginationValidationAndRegion(t *testing.T) {
	app, h := newListBucketsPaginationApp(t)
	for _, query := range []string{
		"max-buckets=0",
		"max-buckets=-1",
		"max-buckets=10001",
		"max-buckets=nope",
		"max-buckets=9223372036854775808",
		"continuation-token=not-base64!",
		"continuation-token=" + strings.Repeat("t", 1025),
		"bucket-region=wrong-region",
	} {
		t.Run(query, func(t *testing.T) {
			resp := modernRouteRequest(t, app, http.MethodGet, "/?"+query)
			assertModernRouteError(t, resp, http.StatusBadRequest, "InvalidArgument")
		})
	}

	resp := modernRouteRequest(t, app, http.MethodGet, "/?bucket-region="+url.QueryEscape(h.Config.ServerRegion))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("configured region rejected with %d; code = %q", resp.StatusCode, modernRouteErrorCode(t, resp))
	}
	result := decodeListBucketsWire(t, resp)
	if got := listBucketsNames(result); !reflect.DeepEqual(got, []string{"bucket-a", "bucket-b", "bucket-c", "other"}) {
		t.Fatalf("region-filtered stable list = %v", got)
	}
}

func TestListBucketsExactFullPageHasNoNextToken(t *testing.T) {
	app, _ := newListBucketsPaginationApp(t)
	resp := modernRouteRequest(t, app, http.MethodGet, "/?max-buckets=4")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d; code = %q", resp.StatusCode, modernRouteErrorCode(t, resp))
	}
	result := decodeListBucketsWire(t, resp)
	if got := listBucketsNames(result); !reflect.DeepEqual(got, []string{"bucket-a", "bucket-b", "bucket-c", "other"}) {
		t.Fatalf("full page = %v", got)
	}
	if result.ContinuationToken != "" {
		t.Fatalf("exact full page returned unnecessary next token %q", result.ContinuationToken)
	}
}
