// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

const invalidResponseETag = `abc","injected`

type invalidETagObjectLayer struct {
	types.ObjectLayer
	info types.ObjectInfo
}

func (o *invalidETagObjectLayer) PutObject(context.Context, string, string, *types.PutObjReader, types.ObjectOptions) (types.ObjectInfo, error) {
	return o.info, nil
}

func (o *invalidETagObjectLayer) CompleteMultipartUpload(context.Context, string, string, string, []types.CompletePart, types.ObjectOptions) (types.ObjectInfo, error) {
	return o.info, nil
}

func requireInternalErrorResponse(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("response status = %d, want %d: %s", recorder.Code, http.StatusInternalServerError, recorder.Body.String())
	}
	var response APIErrorResponse
	if err := xml.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	if response.Code != "InternalError" {
		t.Fatalf("error code = %q, want InternalError", response.Code)
	}
	if values, ok := recorder.Header()[xhttp.ETag]; ok {
		t.Fatalf("error response contained ETag header %q", values)
	}
}

func TestCommitPutObjectRejectsInvalidETag(t *testing.T) {
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "http://storage.example/bucket/key", nil)
	req.Header.Set("Authorization", "unsupported-auth-type")
	state := &putObjectState{request: req, bucket: "bucket", object: "key"}
	layer := &invalidETagObjectLayer{info: types.ObjectInfo{ETag: invalidResponseETag}}

	currentHandler().commitPutObject(context.Background(), recorder, state, layer)
	requireInternalErrorResponse(t, recorder)
}

func TestCompleteMultipartRejectsInvalidETag(t *testing.T) {
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://storage.example/bucket/key?uploadId=upload", nil)
	layer := &invalidETagObjectLayer{info: types.ObjectInfo{ETag: invalidResponseETag}}
	upload := completeMultipartUploadRequest{bucket: "bucket", object: "key", uploadID: "upload"}

	currentHandler().executeCompleteMultipartUpload(context.Background(), recorder, req, layer, upload)
	requireInternalErrorResponse(t, recorder)
}

func TestFormatStrongETag(t *testing.T) {
	testCases := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "md5", input: "d41d8cd98f00b204e9800998ecf8427e", want: `"d41d8cd98f00b204e9800998ecf8427e"`},
		{name: "multipart", input: "0123456789abcdef-2", want: `"0123456789abcdef-2"`},
		{name: "comma is opaque data", input: "abc,def", want: `"abc,def"`},
		{name: "backslash is opaque data", input: `abc\def`, want: `"abc\def"`},
		{name: "embedded quote", input: invalidResponseETag, wantErr: true},
		{name: "already quoted", input: `"abc"`, wantErr: true},
		{name: "empty", input: "", wantErr: true},
		{name: "space", input: "abc def", wantErr: true},
		{name: "newline", input: "abc\ndef", wantErr: true},
		{name: "delete", input: "abc\x7fdef", wantErr: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := formatStrongETag(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("formatStrongETag(%q) error = %v, wantErr %t", tc.input, err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("formatStrongETag(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestFormatResponseETagPreservesQuotedEmpty(t *testing.T) {
	got, err := formatResponseETag("")
	if err != nil || got != `""` {
		t.Fatalf("formatResponseETag(empty) = %q, %v; want quoted empty", got, err)
	}
}

func TestETagResponseBuildersRejectInvalidOpaqueValue(t *testing.T) {
	handler := &Handler{}
	now := time.Date(2026, 12, 28, 1, 2, 3, 0, time.UTC)

	if _, err := handler.generateCopyObjectResponse(invalidResponseETag, now); err == nil {
		t.Fatal("CopyObject response accepted invalid ETag")
	}
	if _, err := handler.generateCopyObjectPartResponse(invalidResponseETag, now); err == nil {
		t.Fatal("CopyObjectPart response accepted invalid ETag")
	}
	if _, err := handler.generateCompleteMultipartUploadResponse("bucket", "key", "https://storage.example/bucket/key", invalidResponseETag); err == nil {
		t.Fatal("CompleteMultipartUpload response accepted invalid ETag")
	}
	if err := handler.setPutObjHeaders(httptest.NewRecorder(), types.ObjectInfo{ETag: invalidResponseETag}, false); err == nil {
		t.Fatal("PutObject headers accepted invalid ETag")
	}
	if err := handler.setObjectHeaders(httptest.NewRecorder(), types.ObjectInfo{ETag: invalidResponseETag}, nil, types.ObjectOptions{}); err == nil {
		t.Fatal("Object headers accepted invalid ETag")
	}
	if _, err := handler.getRedirectPostRawQuery(types.ObjectInfo{ETag: invalidResponseETag}); err == nil {
		t.Fatal("POST redirect query accepted invalid ETag")
	}
}

func TestListResponsesRejectInvalidOpaqueValue(t *testing.T) {
	handler := &Handler{}
	object := types.ObjectInfo{Name: "key", ETag: invalidResponseETag}
	if _, err := handler.generateListVersionsResponse("bucket", "", "", "", "", "", 100, types.ListObjectVersionsInfo{Objects: []types.ObjectInfo{object}}); err == nil {
		t.Fatal("ListVersions accepted invalid ETag")
	}
	if _, err := handler.generateListObjectsV1Response("bucket", "", "", "", "", 100, types.ListObjectsInfo{Objects: []types.ObjectInfo{object}}); err == nil {
		t.Fatal("ListObjectsV1 accepted invalid ETag")
	}
	if _, err := handler.generateListObjectsV2Response("bucket", "", "", "", "", "", "", false, false, 100, []types.ObjectInfo{object}, nil, false); err == nil {
		t.Fatal("ListObjectsV2 accepted invalid ETag")
	}
	if _, err := handler.generateListPartsResponse(types.ListPartsInfo{Parts: []types.PartInfo{{PartNumber: 1, ETag: invalidResponseETag}}}, ""); err == nil {
		t.Fatal("ListParts accepted invalid ETag")
	}
}

func TestPreconditionsRejectInvalidOpaqueValue(t *testing.T) {
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://storage.example/bucket/key", nil)
	objInfo := types.ObjectInfo{ETag: invalidResponseETag, ModTime: time.Now().UTC()}
	if handled := currentHandler().checkPreconditions(context.Background(), recorder, req, objInfo, types.ObjectOptions{}); !handled {
		t.Fatal("preconditions continued with invalid ETag")
	}
	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("precondition response = %d, want %d", recorder.Code, http.StatusInternalServerError)
	}
}

func TestETagResponseBuildersPreserveValidOpaqueValue(t *testing.T) {
	const valid = "0123456789abcdef-2"
	const quoted = `"0123456789abcdef-2"`
	handler := &Handler{}
	now := time.Date(2026, 12, 28, 1, 2, 3, 0, time.UTC)

	copyResponse, err := handler.generateCopyObjectResponse(valid, now)
	if err != nil {
		t.Fatal(err)
	}
	copyPartResponse, err := handler.generateCopyObjectPartResponse(valid, now)
	if err != nil {
		t.Fatal(err)
	}
	completeResponse, err := handler.generateCompleteMultipartUploadResponse("bucket", "key", "https://storage.example/bucket/key", valid)
	if err != nil {
		t.Fatal(err)
	}
	responses := []struct {
		name  string
		value interface{}
	}{
		{name: "CopyObject", value: copyResponse},
		{name: "CopyObjectPart", value: copyPartResponse},
		{name: "CompleteMultipartUpload", value: completeResponse},
	}
	for _, response := range responses {
		t.Run(response.name, func(t *testing.T) {
			encoded, marshalErr := xml.Marshal(response.value)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			const xmlQuotedETag = "<ETag>&#34;0123456789abcdef-2&#34;</ETag>"
			if !strings.Contains(string(encoded), xmlQuotedETag) {
				t.Fatalf("XML ETag not preserved: %s", encoded)
			}
		})
	}

	recorder := httptest.NewRecorder()
	if err := handler.setPutObjHeaders(recorder, types.ObjectInfo{ETag: valid}, false); err != nil {
		t.Fatal(err)
	}
	values := recorder.Header()[xhttp.ETag]
	if len(values) != 1 || values[0] != quoted {
		t.Fatalf("PutObject ETag header = %q, want %q", values, quoted)
	}
}
