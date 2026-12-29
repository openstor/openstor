// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
)

type wrapGetPartObjectLayer struct {
	types.ObjectLayer
	wrap func(*types.GetObjectReader)
}

func (l *wrapGetPartObjectLayer) GetObjectPart(ctx context.Context, bucket, object, uploadID string, partNumber int, rs *types.HTTPRangeSpec, opts types.ObjectOptions) (*types.GetObjectReader, error) {
	gr, err := l.ObjectLayer.GetObjectPart(ctx, bucket, object, uploadID, partNumber, rs, opts)
	if err != nil {
		return nil, err
	}
	if l.wrap != nil {
		l.wrap(gr)
	}
	return gr, nil
}

type immediatePartReadError struct{ err error }

func (r immediatePartReadError) Read([]byte) (int, error) { return 0, r.err }

type oneChunkThenPartError struct {
	inner    io.Reader
	consumed bool
	err      error
}

func (r *oneChunkThenPartError) Read(p []byte) (int, error) {
	if r.consumed {
		return 0, r.err
	}
	r.consumed = true
	if len(p) > 4 {
		p = p[:4]
	}
	n, err := r.inner.Read(p)
	if n > 0 {
		return n, nil
	}
	if err != nil {
		return 0, err
	}
	return 0, r.err
}

func TestGetPartProductionReaderErrorPaths(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		_ = context.Background()
		wrapper := &wrapGetPartObjectLayer{ObjectLayer: obj}
		saved := newObjectLayerFn()
		setObjectLayer(wrapper)
		defer setObjectLayer(saved)

		uploadID, payload, part := initGetPartWireUpload(t, wrapper, bucket, "production-error-"+backend, types.ObjectOptions{})
		completeGetPartWireUpload(t, wrapper, bucket, "production-error-"+backend, uploadID, part, types.ObjectOptions{})
		key := "production-error-" + backend

		for _, tc := range []struct {
			name        string
			rangeHeader string
			wrap        func(*types.GetObjectReader)
		}{
			{
				name: "full-first-read",
				wrap: func(gr *types.GetObjectReader) {
					gr.PReader = immediatePartReadError{err: errors.New("first read failed")}
				},
			},
			{
				name:        "range-first-read",
				rangeHeader: "bytes=2-7",
				wrap: func(gr *types.GetObjectReader) {
					gr.PReader = immediatePartReadError{err: errors.New("first range read failed")}
				},
			},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				wrapper.wrap = tc.wrap
				headers := http.Header{}
				if tc.rangeHeader != "" {
					headers.Set("Range", tc.rangeHeader)
				}
				req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, uploadID, 1, nil), credentials, headers)
				response := serveGetPartWireRequest(t, router, req)
				if response.Code == http.StatusOK || response.Code == http.StatusPartialContent {
					t.Fatalf("%s %s status = %d: %s", backend, tc.name, response.Code, response.Body.String())
				}
				assertGetPartErrorNoSuccessHeaders(t, response)
				if strings.Contains(response.Body.String(), payload) {
					t.Fatalf("%s %s leaked payload on pre-body reader error", backend, tc.name)
				}
			})
		}

		t.Run(backend+"/full-later-read", func(t *testing.T) {
			wrapper.wrap = func(gr *types.GetObjectReader) {
				gr.PReader = &oneChunkThenPartError{inner: gr.PReader, err: errors.New("later full read failed")}
			}
			req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, uploadID, 1, nil), credentials, nil)
			response := serveGetPartWireRequest(t, router, req)
			if response.Code != http.StatusOK {
				t.Fatalf("%s full later read status = %d: %s", backend, response.Code, response.Body.String())
			}
			body := response.Body.String()
			if len(body) == 0 || len(body) > 4 || !strings.HasPrefix(payload, body) || strings.Contains(body, "<Error>") {
				t.Fatalf("%s full later read body = %q, want non-empty prefix of %q", backend, body, payload[:4])
			}
		})

		t.Run(backend+"/range-later-read", func(t *testing.T) {
			wrapper.wrap = func(gr *types.GetObjectReader) {
				gr.PReader = &oneChunkThenPartError{inner: gr.PReader, err: errors.New("later range read failed")}
			}
			req := getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, key, uploadID, 1, nil), credentials, http.Header{"Range": {"bytes=2-9"}})
			response := serveGetPartWireRequest(t, router, req)
			if response.Code != http.StatusPartialContent {
				t.Fatalf("%s range later read status = %d: %s", backend, response.Code, response.Body.String())
			}
			body := response.Body.String()
			if len(body) == 0 || len(body) > 4 || !strings.HasPrefix(payload[2:10], body) || strings.Contains(body, "<Error>") {
				t.Fatalf("%s range later read body = %q, want non-empty prefix of %q", backend, body, payload[2:10])
			}
			if got := getPartWireHeader(response.Header(), "Content-Range"); got != "bytes 2-9/"+itoa64(int64(len(payload))) {
				t.Fatalf("%s range later Content-Range = %q", backend, got)
			}
		})
	}, nil)
}
