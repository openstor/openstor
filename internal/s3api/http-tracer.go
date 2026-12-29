/*
 * MinIO Cloud Storage, (C) 2017 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package s3api

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/handlers"
)

// recordRequest - records the first recLen bytes
// of a given io.Reader
type recordRequest struct {
	// Data source to record
	io.Reader
	// Response body should be logged
	logBody bool
	// Internal recording buffer
	buf bytes.Buffer
	// request headers
	headers http.Header
	// total bytes read including header size
	bytesRead int
}

func (r *recordRequest) Read(p []byte) (n int, err error) {
	n, err = r.Reader.Read(p)
	r.bytesRead += n

	if r.logBody {
		r.buf.Write(p[:n])
	}
	if err != nil {
		return n, err
	}
	return n, err
}
func (r *recordRequest) Size() int {
	sz := r.bytesRead
	for k, v := range r.headers {
		sz += len(k) + len(v)
	}
	return sz
}

// Return the bytes that were recorded.
func (r *recordRequest) Data() []byte {
	// If body logging is enabled then we return the actual body
	if r.logBody {
		return r.buf.Bytes()
	}
	// ... otherwise we return <BODY> placeholder
	return logger.BodyPlaceHolder()
}

// getOpName sanitizes the operation name for mc
func (s3 *Handler) getOpName(name string) (op string) {
	op = strings.TrimPrefix(name, "github.com/openstor/openstor/cmd.")
	op = strings.TrimSuffix(op, "Handler-fm")
	op = strings.Replace(op, "Handler", "s3", 1)
	op = strings.Replace(op, "adminAPIHandlers", "admin", 1)
	op = strings.Replace(op, "(*StorageRESTServer)", "internal", 1)
	op = strings.Replace(op, "(*PeerRESTServer)", "internal", 1)
	op = strings.Replace(op, "(*LockRESTServer)", "internal", 1)
	op = strings.Replace(op, "(*Handler)", "sts", 1)
	op = strings.Replace(op, "LivenessCheckHandler", "healthcheck", 1)
	op = strings.Replace(op, "ReadinessCheckHandler", "healthcheck", 1)
	op = strings.Replace(op, "-fm", "", 1)
	return op
}

// Trace gets trace of http request
func (s3 *Handler) Trace(f http.HandlerFunc, logBody bool, w http.ResponseWriter, r *http.Request) admin.TraceInfo {
	name := s3.getOpName(runtime.FuncForPC(reflect.ValueOf(f).Pointer()).Name())

	// Setup a http request body recorder
	reqHeaders := r.Header.Clone()
	reqHeaders.Set("Host", r.Host)
	if len(r.TransferEncoding) == 0 {
		reqHeaders.Set("Content-Length", strconv.Itoa(int(r.ContentLength)))
	} else {
		reqHeaders.Set("Transfer-Encoding", strings.Join(r.TransferEncoding, ","))
	}

	reqBodyRecorder := &recordRequest{Reader: r.Body, logBody: logBody, headers: reqHeaders}
	r.Body = io.NopCloser(reqBodyRecorder)

	now := time.Now().UTC()
	t := admin.TraceInfo{TraceType: admin.TraceHTTP, FuncName: name, Time: now}

	t.NodeName = r.Host
	if s3.Capabilities.IsDistErasure {
		t.NodeName = s3.Config.LocalNodeName
	}

	if t.NodeName == "" {
		t.NodeName = s3.Config.LocalNodeName
	}

	// strip only standard port from the host address
	if host, port, err := net.SplitHostPort(t.NodeName); err == nil {
		if port == "443" || port == "80" {
			t.NodeName = host
		}
	}

	rq := admin.TraceRequestInfo{
		Time:     now,
		Proto:    r.Proto,
		Method:   r.Method,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
		Client:   handlers.GetSourceIP(r),
		Headers:  reqHeaders,
	}

	rw := logger.NewResponseWriter(w)
	rw.LogErrBody = true
	rw.LogAllBody = logBody

	// Execute call.
	f(rw, r)

	rs := admin.TraceResponseInfo{
		Time:       time.Now().UTC(),
		Headers:    rw.Header().Clone(),
		StatusCode: rw.StatusCode,
		Body:       rw.Body(),
	}

	// Transfer request body
	rq.Body = reqBodyRecorder.Data()

	if rs.StatusCode == 0 {
		rs.StatusCode = http.StatusOK
	}

	t.ReqInfo = rq
	t.RespInfo = rs

	t.CallStats = admin.TraceCallStats{
		Latency:         rs.Time.Sub(rw.StartTime),
		InputBytes:      reqBodyRecorder.Size(),
		OutputBytes:     rw.Size(),
		TimeToFirstByte: rw.TimeToFirstByte,
	}
	return t
}

// fiberRequestHeaders builds an http.Header snapshot of the Fiber request
// headers, mirroring the net/http Trace path (Host + Content-Length /
// Transfer-Encoding are always present).
func (s3 *Handler) fiberRequestHeaders(c fiber.Ctx) http.Header {
	h := make(http.Header)
	c.Request().Header.VisitAll(func(key, value []byte) {
		h.Add(string(key), string(value))
	})
	h.Set("Host", s3.requestHost(c))
	if te := c.Get("Transfer-Encoding"); te != "" {
		h.Set("Transfer-Encoding", te)
	} else if h.Get("Content-Length") == "" {
		h.Set("Content-Length", strconv.Itoa(c.Request().Header.ContentLength()))
	}
	return h
}

// fiberResponseHeaders builds an http.Header snapshot of the Fiber response.
func (s3 *Handler) fiberResponseHeaders(c fiber.Ctx) http.Header {
	h := make(http.Header)
	c.Response().Header.VisitAll(func(key, value []byte) {
		h.Add(string(key), string(value))
	})
	return h
}

// headerByteSize returns the approximate on-wire byte size of a header set.
func (s3 *Handler) headerByteSize(h http.Header) int {
	sz := 0
	for k, vv := range h {
		for _, v := range vv {
			sz += len(k) + len(v)
		}
	}
	return sz
}

// TraceFiber gets trace of a Fiber HTTP request.
func (s3 *Handler) TraceFiber(f OpenStorHandler, logBody bool, c fiber.Ctx) admin.TraceInfo {
	name := s3.getOpName(runtime.FuncForPC(reflect.ValueOf(f).Pointer()).Name())

	now := time.Now().UTC()
	t := admin.TraceInfo{TraceType: admin.TraceHTTP, FuncName: name, Time: now}

	t.NodeName = s3.requestHost(c)
	if s3.Capabilities.IsDistErasure {
		t.NodeName = s3.Config.LocalNodeName
	}
	if t.NodeName == "" {
		t.NodeName = s3.Config.LocalNodeName
	}

	if host, port, err := net.SplitHostPort(t.NodeName); err == nil {
		if port == "443" || port == "80" {
			t.NodeName = host
		}
	}

	reqHeaders := s3.fiberRequestHeaders(c)

	// Capture the request body before invoking the handler so it reflects the
	// client payload regardless of what the handler does with it. Use the RAW
	// fasthttp body rather than fiber's c.Body(): the latter decodes per
	// Content-Encoding (corrupting e.g. aws-chunked payloads) and can emit a
	// 415 side-effect for unsupported encodings.
	rawReqBody := c.Request().Body()
	reqBodyLen := len(rawReqBody)
	reqBody := logger.BodyPlaceHolder()
	if logBody {
		cp := make([]byte, len(rawReqBody))
		copy(cp, rawReqBody)
		reqBody = cp
	}

	bucket := s3.pathParamBucket(c)
	object := s3.pathParamObject(c)
	rq := admin.TraceRequestInfo{
		Time:     now,
		Proto:    c.Protocol(),
		Method:   c.Method(),
		Path:     types.SlashSeparator + types.PathJoin(bucket, object),
		RawQuery: string(c.Request().URI().QueryString()),
		Client:   handlers.GetSourceIPFiber(c),
		Headers:  reqHeaders,
	}

	start := time.Now()
	_ = f(c)

	status := c.Response().StatusCode()
	if status == 0 {
		status = http.StatusOK
	}

	respBody := logger.BodyPlaceHolder()
	respBodyLen := 0
	// Avoid touching the buffered body when the response is streamed
	// (SetBodyStream); reading it there would drain the stream before the
	// client receives it.
	if c.Response().BodyStream() == nil {
		respBodyLen = len(c.Response().Body())
		if logBody {
			src := c.Response().Body()
			cp := make([]byte, len(src))
			copy(cp, src)
			respBody = cp
		}
	}

	rq.Body = reqBody

	rs := admin.TraceResponseInfo{
		Time:       time.Now().UTC(),
		StatusCode: status,
		Headers:    s3.fiberResponseHeaders(c),
		Body:       respBody,
	}

	t.ReqInfo = rq
	t.RespInfo = rs
	t.CallStats = admin.TraceCallStats{
		Latency:         rs.Time.Sub(start),
		InputBytes:      reqBodyLen + s3.headerByteSize(reqHeaders),
		OutputBytes:     respBodyLen,
		TimeToFirstByte: time.Since(start),
	}
	return t
}
