// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
)

type modernRouteObjectLayer struct {
	types.ObjectLayer
	buckets []types.BucketInfo
}

func (o *modernRouteObjectLayer) ListBuckets(_ context.Context) ([]types.BucketInfo, error) {
	return append([]types.BucketInfo(nil), o.buckets...), nil
}

func (o *modernRouteObjectLayer) ListObjects(_ context.Context, bucket, _, _, _ string, _ int) (types.ListObjectsInfo, error) {
	return types.ListObjectsInfo{}, types.BucketNotFound{Bucket: bucket}
}

func (o *modernRouteObjectLayer) ListObjectParts(_ context.Context, bucket, object, uploadID string, _ int, _ int, _ types.ObjectOptions) (types.ListPartsInfo, error) {
	return types.ListPartsInfo{}, types.InvalidUploadID{Bucket: bucket, Object: object, UploadID: uploadID}
}

func (o *modernRouteObjectLayer) GetObjectNInfo(_ context.Context, bucket, object string, _ *types.HTTPRangeSpec, _ http.Header, _ types.LockType, _ types.ObjectOptions) (*types.GetObjectReader, error) {
	return nil, types.ObjectNotFound{Bucket: bucket, Object: object}
}

func (o *modernRouteObjectLayer) GetObjectPart(_ context.Context, bucket, object, _ string, _ int, _ *types.HTTPRangeSpec, _ types.ObjectOptions) (*types.GetObjectReader, error) {
	return nil, types.NotImplemented{}
}

func (o *modernRouteObjectLayer) PutObject(context.Context, string, string, *types.PutObjReader, types.ObjectOptions) (types.ObjectInfo, error) {
	return types.ObjectInfo{}, types.ErrInvalidArgument
}

func (o *modernRouteObjectLayer) IsEncryptionSupported() bool  { return false }
func (o *modernRouteObjectLayer) IsCompressionSupported() bool { return false }
func (o *modernRouteObjectLayer) IsTaggingSupported() bool     { return false }

func newModernRouteApp(t *testing.T, obj types.ObjectLayer) (*fiber.App, *Handler) {
	t.Helper()
	saved := newObjectLayerFn()
	if globalBucketMetadataSys == nil {
		newTestBucketSys()
	}
	setObjectLayer(obj)
	t.Cleanup(func() { setObjectLayer(saved) })
	h := testHandlerWithObjectAPI(func() types.ObjectLayer { return obj })
	testBucketMetadataMap(globalBucketMetadataSys)["bucket"] = bucketpkg.NewBucketMetadata("bucket")
	app := h.NewFiberApp()
	h.registerAPIRouterFiber(app)
	return app, h
}

func modernRouteServe(app *fiber.App, req *http.Request) *http.Response {
	rec := httptest.NewRecorder()
	fiberHTTPTestHandler(app).ServeHTTP(rec, req)
	return rec.Result()
}

func modernRouteDoubleSlashRequest(t *testing.T, app *fiber.App, target string) *http.Response {
	t.Helper()
	cred := serverState.activeCred
	canonicalTarget := "/" + strings.TrimPrefix(target, "//")
	req, err := newTestRequest(http.MethodGet, canonicalTarget, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.URL.Path = "//"
	req.RequestURI = target
	if err := signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatal(err)
	}
	resp := modernRouteServe(app, req)
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func modernRouteRequest(t *testing.T, app *fiber.App, method, target string) *http.Response {
	t.Helper()
	cred := serverState.activeCred
	req, err := newTestSignedRequestV4(method, target, 0, nil, cred.AccessKey, cred.SecretKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp := modernRouteServe(app, req)
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func modernRouteErrorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		XMLName xml.Name
		Code    string
	}
	if err := xml.Unmarshal(body, &result); err != nil {
		t.Fatalf("decode error response %q: %v", body, err)
	}
	if result.XMLName.Local != "Error" {
		t.Fatalf("expected S3 Error root, got %q: %s", result.XMLName.Local, body)
	}
	return result.Code
}

func assertModernRouteError(t *testing.T, resp *http.Response, status int, code string) {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("status = %d, want %d (%s)", resp.StatusCode, status, resp.Status)
	}
	if got := modernRouteErrorCode(t, resp); got != code {
		t.Fatalf("error code = %q, want %q", got, code)
	}
}

func TestModernRouteRejectsCreateSession(t *testing.T) {
	app, _ := newModernRouteApp(t, &modernRouteObjectLayer{})
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			resp := modernRouteRequest(t, app, method, "/bucket?session")
			assertModernRouteError(t, resp, http.StatusNotImplemented, "NotImplemented")
		})
	}
}

func TestModernRouteRejectsRename(t *testing.T) {
	app, _ := newModernRouteApp(t, &modernRouteObjectLayer{})
	resp := modernRouteRequest(t, app, http.MethodPut, "/bucket/object?rename")
	assertModernRouteError(t, resp, http.StatusNotImplemented, "NotImplemented")
}

func TestModernRouteGetPartDoesNotFallThrough(t *testing.T) {
	app, _ := newModernRouteApp(t, &modernRouteObjectLayer{})
	tests := []struct {
		name   string
		target string
		status int
		code   string
	}{
		{name: "valid operation remains explicitly unsupported", target: "/bucket/object?part&partNumber=1&uploadId=upload", status: http.StatusNotImplemented, code: "NotImplemented"},
		{name: "missing part number is not ListParts", target: "/bucket/object?part&uploadId=upload", status: http.StatusBadRequest, code: "InvalidRequest"},
		{name: "missing upload ID is not GetObject", target: "/bucket/object?part&partNumber=1", status: http.StatusBadRequest, code: "InvalidRequest"},
		{name: "malformed part number is not ListParts", target: "/bucket/object?part&partNumber=nope&uploadId=upload", status: http.StatusBadRequest, code: "InvalidRequest"},
		{name: "zero part number is rejected", target: "/bucket/object?part&partNumber=0&uploadId=upload", status: http.StatusBadRequest, code: "InvalidRequest"},
		{name: "excess part number is rejected", target: "/bucket/object?part&partNumber=10001&uploadId=upload", status: http.StatusBadRequest, code: "InvalidRequest"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := modernRouteRequest(t, app, http.MethodGet, tc.target)
			assertModernRouteError(t, resp, tc.status, tc.code)
		})
	}
}

func TestModernRouteFiberRequestBudgets(t *testing.T) {
	app, _ := newModernRouteApp(t, &modernRouteObjectLayer{})
	cfg := app.Config()
	if cfg.ReadBufferSize != maxHeaderSize {
		t.Fatalf("ReadBufferSize = %d, want explicit header budget %d", cfg.ReadBufferSize, maxHeaderSize)
	}

	// readChunkHeader accepts at most maxLineLength-1 bytes on the wire,
	// followed by one payload byte and CRLF. Scale that accepted worst case to
	// the decoded single-PUT ceiling; form/final-trailer budget covers the tail.
	worstCaseSignedBody := globalMaxObjectSize*int64(maxLineLength+2) + requestFormDataSize
	if int64(cfg.BodyLimit) < worstCaseSignedBody {
		t.Fatalf("BodyLimit = %d, want at least accepted signed-chunk budget %d", cfg.BodyLimit, worstCaseSignedBody)
	}
	if isMaxObjectSize(globalMaxObjectSize) || !isMaxObjectSize(globalMaxObjectSize+1) {
		t.Fatal("decoded single-PUT limit must remain 5 TiB independent of encoded budget")
	}
}
