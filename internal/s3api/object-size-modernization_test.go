// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"io"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

type logicalSizeObjectLayer struct {
	types.ObjectLayer
	logicalSize int64
	closeCount  *int
}

func (o *logicalSizeObjectLayer) GetObjectNInfo(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, lockType types.LockType, opts types.ObjectOptions) (*types.GetObjectReader, error) {
	gr, err := o.ObjectLayer.GetObjectNInfo(ctx, bucket, object, rs, h, lockType, opts)
	if gr != nil {
		if o.closeCount != nil {
			gr.CleanUpFns = append(gr.CleanUpFns, func() { *o.closeCount++ })
		}
		gr.ObjInfo.UserDefined = types.CloneMSS(gr.ObjInfo.UserDefined)
		gr.ObjInfo.UserDefined[types.ReservedMetadataPrefix+"compression"] = types.CompressionAlgorithmV2
		gr.ObjInfo.UserDefined[types.ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(o.logicalSize, 10)
		gr.ObjInfo.Size = 1
	}
	return gr, err
}

func putSizeTestObject(t *testing.T, obj types.ObjectLayer, bucket, object string, body []byte) {
	t.Helper()
	_ = putTestObjectSuccess(t, obj, bucket, object, body, types.ObjectOptions{})
}

func makeSizeTestBucket(t *testing.T, obj types.ObjectLayer, bucket string) {
	t.Helper()
	if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
}

func setSizeTestQuota(t *testing.T, bucket string, quota uint64) {
	t.Helper()
	meta := bucketpkg.NewBucketMetadata(bucket)
	*testBucketField[*admin.BucketQuota](&meta, "quotaConfig") = &admin.BucketQuota{Type: admin.HardQuota, Quota: quota}
	testBucketMetadataMap(globalBucketMetadataSys)[bucket] = meta
	deps := testBucketField[bucketpkg.Deps](serverState.bucket, "deps")
	deps.LoadDataUsage = func(context.Context, types.ObjectLayer) (admin.DataUsageInfo, error) {
		return admin.DataUsageInfo{BucketsUsage: map[string]admin.BucketUsageInfo{
			bucket: {Size: 0},
		}}, nil
	}
}

func resetSizeTestBucketSystem(obj types.ObjectLayer) {
	setObjectLayer(obj)
	newTestBucketSys()
}

func TestObjectSizeDirectCopyUsesLogicalActualSize(t *testing.T) {
	obj, dir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	resetSizeTestBucketSystem(obj)
	closeCount := 0
	wrapped := &logicalSizeObjectLayer{ObjectLayer: obj, logicalSize: globalMaxObjectSize + 1, closeCount: &closeCount}
	app, _ := newModernRouteApp(t, wrapped)
	makeSizeTestBucket(t, obj, "bucket")
	putSizeTestObject(t, obj, "bucket", "source", []byte("x"))

	cred := serverState.activeCred
	req, err := newTestSignedRequestV4(http.MethodPut, "/bucket/destination", 0, nil, cred.AccessKey, cred.SecretKey, map[string]string{
		xhttp.AmzCopySource: "bucket/source",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := modernRouteServe(app, req)
	defer resp.Body.Close()
	assertModernRouteError(t, resp, http.StatusBadRequest, "EntityTooLarge")
	if closeCount != 1 {
		t.Fatalf("copy source reader cleanup count = %d, want 1", closeCount)
	}
}

func TestObjectSizePartCopyQuotaUsesCopiedLength(t *testing.T) {
	obj, dir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	resetSizeTestBucketSystem(obj)
	app, _ := newModernRouteApp(t, obj)
	makeSizeTestBucket(t, obj, "bucket")
	putSizeTestObject(t, obj, "bucket", "source", bytes.Repeat([]byte("x"), 100))
	setSizeTestQuota(t, "bucket", 2)
	initiation, err := obj.NewMultipartUpload(context.Background(), "bucket", "destination", types.ObjectOptions{})
	uploadID := initiation.UploadID
	if err != nil {
		t.Fatal(err)
	}

	cred := serverState.activeCred
	req, err := newTestSignedRequestV4(http.MethodPut, "/bucket/destination?partNumber=1&uploadId="+uploadID, 0, nil, cred.AccessKey, cred.SecretKey, map[string]string{
		xhttp.AmzCopySource:      "bucket/source",
		xhttp.AmzCopySourceRange: "bytes=0-0",
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := modernRouteServe(app, req)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("one-byte ranged copy used whole-source quota: status = %d, code = %q", resp.StatusCode, modernRouteErrorCode(t, resp))
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "CopyPartResult") {
		t.Fatalf("successful part copy returned %s", body)
	}
}

type completeSizeObjectLayer struct {
	types.ObjectLayer
	parts         []types.PartInfo
	completeCalls int
}

func (o *completeSizeObjectLayer) IsEncryptionSupported() bool  { return false }
func (o *completeSizeObjectLayer) IsCompressionSupported() bool { return false }
func (o *completeSizeObjectLayer) ListObjectParts(context.Context, string, string, string, int, int, types.ObjectOptions) (types.ListPartsInfo, error) {
	return types.ListPartsInfo{Parts: append([]types.PartInfo(nil), o.parts...)}, nil
}
func (o *completeSizeObjectLayer) GetMultipartInfo(context.Context, string, string, string, types.ObjectOptions) (types.MultipartInfo, error) {
	// Arithmetic tests model a pre-checksum upload, which is exempt from
	// selected-algorithm completion state while retaining the exact size cap.
	return types.MultipartInfo{}, nil
}
func (o *completeSizeObjectLayer) CompleteMultipartUpload(context.Context, string, string, string, []types.CompletePart, types.ObjectOptions) (types.ObjectInfo, error) {
	o.completeCalls++
	return types.ObjectInfo{Bucket: "bucket", Name: "object", ETag: "etag"}, nil
}

func completeSizeRequest(t *testing.T, app *fiber.App, parts ...int) *http.Response {
	t.Helper()
	var body strings.Builder
	body.WriteString("<CompleteMultipartUpload>")
	for _, part := range parts {
		body.WriteString("<Part><PartNumber>")
		body.WriteString(strconv.Itoa(part))
		body.WriteString("</PartNumber><ETag>etag</ETag></Part>")
	}
	body.WriteString("</CompleteMultipartUpload>")
	cred := serverState.activeCred
	req, err := newTestSignedRequestV4(http.MethodPost, "/bucket/object?uploadId=upload", int64(body.Len()), strings.NewReader(body.String()), cred.AccessKey, cred.SecretKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp := modernRouteServe(app, req)
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestObjectSizeMultipartLogicalCeilingAndQuota(t *testing.T) {
	const maxMultipartLogicalSize = int64(50_000_000_000_000)
	tests := []struct {
		name         string
		parts        []types.PartInfo
		quota        uint64
		wantStatus   int
		wantCode     string
		wantComplete int
	}{
		{name: "exact 50 TB accepted", parts: []types.PartInfo{{PartNumber: 1, ETag: "etag", Size: 1, ActualSize: maxMultipartLogicalSize}}, wantStatus: http.StatusOK, wantComplete: 1},
		{name: "50 TB plus one rejected", parts: []types.PartInfo{{PartNumber: 1, ETag: "etag", Size: 1, ActualSize: maxMultipartLogicalSize + 1}}, wantStatus: http.StatusBadRequest, wantCode: "EntityTooLarge"},
		{name: "logical sum overflow rejected", parts: []types.PartInfo{{PartNumber: 1, ETag: "etag", Size: 1, ActualSize: math.MaxInt64}, {PartNumber: 2, ETag: "etag", Size: 1, ActualSize: 1}}, wantStatus: http.StatusBadRequest, wantCode: "EntityTooLarge"},
		{name: "logical quota rejected before commit", parts: []types.PartInfo{{PartNumber: 1, ETag: "etag", Size: 1, ActualSize: 2}}, quota: 2, wantStatus: http.StatusBadRequest, wantCode: "XOpenStorAdminBucketQuotaExceeded"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			obj := &completeSizeObjectLayer{parts: tc.parts}
			app, _ := newModernRouteApp(t, obj)
			if tc.quota > 0 {
				setSizeTestQuota(t, "bucket", tc.quota)
			} else {
				testBucketMetadataMap(globalBucketMetadataSys)["bucket"] = bucketpkg.NewBucketMetadata("bucket")
			}
			partNumbers := make([]int, len(tc.parts))
			for i := range tc.parts {
				partNumbers[i] = tc.parts[i].PartNumber
			}
			resp := completeSizeRequest(t, app, partNumbers...)
			if tc.wantStatus != http.StatusOK {
				assertModernRouteError(t, resp, tc.wantStatus, tc.wantCode)
			} else if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200; code = %q", resp.StatusCode, modernRouteErrorCode(t, resp))
			}
			if obj.completeCalls != tc.wantComplete {
				t.Fatalf("CompleteMultipartUpload calls = %d, want %d", obj.completeCalls, tc.wantComplete)
			}
		})
	}
}

func TestObjectSizeListObjectPartsReturnsLogicalSize(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, instance, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		initiation, err := obj.NewMultipartUpload(context.Background(), bucket, "logical-size", types.ObjectOptions{})
		uploadID := initiation.UploadID
		if err != nil {
			t.Fatal(err)
		}
		data := []byte("logical")
		if _, err := obj.PutObjectPart(context.Background(), bucket, "logical-size", uploadID, 1, mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), types.ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		listed, err := obj.ListObjectParts(context.Background(), bucket, "logical-size", uploadID, 0, 10, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(listed.Parts) != 1 || listed.Parts[0].ActualSize != int64(len(data)) {
			t.Fatalf("%s: ListObjectParts logical sizes = %#v, want one %d-byte part", instance, listed.Parts, len(data))
		}
	}, []string{"NewMultipart", "PutObjectPart", "ListObjectParts"})
}

func TestObjectSizeMultipartRejectsTooManyParts(t *testing.T) {
	obj := &completeSizeObjectLayer{}
	app, _ := newModernRouteApp(t, obj)
	parts := make([]int, 10001)
	for i := range parts {
		parts[i] = i + 1
	}
	resp := completeSizeRequest(t, app, parts...)
	assertModernRouteError(t, resp, http.StatusBadRequest, "InvalidArgument")
	if obj.completeCalls != 0 {
		t.Fatalf("completion with 10,001 parts reached storage %d times", obj.completeCalls)
	}
}

func TestPostPolicyObjectSizeWithoutContentRange(t *testing.T) {
	api := currentHandler()
	if code := api.validatePostObjectSize(globalMaxObjectSize, contentLengthRange{}); code != ErrNone {
		t.Fatalf("exact 5 TiB returned %s, want ErrNone", code)
	}
	if code := api.validatePostObjectSize(globalMaxObjectSize+1, contentLengthRange{}); code != ErrEntityTooLarge {
		t.Fatalf("5 TiB plus one without content-length-range returned %s, want ErrEntityTooLarge", code)
	}
	if code := api.validatePostObjectSize(10, contentLengthRange{Min: 11, Valid: true}); code != ErrEntityTooSmall {
		t.Fatalf("below policy minimum returned %s, want ErrEntityTooSmall", code)
	}
	if code := api.validatePostObjectSize(12, contentLengthRange{Max: 11, Valid: true}); code != ErrEntityTooLarge {
		t.Fatalf("above policy maximum returned %s, want ErrEntityTooLarge", code)
	}
}

func TestPostPolicyAlwaysEnforcesQuotaWithoutContentRange(t *testing.T) {
	obj, dir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	resetSizeTestBucketSystem(obj)
	app, _ := newModernRouteApp(t, obj)
	makeSizeTestBucket(t, obj, "bucket")
	setSizeTestQuota(t, "bucket", 1)

	cred := serverState.activeCred
	req, err := newPostRequestV4("", "bucket", "post-quota", []byte("x"), cred.AccessKey, cred.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	resp := modernRouteServe(app, req)
	defer resp.Body.Close()
	assertModernRouteError(t, resp, http.StatusBadRequest, "XOpenStorAdminBucketQuotaExceeded")
	if _, err := obj.GetObjectInfo(context.Background(), "bucket", "post-quota/upload.txt", types.ObjectOptions{}); err == nil {
		t.Fatal("quota-denied POST committed an object")
	}
}
