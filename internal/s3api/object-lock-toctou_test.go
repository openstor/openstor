// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type toctouPause struct {
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func newTOCTOUPause() *toctouPause {
	return &toctouPause{entered: make(chan struct{}), release: make(chan struct{})}
}

func (p *toctouPause) wait() {
	p.once.Do(func() { close(p.entered) })
	<-p.release
}

type toctouBarrierLayer struct {
	types.ObjectLayer
	mu         sync.Mutex
	put        *toctouPause
	copy       *toctouPause
	complete   *toctouPause
	deleteOne  *toctouPause
	deleteMany *toctouPause
}

func (l *toctouBarrierLayer) take(field **toctouPause) *toctouPause {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := *field
	*field = nil
	return p
}

func (l *toctouBarrierLayer) PutObject(ctx context.Context, bucket, object string, data *types.PutObjReader, opts types.ObjectOptions) (types.ObjectInfo, error) {
	if p := l.take(&l.put); p != nil {
		p.wait()
	}
	return l.ObjectLayer.PutObject(ctx, bucket, object, data, opts)
}

func (l *toctouBarrierLayer) CopyObject(ctx context.Context, srcBucket, srcObject, dstBucket, dstObject string, srcInfo types.ObjectInfo, srcOpts, dstOpts types.ObjectOptions) (types.ObjectInfo, error) {
	if p := l.take(&l.copy); p != nil {
		p.wait()
	}
	return l.ObjectLayer.CopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
}

func (l *toctouBarrierLayer) CompleteMultipartUpload(ctx context.Context, bucket, object, uploadID string, parts []types.CompletePart, opts types.ObjectOptions) (types.ObjectInfo, error) {
	if p := l.take(&l.complete); p != nil {
		p.wait()
	}
	return l.ObjectLayer.CompleteMultipartUpload(ctx, bucket, object, uploadID, parts, opts)
}

func (l *toctouBarrierLayer) DeleteObject(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	if p := l.take(&l.deleteOne); p != nil {
		p.wait()
	}
	return l.ObjectLayer.DeleteObject(ctx, bucket, object, opts)
}

func (l *toctouBarrierLayer) DeleteObjects(ctx context.Context, bucket string, objects []types.ObjectToDelete, opts types.ObjectOptions) ([]types.DeletedObject, []error) {
	if p := l.take(&l.deleteMany); p != nil {
		p.wait()
	}
	return l.ObjectLayer.DeleteObjects(ctx, bucket, objects, opts)
}

func lockMetadataForTest(t *testing.T, kind string, now time.Time) map[string]string {
	t.Helper()
	future := now.Add(48 * time.Hour).UTC().Truncate(time.Second)
	modeKey := strings.ToLower(xhttp.AmzObjectLockMode)
	dateKey := strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)
	holdKey := strings.ToLower(xhttp.AmzObjectLockLegalHold)
	switch kind {
	case "compliance":
		return map[string]string{modeKey: string(objectlock.RetCompliance), dateKey: future.Format(time.RFC3339)}
	case "governance":
		return map[string]string{modeKey: string(objectlock.RetGovernance), dateKey: future.Format(time.RFC3339)}
	case "legal-hold":
		return map[string]string{holdKey: string(objectlock.LegalHoldOn)}
	case "event-hold":
		days := uint64(5)
		state, err := objectlock.NewEventHoldState(objectlock.RetCompliance, objectlock.EventHoldDuration{Days: &days}, time.Time{}, now)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := state.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{
			objectlock.EventHoldMetadataKey: encoded,
			modeKey:                         string(state.Mode),
			dateKey:                         state.HighWater.UTC().Format(time.RFC3339),
		}
	default:
		t.Fatalf("unknown lock kind %q", kind)
		return nil
	}
}

func placeProtectionForTest(t *testing.T, obj types.ObjectLayer, bucket, key, kind string) {
	t.Helper()
	if _, err := obj.PutObjectMetadata(context.Background(), bucket, key, types.ObjectOptions{
		UserDefined: lockMetadataForTest(t, kind, time.Now().UTC()),
	}); err != nil {
		t.Fatalf("place %s protection: %v", kind, err)
	}
}

func assertProtectionForTest(t *testing.T, obj types.ObjectLayer, bucket, key, kind string) {
	t.Helper()
	if got := objectBodyString(t, obj, bucket, key); got != "original-body" {
		t.Fatalf("protected body = %q, want original-body", got)
	}
	info, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	switch kind {
	case "compliance":
		if ret := objectlock.GetObjectRetentionMeta(info.UserDefined); ret.Mode != objectlock.RetCompliance || ret.RetainUntilDate.IsZero() {
			t.Fatalf("compliance retention lost: %#v", info.UserDefined)
		}
	case "governance":
		if ret := objectlock.GetObjectRetentionMeta(info.UserDefined); ret.Mode != objectlock.RetGovernance || ret.RetainUntilDate.IsZero() {
			t.Fatalf("governance retention lost: %#v", info.UserDefined)
		}
	case "legal-hold":
		if hold := objectlock.GetObjectLegalHoldMeta(info.UserDefined); hold.Status != objectlock.LegalHoldOn {
			t.Fatalf("legal hold lost: %#v", info.UserDefined)
		}
	case "event-hold":
		state, present, err := objectlock.GetEventHoldStateMeta(info.UserDefined)
		if err != nil || !present || state.State != objectlock.EventHoldOn {
			t.Fatalf("event hold lost: state=%+v present=%v err=%v metadata=%#v", state, present, err, info.UserDefined)
		}
	}
}

func waitEntered(t *testing.T, p *toctouPause, responseCh <-chan *httptest.ResponseRecorder) {
	t.Helper()
	select {
	case <-p.entered:
	case response := <-responseCh:
		t.Fatalf("request finished before backend barrier: %d %s", response.Code, response.Body.String())
	case <-time.After(5 * time.Second):
		t.Fatal("mutation never reached backend barrier")
	}
}

func waitResponse(t *testing.T, ch <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case response := <-ch:
		return response
	case <-time.After(10 * time.Second):
		t.Fatal("request did not finish")
		return nil
	}
}

func servePutRequest(router http.Handler, cred auth.Credentials, bucket, key, body string, headers map[string]string) *httptest.ResponseRecorder {
	request, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, key), int64(len(body)), strings.NewReader(body), cred.AccessKey, cred.SecretKey, headers)
	if err != nil {
		panic(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func newSignedDeleteObjectRequest(t *testing.T, cred auth.Credentials, bucket, key string, headers map[string]string) *http.Request {
	t.Helper()
	request, err := newTestSignedRequestV4(http.MethodDelete, getDeleteObjectURL("", bucket, key), 0, nil, cred.AccessKey, cred.SecretKey, headers)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func assertObjectLockedResponse(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	want := currentHandler().errorCodes().ToAPIErr(ErrObjectLocked)
	if response.Code != want.HTTPStatusCode {
		t.Fatalf("response status = %d, want %d: %s", response.Code, want.HTTPStatusCode, response.Body.String())
	}
	if code := objectLockSecurityErrorCode(t, response); code != want.Code {
		t.Fatalf("response code = %q, want %q: %s", code, want.Code, response.Body.String())
	}
}

func TestObjectLockTOCTOUOverwriteAndDelete(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		bucket := "toctou-" + strings.ToLower(backend)
		setupLockBucketTopology(t, obj, bucket, "")

		for _, path := range []string{"put", "copy", "post", "extract", "complete"} {
			for _, kind := range []string{"compliance", "legal-hold", "event-hold"} {
				t.Run(path+"/"+kind, func(t *testing.T) {
					key := path + "-" + kind + "-" + strings.ToLower(backend)
					sourceKey := "source-" + key
					postTarget := key
					if path == "post" {
						postTarget = key + "/upload.txt"
					}
					targetKey := key
					if path == "post" {
						targetKey = postTarget
					}
					putBody := func(bucket, key, body string) {
						t.Helper()
						if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader(body), int64(len(body)), "", ""), types.ObjectOptions{
							UserDefined: map[string]string{"content-type": "text/plain"},
						}); err != nil {
							t.Fatal(err)
						}
					}
					putBody(bucket, targetKey, "original-body")
					if path == "copy" {
						putBody(bucket, sourceKey, "copied-body")
					}
					layer := &toctouBarrierLayer{ObjectLayer: obj}
					pause := newTOCTOUPause()
					switch path {
					case "put":
						layer.put = pause
					case "copy":
						layer.copy = pause
					case "post":
						layer.put = pause
					case "extract":
						layer.put = pause
					case "complete":
						layer.complete = pause
					}
					setObjectLayer(layer)
					defer setObjectLayer(obj)

					responseCh := make(chan *httptest.ResponseRecorder, 1)
					switch path {
					case "put":
						go func() { responseCh <- servePutRequest(router, credentials, bucket, key, "overwrite-body", nil) }()
					case "copy":
						go func() {
							request, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, key), 0, bytes.NewReader(nil), credentials.AccessKey, credentials.SecretKey, map[string]string{
								xhttp.AmzCopySource: "/" + bucket + "/" + sourceKey,
							})
							if err != nil {
								panic(err)
							}
							response := httptest.NewRecorder()
							router.ServeHTTP(response, request)
							responseCh <- response
						}()
					case "post":
						go func() {
							request, err := newPostRequestV4("", bucket, key, []byte("ignored"), credentials.AccessKey, credentials.SecretKey)
							if err != nil {
								panic(err)
							}
							response := httptest.NewRecorder()
							router.ServeHTTP(response, request)
							responseCh <- response
						}()
					case "extract":
						go func() {
							archive := makeTarArchive(t, []tarEntry{{name: key, body: "overwrite-body"}})
							archiveKey := "archive-" + kind + "-" + strings.ToLower(backend) + ".tar"
							responseCh <- extractArchiveRequest(t, router, bucket, archiveKey, archiveKey, archive, credentials, false)
						}()
					case "complete":
						initiation, err := obj.NewMultipartUpload(ctx, bucket, key, types.ObjectOptions{UserDefined: map[string]string{"content-type": "text/plain"}})
						if err != nil {
							t.Fatal(err)
						}
						digestHash := checksum.CRC64NVME.New()
						_, _ = digestHash.Write([]byte("overwrite-body"))
						rawPartDigest := append([]byte(nil), digestHash.Sum(nil)...)
						partReader := mustGetPutObjReader(t, strings.NewReader("overwrite-body"), int64(len("overwrite-body")), "", "")
						partReader.FinalizeMetadata = func(metadata map[string]string) error {
							state, decodeErr := checksum.DecodePartState(metadata[checksum.PartStateMetadataKey])
							if decodeErr != nil {
								return decodeErr
							}
							state.Parts = []checksum.PartChecksum{{Number: 1, Size: int64(len("overwrite-body")), Digest: rawPartDigest}}
							encodedState, encodeErr := checksum.EncodePartState(state)
							if encodeErr != nil {
								return encodeErr
							}
							metadata[checksum.PartStateMetadataKey] = encodedState
							return nil
						}
						part, err := obj.PutObjectPart(ctx, bucket, key, initiation.UploadID, 1, partReader, types.ObjectOptions{})
						if err != nil {
							t.Fatal(err)
						}
						partDigest := base64.StdEncoding.EncodeToString(rawPartDigest)
						completeXML, err := xml.Marshal(types.CompleteMultipartUpload{Parts: []types.CompletePart{{
							PartNumber: part.PartNumber, ETag: part.ETag, ChecksumCRC64NVME: partDigest,
						}}})
						if err != nil {
							t.Fatal(err)
						}
						go func() {
							product := md5.Sum(completeXML)
							request, reqErr := newTestSignedRequestV4(http.MethodPost, getCompleteMultipartUploadURL("", bucket, key, initiation.UploadID), int64(len(completeXML)), bytes.NewReader(completeXML), credentials.AccessKey, credentials.SecretKey, map[string]string{
								xhttp.ContentMD5: base64.StdEncoding.EncodeToString(product[:]),
							})
							if reqErr != nil {
								panic(reqErr)
							}
							response := httptest.NewRecorder()
							router.ServeHTTP(response, request)
							responseCh <- response
						}()
					}
					waitEntered(t, pause, responseCh)
					placeProtectionForTest(t, obj, bucket, targetKey, kind)
					close(pause.release)
					response := waitResponse(t, responseCh)
					if path == "post" {
						if response.Code == http.StatusNoContent {
							t.Fatalf("post overwrote protected target: %d %s", response.Code, response.Body.String())
						}
						assertProtectionForTest(t, obj, bucket, targetKey, kind)
						return
					}
					assertObjectLockedResponse(t, response)
					assertProtectionForTest(t, obj, bucket, targetKey, kind)
				})
			}
		}

		for _, kind := range []string{"compliance", "legal-hold", "event-hold"} {
			t.Run("delete/"+kind, func(t *testing.T) {
				key := "delete-" + kind + "-" + strings.ToLower(backend)
				if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("original-body"), int64(len("original-body")), "", ""), types.ObjectOptions{}); err != nil {
					t.Fatal(err)
				}
				pause := newTOCTOUPause()
				layer := &toctouBarrierLayer{ObjectLayer: obj, deleteOne: pause}
				setObjectLayer(layer)
				defer setObjectLayer(obj)
				responseCh := make(chan *httptest.ResponseRecorder, 1)
				go func() {
					response := httptest.NewRecorder()
					router.ServeHTTP(response, newSignedDeleteObjectRequest(t, credentials, bucket, key, nil))
					responseCh <- response
				}()
				waitEntered(t, pause, responseCh)
				placeProtectionForTest(t, obj, bucket, key, kind)
				close(pause.release)
				assertObjectLockedResponse(t, waitResponse(t, responseCh))
				assertProtectionForTest(t, obj, bucket, key, kind)
			})
		}

		t.Run("delete-multiple", func(t *testing.T) {
			protectedKey := "bulk-protected-" + strings.ToLower(backend)
			otherKey := "bulk-other-" + strings.ToLower(backend)
			for _, key := range []string{protectedKey, otherKey} {
				if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("original-body"), int64(len("original-body")), "", ""), types.ObjectOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			pause := newTOCTOUPause()
			layer := &toctouBarrierLayer{ObjectLayer: obj, deleteMany: pause}
			setObjectLayer(layer)
			defer setObjectLayer(obj)
			body := `<Delete><Object><Key>` + protectedKey + `</Key></Object><Object><Key>` + otherKey + `</Key></Object></Delete>`
			sum := md5.Sum([]byte(body))
			responseCh := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				request, err := newTestSignedRequestV4(http.MethodPost, getDeleteMultipleObjectsURL("", bucket), int64(len(body)), strings.NewReader(body), credentials.AccessKey, credentials.SecretKey, map[string]string{
					xhttp.ContentMD5: base64.StdEncoding.EncodeToString(sum[:]),
				})
				if err != nil {
					panic(err)
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				responseCh <- response
			}()
			waitEntered(t, pause, responseCh)
			placeProtectionForTest(t, obj, bucket, protectedKey, "compliance")
			close(pause.release)
			response := waitResponse(t, responseCh)
			if response.Code != http.StatusOK {
				t.Fatalf("delete multiple status = %d: %s", response.Code, response.Body.String())
			}
			var decoded DeleteObjectsResponse
			if err := xml.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("decode delete response: %v: %s", err, response.Body.String())
			}
			locked := false
			for _, entry := range decoded.Errors {
				if entry.Key == protectedKey && entry.Code == currentHandler().errorCodes().ToAPIErr(ErrObjectLocked).Code {
					locked = true
				}
			}
			if !locked {
				t.Fatalf("protected bulk entry did not return ObjectLocked: %s", response.Body.String())
			}
			assertProtectionForTest(t, obj, bucket, protectedKey, "compliance")
			if _, err := obj.GetObjectInfo(ctx, bucket, otherKey, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("unprotected bulk entry still exists: %v", err)
			}
		})

		t.Run("governance-bypass-under-lock", func(t *testing.T) {
			key := "governance-bypass-" + strings.ToLower(backend)
			if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("original-body"), int64(len("original-body")), "", ""), types.ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			pause := newTOCTOUPause()
			layer := &toctouBarrierLayer{ObjectLayer: obj, put: pause}
			setObjectLayer(layer)
			defer setObjectLayer(obj)
			responseCh := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				responseCh <- servePutRequest(router, credentials, bucket, key, "bypassed-overwrite", map[string]string{xhttp.AmzObjectLockBypassGovernance: "true"})
			}()
			waitEntered(t, pause, responseCh)
			placeProtectionForTest(t, obj, bucket, key, "governance")
			close(pause.release)
			response := waitResponse(t, responseCh)
			if response.Code != http.StatusOK {
				t.Fatalf("authorized governance bypass overwrite = %d: %s", response.Code, response.Body.String())
			}
			if got := objectBodyString(t, obj, bucket, key); got != "bypassed-overwrite" {
				t.Fatalf("bypass overwrite body = %q", got)
			}
		})

		t.Run("governance-bypass-denied-under-lock", func(t *testing.T) {
			key := "governance-denied-" + strings.ToLower(backend)
			if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("original-body"), int64(len("original-body")), "", ""), types.ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			user := objectLockSecurityUser(t, obj, "deny-bypass-"+strings.ToLower(backend), bucket, "s3:PutObject", "s3:GetObject")
			pause := newTOCTOUPause()
			layer := &toctouBarrierLayer{ObjectLayer: obj, put: pause}
			setObjectLayer(layer)
			defer setObjectLayer(obj)
			responseCh := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				responseCh <- servePutRequest(router, user, bucket, key, "denied-overwrite", map[string]string{xhttp.AmzObjectLockBypassGovernance: "true"})
			}()
			waitEntered(t, pause, responseCh)
			placeProtectionForTest(t, obj, bucket, key, "governance")
			close(pause.release)
			response := waitResponse(t, responseCh)
			want := currentHandler().errorCodes().ToAPIErr(ErrAccessDenied)
			if response.Code != want.HTTPStatusCode || objectLockSecurityErrorCode(t, response) != want.Code {
				t.Fatalf("unauthorized governance bypass = %d %s, want %s", response.Code, response.Body.String(), want.Code)
			}
			assertProtectionForTest(t, obj, bucket, key, "governance")
		})

		t.Run("governance-bypass-denied-bulk-aborts-batch", func(t *testing.T) {
			protectedKey := "bulk-governance-protected-" + strings.ToLower(backend)
			otherKey := "bulk-governance-other-" + strings.ToLower(backend)
			for _, key := range []string{protectedKey, otherKey} {
				if _, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("original-body"), int64(len("original-body")), "", ""), types.ObjectOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			user := objectLockSecurityUser(t, obj, "deny-bulk-bypass-"+strings.ToLower(backend), bucket, "s3:DeleteObject")
			pause := newTOCTOUPause()
			layer := &toctouBarrierLayer{ObjectLayer: obj, deleteMany: pause}
			setObjectLayer(layer)
			defer setObjectLayer(obj)
			body := `<Delete><Object><Key>` + protectedKey + `</Key></Object><Object><Key>` + otherKey + `</Key></Object></Delete>`
			sum := md5.Sum([]byte(body))
			responseCh := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				request, err := newTestSignedRequestV4(http.MethodPost, getDeleteMultipleObjectsURL("", bucket), int64(len(body)), strings.NewReader(body), user.AccessKey, user.SecretKey, map[string]string{
					xhttp.ContentMD5:                    base64.StdEncoding.EncodeToString(sum[:]),
					xhttp.AmzObjectLockBypassGovernance: "true",
				})
				if err != nil {
					panic(err)
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				responseCh <- response
			}()
			waitEntered(t, pause, responseCh)
			placeProtectionForTest(t, obj, bucket, protectedKey, "governance")
			close(pause.release)
			response := waitResponse(t, responseCh)
			if response.Code != http.StatusOK {
				t.Fatalf("bulk bypass denial status = %d: %s", response.Code, response.Body.String())
			}
			var decoded DeleteObjectsResponse
			if err := xml.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("decode bulk bypass denial response: %v: %s", err, response.Body.String())
			}
			if len(decoded.DeletedObjects) != 0 {
				t.Fatalf("bulk authorization denial reported deletions: %+v", decoded.DeletedObjects)
			}
			assertProtectionForTest(t, obj, bucket, protectedKey, "governance")
			if got := objectBodyString(t, obj, bucket, otherKey); got != "original-body" {
				t.Fatalf("bulk authorization denial mutated other entry: %q", got)
			}
		})

	}, nil)
}

func TestObjectLockTOCTOUMultiPoolBulkDelete(t *testing.T) {
	obj, pools, bucket, router := openMultiPoolDeleteFixture(t, func(deps *xl.Deps) {
		multiPoolDeleteConditionHooks()(deps)
	})
	ctx := context.Background()
	setupLockBucketTopology(t, obj, bucket, "")
	putInPool := func(poolIdx int, key string) {
		t.Helper()
		if _, err := pools.ServerPools[poolIdx].PutObject(ctx, bucket, key, ifMatchBackendReader(t, "original-body"), types.ObjectOptions{}); err != nil {
			t.Fatalf("put %s in pool %d: %v", key, poolIdx, err)
		}
	}
	pool0Key := "mp-lock-pool0"
	pool1Key := "mp-lock-pool1"
	putInPool(0, pool0Key)
	putInPool(1, pool1Key)
	pause := newTOCTOUPause()
	layer := &toctouBarrierLayer{ObjectLayer: obj, deleteMany: pause}
	setObjectLayer(layer)
	defer setObjectLayer(obj)
	body := `<Delete><Object><Key>` + pool0Key + `</Key></Object><Object><Key>` + pool1Key + `</Key></Object></Delete>`
	sum := md5.Sum([]byte(body))
	responseCh := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		request, err := newTestSignedRequestV4(http.MethodPost, getDeleteMultipleObjectsURL("", bucket), int64(len(body)), strings.NewReader(body), serverState.activeCred.AccessKey, serverState.activeCred.SecretKey, map[string]string{
			xhttp.ContentMD5: base64.StdEncoding.EncodeToString(sum[:]),
		})
		if err != nil {
			panic(err)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		responseCh <- response
	}()
	waitEntered(t, pause, responseCh)
	placeProtectionForTest(t, obj, bucket, pool0Key, "compliance")
	close(pause.release)
	response := waitResponse(t, responseCh)
	if response.Code != http.StatusOK {
		t.Fatalf("multi-pool delete status = %d: %s", response.Code, response.Body.String())
	}
	var decoded DeleteObjectsResponse
	if err := xml.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("decode multi-pool delete response: %v: %s", err, response.Body.String())
	}
	locked := false
	for _, entry := range decoded.Errors {
		if entry.Key == pool0Key && entry.Code == currentHandler().errorCodes().ToAPIErr(ErrObjectLocked).Code {
			locked = true
		}
	}
	if !locked {
		t.Fatalf("protected multi-pool entry did not return ObjectLocked: %s", response.Body.String())
	}
	assertProtectionForTest(t, obj, bucket, pool0Key, "compliance")
	if _, err := obj.GetObjectInfo(ctx, bucket, pool1Key, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
		t.Fatalf("unprotected multi-pool entry remains: %v", err)
	}
}
