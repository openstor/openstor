/*
 * OpenStor Cloud Storage, (C) 2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"time"

	jwtgo "github.com/golang-jwt/jwt/v5"
	jwtreq "github.com/golang-jwt/jwt/v5/request"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	xjwt "github.com/openstor/openstor/internal/jwt"
	"github.com/openstor/openstor/internal/storage/types"
)

var securityTestCred = auth.Credentials{AccessKey: "security-root", SecretKey: "security-secret"}

func securityTestRuntime() *Runtime {
	rt := testRuntime()
	rt.ActiveCredentials = func() auth.Credentials { return securityTestCred }
	rt.ValidateRequest = func(r *http.Request) error {
		token, err := jwtreq.AuthorizationHeaderExtractor.ExtractToken(r)
		if err != nil {
			return ErrNoAuthToken
		}
		claims := xjwt.NewStandardClaims()
		if err = xjwt.ParseWithStandardClaims(token, claims, []byte(securityTestCred.SecretKey)); err != nil {
			return ErrAuthentication
		}
		if claims.AccessKey != securityTestCred.AccessKey || claims.Audience != r.URL.RawQuery {
			return ErrAuthentication
		}
		return nil
	}
	return rt
}

func testAuthToken(cred auth.Credentials, audience string) string {
	claims := xjwt.NewStandardClaims()
	claims.SetExpiry(types.UTCNow().Add(15 * time.Minute))
	claims.SetAccessKey(cred.AccessKey)
	claims.SetAudience(audience)
	token := jwtgo.NewWithClaims(jwtgo.SigningMethodHS512, claims)
	signed, err := token.SignedString([]byte(cred.SecretKey))
	if err != nil {
		panic(err)
	}
	return signed
}

func securityRequest(t *testing.T, values url.Values, body []byte) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/internal?"+values.Encode(), bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testAuthToken(securityTestCred, req.URL.RawQuery))
	req.Header.Set("X-OpenStor-Time", types.UTCNow().Format(time.RFC3339))
	return req
}

func TestStorageSecurityAuthenticatedREST(t *testing.T) {
	s := NewStorageRESTServer(securityStorage(t), securityTestRuntime())
	for _, n := range []int64{-1, maxStorageRESTBuffer + 1, int64(^uint64(0) >> 1)} {
		for name, handler := range map[string]http.HandlerFunc{"append": s.AppendFileHandler, "write-all": s.WriteAllHandler} {
			t.Run(name+strconv.FormatInt(n, 10), func(t *testing.T) {
				req := securityRequest(t, url.Values{StorageRESTVolume: {"bucket"}, StorageRESTFilePath: {"object"}}, nil)
				req.ContentLength = n
				rec := httptest.NewRecorder()
				handler(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
				}
			})
		}
	}
	for _, n := range []int64{-1, maxStorageRESTBuffer + 1, int64(^uint64(0) >> 1)} {
		req := securityRequest(t, url.Values{StorageRESTVolume: {"bucket"}, StorageRESTFilePath: {"object"}, StorageRESTOffset: {"0"}, StorageRESTLength: {strconv.FormatInt(n, 10)}}, nil)
		rec := httptest.NewRecorder()
		s.ReadFileHandler(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatal("unbounded read accepted")
		}
	}
	for _, n := range []int{-1, maxStorageRESTVersions + 1, int(^uint(0) >> 1)} {
		req := securityRequest(t, url.Values{StorageRESTTotalVersions: {strconv.Itoa(n)}}, nil)
		rec := httptest.NewRecorder()
		s.DeleteVersionsHandler(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatal("unbounded batch accepted")
		}
	}
	fi := securityFileInfo()
	fi.DataDir = "../../outside"
	body, err := fi.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, handler := range map[string]http.HandlerFunc{"check": s.CheckPartsHandler, "verify": s.VerifyFileHandler, "write-metadata": s.WriteMetadataHandler} {
		t.Run(name, func(t *testing.T) {
			req := securityRequest(t, url.Values{StorageRESTVolume: {"bucket"}, StorageRESTFilePath: {"object"}}, body)
			rec := httptest.NewRecorder()
			handler(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("body path bypass/early streaming: %d %q", rec.Code, rec.Body.String())
			}
		})
	}
	// A positive case ensures the preceding tests did not pass at the auth gate.
	req := securityRequest(t, url.Values{StorageRESTVolume: {"bucket"}, StorageRESTFilePath: {"positive"}}, []byte("ok"))
	rec := httptest.NewRecorder()
	s.WriteAllHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid authenticated write: %d %s", rec.Code, rec.Body.String())
	}
	got, err := os.ReadFile(filepath.Join(s.storage.String(), "bucket", "positive"))
	if err != nil || string(got) != "ok" {
		t.Fatalf("valid write missing: %q %v", got, err)
	}
}

func TestStorageSecurityMsgpack(t *testing.T) {
	fi := securityFileInfo()
	b, err := fi.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(b))
	infos, err := decodeStorageFileInfos(req, 1)
	if err != nil || len(infos) != 1 || infos[0].Name != fi.Name {
		t.Fatalf("roundtrip: %v %v", infos, err)
	}
	for name, body := range map[string][]byte{
		"huge-array":       {0xdd, 0xff, 0xff, 0xff, 0xff},
		"huge-map":         {0xdf, 0xff, 0xff, 0xff, 0xff},
		"truncated-string": {0xdb, 0, 0, 1, 0},
		"nested":           append(bytes.Repeat([]byte{0x91}, maxStorageMsgpackDepth+2), 0xc0),
		"trailing":         append(append([]byte(nil), b...), 0xc0),
		"truncated":        b[:len(b)-1],
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
			if _, err := decodeStorageFileInfos(req, 1); err == nil {
				t.Fatal("malformed frame accepted")
			}
		})
	}
	req = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(b))
	req.ContentLength = -1
	if _, err := decodeStorageFileInfos(req, 1); err != nil {
		t.Fatal("bounded unknown-length body rejected", err)
	}
	if !validStorageRESTBufferSize(maxStorageRESTBuffer) || validStorageRESTBufferSize(maxStorageRESTBuffer+1) {
		t.Fatal("buffer boundary")
	}
	if !validStorageRESTVersionCount(maxStorageRESTVersions) || validStorageRESTVersionCount(maxStorageRESTVersions+1) {
		t.Fatal("batch boundary")
	}
	// Validate all declared-length wire types without calling their allocating decoder.
	for _, body := range [][]byte{{0xc4, 1, 0}, {0xc5, 0, 1, 0}, {0xc6, 0, 0, 0, 1, 0}, {0xc7, 1, 0, 0}, {0xc8, 0, 1, 0, 0}, {0xc9, 0, 0, 0, 1, 0, 0}, {0xd4, 0, 0}, {0xdc, 0, 1, 0xc0}, {0xde, 0, 1, 0xc0, 0xc0}} {
		budget := 100
		rest, err := checkStorageMsgpack(body, 0, &budget)
		if err != nil || len(rest) != 0 {
			t.Fatalf("wire type %x rejected: %v", body, err)
		}
	}
}

func FuzzStorageSecurityMsgpack(f *testing.F) {
	fi := securityFileInfo()
	b, _ := fi.MarshalMsg(nil)
	f.Add(b)
	f.Add([]byte{0xdd, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(_ *testing.T, b []byte) {
		if len(b) > 1<<20 {
			return
		}
		budget := maxStorageMsgpackValues
		_, _ = checkStorageMsgpack(b, 0, &budget)
	})
}

func TestStorageSecurityArithmetic(t *testing.T) {
	for _, e := range []types.ErasureInfo{{}, {BlockSize: 0, DataBlocks: 2}, {BlockSize: 4, DataBlocks: 0}, {BlockSize: -1, DataBlocks: 2}} {
		if e.ShardFileSize(1) != -1 || e.ShardSize() != -1 {
			t.Fatal("invalid arithmetic must return -1", e)
		}
	}
	e := types.ErasureInfo{BlockSize: 4, DataBlocks: 2}
	for size, want := range map[int64]int64{0: 0, 1: 1, 4: 2, 5: 3, 8: 4, -1: -1, -2: -1} {
		if got := e.ShardFileSize(size); got != want {
			t.Errorf("%d -> %d, want %d", size, got, want)
		}
	}
	maxInt64 := int64(^uint64(0) >> 1)
	if got := (types.ErasureInfo{BlockSize: maxInt64, DataBlocks: 2}).ShardFileSize(maxInt64); got != maxInt64/2+1 {
		t.Fatal("overflow rounding", got)
	}
	if BitrotShardFileSize(maxInt64, 1, types.HighwayHash256S) != -1 {
		t.Fatal("bitrot overflow accepted")
	}
	for _, test := range []struct {
		algo types.BitrotAlgorithm
		size int64
	}{{0, 4}, {types.HighwayHash256S, 0}, {types.HighwayHash256S, -1}, {types.HighwayHash256S, types.BlockSizeV1 + 1}} {
		if err := BitrotVerify(strings.NewReader(""), 0, 0, test.algo, nil, test.size); err == nil {
			t.Fatal("invalid bitrot parameters accepted")
		}
	}
	// Whole-file verification intentionally does not require a streaming shard size.
	h := types.SHA256.New()
	h.Write([]byte("ok"))
	if err := BitrotVerify(strings.NewReader("ok"), 2, 2, types.SHA256, h.Sum(nil), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := NewErasure(context.Background(), 2, 2, 0); err == nil {
		t.Fatal("zero encoder block accepted")
	}
}
