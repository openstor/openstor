/*
 * OpenStor Cloud Storage, (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package s3api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	"github.com/openstor/openstor/pkg/hash"
)

const (
	trailerTestSignedMarker   = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	trailerTestUnsignedMarker = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
	trailerTestChecksumHeader = "x-amz-checksum-crc32c"
	trailerTestSignatureName  = "x-amz-trailer-signature"
	trailerTestRegion         = "us-east-1"
	trailerTestAccessKey      = "AKIAIOSFODNN7EXAMPLE"
	trailerTestSecretKey      = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
)

var trailerTestTime = time.Date(2013, time.May, 24, 0, 0, 0, 0, time.UTC)

type streamingTrailerFixtureOptions struct {
	trailerValue            string
	zeroSignature           string
	finalSignature          string
	unsignedChunkHeader     bool
	conventionalTrailerCRLF bool
	chunkSize               int
	requestTime             time.Time
	credentials             auth.Credentials
	requestURL              string
}

func newStreamingTrailerTestHandler() *Handler {
	return &Handler{Deps: Deps{
		ActiveCred: auth.Credentials{AccessKey: trailerTestAccessKey, SecretKey: trailerTestSecretKey},
		Config:     Config{ServerRegion: trailerTestRegion},
	}}
}

func trailerTestHMAC(key []byte, value string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(value))
	return h.Sum(nil)
}

func trailerTestSigningKey(secretKey string, requestTime time.Time) []byte {
	date := trailerTestHMAC([]byte("AWS4"+secretKey), requestTime.Format(yyyymmdd))
	region := trailerTestHMAC(date, trailerTestRegion)
	service := trailerTestHMAC(region, string(serviceS3))
	return trailerTestHMAC(service, "aws4_request")
}

func trailerTestChunkSignature(signingKey []byte, requestTime time.Time, previous string, payload []byte) string {
	digest := sha256.Sum256(payload)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256-PAYLOAD",
		requestTime.Format(iso8601Format),
		requestTime.Format(yyyymmdd) + "/" + trailerTestRegion + "/s3/aws4_request",
		previous,
		emptySHA256,
		hex.EncodeToString(digest[:]),
	}, "\n")
	return hex.EncodeToString(trailerTestHMAC(signingKey, stringToSign))
}

func trailerTestFinalSignature(signingKey []byte, requestTime time.Time, previous, canonicalTrailer string) string {
	digest := sha256.Sum256([]byte(canonicalTrailer))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256-TRAILER",
		requestTime.Format(iso8601Format),
		requestTime.Format(yyyymmdd) + "/" + trailerTestRegion + "/s3/aws4_request",
		previous,
		hex.EncodeToString(digest[:]),
	}, "\n")
	return hex.EncodeToString(trailerTestHMAC(signingKey, stringToSign))
}

func newStreamingTrailerRequest(t *testing.T, marker string, payload []byte, opts streamingTrailerFixtureOptions) (*http.Request, *Handler) {
	t.Helper()
	api := newStreamingTrailerTestHandler()
	requestTime := opts.requestTime
	if requestTime.IsZero() {
		requestTime = trailerTestTime
	}
	credentials := opts.credentials
	if credentials.AccessKey == "" {
		credentials = auth.Credentials{AccessKey: trailerTestAccessKey, SecretKey: trailerTestSecretKey}
	}
	signingKey := trailerTestSigningKey(credentials.SecretKey, requestTime)
	requestURL := opts.requestURL
	if requestURL == "" {
		requestURL = "http://openstor.test/bucket/key"
	}
	trailer := marker == trailerTestSignedMarker || marker == trailerTestUnsignedMarker
	if trailer && opts.trailerValue == "" {
		t.Fatal("trailer fixture requires a checksum value")
	}

	req, err := http.NewRequest(http.MethodPut, requestURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Encoding", "aws-chunked")
	req.Header.Set(xhttp.AmzContentSha256, marker)
	req.Header.Set(xhttp.AmzDate, requestTime.Format(iso8601Format))
	req.Header.Set(xhttp.AmzDecodedContentLength, strconv.Itoa(len(payload)))
	signedHeaders := "content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length"
	if trailer {
		req.Header.Set("X-Amz-Trailer", trailerTestChecksumHeader)
		signedHeaders += ";x-amz-trailer"
	}
	extracted, code := api.extractSignedHeaders(strings.Split(signedHeaders, ";"), req)
	if code != ErrNone {
		t.Fatalf("extractSignedHeaders: %v", code)
	}
	canonical := api.getCanonicalRequest(extracted, marker, req.URL.Query().Encode(), req.URL.Path, req.Method)
	stringToSign := api.getStringToSign(canonical, requestTime, requestTime.Format(yyyymmdd)+"/"+trailerTestRegion+"/s3/aws4_request")
	seed := api.getSignature(signingKey, stringToSign)
	req.Header.Set(xhttp.Authorization, fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		credentials.AccessKey, requestTime.Format(yyyymmdd)+"/"+trailerTestRegion+"/s3/aws4_request", signedHeaders, seed))

	var body bytes.Buffer
	previous := seed
	for offset := 0; offset < len(payload); {
		end := len(payload)
		if opts.chunkSize > 0 && offset+opts.chunkSize < end {
			end = offset + opts.chunkSize
		}
		chunk := payload[offset:end]
		if marker == trailerTestUnsignedMarker || opts.unsignedChunkHeader {
			fmt.Fprintf(&body, "%x\r\n", len(chunk))
		} else {
			previous = trailerTestChunkSignature(signingKey, requestTime, previous, chunk)
			fmt.Fprintf(&body, "%x;chunk-signature=%s\r\n", len(chunk), previous)
		}
		body.Write(chunk)
		body.WriteString("\r\n")
		offset = end
	}

	zeroSignature := opts.zeroSignature
	if marker != trailerTestUnsignedMarker && !opts.unsignedChunkHeader {
		if zeroSignature == "" {
			zeroSignature = trailerTestChunkSignature(signingKey, requestTime, previous, nil)
		}
		fmt.Fprintf(&body, "0;chunk-signature=%s\r\n", zeroSignature)
		previous = zeroSignature
	} else {
		body.WriteString("0\r\n")
	}

	if !trailer {
		body.WriteString("\r\n")
	} else {
		canonicalTrailer := trailerTestChecksumHeader + ":" + opts.trailerValue + "\n"
		if opts.conventionalTrailerCRLF {
			body.WriteString(strings.TrimSuffix(canonicalTrailer, "\n"))
			body.WriteString("\r\n")
		} else {
			body.WriteString(canonicalTrailer)
			body.WriteString("\r\n")
		}
		if marker == trailerTestSignedMarker {
			finalSignature := opts.finalSignature
			if finalSignature == "" {
				finalSignature = trailerTestFinalSignature(signingKey, requestTime, previous, canonicalTrailer)
			}
			body.WriteString(trailerTestSignatureName + ":" + finalSignature + "\r\n\r\n")
		} else {
			body.WriteString("\r\n")
		}
	}
	req.Body = io.NopCloser(bytes.NewReader(body.Bytes()))
	req.ContentLength = int64(body.Len())
	return req, api
}

func trailerTestCRC32C(payload []byte) string {
	digest := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	_, _ = digest.Write(payload)
	return base64.StdEncoding.EncodeToString(digest.Sum(nil))
}

func readStreamingTrailerRequest(req *http.Request, api *Handler, useHashReader bool) ([]byte, error) {
	reader, code := api.newSignV4ChunkedReader(req)
	if code != ErrNone {
		return nil, fmt.Errorf("new streaming reader: %v", code)
	}
	defer reader.Close()
	var decoded io.Reader = reader
	if useHashReader {
		size, _ := strconv.ParseInt(req.Header.Get(xhttp.AmzDecodedContentLength), 10, 64)
		hashReader, err := hash.NewReader(reader, size, "", "", size)
		if err != nil {
			return nil, err
		}
		decoded = hashReader
	}
	return io.ReadAll(decoded)
}

func TestStreamingTrailerUnsignedAndSignedValidate(t *testing.T) {
	for _, marker := range []string{trailerTestUnsignedMarker, trailerTestSignedMarker} {
		for _, payload := range [][]byte{[]byte("abc"), {}} {
			name := marker + "/len=" + strconv.Itoa(len(payload))
			t.Run(name, func(t *testing.T) {
				checksum := trailerTestCRC32C(payload)
				req, api := newStreamingTrailerRequest(t, marker, payload, streamingTrailerFixtureOptions{trailerValue: checksum})
				reader, code := api.newSignV4ChunkedReader(req)
				if code != ErrNone {
					t.Fatalf("new streaming reader: %v", code)
				}
				if got := req.Trailer.Get(trailerTestChecksumHeader); got != "" {
					t.Fatalf("checksum exposed before EOF: %q", got)
				}
				size := int64(len(payload))
				hashReader, err := hash.NewReader(reader, size, "", "", size)
				if err != nil {
					t.Fatal(err)
				}
				decoded, err := io.ReadAll(hashReader)
				if err != nil {
					t.Fatalf("read validated stream: %v", err)
				}
				if !bytes.Equal(decoded, payload) {
					t.Fatalf("decoded payload = %q, want %q", decoded, payload)
				}
				if got := req.Trailer.Get(trailerTestChecksumHeader); got != checksum {
					t.Fatalf("verified trailer = %q, want %q", got, checksum)
				}
				if _, err := reader.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("read after EOF = %v, want sticky EOF", err)
				}
				_ = reader.Close()
			})
		}
	}
}

func TestStreamingTrailerRejectsInvalidFinalization(t *testing.T) {
	badSignature := strings.Repeat("0", 64)
	for _, tc := range []struct {
		name   string
		marker string
		opts   streamingTrailerFixtureOptions
		cut    int
		extra  string
	}{
		{name: "signed bad final signature", marker: trailerTestSignedMarker, opts: streamingTrailerFixtureOptions{trailerValue: trailerTestCRC32C([]byte("abc")), finalSignature: badSignature}},
		{name: "signed digest mismatch", marker: trailerTestSignedMarker, opts: streamingTrailerFixtureOptions{trailerValue: trailerTestCRC32C([]byte("wrong"))}},
		{name: "signed invalid base64", marker: trailerTestSignedMarker, opts: streamingTrailerFixtureOptions{trailerValue: "not-base64!"}},
		{name: "signed truncated trailer", marker: trailerTestSignedMarker, opts: streamingTrailerFixtureOptions{trailerValue: trailerTestCRC32C([]byte("abc"))}, cut: 1},
		{name: "signed extra bytes", marker: trailerTestSignedMarker, opts: streamingTrailerFixtureOptions{trailerValue: trailerTestCRC32C([]byte("abc"))}, extra: "garbage"},
		{name: "unsigned digest mismatch", marker: trailerTestUnsignedMarker, opts: streamingTrailerFixtureOptions{trailerValue: trailerTestCRC32C([]byte("wrong"))}},
		{name: "unsigned invalid base64", marker: trailerTestUnsignedMarker, opts: streamingTrailerFixtureOptions{trailerValue: "not-base64!"}},
		{name: "unsigned truncated trailer", marker: trailerTestUnsignedMarker, opts: streamingTrailerFixtureOptions{trailerValue: trailerTestCRC32C([]byte("abc"))}, cut: 1},
		{name: "unsigned extra bytes", marker: trailerTestUnsignedMarker, opts: streamingTrailerFixtureOptions{trailerValue: trailerTestCRC32C([]byte("abc"))}, extra: "garbage"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, api := newStreamingTrailerRequest(t, tc.marker, []byte("abc"), tc.opts)
			if tc.cut > 0 || tc.extra != "" {
				raw, err := io.ReadAll(req.Body)
				if err != nil {
					t.Fatal(err)
				}
				raw = raw[:len(raw)-tc.cut]
				raw = append(raw, tc.extra...)
				req.Body = io.NopCloser(bytes.NewReader(raw))
				req.ContentLength = int64(len(raw))
			}
			reader, code := api.newSignV4ChunkedReader(req)
			if code != ErrNone {
				t.Fatalf("trailer request was rejected before payload validation: %v", code)
			}
			hashReader, err := hash.NewReader(reader, 3, "", "", 3)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := io.ReadAll(hashReader)
			if err == nil {
				t.Fatalf("invalid trailer accepted with decoded payload %q", decoded)
			}
			if got := req.Trailer.Get(trailerTestChecksumHeader); got != "" {
				t.Fatalf("failed checksum was exposed: %q", got)
			}
		})
	}
}

func TestStreamingTrailerMultipleChunkSignatureChain(t *testing.T) {
	payload := bytes.Repeat([]byte{'a'}, 65*1024)
	req, api := newStreamingTrailerRequest(t, streamingContentSHA256, payload, streamingTrailerFixtureOptions{chunkSize: 64 * 1024})
	decoded, err := readStreamingTrailerRequest(req, api, false)
	if err != nil {
		t.Fatalf("read multiple signed chunks: %v", err)
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatalf("decoded payload length = %d, want %d", len(decoded), len(payload))
	}
}

func TestStreamingTrailerHashReaderConsumesFinalZeroChunk(t *testing.T) {
	req, api := newStreamingTrailerRequest(t, streamingContentSHA256, []byte("abc"), streamingTrailerFixtureOptions{
		zeroSignature: strings.Repeat("0", 64),
	})
	if decoded, err := readStreamingTrailerRequest(req, api, true); err == nil {
		t.Fatalf("bad final zero-chunk signature was hidden by the hash reader: %q", decoded)
	}
}

func TestStreamingTrailerRejectsEmptyChunkLength(t *testing.T) {
	req, api := newStreamingTrailerRequest(t, trailerTestUnsignedMarker, nil, streamingTrailerFixtureOptions{
		trailerValue:        trailerTestCRC32C(nil),
		unsignedChunkHeader: true,
	})
	req.Body = io.NopCloser(strings.NewReader("\r\n"))
	reader, code := api.newSignV4ChunkedReader(req)
	if code != ErrNone {
		t.Fatalf("new streaming reader: %v", code)
	}
	if _, err := io.ReadAll(reader); !errors.Is(err, errMalformedEncoding) {
		t.Fatalf("empty chunk length error = %v, want %v", err, errMalformedEncoding)
	}
	if _, err := parseHexUint(nil); err == nil {
		t.Fatal("parseHexUint accepted an empty chunk length")
	}
}

func TestStreamingTrailerErrorsAreSticky(t *testing.T) {
	req, api := newStreamingTrailerRequest(t, trailerTestSignedMarker, []byte("abc"), streamingTrailerFixtureOptions{
		trailerValue:   trailerTestCRC32C([]byte("abc")),
		finalSignature: strings.Repeat("0", 64),
	})
	reader, code := api.newSignV4ChunkedReader(req)
	if code != ErrNone {
		t.Fatalf("new streaming reader: %v", code)
	}
	_, first := io.ReadAll(reader)
	if first == nil {
		t.Fatal("invalid final signature accepted")
	}
	n, second := reader.Read(make([]byte, 1))
	if n != 0 || second != first {
		t.Fatalf("read after failure = (%d, %v), want (0, %v)", n, second, first)
	}
}

func TestStreamingTrailerPayloadClassification(t *testing.T) {
	api := newStreamingTrailerTestHandler()
	for _, marker := range []string{trailerTestSignedMarker, trailerTestUnsignedMarker} {
		req, _ := http.NewRequest(http.MethodPut, "http://openstor.test/bucket/key", nil)
		req.Header.Set(xhttp.AmzContentSha256, marker)
		if !api.skipContentSha256Cksum(req) {
			t.Errorf("trailer marker %q reached generic SHA256 verification", marker)
		}
		if got := api.getContentSha256Cksum(req, serviceS3); got != marker {
			t.Errorf("canonical payload = %q, want %q", got, marker)
		}
	}
}

func TestStreamingTrailerAwsChunkedTrimming(t *testing.T) {
	api := newStreamingTrailerTestHandler()
	for input, want := range map[string]string{
		"aws-chunked":                  "",
		"aws-chunked,gzip":             "gzip",
		" AWS-CHUNKED , gzip , br ":    "gzip,br",
		"gzip, AWS-CHUNKED":            "gzip",
		"aws-chunked,AWS-CHUNKED,gzip": "gzip",
	} {
		if got := api.trimAwsChunkedContentEncoding(input); got != want {
			t.Errorf("trimAwsChunkedContentEncoding(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestStreamingTrailerConventionalCRLF(t *testing.T) {
	for _, marker := range []string{trailerTestSignedMarker, trailerTestUnsignedMarker} {
		t.Run(marker, func(t *testing.T) {
			payload := []byte("abc")
			checksum := trailerTestCRC32C(payload)
			req, api := newStreamingTrailerRequest(t, marker, payload, streamingTrailerFixtureOptions{
				trailerValue:            checksum,
				conventionalTrailerCRLF: true,
			})
			decoded, err := readStreamingTrailerRequest(req, api, true)
			if err != nil {
				t.Fatalf("read conventional CRLF trailer: %v", err)
			}
			if !bytes.Equal(decoded, payload) {
				t.Fatalf("decoded payload = %q, want %q", decoded, payload)
			}
			if got := req.Trailer.Get(trailerTestChecksumHeader); got != checksum {
				t.Fatalf("verified trailer = %q, want %q", got, checksum)
			}
		})
	}
}

func TestAPIPutObjectStreamingTrailerHandler(t *testing.T) {
	ExecObjectLayerAPITest(t, testAPIPutObjectStreamingTrailerHandler, []string{"PutObject"})
}

func testAPIPutObjectStreamingTrailerHandler(obj types.ObjectLayer, instanceType, bucketName string, apiRouter http.Handler,
	credentials auth.Credentials, t *testing.T) {
	payload := []byte("abc")
	validChecksum := trailerTestCRC32C(payload)
	for i, tc := range []struct {
		name       string
		marker     string
		opts       streamingTrailerFixtureOptions
		wantStatus int
		committed  bool
	}{
		{
			name:       "signed valid trailer commits decoded content",
			marker:     trailerTestSignedMarker,
			opts:       streamingTrailerFixtureOptions{trailerValue: validChecksum},
			wantStatus: http.StatusOK,
			committed:  true,
		},
		{
			name:   "signed invalid final signature does not commit",
			marker: trailerTestSignedMarker,
			opts: streamingTrailerFixtureOptions{
				trailerValue:   validChecksum,
				finalSignature: strings.Repeat("0", 64),
			},
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "signed invalid digest does not commit",
			marker:     trailerTestSignedMarker,
			opts:       streamingTrailerFixtureOptions{trailerValue: trailerTestCRC32C([]byte("wrong"))},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unsigned valid trailer commits decoded content",
			marker:     trailerTestUnsignedMarker,
			opts:       streamingTrailerFixtureOptions{trailerValue: validChecksum},
			wantStatus: http.StatusOK,
			committed:  true,
		},
		{
			name:       "unsigned invalid digest does not commit",
			marker:     trailerTestUnsignedMarker,
			opts:       streamingTrailerFixtureOptions{trailerValue: trailerTestCRC32C([]byte("wrong"))},
			wantStatus: http.StatusBadRequest,
		},
	} {
		t.Run(instanceType+"/"+tc.name, func(t *testing.T) {
			key := fmt.Sprintf("streaming-trailer-%d", i)
			opts := tc.opts
			opts.requestTime = types.UTCNow()
			opts.credentials = credentials
			opts.requestURL = getPutObjectURL("", bucketName, key)
			req, _ := newStreamingTrailerRequest(t, tc.marker, payload, opts)
			rec := httptest.NewRecorder()
			apiRouter.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("PUT status = %d, want %d; response: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if !tc.committed {
				assertTrailerObjectAbsent(t, obj, bucketName, key)
				return
			}

			reader, err := obj.GetObjectNInfo(context.Background(), bucketName, key, nil, nil, types.ReadLock, types.ObjectOptions{})
			if err != nil {
				t.Fatalf("get committed object: %v", err)
			}
			decoded, readErr := io.ReadAll(reader)
			closeErr := reader.Close()
			if readErr != nil {
				t.Fatalf("read committed object: %v", readErr)
			}
			if closeErr != nil {
				t.Fatalf("close committed object: %v", closeErr)
			}
			if !bytes.Equal(decoded, payload) {
				t.Fatalf("committed content = %q, want decoded payload %q", decoded, payload)
			}
		})
	}
}
