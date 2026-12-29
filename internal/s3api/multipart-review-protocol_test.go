// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"hash"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	openstor "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	sdkcredentials "github.com/openstor/openstor-sdk/v8/pkg/credentials"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type multipartReviewExchange struct {
	kind           string
	method         string
	url            string
	status         int
	requestHeader  http.Header
	responseHeader http.Header
	responseBody   []byte
}

type multipartReviewWireCapture struct {
	base http.RoundTripper

	mu        sync.Mutex
	exchanges []multipartReviewExchange
}

func (c *multipartReviewWireCapture) RoundTrip(req *http.Request) (*http.Response, error) {
	kind := ""
	query := req.URL.Query()
	switch {
	case req.Method == http.MethodPost && query.Has("uploads"):
		kind = "create"
	case req.Method == http.MethodPut && query.Get("uploadId") != "" && query.Get("partNumber") != "" && req.Header.Get(xhttp.AmzCopySource) != "":
		kind = "copy-part"
	case req.Method == http.MethodPut && query.Get("uploadId") != "" && query.Get("partNumber") != "":
		kind = "part"
	case req.Method == http.MethodPost && query.Get("uploadId") != "":
		kind = "complete"
	case req.Method == http.MethodPut && len(query) == 0:
		kind = "put"
	case req.Method == http.MethodDelete && query.Get("uploadId") != "":
		kind = "abort"
	}

	resp, err := c.base.RoundTrip(req)
	if err != nil || kind == "" {
		return resp, err
	}
	exchange := multipartReviewExchange{
		kind: kind, method: req.Method, url: req.URL.String(), status: resp.StatusCode,
		requestHeader: req.Header.Clone(), responseHeader: resp.Header.Clone(),
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	exchange.responseBody = append([]byte(nil), body...)
	resp.Body = io.NopCloser(bytes.NewReader(body))
	c.mu.Lock()
	c.exchanges = append(c.exchanges, exchange)
	c.mu.Unlock()
	return resp, nil
}

func (c *multipartReviewWireCapture) all() []multipartReviewExchange {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]multipartReviewExchange(nil), c.exchanges...)
}

func (c *multipartReviewWireCapture) byKind(kind string) []multipartReviewExchange {
	c.mu.Lock()
	defer c.mu.Unlock()
	var result []multipartReviewExchange
	for _, exchange := range c.exchanges {
		if exchange.kind == kind {
			result = append(result, exchange)
		}
	}
	return result
}

func newMultipartReviewSDKClient(t *testing.T, router http.Handler, credentials auth.Credentials, trailingHeaders bool) (*openstor.Client, *multipartReviewWireCapture, func()) {
	t.Helper()
	server := httptest.NewServer(router)
	capture := &multipartReviewWireCapture{base: server.Client().Transport}
	client, err := openstor.New(strings.TrimPrefix(server.URL, "http://"), &openstor.Options{
		Creds:           sdkcredentials.NewStaticV4(credentials.AccessKey, credentials.SecretKey, ""),
		Secure:          false,
		Transport:       capture,
		Region:          "us-east-1",
		BucketLookup:    openstor.BucketLookupPath,
		TrailingHeaders: trailingHeaders,
		MaxRetries:      1,
	})
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	return client, capture, server.Close
}

func multipartReviewCompositeDigest(newHash func() hash.Hash, parts ...[]byte) string {
	var rawDigests []byte
	for _, payload := range parts {
		h := newHash()
		_, _ = h.Write(payload)
		rawDigests = append(rawDigests, h.Sum(nil)...)
	}
	h := newHash()
	_, _ = h.Write(rawDigests)
	return base64.StdEncoding.EncodeToString(h.Sum(nil)) + "-" + strconv.Itoa(len(parts))
}

func multipartReviewDirectDigest(checksumType openstor.ChecksumType, payload []byte) string {
	h := checksumType.Hasher()
	_, _ = h.Write(payload)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func TestMultipartReviewPinnedSDKChecksumDefaultsAndCompletionXML(t *testing.T) {
	ExecObjectLayerAPITest(t, func(_ types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		partOne := bytes.Repeat([]byte("a"), 5*1024*1024)
		partTwo := []byte("second-part-payload")
		payload := append(append([]byte(nil), partOne...), partTwo...)
		crc32c := crc32.MakeTable(crc32.Castagnoli)
		for _, tc := range []struct {
			name              string
			autoChecksum      openstor.ChecksumType
			trailingHeaders   bool
			algorithm         string
			checksumType      string
			wantDigest        string
			uploadInfoDigest  func(openstor.UploadInfo) string
			responseXMLDigest func(struct {
				ChecksumCRC32     string
				ChecksumCRC32C    string
				ChecksumCRC64NVME string
				ChecksumSHA256    string
				ChecksumType      string
			}) string
		}{
			{
				name: "sha256-without-type", autoChecksum: openstor.ChecksumSHA256, trailingHeaders: true,
				algorithm: "SHA256", checksumType: "COMPOSITE", wantDigest: multipartReviewCompositeDigest(sha256.New, partOne, partTwo),
				uploadInfoDigest: func(info openstor.UploadInfo) string { return info.ChecksumSHA256 },
				responseXMLDigest: func(body struct {
					ChecksumCRC32     string
					ChecksumCRC32C    string
					ChecksumCRC64NVME string
					ChecksumSHA256    string
					ChecksumType      string
				}) string {
					return body.ChecksumSHA256
				},
			},
			{
				name: "crc32c-without-type", autoChecksum: openstor.ChecksumCRC32C, trailingHeaders: true,
				algorithm: "CRC32C", checksumType: "COMPOSITE", wantDigest: multipartReviewCompositeDigest(func() hash.Hash { return crc32.New(crc32c) }, partOne, partTwo),
				uploadInfoDigest: func(info openstor.UploadInfo) string { return info.ChecksumCRC32C },
				responseXMLDigest: func(body struct {
					ChecksumCRC32     string
					ChecksumCRC32C    string
					ChecksumCRC64NVME string
					ChecksumSHA256    string
					ChecksumType      string
				}) string {
					return body.ChecksumCRC32C
				},
			},
			{
				name: "unselected-default", autoChecksum: openstor.ChecksumCRC64NVME,
				algorithm: "", checksumType: "FULL_OBJECT", wantDigest: multipartReviewDirectDigest(openstor.ChecksumCRC64NVME, payload),
				uploadInfoDigest: func(info openstor.UploadInfo) string { return info.ChecksumCRC64NVME },
				responseXMLDigest: func(body struct {
					ChecksumCRC32     string
					ChecksumCRC32C    string
					ChecksumCRC64NVME string
					ChecksumSHA256    string
					ChecksumType      string
				}) string {
					return body.ChecksumCRC64NVME
				},
			},
		} {
			t.Run(backend+"/"+tc.name, func(t *testing.T) {
				client, capture, closeServer := newMultipartReviewSDKClient(t, router, credentials, tc.trailingHeaders)
				defer closeServer()
				opts := openstor.PutObjectOptions{PartSize: uint64(len(partOne)), NumThreads: 1}
				if tc.name != "unselected-default" {
					opts.AutoChecksum = tc.autoChecksum
				}
				info, err := client.PutObject(context.Background(), bucket, "sdk-defaults-"+tc.name, bytes.NewReader(payload), int64(len(payload)), opts)
				if err != nil {
					t.Fatalf("pinned SDK multipart upload failed: %v; exchanges %+v", err, capture.all())
				}
				if got := tc.uploadInfoDigest(info); got != tc.wantDigest {
					t.Fatalf("pinned SDK final digest = %q, want %q (UploadInfo %+v)", got, tc.wantDigest, info)
				}
				if info.ChecksumMode != tc.checksumType {
					t.Fatalf("pinned SDK ChecksumType = %q, want %q", info.ChecksumMode, tc.checksumType)
				}

				creates := capture.byKind("create")
				if len(creates) != 1 {
					t.Fatalf("CreateMultipartUpload exchanges = %d, want 1", len(creates))
				}
				if got := creates[0].requestHeader.Get(amzChecksumAlgorithm); got != tc.algorithm {
					t.Fatalf("CreateMultipartUpload algorithm = %q, want %q", got, tc.algorithm)
				}
				if got := creates[0].requestHeader.Get(amzChecksumType); got != "" {
					t.Fatalf("CreateMultipartUpload unexpectedly sent type %q", got)
				}
				wantResponseAlgorithm := tc.algorithm
				if wantResponseAlgorithm == "" {
					wantResponseAlgorithm = "CRC64NVME"
				}
				if got := creates[0].responseHeader.Get(amzChecksumAlgorithm); got != wantResponseAlgorithm {
					t.Fatalf("CreateMultipartUpload response algorithm = %q, want %q", got, wantResponseAlgorithm)
				}
				if got := creates[0].responseHeader.Get(amzChecksumType); got != tc.checksumType {
					t.Fatalf("CreateMultipartUpload response type = %q, want %q", got, tc.checksumType)
				}

				parts := capture.byKind("part")
				if len(parts) != 2 {
					t.Fatalf("UploadPart exchanges = %d, want 2", len(parts))
				}
				for i, part := range parts {
					wantPartAlgorithm := tc.algorithm
					wantPartType := tc.checksumType
					if tc.name == "unselected-default" {
						wantPartAlgorithm = ""
						wantPartType = ""
					}
					if got := part.requestHeader.Get(amzChecksumAlgorithm); got != wantPartAlgorithm {
						t.Fatalf("part %d algorithm = %q, want %q", i+1, got, wantPartAlgorithm)
					}
					if got := part.requestHeader.Get(amzChecksumType); got != wantPartType {
						t.Fatalf("part %d type = %q, want %q", i+1, got, wantPartType)
					}
					if got := part.responseHeader.Get(amzChecksumType); got != tc.checksumType {
						t.Fatalf("part %d response type = %q, want %q", i+1, got, tc.checksumType)
					}
				}

				completions := capture.byKind("complete")
				if len(completions) != 1 {
					t.Fatalf("CompleteMultipartUpload exchanges = %d, want 1", len(completions))
				}
				var body struct {
					ChecksumCRC32     string
					ChecksumCRC32C    string
					ChecksumCRC64NVME string
					ChecksumSHA256    string
					ChecksumType      string
				}
				if err := xml.Unmarshal(completions[0].responseBody, &body); err != nil {
					t.Fatalf("completion XML %q: %v", completions[0].responseBody, err)
				}
				if got := tc.responseXMLDigest(body); got != tc.wantDigest {
					t.Fatalf("completion XML digest = %q, want %q; XML %s", got, tc.wantDigest, completions[0].responseBody)
				}
				if body.ChecksumType != tc.checksumType {
					t.Fatalf("completion XML ChecksumType = %q, want %q; XML %s", body.ChecksumType, tc.checksumType, completions[0].responseBody)
				}
			})
		}
	}, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart", "AbortMultipart"})
}

func TestMultipartReviewUploadPartCopyChecksumTypeXML(t *testing.T) {
	ExecObjectLayerAPITest(t, func(_ types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		t.Run(backend, func(t *testing.T) {
			client, capture, closeServer := newMultipartReviewSDKClient(t, router, credentials, false)
			defer closeServer()
			core := openstor.Core{Client: client}
			ctx := context.Background()
			payload := []byte("upload-part-copy-checksum-type")
			if _, err := client.PutObject(ctx, bucket, "copy-type-source", bytes.NewReader(payload), int64(len(payload)), openstor.PutObjectOptions{DisableMultipart: true}); err != nil {
				t.Fatalf("source PutObject: %v; exchanges %+v", err, capture.all())
			}
			initiation, err := core.NewMultipartUploadWithResult(ctx, bucket, "copy-type-destination", openstor.PutObjectOptions{UserMetadata: map[string]string{
				amzChecksumAlgorithm: "SHA256", amzChecksumType: "COMPOSITE",
			}})
			if err != nil {
				t.Fatal(err)
			}
			part, err := core.CopyObjectPart(ctx, bucket, "copy-type-source", bucket, "copy-type-destination", initiation.UploadID, 1, 0, int64(len(payload)), map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/copy-type-source", amzChecksumAlgorithm: "SHA256", amzChecksumType: "COMPOSITE",
			})
			if err != nil {
				t.Fatalf("UploadPartCopy: %v; exchanges %+v", err, capture.all())
			}
			wantDigest := multipartReviewDirectDigest(openstor.ChecksumSHA256, payload)
			if part.ChecksumSHA256 != wantDigest {
				t.Fatalf("pinned SDK UploadPartCopy digest = %q, want %q", part.ChecksumSHA256, wantDigest)
			}
			copies := capture.byKind("copy-part")
			if len(copies) != 1 {
				t.Fatalf("UploadPartCopy exchanges = %d, want 1", len(copies))
			}
			var body struct {
				ChecksumSHA256 string
				ChecksumType   string
			}
			if err := xml.Unmarshal(copies[0].responseBody, &body); err != nil {
				t.Fatal(err)
			}
			if body.ChecksumSHA256 != wantDigest || body.ChecksumType != "COMPOSITE" {
				t.Fatalf("UploadPartCopy XML digest/type = %q/%q, want %q/COMPOSITE; XML %s", body.ChecksumSHA256, body.ChecksumType, wantDigest, copies[0].responseBody)
			}
		})
	}, []string{"NewMultipart", "CopyObjectPart", "PutObject", "AbortMultipart"})
}

func TestMultipartReviewLegacyPartFinalizerChecksumFree(t *testing.T) {
	for _, partNumber := range []int{1, 2} {
		t.Run(strconv.Itoa(partNumber), func(t *testing.T) {
			payload := []byte("legacy-resumed-part")
			req := httptest.NewRequest(http.MethodPut, "/bucket/object?uploadId=legacy&partNumber="+strconv.Itoa(partNumber), nil)
			metadata := map[string]string{"content-type": "application/octet-stream"}
			stream, reader, code := newMultipartChecksumStream(req, bytes.NewReader(payload), metadata, partNumber, int64(len(payload)))
			if code != ErrNone {
				t.Fatalf("newMultipartChecksumStream code = %v", code)
			}
			if _, err := io.ReadAll(reader); err != nil {
				t.Fatal(err)
			}
			if err := stream.finalizeMetadata(metadata); err != nil {
				t.Fatal(err)
			}
			if digest := metadata[checksum.ChecksumMetadataKey]; digest != "" {
				t.Fatalf("legacy part %d invented whole-object checksum %q in metadata %v", partNumber, digest, metadata)
			}
			if state := metadata[checksum.PartStateMetadataKey]; state != "" {
				t.Fatalf("legacy part %d invented part state %q", partNumber, state)
			}
			if stream.digest != "" {
				t.Fatalf("legacy part %d exposed whole-object digest %q", partNumber, stream.digest)
			}
		})
	}
}
