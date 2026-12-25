// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"hash"
	"io"
	"net/http"

	xhttp "github.com/openstor/openstor/internal/xhttp"
	hashpkg "github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type requestChecksum struct {
	algorithm checksum.Algorithm
	expected  []byte
}

// parseRequestChecksum selects exactly one request-body integrity validator.
// Content-MD5 maps to MD5 for verification only; it never selects persistent
// object checksum state.
func parseRequestChecksum(headers http.Header) (requestChecksum, APIErrorCode) {
	md5Values := checksumHeaderValues(headers, xhttp.ContentMD5)
	if len(md5Values) > 1 {
		return requestChecksum{}, ErrInvalidRequest
	}
	digestHeaders, code := checksumDigestHeaders(headers)
	if code != ErrNone {
		return requestChecksum{}, code
	}
	sdkAlgorithm, sdkSelected, code := parseChecksumSelector(headers, amzSDKChecksumAlgorithm)
	if code != ErrNone {
		return requestChecksum{}, code
	}
	selectedAlgorithm, selected, code := parseChecksumSelector(headers, amzChecksumAlgorithm)
	if code != ErrNone {
		return requestChecksum{}, code
	}
	if sdkSelected && selected && sdkAlgorithm != selectedAlgorithm {
		return requestChecksum{}, ErrInvalidRequest
	}
	if sdkSelected {
		selectedAlgorithm, selected = sdkAlgorithm, true
	}
	if len(digestHeaders) > 1 || len(md5Values) == 1 && len(digestHeaders) != 0 {
		return requestChecksum{}, ErrInvalidRequest
	}
	if selected {
		if len(md5Values) == 1 && selectedAlgorithm != checksum.MD5 {
			return requestChecksum{}, ErrInvalidRequest
		}
		for algorithm := range digestHeaders {
			if algorithm != selectedAlgorithm {
				return requestChecksum{}, ErrInvalidRequest
			}
		}
	}
	if len(md5Values) == 0 && len(digestHeaders) == 0 {
		return requestChecksum{}, ErrMissingContentMD5
	}

	algorithm := checksum.MD5
	value := ""
	if len(md5Values) == 1 {
		value = md5Values[0]
	} else {
		for selected, values := range digestHeaders {
			if len(values) != 1 {
				return requestChecksum{}, ErrInvalidRequest
			}
			algorithm, value = selected, values[0]
		}
	}
	expected, err := algorithm.Decode(value)
	if err != nil {
		return requestChecksum{}, ErrInvalidDigest
	}
	return requestChecksum{algorithm: algorithm, expected: expected}, ErrNone
}

type requestChecksumReader struct {
	reader    io.ReadCloser
	algorithm checksum.Algorithm
	expected  []byte
	hasher    hash.Hash
}

func (r *requestChecksumReader) Close() error {
	return r.reader.Close()
}

func (r *requestChecksumReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		_, _ = r.hasher.Write(p[:n])
	}
	if err == io.EOF && subtle.ConstantTimeCompare(r.hasher.Sum(nil), r.expected) != 1 {
		return n, hashpkg.BadDigest{ExpectedMD5: r.algorithm.String(), CalculatedMD5: "mismatch"}
	}
	return n, err
}

// readRequestChecksumBody installs the selected digest reader before any body
// read and drains the complete body before returning XML to a handler. This
// prevents a decoder that stops at the root element from hiding a bad digest.
func (s3 *Handler) readRequestChecksumBody(ctx context.Context, r *http.Request, limit int64) ([]byte, APIErrorCode) {
	selection, code := parseRequestChecksum(r.Header)
	if code != ErrNone {
		return nil, code
	}
	r.Body = &requestChecksumReader{
		reader: r.Body, algorithm: selection.algorithm, expected: selection.expected, hasher: selection.algorithm.New(),
	}
	data, err := s3.readConfigurationBody(ctx, r, limit)
	if err != nil {
		return nil, s3.toAPIErrorCode(ctx, err)
	}
	if int64(len(data)) > limit {
		return nil, ErrEntityTooLarge
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	return data, ErrNone
}
