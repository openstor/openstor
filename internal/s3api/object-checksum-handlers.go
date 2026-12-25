// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"crypto/subtle"
	"encoding/base64"
	stdhash "hash"
	"io"
	"net/http"
	"strings"

	xhttp "github.com/openstor/openstor/internal/xhttp"
	hashpkg "github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

const (
	amzChecksumAlgorithm    = "x-amz-checksum-algorithm"
	amzSDKChecksumAlgorithm = "x-amz-sdk-checksum-algorithm"
	amzChecksumType         = "x-amz-checksum-type"
)

type objectChecksumSelection struct {
	algorithm checksum.Algorithm
	digest    string
	trailer   bool
}

// checksumDigestHeaders returns all supported additional-checksum header
// values. Selection and checksum-type headers are protocol controls, not
// digests. Unknown checksum headers fail closed instead of being ignored.
func checksumDigestHeaders(headers http.Header) (map[checksum.Algorithm][]string, APIErrorCode) {
	values := make(map[checksum.Algorithm][]string)
	for name := range headers {
		lower := strings.ToLower(name)
		if !strings.HasPrefix(lower, "x-amz-checksum-") || lower == amzChecksumAlgorithm || lower == amzChecksumType {
			continue
		}
		matched := false
		for _, algorithm := range streamingChecksumAlgorithms {
			if lower == algorithm.Header() {
				values[algorithm] = append(values[algorithm], checksumHeaderValues(headers, name)...)
				matched = true
				break
			}
		}
		if !matched {
			return nil, ErrInvalidDigest
		}
	}
	return values, ErrNone
}

func checksumHeaderValues(headers http.Header, name string) (values []string) {
	for existing, entries := range headers {
		if !strings.EqualFold(existing, name) {
			continue
		}
		for _, entry := range entries {
			// Go preserves repeated HTTP lines as separate slice entries and
			// their canonical comma-joined form as one entry. Split both forms
			// so duplicate selectors and digests cannot become ambiguous.
			for _, value := range strings.Split(entry, ",") {
				values = append(values, strings.TrimSpace(value))
			}
		}
	}
	return values
}

func parseChecksumSelector(headers http.Header, name string) (checksum.Algorithm, bool, APIErrorCode) {
	values := checksumHeaderValues(headers, name)
	if len(values) == 0 {
		return checksum.AlgorithmNone, false, ErrNone
	}
	if len(values) > 1 {
		return checksum.AlgorithmNone, false, ErrInvalidRequest
	}
	if len(values) != 1 || values[0] == "" {
		return checksum.AlgorithmNone, false, ErrInvalidDigest
	}
	algorithm, err := checksum.ParseAlgorithm(values[0])
	if err != nil {
		return checksum.AlgorithmNone, false, ErrInvalidDigest
	}
	return algorithm, true, ErrNone
}

func parseChecksumAlgorithmSelection(headers http.Header) (checksum.Algorithm, bool, APIErrorCode) {
	sdkValues := checksumHeaderValues(headers, amzSDKChecksumAlgorithm)
	standardValues := checksumHeaderValues(headers, amzChecksumAlgorithm)
	if len(sdkValues) != 0 && len(standardValues) != 0 {
		return checksum.AlgorithmNone, false, ErrInvalidRequest
	}
	if len(standardValues) != 0 {
		return parseChecksumSelector(headers, amzChecksumAlgorithm)
	}
	return parseChecksumSelector(headers, amzSDKChecksumAlgorithm)
}

// postObjectChecksumRequest preserves actual HTTP checksum headers and adds
// supported POST form fields as additional values. The shared parser then
// rejects duplicate or conflicting selections across either source.
func postObjectChecksumRequest(r *http.Request, formValues map[string][]string) *http.Request {
	checksumRequest := new(http.Request)
	*checksumRequest = *r
	checksumRequest.Header = r.Header.Clone()
	for name, values := range formValues {
		lower := strings.ToLower(name)
		if lower != amzSDKChecksumAlgorithm && !strings.HasPrefix(lower, "x-amz-checksum-") {
			continue
		}
		for _, value := range values {
			checksumRequest.Header.Add(name, value)
		}
	}
	return checksumRequest
}

func parseObjectChecksumSelection(r *http.Request) (objectChecksumSelection, APIErrorCode) {
	digestHeaders, code := checksumDigestHeaders(r.Header)
	if code != ErrNone {
		return objectChecksumSelection{}, code
	}
	selection := objectChecksumSelection{algorithm: checksum.CRC64NVME}
	if len(digestHeaders) > 1 {
		return selection, ErrInvalidRequest
	}
	for algorithm, values := range digestHeaders {
		if len(values) != 1 {
			return selection, ErrInvalidRequest
		}
		selection.algorithm = algorithm
		selection.digest = values[0]
		if _, err := algorithm.Decode(selection.digest); err != nil {
			return selection, ErrInvalidDigest
		}
	}

	algorithm, selected, code := parseChecksumAlgorithmSelection(r.Header)
	if code != ErrNone {
		return selection, code
	}
	if selected {
		if len(digestHeaders) == 1 && selection.algorithm != algorithm {
			return selection, ErrInvalidRequest
		}
		selection.algorithm = algorithm
	}

	if types := checksumHeaderValues(r.Header, amzChecksumType); len(types) != 0 {
		if len(types) != 1 || types[0] != checksum.FULL_OBJECT.String() {
			return selection, ErrInvalidRequest
		}
	}

	if trailerValues := checksumHeaderValues(r.Header, awsTrailerHeader); len(trailerValues) != 0 {
		payload := r.Header.Get(xhttp.AmzContentSha256)
		if payload != streamingContentSHA256Trailer && payload != unsignedPayloadTrailer || len(digestHeaders) != 0 || len(trailerValues) != 1 {
			return selection, ErrInvalidRequest
		}
		var declared []string
		for _, value := range trailerValues {
			for _, name := range strings.Split(value, ",") {
				if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
					declared = append(declared, name)
				}
			}
		}
		if len(declared) != 1 {
			return selection, ErrInvalidRequest
		}
		matched := false
		for _, algorithm := range streamingChecksumAlgorithms {
			if declared[0] == algorithm.Header() {
				if selected && algorithm != selection.algorithm {
					return selection, ErrInvalidRequest
				}
				selection.algorithm = algorithm
				selection.trailer = true
				matched = true
				break
			}
		}
		if !matched {
			return selection, ErrInvalidDigest
		}
	}
	return selection, ErrNone
}

type objectChecksumStream struct {
	request   *http.Request
	selection objectChecksumSelection
	hasher    stdhash.Hash
	digest    string
}

func newObjectChecksumStream(r *http.Request, reader io.Reader) (*objectChecksumStream, io.Reader, APIErrorCode) {
	selection, code := parseObjectChecksumSelection(r)
	if code != ErrNone {
		return nil, nil, code
	}
	stream := &objectChecksumStream{request: r, selection: selection, hasher: selection.algorithm.New()}
	return stream, io.TeeReader(reader, stream.hasher), ErrNone
}

func (s *objectChecksumStream) finalizeMetadata(metadata map[string]string) error {
	computed := base64.StdEncoding.EncodeToString(s.hasher.Sum(nil))
	expected := s.selection.digest
	if s.selection.trailer {
		expected = s.request.Trailer.Get(s.selection.algorithm.Header())
	}
	if expected != "" {
		want, err := s.selection.algorithm.Decode(expected)
		if err != nil {
			return hashpkg.BadDigest{ExpectedMD5: expected}
		}
		got, err := s.selection.algorithm.Decode(computed)
		if err != nil || subtle.ConstantTimeCompare(got, want) != 1 {
			return hashpkg.BadDigest{ExpectedMD5: expected, CalculatedMD5: computed}
		}
	}
	encoded, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
		Algorithm: s.selection.algorithm,
		Type:      checksum.FULL_OBJECT,
		Digest:    computed,
	})
	if err != nil {
		return err
	}
	metadata[checksum.ChecksumMetadataKey] = encoded
	s.digest = computed
	return nil
}

func (s *objectChecksumStream) setResponseHeaders(w http.ResponseWriter) {
	if s == nil || s.digest == "" {
		return
	}
	w.Header().Set(s.selection.algorithm.Header(), s.digest)
	w.Header().Set(amzChecksumType, checksum.FULL_OBJECT.String())
}
