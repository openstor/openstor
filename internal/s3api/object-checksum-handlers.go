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
	algorithm    checksum.Algorithm
	checksumType checksum.ChecksumType
	digest       string
	trailer      bool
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
		for _, algorithm := range checksum.SupportedAlgorithms() {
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
	return parseObjectChecksumSelectionForMultipart(r, nil)
}

func parseObjectChecksumSelectionForMultipart(r *http.Request, state *checksum.PartState) (objectChecksumSelection, APIErrorCode) {
	digestHeaders, code := checksumDigestHeaders(r.Header)
	if code != ErrNone {
		return objectChecksumSelection{}, code
	}
	selection := objectChecksumSelection{algorithm: checksum.CRC64NVME, checksumType: checksum.FULL_OBJECT}
	if state != nil {
		selection.algorithm = state.Algorithm
		selection.checksumType = state.Type
	}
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
		if state != nil && selection.algorithm != algorithm {
			return selection, ErrInvalidRequest
		}
		selection.algorithm = algorithm
	}

	if types := checksumHeaderValues(r.Header, amzChecksumType); len(types) != 0 {
		if len(types) != 1 {
			return selection, ErrInvalidRequest
		}
		selectedType, err := checksum.ParseChecksumType(types[0])
		if err != nil || selectedType != selection.checksumType {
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
		for _, algorithm := range checksum.SupportedAlgorithms() {
			if declared[0] == algorithm.Header() {
				if (selected || state != nil) && algorithm != selection.algorithm {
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
	request         *http.Request
	selection       objectChecksumSelection
	hasher          stdhash.Hash
	digest          string
	multipart       bool
	legacyMultipart bool
	legacySource    bool
	partNumber      int
	logicalSize     int64
}

// newReplicationObjectChecksumStream computes and persists the destination
// object checksum using the authenticated source algorithm/type instead of
// trusting a transported digest. It never accepts a large part map header.
func newReplicationObjectChecksumStream(r *http.Request, reader io.Reader, state replicationSourceState) (*objectChecksumStream, io.Reader, APIErrorCode) {
	if !state.Present {
		return newObjectChecksumStream(r, reader)
	}
	if !state.HasChecksum {
		// Authenticated replication with a legacy/no-checksum source must not
		// invent destination-only checksum state, and ambiguous checksum claims
		// fail closed before any mutation.
		if code := validateLegacyReplicationChecksumHeaders(r); code != ErrNone {
			return nil, nil, code
		}
		return &objectChecksumStream{request: r, legacySource: true}, reader, ErrNone
	}
	if state.ChecksumType != checksum.FULL_OBJECT {
		return nil, nil, ErrInvalidRequest
	}
	if digests, code := checksumDigestHeaders(r.Header); code != ErrNone || len(digests) != 0 {
		return nil, nil, ErrInvalidRequest
	}
	if algorithm, selected, code := parseChecksumAlgorithmSelection(r.Header); code != ErrNone || selected && algorithm != state.ChecksumAlgorithm {
		return nil, nil, ErrInvalidRequest
	}
	if types := checksumHeaderValues(r.Header, amzChecksumType); len(types) > 0 {
		if len(types) != 1 || !strings.EqualFold(types[0], checksum.FULL_OBJECT.String()) {
			return nil, nil, ErrInvalidRequest
		}
	}
	if len(checksumHeaderValues(r.Header, awsTrailerHeader)) != 0 {
		return nil, nil, ErrInvalidRequest
	}
	selection := objectChecksumSelection{algorithm: state.ChecksumAlgorithm, checksumType: checksum.FULL_OBJECT}
	stream := &objectChecksumStream{request: r, selection: selection, hasher: selection.algorithm.New()}
	return stream, io.TeeReader(reader, stream.hasher), ErrNone
}

// newReplicationMultipartChecksumState chooses the authenticated source
// algorithm/type when present, while rejecting conflicting explicit headers.
// Legacy authenticated replication sources without checksum state use the
// legacy multipart path instead of inventing destination checksum state.
func newReplicationMultipartChecksumState(r *http.Request, state replicationSourceState) (checksum.PartState, bool, APIErrorCode) {
	if !state.Present || !state.HasChecksum {
		if state.Present {
			if code := validateLegacyReplicationChecksumHeaders(r); code != ErrNone {
				return checksum.PartState{}, false, code
			}
			return checksum.PartState{}, false, ErrNone
		}
		parsed, code := parseMultipartUploadChecksum(r)
		return parsed, code == ErrNone, code
	}
	if digests, code := checksumDigestHeaders(r.Header); code != ErrNone || len(digests) != 0 {
		return checksum.PartState{}, false, ErrInvalidRequest
	}
	if algorithm, selected, code := parseChecksumAlgorithmSelection(r.Header); code != ErrNone || selected && algorithm != state.ChecksumAlgorithm {
		return checksum.PartState{}, false, ErrInvalidRequest
	}
	if types := checksumHeaderValues(r.Header, amzChecksumType); len(types) > 0 {
		if len(types) != 1 || !strings.EqualFold(types[0], state.ChecksumType.String()) {
			return checksum.PartState{}, false, ErrInvalidRequest
		}
	}
	stateValue := checksum.PartState{Algorithm: state.ChecksumAlgorithm, Type: state.ChecksumType}
	if _, err := checksum.EncodePartState(stateValue); err != nil {
		return checksum.PartState{}, false, ErrInvalidRequest
	}
	return stateValue, true, ErrNone
}

// validateLegacyReplicationChecksumHeaders makes legacy authenticated
// replication explicit: no checksum state is persisted, digest/type/trailer
// claims and non-default selections are rejected before mutation, while the
// default CRC64NVME selection remains accepted as non-conflicting.
func validateLegacyReplicationChecksumHeaders(r *http.Request) APIErrorCode {
	if digests, code := checksumDigestHeaders(r.Header); code != ErrNone || len(digests) != 0 {
		return ErrInvalidRequest
	}
	if algorithm, selected, code := parseChecksumAlgorithmSelection(r.Header); code != ErrNone || selected && algorithm != checksum.CRC64NVME {
		return ErrInvalidRequest
	}
	if len(checksumHeaderValues(r.Header, amzChecksumType)) != 0 {
		return ErrInvalidRequest
	}
	if len(checksumHeaderValues(r.Header, awsTrailerHeader)) != 0 {
		return ErrInvalidRequest
	}
	return ErrNone
}

func newObjectChecksumStream(r *http.Request, reader io.Reader) (*objectChecksumStream, io.Reader, APIErrorCode) {
	selection, code := parseObjectChecksumSelection(r)
	if code != ErrNone {
		return nil, nil, code
	}
	stream := &objectChecksumStream{request: r, selection: selection, hasher: selection.algorithm.New()}
	return stream, io.TeeReader(reader, stream.hasher), ErrNone
}

func newMultipartChecksumStream(r *http.Request, reader io.Reader, metadata map[string]string, partNumber int, logicalSize int64) (*objectChecksumStream, io.Reader, APIErrorCode) {
	var state *checksum.PartState
	if encoded := metadata[checksum.PartStateMetadataKey]; encoded != "" {
		decoded, err := checksum.DecodePartState(encoded)
		if err != nil {
			return nil, nil, ErrInvalidRequest
		}
		state = &decoded
	}
	selection, code := parseObjectChecksumSelectionForMultipart(r, state)
	if code != ErrNone {
		return nil, nil, code
	}
	stream := &objectChecksumStream{
		request: r, selection: selection, hasher: selection.algorithm.New(),
		multipart: state != nil, legacyMultipart: state == nil, partNumber: partNumber, logicalSize: logicalSize,
	}
	return stream, io.TeeReader(reader, stream.hasher), ErrNone
}

func parseMultipartUploadChecksum(r *http.Request) (checksum.PartState, APIErrorCode) {
	state := checksum.PartState{Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT}
	if digests, code := checksumDigestHeaders(r.Header); code != ErrNone {
		return state, code
	} else if len(digests) != 0 {
		return state, ErrInvalidRequest
	}
	algorithm, selected, code := parseChecksumAlgorithmSelection(r.Header)
	if code != ErrNone {
		return state, code
	}
	if selected {
		state.Algorithm = algorithm
	}
	types := checksumHeaderValues(r.Header, amzChecksumType)
	if selected && len(types) == 0 && algorithm != checksum.CRC64NVME {
		state.Type = checksum.COMPOSITE
	}
	if len(types) > 1 {
		return state, ErrInvalidRequest
	}
	if len(types) == 1 {
		selectedType, err := checksum.ParseChecksumType(types[0])
		if err != nil {
			return state, ErrInvalidRequest
		}
		state.Type = selectedType
	}
	if _, err := checksum.EncodePartState(state); err != nil {
		return state, ErrInvalidRequest
	}
	return state, ErrNone
}

func (s *objectChecksumStream) finalizeMetadata(metadata map[string]string) error {
	if s == nil || s.legacySource {
		return nil
	}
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
	if s.legacyMultipart {
		// A pre-part-state upload has no authoritative whole-object checksum
		// selection. Verify any supplied digest, but never persist a part digest
		// as object state or invent a new selection for the legacy upload.
		return nil
	}
	if s.multipart {
		state, err := checksum.DecodePartState(metadata[checksum.PartStateMetadataKey])
		if err != nil {
			return err
		}
		if state.Algorithm != s.selection.algorithm || state.Type != s.selection.checksumType {
			return hashpkg.BadDigest{ExpectedMD5: "multipart checksum selection changed"}
		}
		part := checksum.PartChecksum{Number: s.partNumber, Size: s.logicalSize, Digest: hasherSum(s.hasher)}
		replaced := false
		for i := range state.Parts {
			if state.Parts[i].Number == s.partNumber {
				state.Parts[i] = part
				replaced = true
				break
			}
		}
		if !replaced {
			state.Parts = append(state.Parts, part)
		}
		encoded, err := checksum.EncodePartState(state)
		if err != nil {
			return err
		}
		metadata[checksum.PartStateMetadataKey] = encoded
		delete(metadata, checksum.ChecksumMetadataKey)
		s.digest = computed
		return nil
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

func hasherSum(hasher stdhash.Hash) []byte {
	return append([]byte(nil), hasher.Sum(nil)...)
}

func (s *objectChecksumStream) setResponseHeaders(w http.ResponseWriter) {
	if s == nil || s.digest == "" {
		return
	}
	w.Header().Set(s.selection.algorithm.Header(), s.digest)
	w.Header().Set(amzChecksumType, s.selection.checksumType.String())
}

func (s *objectChecksumStream) setCopyPartResponse(response *CopyObjectPartResponse) {
	if s == nil || s.digest == "" {
		return
	}
	response.ChecksumType = s.selection.checksumType.String()
	switch s.selection.algorithm {
	case checksum.CRC32:
		response.ChecksumCRC32 = s.digest
	case checksum.CRC32C:
		response.ChecksumCRC32C = s.digest
	case checksum.CRC64NVME:
		response.ChecksumCRC64NVME = s.digest
	case checksum.SHA1:
		response.ChecksumSHA1 = s.digest
	case checksum.SHA256:
		response.ChecksumSHA256 = s.digest
	case checksum.SHA512:
		response.ChecksumSHA512 = s.digest
	case checksum.MD5:
		response.ChecksumMD5 = s.digest
	case checksum.XXHASH3:
		response.ChecksumXXHASH3 = s.digest
	case checksum.XXHASH64:
		response.ChecksumXXHASH64 = s.digest
	case checksum.XXHASH128:
		response.ChecksumXXHASH128 = s.digest
	}
}

func setCompleteMultipartChecksumResponse(response *CompleteMultipartUploadResponse, metadata map[string]string) error {
	encoded := metadata[checksum.ChecksumMetadataKey]
	if encoded == "" {
		return nil
	}
	final, err := checksum.DecodeChecksumMetadata(encoded)
	if err != nil {
		return err
	}
	response.ChecksumType = final.Type.String()
	switch final.Algorithm {
	case checksum.CRC32:
		response.ChecksumCRC32 = final.Digest
	case checksum.CRC32C:
		response.ChecksumCRC32C = final.Digest
	case checksum.CRC64NVME:
		response.ChecksumCRC64NVME = final.Digest
	case checksum.SHA1:
		response.ChecksumSHA1 = final.Digest
	case checksum.SHA256:
		response.ChecksumSHA256 = final.Digest
	case checksum.SHA512:
		response.ChecksumSHA512 = final.Digest
	case checksum.MD5:
		response.ChecksumMD5 = final.Digest
	case checksum.XXHASH3:
		response.ChecksumXXHASH3 = final.Digest
	case checksum.XXHASH64:
		response.ChecksumXXHASH64 = final.Digest
	case checksum.XXHASH128:
		response.ChecksumXXHASH128 = final.Digest
	}
	return nil
}
