/*
 * MinIO Cloud Storage, (C) 2016 MinIO, Inc.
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

// Package cmd This file implements helper functions to validate Streaming AWS
// Signature Version '4' authorization header.
package s3api

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	humanize "github.com/dustin/go-humanize"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	hashpkg "github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// Streaming AWS Signature Version '4' constants.
const (
	emptySHA256                   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	streamingContentSHA256        = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"
	streamingContentSHA256Trailer = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	unsignedPayloadTrailer        = "STREAMING-UNSIGNED-PAYLOAD-TRAILER"
	signV4ChunkedAlgorithm        = "AWS4-HMAC-SHA256-PAYLOAD"
	signV4ChunkedAlgorithmTrailer = "AWS4-HMAC-SHA256-TRAILER"
	streamingContentEncoding      = "aws-chunked"
	awsTrailerHeader              = "X-Amz-Trailer"
	awsTrailerSignatureHeader     = "x-amz-trailer-signature"
)

// getChunkSignature - get chunk signature.
func (s3 *Handler) getChunkSignature(cred auth.Credentials, seedSignature string, region string, date time.Time, hashedChunk string) string {
	// Calculate string to sign.
	stringToSign := signV4ChunkedAlgorithm + "\n" +
		date.Format(iso8601Format) + "\n" +
		s3.getScope(date, region) + "\n" +
		seedSignature + "\n" +
		emptySHA256 + "\n" +
		hashedChunk

	// Get hmac signing key.
	signingKey := s3.getSigningKey(cred.SecretKey, date, region, serviceS3)

	// Calculate signature.
	newSignature := s3.getSignature(signingKey, stringToSign)

	return newSignature
}

// getTrailerChunkSignature signs the canonical trailing-header set and chains
// it to the signature of the final zero-length payload chunk.
func (s3 *Handler) getTrailerChunkSignature(cred auth.Credentials, previousSignature, region string, date time.Time, canonicalTrailer []byte) string {
	hashedTrailer := sha256.Sum256(canonicalTrailer)
	stringToSign := signV4ChunkedAlgorithmTrailer + "\n" +
		date.Format(iso8601Format) + "\n" +
		s3.getScope(date, region) + "\n" +
		previousSignature + "\n" +
		hex.EncodeToString(hashedTrailer[:])
	signingKey := s3.getSigningKey(cred.SecretKey, date, region, serviceS3)
	return s3.getSignature(signingKey, stringToSign)
}

// calculateSeedSignature - Calculate seed signature in accordance with
//   - http://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-streaming.html
//
// returns signature, error otherwise if the signature mismatches or any other
// error while parsing and validating.
func (s3 *Handler) calculateSeedSignature(r *http.Request) (cred auth.Credentials, signature string, region string, date time.Time, errCode APIErrorCode) {
	// Copy request.
	req := *r

	// Save authorization header.
	v4Auth := req.Header.Get(xhttp.Authorization)

	// Parse signature version '4' header.
	signV4Values, errCode := s3.parseSignV4(v4Auth, s3.Config.ServerRegion, serviceS3)
	if errCode != ErrNone {
		return cred, "", "", time.Time{}, errCode
	}

	// Streaming markers are canonical payload values, not hex-encoded SHA256
	// digests. The marker also selects the chunk and trailer signature policy.
	payload := req.Header.Get(xhttp.AmzContentSha256)
	switch payload {
	case streamingContentSHA256, streamingContentSHA256Trailer, unsignedPayloadTrailer:
	default:
		return cred, "", "", time.Time{}, ErrContentSHA256Mismatch
	}

	// Reject chunked uploads whose SignedHeaders list does NOT include
	// `x-amz-decoded-content-length`. That header is what the downstream
	// chunked reader uses to decide how much real payload it expects to
	// see; without it being part of the signed material an attacker who
	// can MITM the connection (or replay a presigned chunked request
	// against a different endpoint) can rewrite the value at will and
	// either truncate the upload, smuggle extra bytes, or desync the
	// length-checking layer above the chunked reader. Real-world SDKs
	// (openstor-go in this codebase, AWS official SDK v1/v2 for S3) all
	// include this header in SignedHeaders by default for aws-chunked
	// uploads, so a hard-reject here only fires on hand-rolled or
	// hostile clients.
	if !s3.contains(signV4Values.SignedHeaders, "x-amz-decoded-content-length") {
		return cred, "", "", time.Time{}, ErrUnsignedHeaders
	}
	if payload != streamingContentSHA256 && !s3.contains(signV4Values.SignedHeaders, "x-amz-trailer") {
		return cred, "", "", time.Time{}, ErrUnsignedHeaders
	}

	// Extract all the signed headers along with its values.
	extractedSignedHeaders, errCode := s3.extractSignedHeaders(signV4Values.SignedHeaders, r)
	if errCode != ErrNone {
		return cred, "", "", time.Time{}, errCode
	}

	cred, _, errCode = s3.checkKeyValid(signV4Values.Credential.accessKey)
	if errCode != ErrNone {
		return cred, "", "", time.Time{}, errCode
	}

	// Verify if region is valid.
	region = signV4Values.Credential.scope.region

	// Extract date, if not present throw error.
	var dateStr string
	if dateStr = req.Header.Get("x-amz-date"); dateStr == "" {
		if dateStr = r.Header.Get("Date"); dateStr == "" {
			return cred, "", "", time.Time{}, ErrMissingDateHeader
		}
	}

	// Parse date header.
	var err error
	date, err = time.Parse(iso8601Format, dateStr)
	if err != nil {
		return cred, "", "", time.Time{}, ErrMalformedDate
	}

	// Query string.
	queryStr := req.URL.Query().Encode()

	// Get canonical request.
	canonicalRequest := s3.getCanonicalRequest(extractedSignedHeaders, payload, queryStr, req.URL.Path, req.Method)

	// Get string to sign from canonical request.
	stringToSign := s3.getStringToSign(canonicalRequest, date, signV4Values.Credential.getScope())

	// Get hmac signing key.
	signingKey := s3.getSigningKey(cred.SecretKey, signV4Values.Credential.scope.date, region, serviceS3)

	// Calculate signature.
	newSignature := s3.getSignature(signingKey, stringToSign)

	// Verify if signature match.
	if !s3.compareSignatureV4(newSignature, signV4Values.Signature) {
		return cred, "", "", time.Time{}, ErrSignatureDoesNotMatch
	}

	// Return calculated signature.
	return cred, newSignature, region, date, ErrNone
}

const maxLineLength = 4 * humanize.KiByte // assumed <= bufio.defaultBufSize 4KiB

// lineTooLong is generated as chunk header is bigger than 4KiB.
var errLineTooLong = errors.New("header line too long")

// Malformed encoding is generated when chunk header is wrongly formed.
var errMalformedEncoding = errors.New("malformed chunked encoding")

// newSignV4ChunkedReader returns a new s3ChunkedReader that translates the data read from r
// out of HTTP "chunked" format before returning it.
// The s3ChunkedReader returns io.EOF when the final 0-length chunk is read.
//
// NewChunkedReader is not needed by normal applications. The http package
// automatically decodes chunking when reading response bodies.
func (s3 *Handler) newSignV4ChunkedReader(req *http.Request) (io.ReadCloser, APIErrorCode) {
	if errCode := s3.validateStreamingRequestAuthentication(req); errCode != ErrNone {
		return nil, errCode
	}

	payload := req.Header.Get(xhttp.AmzContentSha256)
	var (
		cred          auth.Credentials
		seedSignature string
		region        string
		seedDate      time.Time
	)
	if s3.isRequestAnonymousUnsignedStreaming(req) {
		region = s3.Config.ServerRegion
	} else {
		var errCode APIErrorCode
		cred, seedSignature, region, seedDate, errCode = s3.calculateSeedSignature(req)
		if errCode != ErrNone {
			return nil, errCode
		}
	}

	decodedLength, err := strconv.ParseInt(req.Header.Get(xhttp.AmzDecodedContentLength), 10, 64)
	if err != nil || decodedLength < 0 {
		return nil, ErrMissingContentLength
	}

	cr := &s3ChunkedReader{
		s3h:           s3,
		reader:        bufio.NewReader(req.Body),
		cred:          cred,
		seedSignature: seedSignature,
		seedDate:      seedDate,
		region:        region,
		signedChunks:  payload != unsignedPayloadTrailer,
		signedTrailer: payload == streamingContentSHA256Trailer,
		decodedLength: decodedLength,
	}
	if payload == streamingContentSHA256 {
		if len(req.Header.Values(awsTrailerHeader)) != 0 {
			return nil, ErrInvalidRequest
		}
		req.Trailer = nil
		return cr, ErrNone
	}

	algorithm, header, errCode := streamingTrailerChecksum(req)
	if errCode != ErrNone {
		return nil, errCode
	}
	cr.trailerAlgorithm = algorithm
	cr.trailerHeader = header
	cr.trailerHasher = algorithm.New()
	cr.trailers = req.Trailer
	return cr, ErrNone
}

var streamingChecksumAlgorithms = []checksum.Algorithm{
	checksum.CRC32,
	checksum.CRC32C,
	checksum.CRC64NVME,
	checksum.SHA1,
	checksum.SHA256,
	checksum.SHA512,
	checksum.MD5,
	checksum.XXHASH3,
	checksum.XXHASH64,
	checksum.XXHASH128,
}

func streamingTrailerChecksum(req *http.Request) (checksum.Algorithm, string, APIErrorCode) {
	var declared []string
	for _, value := range req.Header.Values(awsTrailerHeader) {
		for _, header := range strings.Split(value, ",") {
			header = strings.ToLower(strings.TrimSpace(header))
			if header != "" {
				declared = append(declared, header)
			}
		}
	}
	if len(declared) != 1 {
		return checksum.AlgorithmNone, "", ErrInvalidRequest
	}
	for _, algorithm := range streamingChecksumAlgorithms {
		if declared[0] != algorithm.Header() {
			continue
		}
		req.Trailer = make(http.Header, 1)
		req.Trailer.Set(declared[0], "")
		return algorithm, declared[0], ErrNone
	}
	return checksum.AlgorithmNone, "", ErrInvalidDigest
}

// Represents the overall state that is required for decoding a
// AWS Signature V4 chunked reader.
type s3ChunkedReader struct {
	s3h           *Handler
	reader        *bufio.Reader
	cred          auth.Credentials
	seedSignature string
	seedDate      time.Time
	region        string

	signedChunks  bool
	signedTrailer bool
	decodedLength int64
	decodedRead   int64

	trailerAlgorithm checksum.Algorithm
	trailerHeader    string
	trailerHasher    hash.Hash
	trailers         http.Header

	chunkRemaining int64
	chunkHasher    hash.Hash
	chunkSignature []byte
	err            error
}

func (cr *s3ChunkedReader) Close() (err error) {
	return nil
}

// Read decodes aws-chunked framing. Errors, including EOF, are sticky so a
// caller cannot accidentally continue after failed finalization.
func (cr *s3ChunkedReader) Read(buf []byte) (int, error) {
	if cr.err != nil {
		return 0, cr.err
	}
	if len(buf) == 0 {
		return 0, nil
	}
	for {
		if cr.err != nil {
			return 0, cr.err
		}
		if cr.chunkRemaining == 0 {
			size, signature, err := cr.readChunkHeader()
			if err == nil && int64(size) > cr.decodedLength-cr.decodedRead {
				err = types.ErrDataTooLarge
			}
			if err != nil {
				cr.err = err
				return 0, err
			}
			if size == 0 {
				if cr.signedChunks {
					newSignature := cr.s3h.getChunkSignature(cr.cred, cr.seedSignature, cr.region, cr.seedDate, hex.EncodeToString(sha256.New().Sum(nil)))
					if !cr.s3h.compareSignatureV4(string(signature), newSignature) {
						cr.err = types.ErrSignatureMismatch
						return 0, cr.err
					}
					cr.seedSignature = newSignature
				}
				if cr.decodedRead != cr.decodedLength {
					cr.err = types.IncompleteBody{}
					return 0, cr.err
				}
				if cr.trailerHeader != "" {
					if err := cr.readAndVerifyTrailer(); err != nil {
						cr.err = err
						return 0, err
					}
				} else {
					if err := cr.readRequiredCRLF(); err != nil {
						cr.err = err
						return 0, err
					}
					if err := cr.ensureEOF(); err != nil {
						cr.err = err
						return 0, err
					}
				}
				cr.err = io.EOF
				return 0, io.EOF
			}
			cr.chunkRemaining = int64(size)
			cr.chunkSignature = nil
			cr.chunkHasher = nil
			if cr.signedChunks {
				cr.chunkSignature = append([]byte(nil), signature...)
				cr.chunkHasher = sha256.New()
			}
			continue
		}
		want := int64(len(buf))
		if want > cr.chunkRemaining {
			want = cr.chunkRemaining
		}
		n, err := cr.reader.Read(buf[:want])
		if n > 0 {
			if cr.chunkHasher != nil {
				_, _ = cr.chunkHasher.Write(buf[:n])
			}
			if cr.trailerHasher != nil {
				_, _ = cr.trailerHasher.Write(buf[:n])
			}
			cr.chunkRemaining -= int64(n)
			cr.decodedRead += int64(n)
			if cr.chunkRemaining == 0 {
				if crerr := cr.readRequiredCRLF(); crerr != nil {
					cr.err = crerr
					return 0, crerr
				}
				if cr.signedChunks {
					newSignature := cr.s3h.getChunkSignature(cr.cred, cr.seedSignature, cr.region, cr.seedDate, hex.EncodeToString(cr.chunkHasher.Sum(nil)))
					if !cr.s3h.compareSignatureV4(string(cr.chunkSignature), newSignature) {
						cr.err = types.ErrSignatureMismatch
						return 0, cr.err
					}
					cr.seedSignature = newSignature
				}
				cr.chunkSignature = nil
				cr.chunkHasher = nil
			}
			return n, nil
		}
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		cr.err = err
		return 0, err
	}
}

func (cr *s3ChunkedReader) readChunkHeader() (int, []byte, error) {
	line, err := cr.reader.ReadSlice('\n')
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	} else if err == bufio.ErrBufferFull {
		err = errLineTooLong
	}
	if err != nil {
		return 0, nil, err
	}
	if len(line) >= maxLineLength {
		return 0, nil, errLineTooLong
	}
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return 0, nil, errMalformedEncoding
	}
	line = line[:len(line)-2]
	if len(line) == 0 {
		return 0, nil, errMalformedEncoding
	}

	var signature []byte
	if cr.signedChunks {
		parts := bytes.Split(line, []byte(s3ChunkSignatureStr))
		if len(parts) != 2 || len(parts[1]) != 64 {
			return 0, nil, errMalformedEncoding
		}
		line, signature = parts[0], append([]byte(nil), parts[1]...)
		if _, err := hex.DecodeString(string(signature)); err != nil {
			return 0, nil, errMalformedEncoding
		}
	} else if bytes.Contains(line, []byte(";")) {
		return 0, nil, errMalformedEncoding
	}
	size, err := cr.s3h.parseHexUint(line)
	if err != nil || size > uint64(^uint64(0)>>1) {
		return 0, nil, errMalformedEncoding
	}
	return int(size), signature, nil
}

func (cr *s3ChunkedReader) readRequiredCRLF() error {
	err := cr.s3h.readCRLF(cr.reader)
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// readLineToCRLF reads one wire line while retaining any canonical LF that
// precedes the CRLF delimiter used by the OpenStor SDK trailer writer.
func (cr *s3ChunkedReader) readLineToCRLF() ([]byte, error) {
	var line []byte
	for {
		b, err := cr.reader.ReadByte()
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, err
		}
		if b == '\r' {
			b, err = cr.reader.ReadByte()
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			if err != nil {
				return nil, err
			}
			if b != '\n' {
				return nil, errMalformedEncoding
			}
			return line, nil
		}
		if len(line) >= maxLineLength {
			return nil, errLineTooLong
		}
		line = append(line, b)
	}
}

func (cr *s3ChunkedReader) readAndVerifyTrailer() error {
	raw, err := cr.readLineToCRLF()
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errMalformedEncoding
	}
	canonical := append([]byte(nil), raw...)
	if canonical[len(canonical)-1] != '\n' {
		canonical = append(canonical, '\n')
	}
	if bytes.Count(canonical, []byte{'\n'}) != 1 {
		return errMalformedEncoding
	}
	name, value, ok := strings.Cut(string(canonical[:len(canonical)-1]), ":")
	if !ok || strings.ToLower(name) != cr.trailerHeader {
		return errMalformedEncoding
	}
	value = strings.TrimSpace(value)
	canonical = []byte(cr.trailerHeader + ":" + value + "\n")

	if cr.signedTrailer {
		var signatureLine []byte
		signatureLine, err = cr.readLineToCRLF()
		if err != nil {
			return err
		}
		name, signature, ok := strings.Cut(string(signatureLine), ":")
		if !ok || strings.ToLower(name) != awsTrailerSignatureHeader || len(signature) != 64 {
			return errMalformedEncoding
		}
		if _, decodeErr := hex.DecodeString(signature); decodeErr != nil {
			return errMalformedEncoding
		}
		expected := cr.s3h.getTrailerChunkSignature(cr.cred, cr.seedSignature, cr.region, cr.seedDate, canonical)
		if !cr.s3h.compareSignatureV4(signature, expected) {
			return types.ErrSignatureMismatch
		}
	}
	if err = cr.readRequiredCRLF(); err != nil {
		return err
	}

	digest, err := cr.trailerAlgorithm.Decode(value)
	if err != nil {
		return hashpkg.BadDigest{ExpectedMD5: value}
	}
	computed := cr.trailerHasher.Sum(nil)
	if subtle.ConstantTimeCompare(digest, computed) != 1 {
		return hashpkg.BadDigest{
			ExpectedMD5:   value,
			CalculatedMD5: base64.StdEncoding.EncodeToString(computed),
		}
	}
	if err = cr.ensureEOF(); err != nil {
		return err
	}
	cr.trailers.Set(cr.trailerHeader, value)
	return nil
}

func (cr *s3ChunkedReader) ensureEOF() error {
	_, err := cr.reader.ReadByte()
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%w: trailing data after final trailer", errMalformedEncoding)
}

// readCRLF - check if reader only has '\r\n' CRLF character.
// returns malformed encoding if it doesn't.
func (s3 *Handler) readCRLF(reader io.Reader) error {
	buf := make([]byte, 2)
	_, err := io.ReadFull(reader, buf[:2])
	if err != nil {
		return err
	}
	if buf[0] != '\r' || buf[1] != '\n' {
		return errMalformedEncoding
	}
	return nil
}

// Read a line of bytes (up to \n) from b.
// Give up if the line exceeds maxLineLength.
// The returned bytes are owned by the bufio.Reader
// so they are only valid until the next bufio read.
func (s3 *Handler) readChunkLine(b *bufio.Reader) ([]byte, []byte, error) {
	buf, err := b.ReadSlice('\n')
	if err != nil {
		// We always know when EOF is coming.
		// If the caller asked for a line, there should be a line.
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		} else if err == bufio.ErrBufferFull {
			err = errLineTooLong
		}
		return nil, nil, err
	}
	if len(buf) >= maxLineLength {
		return nil, nil, errLineTooLong
	}
	// Parse s3 specific chunk extension and fetch the values.
	hexChunkSize, hexChunkSignature := s3.parseS3ChunkExtension(buf)
	return hexChunkSize, hexChunkSignature, nil
}

// trimTrailingWhitespace - trim trailing white space.
func (s3 *Handler) trimTrailingWhitespace(b []byte) []byte {
	for len(b) > 0 && s3.isASCIISpace(b[len(b)-1]) {
		b = b[:len(b)-1]
	}
	return b
}

// isASCIISpace - is ascii space?
func (s3 *Handler) isASCIISpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// Constant s3 chunk encoding signature.
const s3ChunkSignatureStr = ";chunk-signature="

// parses3ChunkExtension removes any s3 specific chunk-extension from buf.
// For example,
//
//	"10000;chunk-signature=..." => "10000", "chunk-signature=..."
func (s3 *Handler) parseS3ChunkExtension(buf []byte) ([]byte, []byte) {
	buf = s3.trimTrailingWhitespace(buf)
	semi := bytes.Index(buf, []byte(s3ChunkSignatureStr))
	// Chunk signature not found, return the whole buffer.
	if semi == -1 {
		return buf, nil
	}
	return buf[:semi], s3.parseChunkSignature(buf[semi:])
}

// parseChunkSignature - parse chunk signature.
func (s3 *Handler) parseChunkSignature(chunk []byte) []byte {
	chunkSplits := bytes.SplitN(chunk, []byte(s3ChunkSignatureStr), 2)
	return chunkSplits[1]
}

// parse hex to uint64.
func (s3 *Handler) parseHexUint(v []byte) (n uint64, err error) {
	if len(v) == 0 {
		return 0, errors.New("empty chunk length")
	}
	for i, b := range v {
		switch {
		case '0' <= b && b <= '9':
			b = b - '0'
		case 'a' <= b && b <= 'f':
			b = b - 'a' + 10
		case 'A' <= b && b <= 'F':
			b = b - 'A' + 10
		default:
			return 0, errors.New("invalid byte in chunk length")
		}
		if i == 16 {
			return 0, errors.New("http chunk length too large")
		}
		n <<= 4
		n |= uint64(b)
	}
	return
}
