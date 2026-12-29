package adminapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor-sdk/v8/pkg/s3utils"
	"github.com/openstor/openstor/internal/s3api"
	"github.com/openstor/openstor/internal/storage/types"
)

type APIError = s3api.APIError
type APIErrorCode = s3api.APIErrorCode
type APIErrorResponse = s3api.APIErrorResponse
type InitiateMultipartUploadResponse = s3api.InitiateMultipartUploadResponse

const (
	ErrNone                          = s3api.ErrNone
	ErrAccessDenied                  = s3api.ErrAccessDenied
	ErrSignatureVersionNotSupported  = s3api.ErrSignatureVersionNotSupported
	ErrServerNotInitialized          = s3api.ErrServerNotInitialized
	ErrAdminConfigNoQuorum           = s3api.ErrAdminConfigNoQuorum
	ErrInvalidAccessKeyID            = s3api.ErrInvalidAccessKeyID
	ErrSignatureDoesNotMatch         = s3api.ErrSignatureDoesNotMatch
	ErrRequestTimeTooSkewed          = s3api.ErrRequestTimeTooSkewed
	ErrMalformedDate                 = s3api.ErrMalformedDate
	ErrMissingDateHeader             = s3api.ErrMissingDateHeader
	ErrMissingFields                 = s3api.ErrMissingFields
	ErrInvalidRequest                = s3api.ErrInvalidRequest
	ErrNoSuchKey                     = s3api.ErrNoSuchKey
	ErrNotImplemented                = s3api.ErrNotImplemented
	ErrAccessDeniedReplicationHeader = s3api.ErrAccessDeniedReplicationHeader
	ErrNotImplementedError           = s3api.ErrNotImplemented
	ErrIncompleteBody                = s3api.ErrIncompleteBody
	ErrInvalidBucketName             = s3api.ErrInvalidBucketName
)

const (
	signV4Algorithm     = "AWS4-HMAC-SHA256"
	iso8601Format       = "20060102T150405Z"
	yyyymmdd            = "20060102"
	unsignedPayload     = "UNSIGNED-PAYLOAD"
	s3ChunkSignatureStr = ";chunk-signature="
	expClaim            = "exp"
	parentClaim         = "parent"
)

type serviceType string

const serviceS3 serviceType = "s3"

func iamPolicyClaimNameOpenID() string {
	return globalOpenIDConfig.ClaimPrefix + globalOpenIDConfig.ClaimName
}
func iamPolicyClaimNameSA() string { return "sa-policy" }

func getMD5Sum(data []byte) []byte {
	h := md5.New()
	h.Write(data)
	return h.Sum(nil)
}
func getMD5Hash(data []byte) string { return hex.EncodeToString(getMD5Sum(data)) }

func sumHMAC(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func getSignedHeaders(h http.Header) string {
	var headers []string
	for k := range h {
		headers = append(headers, strings.ToLower(k))
	}
	sort.Strings(headers)
	return strings.Join(headers, ";")
}

func getCanonicalRequest(extractedSignedHeaders http.Header, payload, queryStr, urlPath, method string) string {
	rawQuery := strings.Replace(queryStr, "+", "%20", -1)
	encodedPath := s3utils.EncodePath(urlPath)
	return method + "\n" + encodedPath + "\n" + rawQuery + "\n" + getCanonicalHeaders(extractedSignedHeaders) + "\n" + getSignedHeaders(extractedSignedHeaders) + "\n" + payload
}

func getCanonicalHeaders(signedHeaders http.Header) string {
	headers := make([]string, 0, len(signedHeaders))
	vals := make(http.Header)
	for k, vv := range signedHeaders {
		lk := strings.ToLower(k)
		headers = append(headers, lk)
		vals[lk] = vv
	}
	sort.Strings(headers)
	var b bytes.Buffer
	for _, k := range headers {
		b.WriteString(k)
		b.WriteByte(':')
		for idx, v := range vals[k] {
			if idx > 0 {
				b.WriteByte(',')
			}
			b.WriteString(strings.TrimSpace(v))
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func getScope(t time.Time, region string) string {
	return t.Format(yyyymmdd) + types.SlashSeparator + region + types.SlashSeparator + string(serviceS3) + types.SlashSeparator + "aws4_request"
}
func getStringToSign(canonicalRequest string, t time.Time, scope string) string {
	return signV4Algorithm + "\n" + t.Format(iso8601Format) + "\n" + scope + "\n" + func() string { h := sha256.Sum256([]byte(canonicalRequest)); return hex.EncodeToString(h[:]) }()
}
func getSigningKey(secretKey string, t time.Time, region string, stype serviceType) []byte {
	date := sumHMAC([]byte("AWS4"+secretKey), []byte(t.Format(yyyymmdd)))
	regionBytes := sumHMAC(date, []byte(region))
	service := sumHMAC(regionBytes, []byte(stype))
	return sumHMAC(service, []byte("aws4_request"))
}
func getSignature(signingKey []byte, stringToSign string) string {
	return hex.EncodeToString(sumHMAC(signingKey, []byte(stringToSign)))
}

func getAPIError(code APIErrorCode) APIError             { return testS3Handler().APIErrorFor(code) }
func toAPIError(ctx context.Context, err error) APIError { return testS3Handler().ToAPIError(ctx, err) }
func toAPIErrorCode(ctx context.Context, err error) APIErrorCode {
	return testS3Handler().ToAPIErrorCode(ctx, err)
}
func getContentSha256Cksum(r *http.Request, stype serviceType) string {
	if v := r.Header.Get("x-amz-content-sha256"); v != "" {
		return v
	}
	return unsignedPayload
}

var noError = s3api.NoError

func readChunkLine(b *bufio.Reader) ([]byte, []byte, error) {
	buf, err := b.ReadSlice('\n')
	if err != nil {
		return nil, nil, err
	}
	buf = bytes.TrimRight(buf, " \t\n\r")
	idx := bytes.Index(buf, []byte(s3ChunkSignatureStr))
	if idx < 0 {
		return buf, nil, nil
	}
	return buf[:idx], buf[idx+len(s3ChunkSignatureStr):], nil
}

func validateAdminSignature(ctx context.Context, r *http.Request, region string) (auth.Credentials, map[string]interface{}, bool, APIErrorCode) {
	cred, claims, owner, code := testS3Handler().ValidateAdminSignature(ctx, r, region)
	return cred, claims, owner, code
}
