/*
 * MinIO Cloud Storage, (C) 2015-2020 MinIO, Inc.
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

package s3api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/handlers"
)

const (
	copyDirective    = "COPY"
	replaceDirective = "REPLACE"
)

// Parses location constraint from the incoming reader.
func (s3 *Handler) parseLocationConstraint(r *http.Request) (location string, s3Error APIErrorCode) {
	// If the request has no body with content-length set to 0,
	// we do not have to validate location constraint. Bucket will
	// be created at default region.
	locationConstraint := createBucketLocationConfiguration{}
	err := s3.xmlDecoder(r.Body, &locationConstraint, r.ContentLength)
	if err != nil && r.ContentLength != 0 {
		s3.Logger.LogIf(s3.Context, err)
		// Treat all other failures as XML parsing errors.
		return "", ErrMalformedXML
	} // else for both err as nil or io.EOF
	location = locationConstraint.Location
	if location == "" {
		location = s3.Config.ServerRegion
	}
	return location, ErrNone
}

// Validates input location is same as configured region
// of OpenStor server.
func (s3 *Handler) isValidLocation(location string) bool {
	return s3.Config.ServerRegion == "" || s3.Config.ServerRegion == location
}

// Supported headers that needs to be extracted.
var supportedHeaders = []string{
	"content-type",
	"cache-control",
	"content-language",
	"content-encoding",
	"content-disposition",
	"x-amz-storage-class",
	xhttp.AmzStorageClass,
	xhttp.AmzObjectTagging,
	"expires",
	xhttp.AmzBucketReplicationStatus,
	// Add more supported headers here.
}

// isDirectiveValid - check if tagging-directive is valid.
func (s3 *Handler) isDirectiveValid(v string) bool {
	// Check if set metadata-directive is valid.
	return s3.isDirectiveCopy(v) || s3.isDirectiveReplace(v)
}

// Check if the directive COPY is requested.
func (s3 *Handler) isDirectiveCopy(value string) bool {
	// By default if directive is not set we
	// treat it as 'COPY' this function returns true.
	return value == copyDirective || value == ""
}

// Check if the directive REPLACE is requested.
func (s3 *Handler) isDirectiveReplace(value string) bool {
	return value == replaceDirective
}

// userMetadataKeyPrefixes contains the prefixes of used-defined metadata keys.
// All values stored with a key starting with one of the following prefixes
// must be extracted from the header.
var userMetadataKeyPrefixes = []string{
	"x-amz-meta-",
	"x-openstor-meta-",
}

// extractMetadata extracts metadata from HTTP header and HTTP queryString.
func (s3 *Handler) extractMetadata(ctx context.Context, r *http.Request) (metadata map[string]string, err error) {
	query := r.URL.Query()
	header := r.Header
	metadata = make(map[string]string)
	// Extract all query values.
	err = s3.extractMetadataFromMime(ctx, textproto.MIMEHeader(query), metadata)
	if err != nil {
		return nil, err
	}

	// Extract all header values.
	err = s3.extractMetadataFromMime(ctx, textproto.MIMEHeader(header), metadata)
	if err != nil {
		return nil, err
	}

	// Set content-type to default value if it is not set.
	if _, ok := metadata[strings.ToLower(xhttp.ContentType)]; !ok {
		metadata[strings.ToLower(xhttp.ContentType)] = "binary/octet-stream"
	}

	// https://github.com/google/security-research/security/advisories/GHSA-76wf-9vgp-pj7w
	for k := range metadata {
		if types.Equals(k, xhttp.AmzMetaUnencryptedContentLength, xhttp.AmzMetaUnencryptedContentMD5) {
			delete(metadata, k)
		}
	}

	if contentEncoding, ok := metadata[strings.ToLower(xhttp.ContentEncoding)]; ok {
		contentEncoding = s3.trimAwsChunkedContentEncoding(contentEncoding)
		if contentEncoding != "" {
			// Make sure to trim and save the content-encoding
			// parameter for a streaming signature which is set
			// to a custom value for example: "aws-chunked,gzip".
			metadata[strings.ToLower(xhttp.ContentEncoding)] = contentEncoding
		} else {
			// Trimmed content encoding is empty when the header
			// value is set to "aws-chunked" only.

			// Make sure to delete the content-encoding parameter
			// for a streaming signature which is set to value
			// for example: "aws-chunked"
			delete(metadata, strings.ToLower(xhttp.ContentEncoding))
		}
	}

	// Success.
	return metadata, nil
}

// extractMetadata extracts metadata from map values.
func (s3 *Handler) extractMetadataFromMime(ctx context.Context, v textproto.MIMEHeader, m map[string]string) error {
	if v == nil {
		s3.Logger.LogIf(ctx, types.ErrInvalidArgument)
		return types.ErrInvalidArgument
	}

	nv := make(textproto.MIMEHeader, len(v))
	for k, kv := range v {
		// Canonicalize all headers, to remove any duplicates.
		nv[http.CanonicalHeaderKey(k)] = kv
	}

	// Save all supported headers.
	for _, supportedHeader := range supportedHeaders {
		value, ok := nv[http.CanonicalHeaderKey(supportedHeader)]
		if ok {
			m[supportedHeader] = strings.Join(value, ",")
		}
	}

	for key := range v {
		for _, prefix := range userMetadataKeyPrefixes {
			if !strings.HasPrefix(strings.ToLower(key), strings.ToLower(prefix)) {
				continue
			}
			value, ok := nv[http.CanonicalHeaderKey(key)]
			if ok {
				m[key] = strings.Join(value, ",")
				break
			}
		}
	}

	// Defense-in-depth for GHSA-3rh2-v3gr-35p9 (SSE metadata injection):
	// even if the request slipped past filterReservedMetadata (e.g. via a
	// future router that forgets to mount the middleware), drop any key
	// whose canonical or "X-Amz-Meta-" wrapped form falls inside the
	// internal reserved namespace before it ever reaches the object layer.
	for k := range m {
		if s3.hasReservedMetadataPrefix(k) {
			delete(m, k)
		}
	}
	return nil
}

// The Query string for the redirect URL the client is
// redirected on successful upload.
func (s3 *Handler) getRedirectPostRawQuery(objInfo types.ObjectInfo) (string, error) {
	formattedETag, err := formatResponseETag(objInfo.ETag)
	if err != nil {
		return "", err
	}
	redirectValues := make(url.Values)
	redirectValues.Set("bucket", objInfo.Bucket)
	redirectValues.Set("key", objInfo.Name)
	redirectValues.Set("etag", formattedETag)
	return redirectValues.Encode(), nil
}

// Returns access credentials in the request Authorization header.
func (s3 *Handler) getReqAccessCred(r *http.Request, region string) (cred auth.Credentials) {
	cred, _, _ = s3.getReqAccessKeyV4(r, region, serviceS3)
	if cred.AccessKey == "" {
		claims, owner, _ := s3.authenticateBearerRequest(r)
		if owner {
			return s3.ActiveCred
		}
		if claims != nil {
			cred, _ = s3.IAM.GetUser(claims.AccessKey)
		}
	}
	return cred
}

// Extract request params to be sent with event notification.
func (s3 *Handler) extractReqParams(r *http.Request) map[string]string {
	if r == nil {
		return nil
	}

	region := s3.Config.ServerRegion
	cred := s3.getReqAccessCred(r, region)

	principalID := cred.AccessKey
	if cred.ParentUser != "" {
		principalID = cred.ParentUser
	}

	// Success.
	m := map[string]string{
		"region":          region,
		"principalId":     principalID,
		"sourceIPAddress": handlers.GetSourceIP(r),
		// Add more fields here.
	}
	if _, ok := r.Header[xhttp.OpenStorSourceReplicationRequest]; ok {
		m[xhttp.OpenStorSourceReplicationRequest] = ""
	}
	return m
}

// Extract response elements to be sent with event notification.
func (s3 *Handler) extractRespElements(w http.ResponseWriter) map[string]string {
	if w == nil {
		return map[string]string{}
	}
	return map[string]string{
		"requestId":      w.Header().Get(xhttp.AmzRequestID),
		"content-length": w.Header().Get(xhttp.ContentLength),
		// Add more fields here.
	}
}

// Trims away `aws-chunked` from the content-encoding header if present.
// Streaming signature clients can have custom content-encoding such as
// `aws-chunked,gzip` here we need to only save `gzip`.
// For more refer http://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-streaming.html
func (s3 *Handler) trimAwsChunkedContentEncoding(contentEnc string) (trimmedContentEnc string) {
	if contentEnc == "" {
		return contentEnc
	}
	var newEncs []string
	for _, enc := range strings.Split(contentEnc, ",") {
		enc = strings.TrimSpace(enc)
		if enc == "" || strings.EqualFold(enc, streamingContentEncoding) {
			continue
		}
		newEncs = append(newEncs, enc)
	}
	return strings.Join(newEncs, ",")
}

// Validate form field size for s3 specification requirement.
func (s3 *Handler) validateFormFieldSize(ctx context.Context, formValues http.Header) error {
	// Iterate over form values
	for k := range formValues {
		// Check if value's field exceeds S3 limit
		if int64(len(formValues.Get(k))) > maxFormFieldSize {
			s3.Logger.LogIf(ctx, types.ErrSizeUnexpected)
			return types.ErrSizeUnexpected
		}
	}

	// Success.
	return nil
}

// Extract form fields and file data from a HTTP POST Policy
func (s3 *Handler) extractPostPolicyFormValues(ctx context.Context, form *multipart.Form) (filePart io.ReadCloser, fileName string, fileSize int64, formValues http.Header, err error) {
	/// HTML Form values
	fileName = ""

	// Canonicalize the form values into http.Header.
	formValues = make(http.Header)
	for k, v := range form.Value {
		formValues[http.CanonicalHeaderKey(k)] = v
	}

	// Validate form values.
	if err = s3.validateFormFieldSize(ctx, formValues); err != nil {
		return nil, "", 0, nil, err
	}

	// this means that filename="" was not specified for file key and Go has
	// an ugly way of handling this situation. Refer here
	// https://golang.org/src/mime/multipart/formdata.go#L61
	if len(form.File) == 0 {
		var b = &bytes.Buffer{}
		for _, v := range formValues["File"] {
			b.WriteString(v)
		}
		fileSize = int64(b.Len())
		filePart = io.NopCloser(b)
		return filePart, fileName, fileSize, formValues, nil
	}

	// Iterator until we find a valid File field and break
	for k, v := range form.File {
		canonicalFormName := http.CanonicalHeaderKey(k)
		if canonicalFormName == "File" {
			if len(v) == 0 {
				s3.Logger.LogIf(ctx, types.ErrInvalidArgument)
				return nil, "", 0, nil, types.ErrInvalidArgument
			}
			// Fetch fileHeader which has the uploaded file information
			fileHeader := v[0]
			// Set filename
			fileName = fileHeader.Filename
			// Open the uploaded part
			filePart, err = fileHeader.Open()
			if err != nil {
				s3.Logger.LogIf(ctx, err)
				return nil, "", 0, nil, err
			}
			// Compute file size
			fileSize, err = filePart.(io.Seeker).Seek(0, 2)
			if err != nil {
				s3.Logger.LogIf(ctx, err)
				return nil, "", 0, nil, err
			}
			// Reset Seek to the beginning
			_, err = filePart.(io.Seeker).Seek(0, 0)
			if err != nil {
				s3.Logger.LogIf(ctx, err)
				return nil, "", 0, nil, err
			}
			// File found and ready for reading
			break
		}
	}
	return filePart, fileName, fileSize, formValues, nil
}

// Log headers and body.
//
//nolint:unused
func (s3 *Handler) httpTraceAll(f http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s3.TraceBus.NumSubscribers() == 0 {
			f.ServeHTTP(w, r)
			return
		}
		trace := s3.Trace(f, true, w, r)
		s3.TraceBus.Publish(trace)
	}
}

// Log only the headers.
//
//nolint:unused
func (s3 *Handler) httpTraceHdrs(f http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s3.TraceBus.NumSubscribers() == 0 {
			f.ServeHTTP(w, r)
			return
		}
		trace := s3.Trace(f, false, w, r)
		s3.TraceBus.Publish(trace)
	}
}

//nolint:unused
func (s3 *Handler) collectAPIStats(api string, f http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s3.HTTPStats.currentS3Requests.Inc(api)
		defer s3.HTTPStats.currentS3Requests.Dec(api)

		statsWriter := logger.NewResponseWriter(w)

		f.ServeHTTP(statsWriter, r)

		s3.HTTPStats.updateStats(api, r, statsWriter)
	}
}

// Returns "/bucketName/objectName" for path-style or virtual-host-style requests.
func (s3 *Handler) getResource(path string, host string, domains []string) (string, error) {
	if len(domains) == 0 {
		return path, nil
	}
	// If virtual-host-style is enabled construct the "resource" properly.
	if strings.Contains(host, ":") {
		// In bucket.mydomain.com:9000, strip out :9000
		var err error
		if host, _, err = net.SplitHostPort(host); err != nil {
			reqInfo := (&logger.ReqInfo{}).AppendTags("host", host)
			reqInfo.AppendTags("path", path)
			ctx := logger.SetReqInfo(s3.Context, reqInfo)
			s3.Logger.LogIf(ctx, err)
			return "", err
		}
	}
	for _, domain := range domains {
		if host == types.OpenStorReservedBucket+"."+domain {
			continue
		}
		if !strings.HasSuffix(host, "."+domain) {
			continue
		}
		bucket := strings.TrimSuffix(host, "."+domain)
		return types.SlashSeparator + types.PathJoin(bucket, path), nil
	}
	return path, nil
}

var regexVersion = regexp.MustCompile(`^` + openstorReservedBucketPath + `.*/(v\d+)/.*`)

//nolint:unused
func (s3 *Handler) extractAPIVersion(r *http.Request) string {
	if matches := regexVersion.FindStringSubmatch(r.URL.Path); len(matches) > 1 {
		return matches[1]
	}
	return "unknown"
}

//nolint:unused
func (s3 *Handler) methodNotAllowedHandler(_ string) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			return
		}
		version := s3.extractAPIVersion(r)
		switch {
		case strings.HasPrefix(r.URL.Path, s3.Config.REST.PeerPrefix):
			desc := fmt.Sprintf("Server expects 'peer' API version '%s', instead found '%s' - *rolling upgrade is not allowed* - please make sure all servers are running the same OpenStor version (%s)", s3.Config.REST.PeerVersion, version, s3.Config.ReleaseTag)
			s3.writeErrorResponseString(r.Context(), w, APIError{
				Code:           "XOpenStorPeerVersionMismatch",
				Description:    desc,
				HTTPStatusCode: http.StatusUpgradeRequired,
			}, r.URL)
		case strings.HasPrefix(r.URL.Path, s3.Config.REST.StoragePrefix):
			desc := fmt.Sprintf("Server expects 'storage' API version '%s', instead found '%s' - *rolling upgrade is not allowed* - please make sure all servers are running the same OpenStor version (%s)", s3.Config.REST.StorageVersion, version, s3.Config.ReleaseTag)
			s3.writeErrorResponseString(r.Context(), w, APIError{
				Code:           "XOpenStorStorageVersionMismatch",
				Description:    desc,
				HTTPStatusCode: http.StatusUpgradeRequired,
			}, r.URL)
		case strings.HasPrefix(r.URL.Path, s3.Config.REST.LockPrefix):
			desc := fmt.Sprintf("Server expects 'lock' API version '%s', instead found '%s' - *rolling upgrade is not allowed* - please make sure all servers are running the same OpenStor version (%s)", s3.Config.REST.LockVersion, version, s3.Config.ReleaseTag)
			s3.writeErrorResponseString(r.Context(), w, APIError{
				Code:           "XOpenStorLockVersionMismatch",
				Description:    desc,
				HTTPStatusCode: http.StatusUpgradeRequired,
			}, r.URL)
		case strings.HasPrefix(r.URL.Path, adminPathPrefix):
			s3.writeErrorResponseJSON(r.Context(), w, APIError{
				Code:           "NoSuchKey",
				Description:    "The specified admin resource does not exist.",
				HTTPStatusCode: http.StatusNotFound,
			}, r.URL)
		default:
			s3.writeErrorResponse(r.Context(), w, APIError{
				Code: "BadRequest",
				Description: fmt.Sprintf("An error occurred when parsing the HTTP request %s at '%s'",
					r.Method, r.URL.Path),
				HTTPStatusCode: http.StatusBadRequest,
			}, r.URL)
		}
	}
}

// If none of the http routes match respond with appropriate errors
//
//nolint:unused
func (s3 *Handler) errorResponseHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		return
	}
	version := s3.extractAPIVersion(r)
	switch {
	case strings.HasPrefix(r.URL.Path, s3.Config.REST.PeerPrefix):
		desc := fmt.Sprintf("Server expects 'peer' API version '%s', instead found '%s' - *rolling upgrade is not allowed* - please make sure all servers are running the same OpenStor version (%s)", s3.Config.REST.PeerVersion, version, s3.Config.ReleaseTag)
		s3.writeErrorResponseString(r.Context(), w, APIError{
			Code:           "XOpenStorPeerVersionMismatch",
			Description:    desc,
			HTTPStatusCode: http.StatusUpgradeRequired,
		}, r.URL)
	case strings.HasPrefix(r.URL.Path, s3.Config.REST.StoragePrefix):
		desc := fmt.Sprintf("Server expects 'storage' API version '%s', instead found '%s' - *rolling upgrade is not allowed* - please make sure all servers are running the same OpenStor version (%s)", s3.Config.REST.StorageVersion, version, s3.Config.ReleaseTag)
		s3.writeErrorResponseString(r.Context(), w, APIError{
			Code:           "XOpenStorStorageVersionMismatch",
			Description:    desc,
			HTTPStatusCode: http.StatusUpgradeRequired,
		}, r.URL)
	case strings.HasPrefix(r.URL.Path, s3.Config.REST.LockPrefix):
		desc := fmt.Sprintf("Server expects 'lock' API version '%s', instead found '%s' - *rolling upgrade is not allowed* - please make sure all servers are running the same OpenStor version (%s)", s3.Config.REST.LockVersion, version, s3.Config.ReleaseTag)
		s3.writeErrorResponseString(r.Context(), w, APIError{
			Code:           "XOpenStorLockVersionMismatch",
			Description:    desc,
			HTTPStatusCode: http.StatusUpgradeRequired,
		}, r.URL)
	case strings.HasPrefix(r.URL.Path, adminPathPrefix):
		var desc string
		if version == "v1" {
			desc = fmt.Sprintf("Server expects client requests with 'admin' API version '%s', found '%s', please upgrade the client to latest releases", admin.AdminAPIVersion, version)
		} else if version == admin.AdminAPIVersion {
			desc = fmt.Sprintf("This 'admin' API is not supported by server in '%s'", s3.getOpenStorMode())
		} else {
			desc = fmt.Sprintf("Unexpected client 'admin' API version found '%s', expected '%s', please downgrade the client to older releases", version, admin.AdminAPIVersion)
		}
		s3.writeErrorResponseJSON(r.Context(), w, APIError{
			Code:           "XOpenStorAdminVersionMismatch",
			Description:    desc,
			HTTPStatusCode: http.StatusUpgradeRequired,
		}, r.URL)
	default:
		s3.writeErrorResponse(r.Context(), w, APIError{
			Code: "BadRequest",
			Description: fmt.Sprintf("An error occurred when parsing the HTTP request %s at '%s'",
				r.Method, r.URL.Path),
			HTTPStatusCode: http.StatusBadRequest,
		}, r.URL)
	}

}

// gets host name for current node
func (s3 *Handler) getHostName(r *http.Request) (hostName string) {
	if s3.Capabilities.IsDistErasure {
		hostName = s3.Config.LocalNodeName
	} else {
		hostName = r.Host
	}
	return
}

// Proxy any request to an endpoint.
func (s3 *Handler) proxyRequest(_ context.Context, w http.ResponseWriter, r *http.Request, ep types.ProxyEndpoint) (success bool) {
	success = true

	// Make sure we remove any existing headers before
	// proxying the request to another node.
	for k := range w.Header() {
		w.Header().Del(k)
	}

	f := handlers.NewForwarder(&handlers.Forwarder{
		PassHost:     true,
		RoundTripper: ep.Transport,
		ErrorHandler: func(_ http.ResponseWriter, _ *http.Request, err error) {
			success = false
			if err != nil && !errors.Is(err, context.Canceled) {
				s3.Logger.LogIf(s3.Context, err)
			}
		},
	})

	r.URL.Scheme = "http"
	if s3.Config.IsTLS {
		r.URL.Scheme = "https"
	}

	r.URL.Host = ep.Host
	f.ServeHTTP(w, r)
	return
}
