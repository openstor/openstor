package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/openstor/openstor-sdk/v8/pkg/signer"
)

const serverRegion = "us-east-1"

type rawClient struct {
	baseURL   *url.URL
	accessKey string
	secretKey string
	http      *http.Client
}

func newRawClient(endpoint string, accessKey, secretKey string, client *http.Client) (*rawClient, error) {
	base, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return nil, fmt.Errorf("unsupported endpoint scheme %q", base.Scheme)
	}
	return &rawClient{
		baseURL:   base,
		accessKey: accessKey,
		secretKey: secretKey,
		http:      client,
	}, nil
}

func (r *rawClient) signedRequest(ctx context.Context, method, path string, query url.Values, headers http.Header, body []byte) (*http.Request, error) {
	u := *r.baseURL
	u.Path = path
	u.RawQuery = ""
	if query != nil {
		u.RawQuery = query.Encode()
	}

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = int64(len(body))
	} else {
		req.ContentLength = 0
	}
	for key, values := range headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	sum := sha256.Sum256(body)
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	return signer.SignV4(*req, r.accessKey, r.secretKey, "", serverRegion), nil
}

func (r *rawClient) doSigned(ctx context.Context, method, path string, query url.Values, headers http.Header, body []byte) (int, http.Header, []byte, error) {
	req, err := r.signedRequest(ctx, method, path, query, headers, body)
	if err != nil {
		return 0, nil, nil, err
	}
	resp, err := r.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	return resp.StatusCode, resp.Header, data, nil
}

func (r *rawClient) streamSigned(ctx context.Context, method, path string, query url.Values) (*http.Response, error) {
	req, err := r.signedRequest(ctx, method, path, query, nil, nil)
	if err != nil {
		return nil, err
	}
	return r.http.Do(req)
}

type apiErrorXML struct {
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

func errorCode(body []byte) string {
	var parsed apiErrorXML
	if err := xml.Unmarshal(body, &parsed); err == nil {
		return parsed.Code
	}
	return ""
}

func responseSummary(status int, body []byte) string {
	text := strings.TrimSpace(string(body))
	if len(text) > 400 {
		text = text[:400] + "..."
	}
	return fmt.Sprintf("status=%d body=%q", status, text)
}

func expectSuccess(status int, body []byte, context string) error {
	if status >= 200 && status < 300 {
		return nil
	}
	return fmt.Errorf("%s: %s", context, responseSummary(status, body))
}

func expectError(status int, body []byte, wantStatus int, wantCode, context string) error {
	if status != wantStatus {
		return fmt.Errorf("%s: want status %d, got %s", context, wantStatus, responseSummary(status, body))
	}
	if wantCode != "" {
		if got := errorCode(body); got != wantCode {
			return fmt.Errorf("%s: want code %q, got %q (%s)", context, wantCode, got, responseSummary(status, body))
		}
	}
	return nil
}

type rejectedCase struct {
	key    string
	method string
	object bool
	query  map[string]string
	body   []byte
}

func rejectedQuery(pairs ...string) map[string]string {
	out := make(map[string]string, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		out[pairs[i]] = ""
		if i+1 < len(pairs) {
			out[pairs[i]] = pairs[i+1]
		}
	}
	return out
}

func rejectedCases() []rejectedCase {
	var cases []rejectedCase
	add := func(api, keySuffix string, object bool, methods []string, query map[string]string) {
		for _, method := range methods {
			cases = append(cases, rejectedCase{
				key:    fmt.Sprintf("rejected/%s/%s%s", api, method, keySuffix),
				method: method,
				object: object,
				query:  query,
			})
		}
	}

	add("selectobjectcontent", "?select", true, []string{http.MethodPost}, rejectedQuery("select"))
	add("selectobjectcontent", "?select-type=2", true, []string{http.MethodPost}, rejectedQuery("select-type", "2"))
	add("inventory", "?inventory", false, []string{http.MethodGet, http.MethodPut, http.MethodDelete}, rejectedQuery("inventory"))
	add("cors", "?cors", false, []string{http.MethodPut, http.MethodDelete}, rejectedQuery("cors"))
	add("metrics", "?metrics", false, []string{http.MethodGet, http.MethodPut, http.MethodDelete}, rejectedQuery("metrics"))
	add("website", "?website", false, []string{http.MethodPut}, rejectedQuery("website"))
	add("logging", "?logging", false, []string{http.MethodPut, http.MethodDelete}, rejectedQuery("logging"))
	add("accelerate", "?accelerate", false, []string{http.MethodPut, http.MethodDelete}, rejectedQuery("accelerate"))
	add("requestPayment", "?requestPayment", false, []string{http.MethodPut, http.MethodDelete}, rejectedQuery("requestPayment"))
	add("torrent", "?torrent", true, []string{http.MethodGet, http.MethodPut, http.MethodDelete}, rejectedQuery("torrent"))
	add("acl", "/object?acl", true, []string{http.MethodDelete}, rejectedQuery("acl"))
	add("acl", "/bucket?acl", false, []string{http.MethodDelete, http.MethodPut, http.MethodHead}, rejectedQuery("acl"))
	add("publicAccessBlock", "?publicAccessBlock", false, []string{http.MethodGet, http.MethodPut, http.MethodDelete}, rejectedQuery("publicAccessBlock"))
	add("ownershipControls", "?ownershipControls", false, []string{http.MethodGet, http.MethodPut, http.MethodDelete}, rejectedQuery("ownershipControls"))
	add("intelligent-tiering", "?intelligent-tiering", false, []string{http.MethodGet, http.MethodPut, http.MethodDelete}, rejectedQuery("intelligent-tiering"))
	add("analytics", "?analytics", false, []string{http.MethodGet, http.MethodPut, http.MethodDelete}, rejectedQuery("analytics"))
	return cases
}

func checkRejectedOperations(ctx context.Context, env *environment, cov *coverageRecorder) error {
	for _, tc := range rejectedCases() {
		path := "/" + bucketBasic
		if tc.object {
			path += "/object"
		}
		query := url.Values{}
		for key, value := range tc.query {
			query.Set(key, value)
		}
		status, _, body, err := env.raw.doSigned(ctx, tc.method, path, query, nil, tc.body)
		if err != nil {
			return fmt.Errorf("%s: %w", tc.key, err)
		}
		if err := expectError(status, body, http.StatusNotImplemented, "", tc.key); err != nil {
			return err
		}
		if tc.method != http.MethodHead && errorCode(body) != "NotImplemented" {
			return fmt.Errorf("%s: want code %q, got %q (%s)", tc.key, "NotImplemented", errorCode(body), responseSummary(status, body))
		}
		cov.record(tc.key)
	}
	return nil
}
