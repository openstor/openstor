// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"encoding/xml"
	"net/http"
	"strings"

	xhttp "github.com/openstor/openstor/internal/xhttp"
	bucketsse "github.com/openstor/openstor/pkg/bucket/encryption"
)

// rejectUnsupportedSSEHeaders is the single fail-closed SSE whitelist for
// all request paths. Only AES256 SSE-S3 and SSE-C customer-key headers are
// accepted. Any KMS header, KMS algorithm, variant, or unknown SSE header is
// rejected with NotImplemented before an object or metadata write can occur.
func (s3 *Handler) rejectUnsupportedSSEHeaders(h http.Header) APIErrorCode {
	for key, values := range h {
		lower := strings.ToLower(key)
		if !strings.HasPrefix(lower, "x-amz-server-side-encryption") &&
			!strings.HasPrefix(lower, "x-amz-copy-source-server-side-encryption") {
			continue
		}
		switch lower {
		case "x-amz-server-side-encryption":
			if len(values) != 1 || values[0] != xhttp.AmzEncryptionAES {
				return ErrNotImplemented
			}
		case "x-amz-server-side-encryption-customer-algorithm",
			"x-amz-server-side-encryption-customer-key",
			"x-amz-server-side-encryption-customer-key-md5",
			"x-amz-copy-source-server-side-encryption-customer-algorithm",
			"x-amz-copy-source-server-side-encryption-customer-key",
			"x-amz-copy-source-server-side-encryption-customer-key-md5":
		default:
			return ErrNotImplemented
		}
	}
	return ErrNone
}

func (s3 *Handler) rejectUnsupportedSSERequest(r *http.Request) APIErrorCode {
	return s3.rejectUnsupportedSSEHeaders(r.Header)
}

func (s3 *Handler) rejectUnsupportedSSEForm(h http.Header) APIErrorCode {
	return s3.rejectUnsupportedSSEHeaders(h)
}

type rawBucketSSEConfig struct {
	Rules []struct {
		Default struct {
			Algorithm   *string `xml:"SSEAlgorithm"`
			MasterKeyID *string `xml:"KMSMasterKeyID"`
		} `xml:"ApplyServerSideEncryptionByDefault"`
	} `xml:"Rule"`
}

// parseBucketSSEConfigGate decodes a bucket encryption document and rejects
// every algorithm other than AES256 or any KMS key identifier with 501 before
// the shared parser or metadata layer is reached.
func (s3 *Handler) parseBucketSSEConfigGate(data []byte) (*bucketsse.BucketSSEConfig, APIErrorCode) {
	var raw rawBucketSSEConfig
	if err := xml.Unmarshal(data, &raw); err != nil {
		return nil, ErrMalformedXML
	}
	for _, rule := range raw.Rules {
		if rule.Default.MasterKeyID != nil {
			return nil, ErrNotImplemented
		}
		if rule.Default.Algorithm != nil && *rule.Default.Algorithm != string(bucketsse.AES256) {
			return nil, ErrNotImplemented
		}
	}
	cfg, err := s3.validateBucketSSEConfig(bytes.NewReader(data))
	if err != nil {
		return nil, ErrMalformedXML
	}
	return cfg, ErrNone
}
