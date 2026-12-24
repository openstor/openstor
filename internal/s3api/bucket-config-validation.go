// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"strconv"
	"strings"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
)

// CAS edits must describe only behavior implemented by this server. Legacy
// parsers can discard unknown fields, and a single Decode may not consume the
// body far enough to verify its digest. Keep legacy unconditional semantics.
func (s3 *Handler) prepareConditionalBucketConfiguration(ctx context.Context, w http.ResponseWriter, r *http.Request, file string) bool {
	if len(r.Header.Values(bucketConfigIfMatchHeader)) == 0 {
		return true
	}
	if _, code := s3.bucketConfigCondition(r, file); code != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(code), r.URL)
		return false
	}
	fail := func(code APIErrorCode) bool {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(code), r.URL)
		return false
	}
	shaValues := r.Header.Values("X-Amz-Content-Sha256")
	if len(shaValues) != 1 || len(shaValues[0]) != 64 {
		return fail(ErrContentSHA256Mismatch)
	}
	if _, err := hex.DecodeString(shaValues[0]); err != nil {
		return fail(ErrContentSHA256Mismatch)
	}
	limit := int64(maxBucketVersioningConfigSize)
	if file == bucketPolicyConfig {
		limit = int64(MaxBucketPolicySize)
	}
	if r.ContentLength < 0 {
		return fail(ErrMissingContentLength)
	}
	if r.ContentLength > limit {
		return fail(ErrEntityTooLarge)
	}
	if r.Method == http.MethodDelete && r.ContentLength != 0 {
		return fail(ErrInvalidRequest)
	}
	data, err := s3.readConfigurationBody(ctx, r, limit)
	if err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return false
	}
	if int64(len(data)) > limit {
		return fail(ErrEntityTooLarge)
	}
	if int64(len(data)) != r.ContentLength {
		return fail(ErrIncompleteBody)
	}
	if r.Method != http.MethodDelete {
		if file == bucketPolicyConfig {
			if !s3.validConditionalBucketPolicy(data) {
				return fail(ErrMalformedPolicy)
			}
		} else if !s3.validConditionalBucketXML(data, file) {
			return fail(ErrMalformedXML)
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	return true
}

func (s3 *Handler) validConditionalBucketPolicy(data []byte) bool {
	if !types.ValidConfigurationJSONEncoding(data) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	value, err := bucketpkg.DecodeUniqueBucketJSON(d, 0)
	if err != nil {
		return false
	}
	if _, err := d.Token(); err != io.EOF {
		return false
	}
	policy, ok := value.(map[string]interface{})
	if !ok || !bucketpkg.BucketJSONKeys(policy, "ID", "Id", "Version", "Statement") {
		return false
	}
	if _, upper := policy["ID"]; upper {
		if _, standard := policy["Id"]; standard {
			return false
		}
	}
	statements, ok := policy["Statement"].([]interface{})
	if !ok {
		return false
	}
	for _, value := range statements {
		statement, ok := value.(map[string]interface{})
		if !ok || !bucketpkg.BucketJSONKeys(statement, "Sid", "Effect", "Principal", "Action", "Resource", "Condition") {
			return false
		}
		if principal, object := statement["Principal"].(map[string]interface{}); object && !bucketpkg.BucketJSONKeys(principal, "AWS") {
			return false
		}
		if value, present := statement["Condition"]; present {
			conditions, ok := value.(map[string]interface{})
			if !ok || len(conditions) == 0 {
				return false
			}
			for _, value := range conditions {
				arguments, ok := value.(map[string]interface{})
				if !ok || len(arguments) == 0 {
					return false
				}
			}
		}
	}
	return true
}

// Values indicate whether a child can repeat. A missing parent is a scalar;
// nested elements and attributes on scalar values must never be discarded.
var conditionalLifecycleXML = map[string]map[string]bool{
	"LifecycleConfiguration":       {"Rule": true},
	"BucketLifecycleConfiguration": {"Rule": true},
	"Rule": {"ID": false, "Status": false, "Filter": false, "Prefix": false, "Expiration": false,
		"Transition": false, "NoncurrentVersionExpiration": false, "NoncurrentVersionTransition": false},
	"Filter":                      {"Prefix": false, "Tag": false, "And": false},
	"And":                         {"Prefix": false, "Tag": true},
	"Tag":                         {"Key": false, "Value": false},
	"Expiration":                  {"Days": false, "Date": false, "ExpiredObjectDeleteMarker": false},
	"Transition":                  {"Days": false, "Date": false, "StorageClass": false},
	"NoncurrentVersionExpiration": {"NoncurrentDays": false},
	"NoncurrentVersionTransition": {"NoncurrentDays": false, "StorageClass": false},
}

func (s3 *Handler) validConditionalBucketXML(data []byte, file string) bool {
	const namespace = "http://s3.amazonaws.com/doc/2006-03-01/"
	schema := conditionalLifecycleXML
	if file == bucketVersioningConfig {
		schema = map[string]map[string]bool{"VersioningConfiguration": {"Status": false}}
	}
	type frame struct {
		name         string
		seen         map[string]bool
		values       map[string]string
		text         []byte
		tagged       bool
		deleteMarker bool
	}
	var stack []frame
	rootSeen, rootClosed, declaration := false, false, false
	d := xml.NewDecoder(bytes.NewReader(data))
	for {
		token, err := d.Token()
		if err == io.EOF {
			return rootSeen && rootClosed && len(stack) == 0
		}
		if err != nil {
			return false
		}
		switch token := token.(type) {
		case xml.StartElement:
			if rootClosed || (token.Name.Space != "" && token.Name.Space != namespace) {
				return false
			}
			root := len(stack) == 0
			if root {
				if rootSeen || (file == bucketVersioningConfig && token.Name.Local != "VersioningConfiguration") ||
					(file == bucketLifecycleConfig && token.Name.Local != "LifecycleConfiguration" && token.Name.Local != "BucketLifecycleConfiguration") {
					return false
				}
				rootSeen = true
			} else {
				parent := &stack[len(stack)-1]
				repeat, allowed := schema[parent.name][token.Name.Local]
				if !allowed || (parent.seen[token.Name.Local] && !repeat) {
					return false
				}
				parent.seen[token.Name.Local] = true
			}
			for _, attr := range token.Attr {
				if !root || attr.Name.Space != "" || attr.Name.Local != "xmlns" || (attr.Value != "" && attr.Value != namespace) {
					return false
				}
			}
			if len(token.Attr) > 1 {
				return false
			}
			stack = append(stack, frame{name: token.Name.Local, seen: make(map[string]bool), values: make(map[string]string)})
		case xml.EndElement:
			if len(stack) == 0 {
				return false
			}
			completed := stack[len(stack)-1]
			switch completed.name {
			case "Filter":
				if len(completed.seen) > 1 {
					return false
				}
			case "And":
				if !completed.seen["Prefix"] || !completed.seen["Tag"] {
					return false
				}
			case "Tag":
				tag := lifecycle.Tag{Key: completed.values["Key"], Value: completed.values["Value"]}
				if tag.Validate() != nil {
					return false
				}
				completed.tagged = true
			case "Expiration", "Transition":
				if completed.seen["Days"] && completed.seen["Date"] {
					return false
				}
				completed.deleteMarker, _ = strconv.ParseBool(strings.TrimSpace(completed.values["ExpiredObjectDeleteMarker"]))
			case "Rule":
				// Delete markers have no object tags. Reject a new configuration
				// that promises a tag restriction on their expiration.
				if completed.tagged && completed.deleteMarker {
					return false
				}
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				rootClosed = true
			} else if schema[completed.name] == nil {
				stack[len(stack)-1].values[completed.name] = string(completed.text)
			}
			if len(stack) != 0 {
				parent := &stack[len(stack)-1]
				parent.tagged = parent.tagged || completed.tagged
				parent.deleteMarker = parent.deleteMarker || completed.deleteMarker
			}
		case xml.CharData:
			if (len(stack) == 0 || schema[stack[len(stack)-1].name] != nil) && strings.TrimSpace(string(token)) != "" {
				return false
			}
			if len(stack) != 0 && schema[stack[len(stack)-1].name] == nil {
				stack[len(stack)-1].text = append(stack[len(stack)-1].text, token...)
			}
		case xml.Directive:
			return false
		case xml.ProcInst:
			if token.Target != "xml" || rootSeen || declaration {
				return false
			}
			declaration = true
		}
	}
}
