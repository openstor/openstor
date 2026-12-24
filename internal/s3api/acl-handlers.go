/*
 * MinIO Cloud Storage, (C) 2018-2020 MinIO, Inc.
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

package s3api

import (
	"encoding/xml"
	"io"
	"net/http"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/policy"
)

// Data types used for returning dummy access control
// policy XML, these variables shouldn't be used elsewhere
// they are only defined to be used in this file alone.
type grantee struct {
	XMLNS       string `xml:"xmlns:xsi,attr"`
	XMLXSI      string `xml:"xsi:type,attr"`
	Type        string `xml:"Type"`
	ID          string `xml:"ID,omitempty"`
	DisplayName string `xml:"DisplayName,omitempty"`
	URI         string `xml:"URI,omitempty"`
}

type grant struct {
	Grantee    grantee `xml:"Grantee"`
	Permission string  `xml:"Permission"`
}

type accessControlPolicy struct {
	XMLName           xml.Name `xml:"AccessControlPolicy"`
	Owner             Owner    `xml:"Owner"`
	AccessControlList struct {
		Grants []grant `xml:"Grant"`
	} `xml:"AccessControlList"`
}

// PutBucketACLHandler - PUT Bucket ACL
// -----------------
// This operation uses the ACL subresource
// to set ACL for a bucket, this is a dummy call
// only responds success if the ACL is private.
func (api *Handler) PutBucketACLHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutBucketACL")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	// Allow putBucketACL if policy action is set, since this is a dummy call
	// we are simply re-purposing the bucketPolicyAction.
	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutBucketPolicyAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Before proceeding validate if bucket exists.
	_, err := objAPI.GetBucketInfo(ctx, bucket)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	aclHeader := r.Header.Get(xhttp.AmzACL)
	if aclHeader == "" {
		acl := &accessControlPolicy{}
		if err = api.xmlDecoder(r.Body, acl, r.ContentLength); err != nil {
			if err == io.EOF {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingSecurityHeader),
					r.URL)
				return
			}
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}

		if len(acl.AccessControlList.Grants) == 0 {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, types.NotImplemented{}), r.URL)
			return
		}

		if acl.AccessControlList.Grants[0].Permission != "FULL_CONTROL" {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, types.NotImplemented{}), r.URL)
			return
		}
	}

	if aclHeader != "" && aclHeader != "private" {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, types.NotImplemented{}), r.URL)
		return
	}

	w.(http.Flusher).Flush()
}

// GetBucketACLHandler - GET Bucket ACL
// -----------------
// This operation uses the ACL
// subresource to return the ACL of a specified bucket.
func (api *Handler) GetBucketACLHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetBucketACL")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	// Allow getBucketACL if policy action is set, since this is a dummy call
	// we are simply re-purposing the bucketPolicyAction.
	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetBucketPolicyAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Before proceeding validate if bucket exists.
	_, err := objAPI.GetBucketInfo(ctx, bucket)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	acl := &accessControlPolicy{}
	acl.AccessControlList.Grants = append(acl.AccessControlList.Grants, grant{
		Grantee: grantee{
			XMLNS:  "http://www.w3.org/2001/XMLSchema-instance",
			XMLXSI: "CanonicalUser",
			Type:   "CanonicalUser",
		},
		Permission: "FULL_CONTROL",
	})

	if err := xml.NewEncoder(w).Encode(acl); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	w.(http.Flusher).Flush()
}

// PutObjectACLHandler - PUT Object ACL
// -----------------
// This operation uses the ACL subresource
// to set ACL for a bucket, this is a dummy call
// only responds success if the ACL is private.
func (api *Handler) PutObjectACLHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutObjectACL")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	// Allow putObjectACL if policy action is set, since this is a dummy call
	// we are simply re-purposing the bucketPolicyAction.
	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutBucketPolicyAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Before proceeding validate if object exists.
	_, err = objAPI.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{})
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	aclHeader := r.Header.Get(xhttp.AmzACL)
	if aclHeader == "" {
		acl := &accessControlPolicy{}
		if err = api.xmlDecoder(r.Body, acl, r.ContentLength); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}

		if len(acl.AccessControlList.Grants) == 0 {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, types.NotImplemented{}), r.URL)
			return
		}

		if acl.AccessControlList.Grants[0].Permission != "FULL_CONTROL" {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, types.NotImplemented{}), r.URL)
			return
		}
	}

	if aclHeader != "" && aclHeader != "private" {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, types.NotImplemented{}), r.URL)
		return
	}

	w.(http.Flusher).Flush()
}

// GetObjectACLHandler - GET Object ACL
// -----------------
// This operation uses the ACL
// subresource to return the ACL of a specified object.
func (api *Handler) GetObjectACLHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetObjectACL")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	// Allow getObjectACL if policy action is set, since this is a dummy call
	// we are simply re-purposing the bucketPolicyAction.
	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetBucketPolicyAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Before proceeding validate if object exists.
	_, err = objAPI.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{})
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	acl := &accessControlPolicy{}
	acl.AccessControlList.Grants = append(acl.AccessControlList.Grants, grant{
		Grantee: grantee{
			XMLNS:  "http://www.w3.org/2001/XMLSchema-instance",
			XMLXSI: "CanonicalUser",
			Type:   "CanonicalUser",
		},
		Permission: "FULL_CONTROL",
	})
	if err := xml.NewEncoder(w).Encode(acl); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	w.(http.Flusher).Flush()
}
