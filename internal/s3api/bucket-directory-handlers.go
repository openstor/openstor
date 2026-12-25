// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"net/http"
	"strconv"

	"github.com/openstor/openstor/pkg/bucket/policy"
)

// ListDirectoryBucketsHandler returns an empty directory-bucket collection.
// OpenStor has no S3 Express directory resources or session credentials.
func (api *Handler) ListDirectoryBucketsHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "ListDirectoryBuckets")
	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	if _, _, s3Error := api.checkRequestAuthTypeCredential(ctx, r, policy.ListAllMyBucketsAction, "", ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	query := r.URL.Query()
	if query.Has("max-directory-buckets") {
		maxBuckets, err := strconv.ParseInt(query.Get("max-directory-buckets"), 10, 64)
		if err != nil || maxBuckets < 0 || maxBuckets > 1000 {
			api.writeErrorResponse(ctx, w, invalidS3Argument("max-directory-buckets must be an integer between 0 and 1000"), r.URL)
			return
		}
	}
	continuationToken := query.Get("continuation-token")
	if len(continuationToken) > 1024 {
		api.writeErrorResponse(ctx, w, invalidS3Argument("continuation-token must not exceed 1024 bytes"), r.URL)
		return
	}

	response := ListDirectoryBucketsResponse{ContinuationToken: continuationToken}
	response.Buckets.Buckets = make([]Bucket, 0)
	// A supplied token is echoed even on this terminal empty page, as AWS does.
	// The SDK no-progress guard prevents a repeated-token pagination loop.
	api.writeSuccessResponseXML(w, api.encodeResponse(response))
}
