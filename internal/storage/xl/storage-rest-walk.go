/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/openstor/openstor/internal/storage/types"
)

// WalkDir will traverse a directory and return all entries found.
// On success a meta cache stream will be returned, that should be closed when done.
func (client *StorageRESTClient) WalkDir(ctx context.Context, opts types.WalkDirOptions, wr io.Writer) error {
	values := make(url.Values)
	values.Set(StorageRESTVolume, opts.Bucket)
	values.Set(StorageRESTDirPath, opts.BaseDir)
	values.Set(StorageRESTRecursive, strconv.FormatBool(opts.Recursive))
	values.Set(StorageRESTReportNotFound, strconv.FormatBool(opts.ReportNotFound))
	values.Set(StorageRESTPrefixFilter, opts.FilterPrefix)
	values.Set(StorageRESTForwardFilter, opts.ForwardTo)
	respBody, err := client.call(ctx, StorageRESTMethodWalkDir, values, nil, -1)
	if err != nil {
		client.rt.logIf(ctx, err)
		return err
	}
	return waitForHTTPStream(respBody, wr)
}

// WalkDirHandler - remote caller to list files and folders in a requested directory path.
func (s *StorageRESTServer) WalkDirHandler(w http.ResponseWriter, r *http.Request) {
	if !s.IsValid(w, r) {
		return
	}
	volume := r.URL.Query().Get(StorageRESTVolume)
	dirPath := r.URL.Query().Get(StorageRESTDirPath)
	recursive, err := strconv.ParseBool(r.URL.Query().Get(StorageRESTRecursive))
	if err != nil {
		s.writeErrorResponse(w, err)
		return
	}

	var reportNotFound bool
	if v := r.URL.Query().Get(StorageRESTReportNotFound); v != "" {
		reportNotFound, err = strconv.ParseBool(v)
		if err != nil {
			s.writeErrorResponse(w, err)
			return
		}
	}

	prefix := r.URL.Query().Get(StorageRESTPrefixFilter)
	forward := r.URL.Query().Get(StorageRESTForwardFilter)
	writer := streamHTTPResponse(w)
	writer.CloseWithError(s.storage.WalkDir(r.Context(), types.WalkDirOptions{
		Bucket:         volume,
		BaseDir:        dirPath,
		Recursive:      recursive,
		ReportNotFound: reportNotFound,
		FilterPrefix:   prefix,
		ForwardTo:      forward,
	}, writer))
}
