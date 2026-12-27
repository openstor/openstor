// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"net/url"
	"strconv"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

type uploadPartQuery struct {
	uploadID   string
	partNumber int
}

func parseUploadPartQuery(values url.Values) (uploadPartQuery, APIErrorCode) {
	partValue, err := strconv.ParseUint(values.Get(xhttp.PartNumber), 10, 32)
	if err != nil || partValue == 0 {
		return uploadPartQuery{}, ErrInvalidPart
	}
	if partValue > types.MaxPartID {
		return uploadPartQuery{}, ErrInvalidMaxParts
	}
	return uploadPartQuery{uploadID: values.Get(xhttp.UploadID), partNumber: int(partValue)}, ErrNone
}
