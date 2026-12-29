// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"bytes"
	"context"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/storage/types"
)

const iamServiceCreationCapability = "X-OpenStor-IAM-Service-Creation"

func (a *Handler) signedNativeServiceCreation(r *http.Request) error {
	values := r.Header.Values(iamServiceCreationCapability)
	_, signed, ok := strings.Cut(r.Header.Get("Authorization"), "SignedHeaders=")
	signed, _, _ = strings.Cut(signed, ",")
	if !ok || len(values) != 1 || values[0] != "v1" || !strings.Contains(";"+signed+";", ";"+strings.ToLower(iamServiceCreationCapability)+";") {
		return types.ErrInvalidArgument
	}
	return nil
}

func (a *Handler) readProtectedServiceCreation(ctx context.Context, r *http.Request, secret string) ([]byte, error) {
	sha := r.Header.Values("X-Amz-Content-Sha256")
	if r.ContentLength <= 0 || r.ContentLength > 32*1024 || len(sha) != 1 || len(sha[0]) != 64 {
		return nil, types.ErrInvalidArgument
	}
	if _, err := hex.DecodeString(sha[0]); err != nil {
		return nil, types.ErrInvalidArgument
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	data, err := a.proto.ReadConfigurationBody(ctx, r, 32*1024)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != r.ContentLength {
		return nil, types.ErrInvalidArgument
	}
	return admin.DecryptData(secret, bytes.NewReader(data))
}
