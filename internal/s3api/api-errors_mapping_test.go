// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/event"
)

type nonComparableError []byte

func (nonComparableError) Error() string { return "slice error" }

func TestAPIErrorCodeMappingPrecedenceAndMessages(t *testing.T) {
	sentinelCases := []struct {
		err  error
		want APIErrorCode
	}{
		{types.ErrInvalidArgument, ErrAdminInvalidArgument},
		{errAccessDeniedReplicationHeader, ErrAccessDeniedReplicationHeader},
		{types.ErrNoSuchUser, ErrAdminNoSuchUser},
		{types.ErrNoSuchServiceAccount, ErrAdminServiceAccountNotFound},
		{types.ErrNoSuchGroup, ErrAdminNoSuchGroup},
		{types.ErrGroupNotEmpty, ErrAdminGroupNotEmpty},
		{types.ErrNoSuchPolicy, ErrAdminNoSuchPolicy},
		{types.ErrSignatureMismatch, ErrSignatureDoesNotMatch},
		{types.ErrInvalidRange, ErrInvalidRange},
		{types.ErrDataTooLarge, ErrEntityTooLarge},
		{types.ErrDataTooSmall, ErrEntityTooSmall},
		{errAuthentication, ErrAccessDenied},
		{types.ErrConditionalAuthorizationAborted, ErrAccessDenied},
		{auth.ErrInvalidAccessKeyLength, ErrAdminInvalidAccessKey},
		{auth.ErrInvalidSecretKeyLength, ErrAdminInvalidSecretKey},
		{crypto.ErrInvalidEncryptionParameters, ErrInvalidEncryptionParameters},
		{crypto.ErrInvalidEncryptionMethod, ErrInvalidEncryptionMethod},
		{crypto.ErrInvalidCustomerAlgorithm, ErrInvalidSSECustomerAlgorithm},
		{crypto.ErrMissingCustomerKey, ErrMissingSSECustomerKey},
		{crypto.ErrMissingCustomerKeyMD5, ErrMissingSSECustomerKeyMD5},
		{crypto.ErrCustomerKeyMD5Mismatch, ErrSSECustomerKeyMD5Mismatch},
		{crypto.ErrObjectTampered, ErrObjectTampered},
		{crypto.ErrEncryptedObject, ErrSSEEncryptedObject},
		{crypto.ErrInvalidSSEParameters, ErrInvalidSSECustomerParameters},
		{crypto.ErrInvalidCustomerKey, ErrAccessDenied},
		{crypto.ErrSecretKeyMismatch, ErrAccessDenied},
		{crypto.ErrIncompatibleEncryptionMethod, ErrIncompatibleEncryptionMethod},
		{crypto.ErrKMSNotConfigured, ErrKMSNotConfigured},
		{context.Canceled, ErrOperationTimedOut},
		{context.DeadlineExceeded, ErrOperationTimedOut},
		{types.ErrDiskNotFound, ErrSlowDown},
		{objectlock.ErrInvalidRetentionDate, ErrInvalidRetentionDate},
		{objectlock.ErrPastObjectLockRetainDate, ErrPastObjectLockRetainDate},
		{objectlock.ErrUnknownWORMModeDirective, ErrUnknownWORMModeDirective},
		{objectlock.ErrObjectLockInvalidHeaders, ErrObjectLockInvalidHeaders},
		{objectlock.ErrMalformedXML, ErrMalformedXML},
		{objectlock.ErrInvalidEventHold, ErrInvalidRequest},
		{objectlock.ErrEventHoldInvalidHeaders, ErrInvalidRequest},
		{objectlock.ErrObjectLocked, ErrObjectLocked},
		{multipart.ErrLegacyChecksumUnverifiable, ErrInvalidRequest},
		{crypto.ErrInvalidDecompressedSize, ErrInvalidDecompressedSize},
		{types.StorageFull{}, ErrStorageFull},
		{types.InvalidPart{}, ErrInvalidPart},
		{&event.ErrInvalidEventName{}, ErrEventNotification},
		{&event.ErrUnsupportedConfiguration{}, ErrUnsupportedNotification},
	}
	for _, tc := range sentinelCases {
		if got := toAPIErrorCode(context.Background(), tc.err); got != tc.want {
			t.Errorf("%T -> %v, want %v", tc.err, got, tc.want)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := toAPIErrorCode(ctx, types.ErrSignatureMismatch); got != ErrClientDisconnected {
		t.Fatalf("canceled context returned %v", got)
	}
	if got := toAPIErrorCode(ctx, nil); got != ErrNone {
		t.Fatalf("nil error with canceled context returned %v", got)
	}
	deadline, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if got := toAPIErrorCode(deadline, errors.New("unrelated")); got != ErrInternalError {
		t.Fatalf("deadline unrelated returned %v", got)
	}
	if got := toAPIErrorCode(context.Background(), fmt.Errorf("wrapped: %w", types.ErrSignatureMismatch)); got != ErrInternalError {
		t.Fatalf("wrapped sentinel returned %v", got)
	}
	if got := toAPIErrorCode(context.Background(), nonComparableError{1}); got != ErrInternalError {
		t.Fatalf("non-comparable error returned %v", got)
	}
	if got := toAPIErrorCode(context.Background(), errors.New("request declared a Content-Length of 10 but only wrote 5 bytes")); got != ErrIncompleteBody {
		t.Fatalf("short Content-Length returned %v", got)
	}
	if got := toAPIErrorCode(context.Background(), errors.New("request declared a Content-Length of 5 but only wrote 10 bytes")); got != ErrInternalError {
		t.Fatalf("long Content-Length returned %v", got)
	}

	conditional := toAPIError(context.Background(), types.ErrConditionalRequestConflict)
	if conditional.Code != "ConditionalRequestConflict" || conditional.HTTPStatusCode != http.StatusConflict {
		t.Fatalf("conditional conflict response = %+v", conditional)
	}
	notImpl := toAPIError(context.Background(), types.NotImplemented{Message: "custom unsupported"})
	if notImpl.Code != "NotImplemented" || notImpl.Description != "custom unsupported" {
		t.Fatalf("NotImplemented response = %+v", notImpl)
	}
	fallback := packageErrorCodes.ToAPIErrWithErr(APIErrorCode(-1), errors.New("detail"))
	if fallback.Code != packageErrorCodes[ErrInternalError].Code || !strings.Contains(fallback.Description, "detail") {
		t.Fatalf("ToAPIErrWithErr fallback = %+v", fallback)
	}
}
