// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestMultipartVersionFrozenIdentityAfterBucketStateChange(t *testing.T) {
	for _, tc := range []struct {
		name          string
		initialStatus string
		afterStatus   string
		wantVersionID string
		wantNull      bool
	}{
		{name: "unversioned-then-enabled", afterStatus: "Enabled"},
		{name: "unversioned-then-suspended", afterStatus: "Suspended"},
		{name: "legitimate-null-then-enabled", initialStatus: "Suspended", afterStatus: "Enabled", wantVersionID: types.NullVersionID, wantNull: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
				t.Run(backend, func(t *testing.T) {
					client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
					if tc.initialStatus != "" {
						client.versioning(tc.initialStatus)
					}
					key := "frozen-identity-" + tc.name
					initiation, _ := client.create(key, checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
					if initiation.VersionID != tc.wantVersionID {
						t.Fatalf("initiation VersionId = %q, want %q", initiation.VersionID, tc.wantVersionID)
					}
					client.versioning(tc.afterStatus)
					part, partResponse := client.putPart(key, initiation.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, []byte("frozen-version"))
					if got := conditionalMatchResponseHeader(partResponse.Header(), xhttp.AmzVersionID); got != tc.wantVersionID {
						t.Fatalf("UploadPart VersionId = %q, want %q", got, tc.wantVersionID)
					}
					response := client.complete(key, initiation.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{part}, nil)
					if response.Code != http.StatusOK {
						t.Fatalf("completion = %d: %s", response.Code, response.Body.String())
					}
					if got := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID); got != tc.wantVersionID {
						t.Fatalf("completion VersionId = %q, want %q", got, tc.wantVersionID)
					}
					stored, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{
						Versioned: tc.afterStatus == "Enabled", VersionSuspended: tc.afterStatus == "Suspended",
					})
					if err != nil {
						t.Fatal(err)
					}
					if stored.VersionID != tc.wantVersionID {
						t.Fatalf("fresh stored VersionId = %q, want %q", stored.VersionID, tc.wantVersionID)
					}
					identity, err := checksum.DecodeUploadIdentity(stored.UserDefined[checksum.UploadIdentityMetadataKey])
					if err != nil {
						t.Fatal(err)
					}
					if identity.VersionID != tc.wantVersionID || identity.NullVersion != tc.wantNull {
						t.Fatalf("stored upload identity = %+v, want version %q null %v", identity, tc.wantVersionID, tc.wantNull)
					}
				})
			}, []string{"NewMultipart", "PutObjectPart", "CompleteMultipart"})
		})
	}
}
