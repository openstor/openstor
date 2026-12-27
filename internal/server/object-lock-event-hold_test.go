// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package server

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/versioning"
)

func TestLifecycleExpiryEnforcesEventHoldAndLegalHold(t *testing.T) {
	skipIfWindowsErasureExec(t)
	ctx := context.Background()
	obj, disks, err := prepareErasure(ctx, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Shutdown(ctx)
	defer removeRoots(disks)
	lc := &lifecycle.Lifecycle{Rules: []lifecycle.Rule{{
		Status:                      lifecycle.Enabled,
		NoncurrentVersionExpiration: lifecycle.NoncurrentVersionExpiration{NoncurrentDays: 1},
	}}}
	expiryTestGlobals(t, obj, lc, versioning.Enabled)
	const bucket = "expiry-bucket"
	if err = obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	meta := expiryTestMetadata(t, lc, versioning.Enabled)
	meta.ObjectLockConfigXML = []byte(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><DefaultEventHold><Days>5</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`)
	if err = meta.Save(ctx, obj); err != nil {
		t.Fatal(err)
	}
	testApp.bucketMetadataSys.Set(bucket, meta)

	now := time.Now().UTC()
	past := now.Add(-72 * time.Hour).UTC().Format(time.RFC3339Nano)
	pastStatic := now.Add(-72 * time.Hour).UTC().Format(time.RFC3339)
	putOld := func(key string, metadata map[string]string) types.ObjectInfo {
		t.Helper()
		data := []byte("lifecycle protected payload")
		oi, putErr := obj.PutObject(ctx, bucket, key,
			mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""),
			types.ObjectOptions{Versioned: true, MTime: now.Add(-30 * 24 * time.Hour), UserDefined: metadata})
		if putErr != nil {
			t.Fatal(putErr)
		}
		// Create a current successor so the locked version is noncurrent.
		if _, markerErr := obj.DeleteObject(ctx, bucket, key, types.ObjectOptions{Versioned: true, MTime: now.Add(-10 * 24 * time.Hour)}); markerErr != nil {
			t.Fatal(markerErr)
		}
		old, getErr := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: oi.VersionID})
		if getErr != nil {
			t.Fatal(getErr)
		}
		return old
	}
	stillExists := func(key, versionID string) bool {
		_, getErr := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: versionID})
		return getErr == nil
	}

	eventOn := `{"Mode":"GOVERNANCE","State":"ON","Duration":{"Days":5},"ExplicitMin":"0001-01-01T00:00:00Z","HighWater":"2020-01-01T00:00:00Z","ReleasedAt":"0001-01-01T00:00:00Z"}`
	// Even with a stale/past stored static date and high-water, ON is dynamically
	// protected by now+duration at the lifecycle decision point.
	lockedEvent := putOld("event-on", map[string]string{
		"x-amz-object-lock-mode":              "GOVERNANCE",
		"x-amz-object-lock-retain-until-date": pastStatic,
		objectlock.EventHoldMetadataKey:       eventOn,
	})
	if applyExpiryRule(ctx, obj, lockedEvent, false, true) {
		t.Fatal("lifecycle expiry deleted event-hold protected version")
	}
	if !stillExists("event-on", lockedEvent.VersionID) {
		t.Fatal("blocked lifecycle expiry removed event-hold version")
	}

	lockedLegal := putOld("legal-hold", map[string]string{
		"x-amz-object-lock-legal-hold": "ON",
	})
	if applyExpiryRule(ctx, obj, lockedLegal, false, true) {
		t.Fatal("lifecycle expiry deleted legal-hold protected version")
	}
	if !stillExists("legal-hold", lockedLegal.VersionID) {
		t.Fatal("blocked lifecycle expiry removed legal-hold version")
	}

	eventOffExpired := `{"Mode":"GOVERNANCE","State":"OFF","Duration":{"Days":5},"ExplicitMin":"` + past + `","HighWater":"` + past + `","ReleasedAt":"` + past + `"}`
	expired := putOld("event-off-expired", map[string]string{
		"x-amz-object-lock-mode":              "GOVERNANCE",
		"x-amz-object-lock-retain-until-date": pastStatic,
		objectlock.EventHoldMetadataKey:       eventOffExpired,
	})
	if applied, expiryErr := executeExpiry(ctx, obj, expired, false, true, &expired); !applied || expiryErr != nil {
		t.Fatalf("lifecycle expiry did not delete expired event-hold version: applied=%v err=%v", applied, expiryErr)
	}
	if stillExists("event-off-expired", expired.VersionID) {
		t.Fatal("expired full final retention version remains after lifecycle expiry")
	}
}
