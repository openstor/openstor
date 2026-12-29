// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
)

func TestEventHoldPostInheritanceAndFields(t *testing.T) {
	ExecObjectLayerTest(t, func(obj types.ObjectLayer, backend string, t TestErrHandler) {
		tt := t.(*testing.T)
		if backend == FSTestStr {
			return
		}
		if err := newTestConfig(globalOpenStorDefaultRegion, obj); err != nil {
			t.Fatal(err)
		}
		bucket := "post-event-hold-" + strings.ToLower(backend)
		config := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><DefaultEventHold><Days>7</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`
		setupEventHoldBucket(tt, obj, backend, bucket, config)
		router := initTestAPIEndPoints(obj, []string{"PostPolicy"})
		ctx := context.Background()

		post := func(t *testing.T, key string, fields map[string]string, user auth.Credentials) *httptest.ResponseRecorder {
			t.Helper()
			req := postPolicyChecksumRequestWithCredentials(t, bucket, key, []byte("post payload"), fields, user)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			return response
		}
		infoFor := func(t *testing.T, key string) (types.ObjectInfo, error) {
			t.Helper()
			return obj.GetObjectInfo(ctx, bucket, key+"/upload.txt", types.ObjectOptions{})
		}

		// Inherited bucket default supplies authoritative condition values to IAM.
		allowedDocument := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectRetention"],"Resource":["arn:aws:s3:::` + bucket + `/*"],"Condition":{"StringEquals":{"s3:object-lock-event-hold":"ON"},"NumericEquals":{"s3:object-lock-event-hold-duration-days":7}}}]}`
		allowed := consoleReviewUser(tt, obj, "post-event-hold-default-allowed", allowedDocument)
		deniedDocument := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectRetention"],"Resource":["arn:aws:s3:::` + bucket + `/*"],"Condition":{"StringEquals":{"s3:object-lock-event-hold":"ON"},"NumericEquals":{"s3:object-lock-event-hold-duration-days":5}}}]}`
		denied := consoleReviewUser(tt, obj, "post-event-hold-default-denied", deniedDocument)

		before := time.Now().UTC()
		response := post(tt, "inherited", nil, allowed)
		if response.Code != http.StatusNoContent {
			t.Fatalf("inherited POST = %d: %s", response.Code, response.Body.String())
		}
		info, err := infoFor(tt, "inherited")
		if err != nil {
			t.Fatal(err)
		}
		state, ok, _ := eventHoldMetadata(info)
		if !ok || state.State != "ON" || state.Mode != objectlock.RetGovernance || state.Duration.Days == nil || *state.Duration.Days != 7 {
			t.Fatalf("POST inherited state = %+v present=%v metadata=%#v", state, ok, info.UserDefined)
		}
		if state.HighWater.Before(before.Add(7*24*time.Hour - time.Minute)) {
			t.Fatalf("POST inherited high-water = %s", state.HighWater)
		}

		deniedResp := post(tt, "denied-condition", nil, denied)
		if deniedResp.Code != http.StatusForbidden || objectLockSecurityErrorCode(tt, deniedResp) != "AccessDenied" {
			t.Fatalf("POST denied inherited condition = %d: %s", deniedResp.Code, deniedResp.Body.String())
		}
		if _, err := infoFor(tt, "denied-condition"); !types.IsErrObjectNotFound(err) {
			t.Fatalf("denied POST created object: %v", err)
		}

		// Explicit event-hold form fields parse with the same model and years convert to 365 days.
		explicitBefore := time.Now().UTC()
		explicitFields := map[string]string{
			"X-Amz-Object-Lock-Mode":                      "COMPLIANCE",
			"X-Amz-Object-Lock-Event-Hold":                "ON",
			"X-Amz-Object-Lock-Event-Hold-Duration-Years": "2",
		}
		explicit := post(tt, "explicit-years", explicitFields, serverState.activeCred)
		if explicit.Code != http.StatusNoContent {
			t.Fatalf("explicit POST = %d: %s", explicit.Code, explicit.Body.String())
		}
		explicitInfo, err := infoFor(tt, "explicit-years")
		if err != nil {
			t.Fatal(err)
		}
		explicitState, ok, _ := eventHoldMetadata(explicitInfo)
		if !ok || explicitState.Mode != objectlock.RetCompliance || explicitState.State != "ON" ||
			explicitState.Duration.Years == nil || *explicitState.Duration.Years != 2 {
			t.Fatalf("POST explicit state = %+v metadata=%#v", explicitState, explicitInfo.UserDefined)
		}
		if explicitState.HighWater.Before(explicitBefore.Add(730*24*time.Hour - time.Minute)) {
			t.Fatalf("POST explicit years high-water = %s", explicitState.HighWater)
		}

		// Legal-hold-only form field suppresses the entire bucket default.
		legalOnly := post(tt, "legal-only", map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}, serverState.activeCred)
		if legalOnly.Code != http.StatusNoContent {
			t.Fatalf("legal-hold-only POST = %d: %s", legalOnly.Code, legalOnly.Body.String())
		}
		legalInfo, err := infoFor(tt, "legal-only")
		if err != nil {
			t.Fatal(err)
		}
		if _, hasState, raw := eventHoldMetadata(legalInfo); hasState {
			t.Fatalf("legal-hold-only POST inherited event state: %s", raw)
		}
		if legalInfo.UserDefined["x-amz-object-lock-mode"] != "" || legalInfo.UserDefined["x-amz-object-lock-retain-until-date"] != "" {
			t.Fatalf("legal-hold-only POST inherited fixed retention: %#v", legalInfo.UserDefined)
		}
		if objectlock.GetObjectLegalHoldMeta(legalInfo.UserDefined).Status != objectlock.LegalHoldOn {
			t.Fatalf("legal-hold-only POST lost legal hold: %#v", legalInfo.UserDefined)
		}

		// Malformed Object Lock form fields fail closed and create nothing.
		for _, tc := range []struct {
			name   string
			key    string
			fields map[string]string
		}{
			{name: "on-missing-duration-and-mode", key: "invalid-on", fields: map[string]string{"X-Amz-Object-Lock-Event-Hold": "ON"}},
			{name: "on-missing-mode", key: "invalid-mode", fields: map[string]string{"X-Amz-Object-Lock-Event-Hold": "ON", "X-Amz-Object-Lock-Event-Hold-Duration-Days": "2"}},
			{name: "off-with-duration", key: "invalid-off", fields: map[string]string{"X-Amz-Object-Lock-Event-Hold": "OFF", "X-Amz-Object-Lock-Event-Hold-Duration-Days": "2"}},
			{name: "explicit-fixed-suppresses-default", key: "fixed-only", fields: map[string]string{
				"X-Amz-Object-Lock-Mode":              "GOVERNANCE",
				"X-Amz-Object-Lock-Retain-Until-Date": time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
			}},
		} {
			tt.Run(tc.name, func(t *testing.T) {
				resp := post(tt, tc.key, tc.fields, serverState.activeCred)
				if tc.name == "explicit-fixed-suppresses-default" {
					if resp.Code != http.StatusNoContent {
						t.Fatalf("fixed-only POST = %d: %s", resp.Code, resp.Body.String())
					}
					fixedInfo, err := infoFor(tt, tc.key)
					if err != nil {
						t.Fatal(err)
					}
					if _, hasState, raw := eventHoldMetadata(fixedInfo); hasState {
						t.Fatalf("fixed-only POST inherited event state: %s", raw)
					}
					if fixedInfo.UserDefined["x-amz-object-lock-mode"] != "GOVERNANCE" {
						t.Fatalf("fixed-only POST missing mode: %#v", fixedInfo.UserDefined)
					}
					return
				}
				if resp.Code != http.StatusBadRequest || objectLockSecurityErrorCode(tt, resp) != "InvalidRequest" {
					t.Fatalf("malformed POST = %d: %s", resp.Code, resp.Body.String())
				}
				if _, err := infoFor(tt, tc.key); !types.IsErrObjectNotFound(err) {
					t.Fatalf("malformed POST created object: %v", err)
				}
			})
		}
	})
}
