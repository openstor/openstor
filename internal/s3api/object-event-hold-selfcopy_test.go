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

const eventHoldSelfCopyDefaultConfig = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><DefaultEventHold><Days>7</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`

const eventHoldSelfCopyFixedDefaultConfig = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>5</Days></DefaultRetention></Rule></ObjectLockConfiguration>`

func updateEventHoldBucketLockConfig(t *testing.T, bucket, config string) {
	t.Helper()
	if err := globalBucketMetadataSys.Update(bucket, objectLockConfig, []byte(config)); err != nil {
		t.Fatal(err)
	}
}

func TestEventHoldSelfCopyDefaultInheritance(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		suffix := strings.ToLower(backend)

		setupUnprotectedSource := func(name, config string) (string, string) {
			t.Helper()
			bucket := "selfcopy-" + name + "-" + suffix
			setupEventHoldBucket(t, obj, backend, bucket, eventHoldEnabledConfig)
			key := "source"
			resp := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, key+" payload", credentials, nil)
			if resp.Code != http.StatusOK {
				t.Fatalf("seed unprotected %s = %d: %s", name, resp.Code, resp.Body.String())
			}
			info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if _, present, raw := eventHoldMetadata(info); present {
				t.Fatalf("unprotected seed has event state: %s", raw)
			}
			if info.UserDefined["x-amz-object-lock-mode"] != "" || info.UserDefined["x-amz-object-lock-retain-until-date"] != "" {
				t.Fatalf("unprotected seed has lock metadata: %#v", info.UserDefined)
			}
			updateEventHoldBucketLockConfig(t, bucket, config)
			return bucket, key
		}

		selfCopy := func(bucket, key string, headers map[string]string) *httptest.ResponseRecorder {
			t.Helper()
			requestHeaders := map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Self-Copy":     "yes",
			}
			for name, value := range headers {
				requestHeaders[name] = value
			}
			return copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, requestHeaders)
		}

		getInfo := func(bucket, key string) types.ObjectInfo {
			t.Helper()
			info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}

		t.Run("no-state-source-inherits-event-default", func(t *testing.T) {
			bucket, key := setupUnprotectedSource("no-state-event", eventHoldSelfCopyDefaultConfig)
			before := time.Now().UTC()
			resp := selfCopy(bucket, key, nil)
			if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
				t.Fatalf("self-copy = %d: %s", resp.Code, resp.Body.String())
			}
			info := getInfo(bucket, key)
			state, ok, raw := eventHoldMetadata(info)
			if !ok || state.State != "ON" || state.Mode != objectlock.RetGovernance || state.Duration.Days == nil || *state.Duration.Days != 7 {
				t.Fatalf("self-copy lost bucket event default: %+v present=%v raw=%s metadata=%#v", state, ok, raw, info.UserDefined)
			}
			if state.HighWater.Before(before.Add(7*24*time.Hour - time.Minute)) {
				t.Fatalf("self-copy default high-water = %s, want near %s", state.HighWater, before.Add(7*24*time.Hour))
			}
			if info.UserDefined["x-amz-object-lock-mode"] != string(objectlock.RetGovernance) || info.UserDefined["x-amz-object-lock-retain-until-date"] == "" {
				t.Fatalf("self-copy missing static event retention view: %#v", info.UserDefined)
			}
		})

		t.Run("no-state-source-inherits-fixed-default", func(t *testing.T) {
			bucket, key := setupUnprotectedSource("no-state-fixed", eventHoldSelfCopyFixedDefaultConfig)
			before := time.Now().UTC()
			resp := selfCopy(bucket, key, nil)
			if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
				t.Fatalf("self-copy = %d: %s", resp.Code, resp.Body.String())
			}
			info := getInfo(bucket, key)
			if _, ok, raw := eventHoldMetadata(info); ok {
				t.Fatalf("fixed-default self-copy stored event state: %s", raw)
			}
			if info.UserDefined["x-amz-object-lock-mode"] != string(objectlock.RetCompliance) {
				t.Fatalf("fixed-default self-copy mode = %q, want COMPLIANCE: %#v", info.UserDefined["x-amz-object-lock-mode"], info.UserDefined)
			}
			parsed, err := time.Parse(time.RFC3339, info.UserDefined["x-amz-object-lock-retain-until-date"])
			if err != nil {
				t.Fatalf("fixed-default retain date = %q: %v", info.UserDefined["x-amz-object-lock-retain-until-date"], err)
			}
			if parsed.Before(before.Add(5*24*time.Hour-time.Minute)) || parsed.After(time.Now().UTC().Add(5*24*time.Hour+time.Minute)) {
				t.Fatalf("fixed-default retain date = %s, want near %s", parsed, before.Add(5*24*time.Hour))
			}
		})

		t.Run("existing-source-event-state-preserved", func(t *testing.T) {
			bucket := "selfcopy-existing-event-" + suffix
			setupEventHoldBucket(t, obj, backend, bucket, eventHoldSelfCopyDefaultConfig)
			key := "source"
			put := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, "seed", credentials, http.Header{
				"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
				"X-Amz-Object-Lock-Event-Hold":               {"ON"},
				"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"2"},
			})
			if put.Code != http.StatusOK {
				t.Fatalf("seed existing event state = %d: %s", put.Code, put.Body.String())
			}
			beforeInfo := getInfo(bucket, key)
			beforeState, ok, _ := eventHoldMetadata(beforeInfo)
			if !ok || beforeState.Duration.Days == nil || *beforeState.Duration.Days != 2 {
				t.Fatalf("seed event state = %+v", beforeState)
			}
			resp := selfCopy(bucket, key, nil)
			if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
				t.Fatalf("self-copy = %d: %s", resp.Code, resp.Body.String())
			}
			afterInfo := getInfo(bucket, key)
			afterState, ok, raw := eventHoldMetadata(afterInfo)
			if !ok || afterState.Duration.Days == nil || *afterState.Duration.Days != 2 || !afterState.HighWater.Equal(beforeState.HighWater) {
				t.Fatalf("self-copy changed existing event state: before=%+v after=%+v raw=%s", beforeState, afterState, raw)
			}
		})

		t.Run("malformed-fixed-retention-fails-closed", func(t *testing.T) {
			bucket := "selfcopy-malformed-fixed-" + suffix
			setupEventHoldBucket(t, obj, backend, bucket, eventHoldSelfCopyDefaultConfig)
			key := "source"
			info, err := obj.PutObject(context.Background(), bucket, key,
				ifMatchBackendReader(t, "malformed fixed payload"),
				types.ObjectOptions{Versioned: true, UserDefined: map[string]string{
					"x-amz-object-lock-mode": string(objectlock.RetGovernance),
				}})
			if err != nil {
				t.Fatalf("seed malformed fixed state: %v", err)
			}
			beforeDate := info.UserDefined["x-amz-object-lock-retain-until-date"]
			if beforeDate != "" {
				t.Fatalf("malformed fixed seed unexpectedly has date: %#v", info.UserDefined)
			}
			resp := selfCopy(bucket, key, nil)
			if resp.Code != http.StatusBadRequest || !strings.Contains(resp.Body.String(), "InvalidRequest") {
				t.Fatalf("malformed fixed self-copy = %d: %s", resp.Code, resp.Body.String())
			}
			afterInfo := getInfo(bucket, key)
			if afterInfo.UserDefined["x-amz-object-lock-mode"] != string(objectlock.RetGovernance) ||
				afterInfo.UserDefined["x-amz-object-lock-retain-until-date"] != beforeDate {
				t.Fatalf("malformed fixed self-copy mutated source lock metadata: %#v", afterInfo.UserDefined)
			}
		})

		t.Run("existing-source-fixed-state-preserved", func(t *testing.T) {
			bucket := "selfcopy-existing-fixed-" + suffix
			setupEventHoldBucket(t, obj, backend, bucket, eventHoldSelfCopyDefaultConfig)
			key := "source"
			retainUntil := time.Now().UTC().Add(10 * 24 * time.Hour).Truncate(time.Second)
			put := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, "seed", credentials, http.Header{
				"X-Amz-Object-Lock-Mode":              {"GOVERNANCE"},
				"X-Amz-Object-Lock-Retain-Until-Date": {retainUntil.Format(time.RFC3339)},
			})
			if put.Code != http.StatusOK {
				t.Fatalf("seed existing fixed state = %d: %s", put.Code, put.Body.String())
			}
			beforeInfo := getInfo(bucket, key)
			beforeDate := beforeInfo.UserDefined["x-amz-object-lock-retain-until-date"]
			if beforeDate == "" {
				t.Fatalf("seed fixed date missing: %#v", beforeInfo.UserDefined)
			}
			resp := selfCopy(bucket, key, nil)
			if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
				t.Fatalf("self-copy = %d: %s", resp.Code, resp.Body.String())
			}
			afterInfo := getInfo(bucket, key)
			if _, ok, raw := eventHoldMetadata(afterInfo); ok {
				t.Fatalf("fixed source self-copy inherited event default: %s", raw)
			}
			if afterInfo.UserDefined["x-amz-object-lock-mode"] != "GOVERNANCE" || afterInfo.UserDefined["x-amz-object-lock-retain-until-date"] != beforeDate {
				t.Fatalf("self-copy changed fixed source state: before=%q after=%#v", beforeDate, afterInfo.UserDefined)
			}
		})

		t.Run("legal-hold-only-source-inherits-default-and-keeps-hold", func(t *testing.T) {
			bucket := "selfcopy-legal-only-" + suffix
			setupEventHoldBucket(t, obj, backend, bucket, eventHoldSelfCopyDefaultConfig)
			key := "source"
			put := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, "seed", credentials, http.Header{
				"X-Amz-Object-Lock-Legal-Hold": {"ON"},
			})
			if put.Code != http.StatusOK {
				t.Fatalf("seed legal-hold-only source = %d: %s", put.Code, put.Body.String())
			}
			resp := selfCopy(bucket, key, nil)
			if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
				t.Fatalf("self-copy = %d: %s", resp.Code, resp.Body.String())
			}
			afterInfo := getInfo(bucket, key)
			state, ok, raw := eventHoldMetadata(afterInfo)
			if !ok || state.Duration.Days == nil || *state.Duration.Days != 7 {
				t.Fatalf("legal-hold-only source lost bucket default: %+v raw=%s", state, raw)
			}
			if objectlock.GetObjectLegalHoldMeta(afterInfo.UserDefined).Status != objectlock.LegalHoldOn {
				t.Fatalf("self-copy lost source legal hold: %#v", afterInfo.UserDefined)
			}
		})

		t.Run("replica-self-copy-skips-default", func(t *testing.T) {
			bucket, key := setupUnprotectedSource("replica-no-state", eventHoldSelfCopyDefaultConfig)
			resp := selfCopy(bucket, key, map[string]string{xhttp.AmzBucketReplicationStatus: "REPLICA"})
			if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
				t.Fatalf("replica self-copy = %d: %s", resp.Code, resp.Body.String())
			}
			info := getInfo(bucket, key)
			if _, ok, raw := eventHoldMetadata(info); ok {
				t.Fatalf("replica self-copy inherited event default: %s", raw)
			}
			if info.UserDefined["x-amz-object-lock-mode"] != "" || info.UserDefined["x-amz-object-lock-retain-until-date"] != "" {
				t.Fatalf("replica self-copy inherited static default: %#v", info.UserDefined)
			}
		})

		t.Run("replica-self-copy-preserves-source-state", func(t *testing.T) {
			bucket := "selfcopy-replica-state-" + suffix
			setupEventHoldBucket(t, obj, backend, bucket, eventHoldSelfCopyDefaultConfig)
			key := "source"
			put := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, "seed", credentials, http.Header{
				"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
				"X-Amz-Object-Lock-Event-Hold":               {"ON"},
				"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"2"},
			})
			if put.Code != http.StatusOK {
				t.Fatalf("seed replica source = %d: %s", put.Code, put.Body.String())
			}
			resp := selfCopy(bucket, key, map[string]string{xhttp.AmzBucketReplicationStatus: "REPLICA"})
			if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
				t.Fatalf("replica self-copy = %d: %s", resp.Code, resp.Body.String())
			}
			afterInfo := getInfo(bucket, key)
			state, ok, raw := eventHoldMetadata(afterInfo)
			if !ok || state.Duration.Days == nil || *state.Duration.Days != 2 {
				t.Fatalf("replica self-copy changed source state: %+v raw=%s", state, raw)
			}
		})
	}, nil)
}

func TestEventHoldSelfCopyDefaultPolicyConditions(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "selfcopy-default-policy-" + strings.ToLower(backend)
		setupEventHoldBucket(t, obj, backend, bucket, eventHoldEnabledConfig)
		key := "source"
		resp := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, "source payload", credentials, nil)
		if resp.Code != http.StatusOK {
			t.Fatalf("seed unprotected source = %d: %s", resp.Code, resp.Body.String())
		}
		updateEventHoldBucketLockConfig(t, bucket, eventHoldSelfCopyDefaultConfig)

		conditionUser := func(name, condition string) auth.Credentials {
			t.Helper()
			document := `{"Version":"2012-10-17","Statement":[` +
				`{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::` + bucket + `/*"]},` +
				`{"Effect":"Allow","Action":["s3:ReplicateObject"],"Resource":["arn:aws:s3:::` + bucket + `/*"]},` +
				`{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectRetention"],"Resource":["arn:aws:s3:::` + bucket + `/*"],"Condition":{` + condition + `}}]}`
			return consoleReviewUser(t, obj, name, document)
		}
		selfCopy := func(user auth.Credentials, extra map[string]string) *httptest.ResponseRecorder {
			headers := map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
			}
			for name, value := range extra {
				headers[name] = value
			}
			return copyTestRequest(t, router, user, "/"+bucket+"/"+key, headers)
		}
		absenceCondition := `"Null":{"s3:object-lock-event-hold":"true","s3:object-lock-event-hold-duration-days":"true"}`
		defaultCondition := `"StringEquals":{"s3:object-lock-event-hold":"ON"},"NumericEquals":{"s3:object-lock-event-hold-duration-days":7}`

		t.Run("no-state-self-copy-binds-default-condition", func(t *testing.T) {
			denied := selfCopy(conditionUser("selfcopy-default-absent-denied-"+backend, absenceCondition), nil)
			if denied.Code != http.StatusForbidden || objectLockSecurityErrorCode(t, denied) != "AccessDenied" {
				t.Fatalf("no-state self-copy advertised absence instead of default: %d: %s", denied.Code, denied.Body.String())
			}
			info, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if _, ok, raw := eventHoldMetadata(info); ok {
				t.Fatalf("denied self-copy mutated source state: %s", raw)
			}
			allowed := selfCopy(conditionUser("selfcopy-default-on7-allowed-"+backend, defaultCondition), nil)
			if allowed.Code != http.StatusOK || strings.Contains(allowed.Body.String(), "<Error>") {
				t.Fatalf("no-state self-copy did not bind default condition: %d: %s", allowed.Code, allowed.Body.String())
			}
			info, err = obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			state, ok, raw := eventHoldMetadata(info)
			if !ok || state.Duration.Days == nil || *state.Duration.Days != 7 {
				t.Fatalf("no-state self-copy default state = %+v raw=%s metadata=%#v", state, raw, info.UserDefined)
			}
		})

		t.Run("replica-self-copy-skips-default-condition", func(t *testing.T) {
			// Start from a fresh unprotected key because the previous subtest
			// copied default state onto the shared source.
			replicaKey := "replica-source"
			ctx := context.Background()
			replicaHeaders := map[string]string{xhttp.AmzBucketReplicationStatus: "REPLICA"}
			replicaSelfCopy := func(user auth.Credentials) *httptest.ResponseRecorder {
				headers := map[string]string{
					xhttp.AmzCopySource:        "/" + bucket + "/" + replicaKey,
					xhttp.AmzMetadataDirective: "REPLACE",
				}
				for name, value := range replicaHeaders {
					headers[name] = value
				}
				return copyTestRequest(t, router, user, "/"+bucket+"/"+replicaKey, headers)
			}
			info, err := obj.PutObject(ctx, bucket, replicaKey, ifMatchBackendReader(t, "replica source payload"),
				types.ObjectOptions{Versioned: true})
			if err != nil {
				t.Fatalf("seed replica self-copy source: %v", err)
			}
			if _, ok, raw := eventHoldMetadata(info); ok {
				t.Fatalf("replica source seed unexpectedly has event state: %s", raw)
			}
			denied := replicaSelfCopy(conditionUser("selfcopy-replica-on7-denied-"+backend, defaultCondition))
			if denied.Code != http.StatusForbidden || objectLockSecurityErrorCode(t, denied) != "AccessDenied" {
				t.Fatalf("replica self-copy inherited default condition: %d: %s", denied.Code, denied.Body.String())
			}
			allowed := replicaSelfCopy(conditionUser("selfcopy-replica-absent-allowed-"+backend, absenceCondition))
			if allowed.Code != http.StatusOK || strings.Contains(allowed.Body.String(), "<Error>") {
				t.Fatalf("replica self-copy absent condition denied: %d: %s", allowed.Code, allowed.Body.String())
			}
			after, err := obj.GetObjectInfo(ctx, bucket, replicaKey, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if _, ok, raw := eventHoldMetadata(after); ok {
				t.Fatalf("replica self-copy inherited event default: %s", raw)
			}
			if after.UserDefined["x-amz-object-lock-mode"] != "" || after.UserDefined["x-amz-object-lock-retain-until-date"] != "" {
				t.Fatalf("replica self-copy inherited static default: %#v", after.UserDefined)
			}
		})
	}, nil)
}
