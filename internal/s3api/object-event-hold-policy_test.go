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
)

func eventHoldConditionUser(t *testing.T, obj types.ObjectLayer, name, bucket string, actions []string, condition string) auth.Credentials {
	t.Helper()
	allowedActions := make([]string, len(actions))
	for i, action := range actions {
		allowedActions[i] = `"` + action + `"`
	}
	statement := `{"Effect":"Allow","Action":[` + strings.Join(allowedActions, ",") + `],"Resource":["arn:aws:s3:::` + bucket + `/*"]`
	if condition != "" {
		statement += `,"Condition":{` + condition + `}`
	}
	statement += `}`
	return consoleReviewUser(t, obj, name, `{"Version":"2012-10-17","Statement":[`+statement+`]}`)
}

func TestEventHoldPutObjectRetentionXMLConditionsAreAuthoritative(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, _ http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "event-hold-retention-xml-conditions"
		setupEventHoldBucket(t, obj, backend, bucket, eventHoldEnabledConfig)
		ctx := context.Background()
		api := currentHandler()
		future := types.UTCNow().Add(30 * 24 * time.Hour).Truncate(time.Second)
		fixedBody := `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>` + future.Format(time.RFC3339) + `</RetainUntilDate></Retention>`
		clearBody := `<Retention></Retention>`

		requireON5 := eventHoldConditionUser(t, obj, "ret-xml-require-on5-"+backend, bucket, []string{"s3:PutObjectRetention"},
			`"StringEquals":{"s3:object-lock-event-hold":"ON"},"NumericEquals":{"s3:object-lock-event-hold-duration-days":5}`)
		nullAbsentDoc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObjectRetention"],"Resource":["arn:aws:s3:::` + bucket + `/*"],"Condition":{"Null":{"s3:object-lock-event-hold":"true","s3:object-lock-event-hold-duration-days":"true"}}}]}`
		nullAbsentUser := consoleReviewUser(t, obj, "ret-xml-null-absent-"+backend, nullAbsentDoc)
		denyON := consoleReviewUser(t, obj, "ret-xml-deny-on-"+backend, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObjectRetention"],"Resource":["arn:aws:s3:::`+bucket+`/*"]},{"Effect":"Deny","Action":["s3:PutObjectRetention"],"Resource":["arn:aws:s3:::`+bucket+`/*"],"Condition":{"StringEquals":{"s3:object-lock-event-hold":"ON"}}}]}`)

		putObject := func(key string) types.ObjectInfo {
			t.Helper()
			info, err := obj.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader(key+" data"), int64(len(key+" data")), "", ""), types.ObjectOptions{Versioned: true})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		spoof := http.Header{
			amzObjectLockEventHold:             {"ON"},
			amzObjectLockEventHoldDurationDays: {"5"},
			xhttp.AmzObjectLockMode:            {"GOVERNANCE"},
		}

		t.Run("fixed-xml-cannot-be-allowed-by-spoofed-event-header", func(t *testing.T) {
			info := putObject("spoof-fixed-allow")
			resp := eventHoldRetentionRequestWithAPI(api, t, http.MethodPut, bucket, "spoof-fixed-allow", info.VersionID, fixedBody, requireON5, spoof)
			if resp.Code != http.StatusForbidden || objectLockSecurityErrorCode(t, resp) != "AccessDenied" {
				t.Fatalf("spoofed header satisfied fixed XML policy: %d: %s", resp.Code, resp.Body.String())
			}
			current := objectLockSecurityGet(t, obj, bucket, "spoof-fixed-allow", info.VersionID)
			if current.UserDefined["x-amz-object-lock-mode"] != "" || current.UserDefined["x-amz-object-lock-retain-until-date"] != "" {
				t.Fatalf("denied spoofed fixed retention mutated object: %#v", current.UserDefined)
			}
		})

		t.Run("clear-xml-cannot-be-allowed-by-spoofed-event-header", func(t *testing.T) {
			info := putObject("spoof-clear-allow")
			resp := eventHoldRetentionRequestWithAPI(api, t, http.MethodPut, bucket, "spoof-clear-allow", info.VersionID, clearBody, requireON5, spoof)
			if resp.Code != http.StatusForbidden || objectLockSecurityErrorCode(t, resp) != "AccessDenied" {
				t.Fatalf("spoofed header satisfied clear XML policy: %d: %s", resp.Code, resp.Body.String())
			}
		})

		t.Run("fixed-xml-binds-explicit-event-hold-absence", func(t *testing.T) {
			info := putObject("spoof-fixed-null")
			resp := eventHoldRetentionRequestWithAPI(api, t, http.MethodPut, bucket, "spoof-fixed-null", info.VersionID, fixedBody, nullAbsentUser, spoof)
			if resp.Code != http.StatusNoContent {
				t.Fatalf("explicit absence policy rejected fixed XML with unused header: %d: %s", resp.Code, resp.Body.String())
			}
			current := objectLockSecurityGet(t, obj, bucket, "spoof-fixed-null", info.VersionID)
			if current.UserDefined["x-amz-object-lock-mode"] != "GOVERNANCE" || current.UserDefined["x-amz-object-lock-retain-until-date"] == "" {
				t.Fatalf("authorized fixed retention not stored: %#v", current.UserDefined)
			}
		})

		t.Run("clear-xml-binds-explicit-event-hold-absence", func(t *testing.T) {
			info := putObject("spoof-clear-null")
			resp := eventHoldRetentionRequestWithAPI(api, t, http.MethodPut, bucket, "spoof-clear-null", info.VersionID, clearBody, nullAbsentUser, spoof)
			if resp.Code != http.StatusNoContent {
				t.Fatalf("explicit absence policy rejected clear XML with unused header: %d: %s", resp.Code, resp.Body.String())
			}
		})

		t.Run("deny-on-spoofed-header-does-not-deny-fixed-xml", func(t *testing.T) {
			info := putObject("spoof-fixed-deny")
			resp := eventHoldRetentionRequestWithAPI(api, t, http.MethodPut, bucket, "spoof-fixed-deny", info.VersionID, fixedBody, denyON, spoof)
			if resp.Code != http.StatusNoContent {
				t.Fatalf("unused event header triggered deny policy for fixed XML: %d: %s", resp.Code, resp.Body.String())
			}
		})

		t.Run("xml-event-hold-overrides-different-request-header", func(t *testing.T) {
			info := putObject("spoof-event-xml")
			eventBody := `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>5</Days></EventHoldDuration></Retention>`
			mismatchHeaders := http.Header{amzObjectLockEventHold: {"OFF"}}
			resp := eventHoldRetentionRequestWithAPI(api, t, http.MethodPut, bucket, "spoof-event-xml", info.VersionID, eventBody, requireON5, mismatchHeaders)
			if resp.Code != http.StatusNoContent {
				t.Fatalf("authoritative XML event hold was not bound: %d: %s", resp.Code, resp.Body.String())
			}
			current := objectLockSecurityGet(t, obj, bucket, "spoof-event-xml", info.VersionID)
			state, ok, raw := eventHoldMetadata(current)
			if !ok || state.State != "ON" || state.Duration.Days == nil || *state.Duration.Days != 5 {
				t.Fatalf("stored XML event hold = %+v present=%v raw=%s", state, ok, raw)
			}
		})
	}, nil)
}

func TestEventHoldConditionInheritanceMatchesAppliedState(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "event-hold-condition-inheritance"
		config := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><DefaultEventHold><Days>7</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`
		setupEventHoldBucket(t, obj, backend, bucket, config)
		ctx := context.Background()
		putSource := func(key, days string) types.ObjectInfo {
			t.Helper()
			resp := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, key+" payload", credentials, http.Header{
				"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
				"X-Amz-Object-Lock-Event-Hold":               {"ON"},
				"X-Amz-Object-Lock-Event-Hold-Duration-Days": {days},
			})
			if resp.Code != http.StatusOK {
				t.Fatalf("seed %s = %d: %s", key, resp.Code, resp.Body.String())
			}
			info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		// Source state differs from the destination bucket default (2 vs 7 days).
		putSource("self-distinct", "2")

		copyUser := func(name, days string) auth.Credentials {
			t.Helper()
			document := `{"Version":"2012-10-17","Statement":[` +
				`{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::` + bucket + `/*"]},` +
				`{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::` + bucket + `/*"],"Condition":{"StringEquals":{"s3:object-lock-event-hold":"ON"},"NumericEquals":{"s3:object-lock-event-hold-duration-days":` + days + `}}}]}`
			return consoleReviewUser(t, obj, name, document)
		}
		selfCopy := func(user auth.Credentials) *httptest.ResponseRecorder {
			return copyTestRequest(t, router, user, "/"+bucket+"/self-distinct", map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/self-distinct",
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Self":          "policy",
			})
		}

		deniedDefault := selfCopy(copyUser("self-copy-default-condition-"+backend, "7"))
		if deniedDefault.Code != http.StatusForbidden || objectLockSecurityErrorCode(t, deniedDefault) != "AccessDenied" {
			t.Fatalf("self-copy advertised destination default instead of source state: %d: %s", deniedDefault.Code, deniedDefault.Body.String())
		}
		sourceInfo, err := obj.GetObjectInfo(ctx, bucket, "self-distinct", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		sourceState, ok, _ := eventHoldMetadata(sourceInfo)
		if !ok || sourceState.Duration.Days == nil || *sourceState.Duration.Days != 2 {
			t.Fatalf("denied self-copy mutated source state: %+v", sourceState)
		}

		allowedSource := selfCopy(copyUser("self-copy-source-condition-"+backend, "2"))
		if allowedSource.Code != http.StatusOK || strings.Contains(allowedSource.Body.String(), "<Error>") {
			t.Fatalf("self-copy source condition denied: %d: %s", allowedSource.Code, allowedSource.Body.String())
		}
		afterInfo, err := obj.GetObjectInfo(ctx, bucket, "self-distinct", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		afterState, ok, _ := eventHoldMetadata(afterInfo)
		if !ok || afterState.Duration.Days == nil || *afterState.Duration.Days != 2 {
			t.Fatalf("self-copy changed preserved source state: %+v", afterState)
		}

		replicaUser := func(name, condition string) auth.Credentials {
			t.Helper()
			putStatement := `{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::` + bucket + `/*"]`
			if condition != "" {
				putStatement += `,"Condition":{` + condition + `}`
			}
			putStatement += `}`
			replicateStatement := `{"Effect":"Allow","Action":["s3:ReplicateObject"],"Resource":["arn:aws:s3:::` + bucket + `/*"]}`
			return consoleReviewUser(t, obj, name, `{"Version":"2012-10-17","Statement":[`+putStatement+`,`+replicateStatement+`]}`)
		}
		putReplica := func(key string, user auth.Credentials) *httptest.ResponseRecorder {
			return serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, "replica payload", user, http.Header{
				xhttp.AmzBucketReplicationStatus: {"REPLICA"},
			})
		}

		replicaON7 := replicaUser("replica-condition-default-"+backend,
			`"StringEquals":{"s3:object-lock-event-hold":"ON"},"NumericEquals":{"s3:object-lock-event-hold-duration-days":7}`)
		if resp := putReplica("replica-default-spoof", replicaON7); resp.Code != http.StatusForbidden || objectLockSecurityErrorCode(t, resp) != "AccessDenied" {
			t.Fatalf("replica inherited destination default condition: %d: %s", resp.Code, resp.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "replica-default-spoof", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("denied replica condition created object: %v", err)
		}

		replicaAbsent := replicaUser("replica-condition-absent-"+backend,
			`"Null":{"s3:object-lock-event-hold":"true","s3:object-lock-event-hold-duration-days":"true"}`)
		if resp := putReplica("replica-absent-ok", replicaAbsent); resp.Code != http.StatusOK {
			t.Fatalf("replica absent condition denied: %d: %s", resp.Code, resp.Body.String())
		}
		replicaInfo, err := obj.GetObjectInfo(ctx, bucket, "replica-absent-ok", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, raw := eventHoldMetadata(replicaInfo); ok {
			t.Fatalf("replica inherited destination default state: %s", raw)
		}
		if replicaInfo.UserDefined["x-amz-object-lock-mode"] != "" || replicaInfo.UserDefined["x-amz-object-lock-retain-until-date"] != "" {
			t.Fatalf("replica inherited destination static default: %#v", replicaInfo.UserDefined)
		}
	}, nil)
}
