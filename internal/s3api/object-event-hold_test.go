// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

const eventHoldMetadataKey = "X-OpenStor-Internal-s3-event-hold-v1"

const eventHoldEnabledConfig = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`

const eventHoldVersioningConfig = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`

type eventHoldStateView struct {
	Mode        objectlock.RetMode    `json:"Mode"`
	State       string                `json:"State"`
	Duration    eventHoldDurationView `json:"Duration"`
	ExplicitMin time.Time             `json:"ExplicitMin"`
	HighWater   time.Time             `json:"HighWater"`
	ReleasedAt  time.Time             `json:"ReleasedAt"`
}

type eventHoldDurationView struct {
	Days  *uint64 `json:"Days"`
	Years *uint64 `json:"Years"`
}

type eventHoldRetentionView struct {
	Mode              objectlock.RetMode `xml:"Mode"`
	RetainUntilDate   time.Time          `xml:"RetainUntilDate"`
	EventHold         string             `xml:"EventHold"`
	EventHoldDuration *struct {
		Days  *uint64 `xml:"Days"`
		Years *uint64 `xml:"Years"`
	} `xml:"EventHoldDuration"`
}

func setupEventHoldBucket(t *testing.T, obj types.ObjectLayer, backend, bucket, config string) {
	t.Helper()
	if backend == FSTestStr {
		return
	}
	ctx := context.Background()
	opts := types.BucketOptions{LockEnabled: true, VersioningEnabled: true}
	if err := obj.MakeBucketWithLocation(ctx, bucket, opts); err != nil {
		t.Fatal(err)
	}
	if err := globalBucketMetadataSys.Update(bucket, bucketVersioningConfig, []byte(eventHoldVersioningConfig)); err != nil {
		t.Fatal(err)
	}
	if config != "" {
		if err := globalBucketMetadataSys.Update(bucket, objectLockConfig, []byte(config)); err != nil {
			t.Fatal(err)
		}
	}
}

func eventHoldMetadata(info types.ObjectInfo) (eventHoldStateView, bool, string) {
	for key, value := range info.UserDefined {
		if strings.EqualFold(key, eventHoldMetadataKey) {
			var state eventHoldStateView
			if err := json.Unmarshal([]byte(value), &state); err != nil {
				return eventHoldStateView{}, true, ""
			}
			return state, true, value
		}
	}
	return eventHoldStateView{}, false, ""
}

func serveEventHoldRequest(t *testing.T, router http.Handler, method, target, body string, cred auth.Credentials, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req := conditionalMatchRequest(t, "v4", method, target, body, cred, headers)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	return response
}

func eventHoldRetentionRequestWithAPI(api *Handler, t *testing.T, method, bucket, key, versionID, body string, cred auth.Credentials, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	target := "http://openstor.test/" + bucket + "/" + key + "?retention="
	if versionID != "" {
		target += "&versionId=" + url.QueryEscape(versionID)
	}
	req := objectLockSecurityRequest(t, method, target, body, cred, headers)
	req = setURLVarsOnRequest(req, map[string]string{"bucket": bucket, "object": key})
	response := httptest.NewRecorder()
	if method == http.MethodGet {
		api.GetObjectRetentionHandler(response, req)
	} else {
		api.PutObjectRetentionHandler(response, req)
	}
	return response
}

func eventHoldRetentionRequest(t *testing.T, method, bucket, key, versionID, body string, cred auth.Credentials, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	return eventHoldRetentionRequestWithAPI(currentHandler(), t, method, bucket, key, versionID, body, cred, headers)
}

func decodeEventHoldRetention(t *testing.T, response *httptest.ResponseRecorder) eventHoldRetentionView {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("GET retention status = %d: %s", response.Code, response.Body.String())
	}
	var retention eventHoldRetentionView
	if err := xml.Unmarshal(response.Body.Bytes(), &retention); err != nil {
		t.Fatalf("decode retention %q: %v", response.Body.String(), err)
	}
	return retention
}

func eventHoldGetObject(t *testing.T, router http.Handler, method, bucket, key string, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	return serveEventHoldRequest(t, router, method, "http://openstor.test/"+bucket+"/"+key, "", cred, nil)
}

func TestEventHoldDefaultReadsAndBucketConfig(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "event-hold-default-reads"
		config := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><DefaultEventHold><Days>7</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`
		setupEventHoldBucket(t, obj, backend, bucket, config)
		ctx := context.Background()

		// Bucket lock GET/PUT round-trip the event-only default without inventing fixed days.
		api := currentHandler()
		getConfig := objectLockSecurityRequest(t, http.MethodGet, "http://openstor.test/"+bucket+"?object-lock=", "", credentials, nil)
		getConfig = setURLVarsOnRequest(getConfig, map[string]string{"bucket": bucket})
		getResponse := httptest.NewRecorder()
		api.GetBucketObjectLockConfigHandler(getResponse, getConfig)
		if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "<DefaultEventHold><Days>7</Days></DefaultEventHold>") {
			t.Fatalf("GET bucket lock config = %d: %s", getResponse.Code, getResponse.Body.String())
		}
		if strings.Contains(getResponse.Body.String(), "<Days>7</Days></DefaultEventHold><Days>") {
			t.Fatalf("event-only config invented fixed days: %s", getResponse.Body.String())
		}
		if strings.Contains(getResponse.Body.String(), "<Days>7</Days></DefaultRetention>") || strings.Contains(getResponse.Body.String(), "<Years>") {
			t.Fatalf("event-only config invented fixed retention: %s", getResponse.Body.String())
		}
		combined := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days><DefaultEventHold><Years>2</Years></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`
		putConfig := objectLockSecurityRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"?object-lock=", combined, credentials, nil)
		putConfig = setURLVarsOnRequest(putConfig, map[string]string{"bucket": bucket})
		putResponse := httptest.NewRecorder()
		api.PutBucketObjectLockConfigHandler(putResponse, putConfig)
		if putResponse.Code != http.StatusOK {
			t.Fatalf("PUT combined bucket lock config = %d: %s", putResponse.Code, putResponse.Body.String())
		}
		getResponse = httptest.NewRecorder()
		api.GetBucketObjectLockConfigHandler(getResponse, getConfig)
		if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "<Days>30</Days>") || !strings.Contains(getResponse.Body.String(), "<DefaultEventHold><Years>2</Years></DefaultEventHold>") {
			t.Fatalf("combined config round-trip = %d: %s", getResponse.Code, getResponse.Body.String())
		}

		// Restore the event-only default for object inheritance tests.
		putConfig = objectLockSecurityRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"?object-lock=", config, credentials, nil)
		putConfig = setURLVarsOnRequest(putConfig, map[string]string{"bucket": bucket})
		putResponse = httptest.NewRecorder()
		api.PutBucketObjectLockConfigHandler(putResponse, putConfig)
		if putResponse.Code != http.StatusOK {
			t.Fatalf("restore event-only config = %d: %s", putResponse.Code, putResponse.Body.String())
		}
		invalidConfig := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><DefaultEventHold><Days>0</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`
		badConfigReq := objectLockSecurityRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"?object-lock=", invalidConfig, credentials, nil)
		badConfigReq = setURLVarsOnRequest(badConfigReq, map[string]string{"bucket": bucket})
		badConfigResp := httptest.NewRecorder()
		api.PutBucketObjectLockConfigHandler(badConfigResp, badConfigReq)
		if badConfigResp.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, badConfigResp) != "InvalidRequest" {
			t.Fatalf("invalid event bucket config = %d: %s", badConfigResp.Code, badConfigResp.Body.String())
		}

		before := time.Now().UTC()
		put := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/event-default", "default payload", credentials, nil)
		if put.Code != http.StatusOK {
			t.Fatalf("PUT default object = %d: %s", put.Code, put.Body.String())
		}
		info, err := obj.GetObjectInfo(ctx, bucket, "event-default", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		state, ok, encoded := eventHoldMetadata(info)
		if !ok || state.State != "ON" || state.Mode != objectlock.RetGovernance || state.Duration.Days == nil || *state.Duration.Days != 7 {
			t.Fatalf("inherited event state = %+v, present=%v, raw=%s, metadata=%#v", state, ok, encoded, info.UserDefined)
		}
		wantEffective := before.Add(7 * 24 * time.Hour)
		if state.HighWater.Before(wantEffective.Add(-time.Minute)) || state.HighWater.After(wantEffective.Add(2*time.Minute)) {
			t.Fatalf("inherited high-water = %s, want near %s", state.HighWater, wantEffective)
		}

		retention := decodeEventHoldRetention(t, eventHoldRetentionRequest(t, http.MethodGet, bucket, "event-default", info.VersionID, "", credentials, nil))
		if retention.Mode != objectlock.RetGovernance || retention.EventHold != "ON" ||
			retention.EventHoldDuration == nil || retention.EventHoldDuration.Days == nil || *retention.EventHoldDuration.Days != 7 {
			t.Fatalf("GET retention = %+v", retention)
		}
		if retention.RetainUntilDate.Before(wantEffective.Add(-time.Minute)) || retention.RetainUntilDate.After(wantEffective.Add(2*time.Minute)) {
			t.Fatalf("GET retention effective date = %s, want near %s", retention.RetainUntilDate, wantEffective)
		}

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			read := eventHoldGetObject(t, router, method, bucket, "event-default", credentials)
			if read.Code != http.StatusOK {
				t.Fatalf("%s object = %d: %s", method, read.Code, read.Body.String())
			}
			if got := getPartWireHeader(read.Header(), "X-Amz-Object-Lock-Event-Hold"); got != "ON" {
				t.Fatalf("%s event-hold header = %q, want ON", method, got)
			}
			if got := getPartWireHeader(read.Header(), "X-Amz-Object-Lock-Event-Hold-Duration-Days"); got != "7" {
				t.Fatalf("%s event-hold duration header = %q, want 7", method, got)
			}
			if got := getPartWireHeader(read.Header(), "X-Amz-Object-Lock-Mode"); got != "GOVERNANCE" {
				t.Fatalf("%s mode header = %q, want GOVERNANCE", method, got)
			}
			if got := getPartWireHeader(read.Header(), "X-Amz-Object-Lock-Retain-Until-Date"); got == "" {
				t.Fatalf("%s missing effective retain-until header", method)
			} else if parsed, parseErr := time.Parse(time.RFC3339, got); parseErr != nil || parsed.Before(wantEffective.Add(-time.Minute)) {
				t.Fatalf("%s retain-until header = %q (%v), want effective >= %s", method, got, parseErr, wantEffective.Add(-time.Minute))
			}
			for name := range read.Header() {
				if strings.Contains(strings.ToLower(name), "x-openstor-internal") {
					t.Fatalf("%s leaked internal metadata header %q", method, name)
				}
			}
		}

		// GET/HEAD without s3:GetObjectRetention must not expose lock headers
		// or internal event-hold state.
		readOnly := objectLockSecurityUser(t, obj, "event-hold-read-only", bucket, "s3:GetObject")
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			denied := eventHoldGetObject(t, router, method, bucket, "event-default", readOnly)
			if denied.Code != http.StatusOK {
				t.Fatalf("%s without retention permission = %d: %s", method, denied.Code, denied.Body.String())
			}
			for _, name := range []string{
				"X-Amz-Object-Lock-Mode",
				"X-Amz-Object-Lock-Retain-Until-Date",
				"X-Amz-Object-Lock-Event-Hold",
				"X-Amz-Object-Lock-Event-Hold-Duration-Days",
				"X-Amz-Object-Lock-Event-Hold-Duration-Years",
				"X-Amz-Object-Lock-Legal-Hold",
			} {
				if got := getPartWireHeader(denied.Header(), name); got != "" {
					t.Fatalf("%s leaked %s=%q without GetObjectRetention", method, name, got)
				}
			}
			for name := range denied.Header() {
				if strings.Contains(strings.ToLower(name), "x-openstor-internal") {
					t.Fatalf("%s leaked internal metadata header %q", method, name)
				}
			}
		}
	}, nil)
}

func TestEventHoldExplicitFloorInheritanceSuppressionAndYears(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "event-hold-explicit-suppress"
		config := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days><DefaultEventHold><Days>5</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`
		setupEventHoldBucket(t, obj, backend, bucket, config)
		ctx := context.Background()

		floor := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
		put := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/explicit-floor", "explicit floor", credentials, http.Header{
			"X-Amz-Object-Lock-Mode":                     {"COMPLIANCE"},
			"X-Amz-Object-Lock-Event-Hold":               {"ON"},
			"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"2"},
			"X-Amz-Object-Lock-Retain-Until-Date":        {floor.Format(time.RFC3339)},
		})
		if put.Code != http.StatusOK {
			t.Fatalf("explicit floor PUT = %d: %s", put.Code, put.Body.String())
		}
		info, err := obj.GetObjectInfo(ctx, bucket, "explicit-floor", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		state, ok, _ := eventHoldMetadata(info)
		if !ok || state.Mode != objectlock.RetCompliance || !state.ExplicitMin.Equal(floor) || !state.HighWater.Equal(floor) {
			t.Fatalf("explicit floor state = %+v, present=%v metadata=%#v", state, ok, info.UserDefined)
		}

		// Explicit date below now+duration is rejected at placement and creates nothing.
		tooSoon := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
		bad := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/too-soon", "bad", credentials, http.Header{
			"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
			"X-Amz-Object-Lock-Event-Hold":               {"ON"},
			"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"10"},
			"X-Amz-Object-Lock-Retain-Until-Date":        {tooSoon.Format(time.RFC3339)},
		})
		if bad.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, bad) != "InvalidRequest" {
			t.Fatalf("below-floor PUT = %d: %s", bad.Code, bad.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "too-soon", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("rejected below-floor PUT created object: %v", err)
		}

		// Any Object Lock header suppresses the entire bucket default.
		for _, tc := range []struct {
			name    string
			key     string
			headers http.Header
		}{
			{
				name:    "legal-hold-only",
				key:     "suppress-legal-hold",
				headers: http.Header{"X-Amz-Object-Lock-Legal-Hold": {"ON"}},
			},
			{
				name: "fixed-only",
				key:  "suppress-fixed",
				headers: http.Header{
					"X-Amz-Object-Lock-Mode":              {"GOVERNANCE"},
					"X-Amz-Object-Lock-Retain-Until-Date": {time.Now().UTC().Add(10 * 24 * time.Hour).Format(time.RFC3339)},
				},
			},
			{
				name: "off-explicit-fixed",
				key:  "suppress-off-fixed",
				headers: http.Header{
					"X-Amz-Object-Lock-Mode":              {"GOVERNANCE"},
					"X-Amz-Object-Lock-Event-Hold":        {"OFF"},
					"X-Amz-Object-Lock-Retain-Until-Date": {time.Now().UTC().Add(10 * 24 * time.Hour).Format(time.RFC3339)},
				},
			},
		} {
			resp := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+tc.key, "suppress", credentials, tc.headers)
			if resp.Code != http.StatusOK {
				t.Fatalf("%s PUT = %d: %s", tc.name, resp.Code, resp.Body.String())
			}
			current, err := obj.GetObjectInfo(ctx, bucket, tc.key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			state, hasState, _ := eventHoldMetadata(current)
			if tc.name == "legal-hold-only" {
				if hasState || current.UserDefined["x-amz-object-lock-mode"] != "" || current.UserDefined["x-amz-object-lock-retain-until-date"] != "" {
					t.Fatalf("legal hold inherited bucket default: %#v", current.UserDefined)
				}
				if objectlock.GetObjectLegalHoldMeta(current.UserDefined).Status != objectlock.LegalHoldOn {
					t.Fatalf("legal hold not stored: %#v", current.UserDefined)
				}
			}
			if tc.name == "fixed-only" {
				if hasState {
					t.Fatalf("explicit fixed retention inherited event default: %+v %#v", state, current.UserDefined)
				}
				if current.UserDefined["x-amz-object-lock-mode"] != "GOVERNANCE" {
					t.Fatalf("fixed mode missing: %#v", current.UserDefined)
				}
			}
			if tc.name == "off-explicit-fixed" && hasState && state.State != "OFF" {
				t.Fatalf("explicit OFF round-trip state = %+v", state)
			}
		}

		// Event duration headers without state are malformed and create nothing.
		malformed := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/duration-only", "bad", credentials, http.Header{
			"X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1"},
		})
		if malformed.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, malformed) != "InvalidRequest" {
			t.Fatalf("duration-only PUT = %d: %s", malformed.Code, malformed.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "duration-only", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("malformed duration-only PUT created object: %v", err)
		}

		// Years convert exactly to 365 days for state, retention date, and condition values.
		before := time.Now().UTC()
		years := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/years", "years", credentials, http.Header{
			"X-Amz-Object-Lock-Mode":                      {"GOVERNANCE"},
			"X-Amz-Object-Lock-Event-Hold":                {"ON"},
			"X-Amz-Object-Lock-Event-Hold-Duration-Years": {"2"},
		})
		if years.Code != http.StatusOK {
			t.Fatalf("years PUT = %d: %s", years.Code, years.Body.String())
		}
		yearInfo, err := obj.GetObjectInfo(ctx, bucket, "years", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		yearState, ok, _ := eventHoldMetadata(yearInfo)
		if !ok || yearState.Duration.Years == nil || *yearState.Duration.Years != 2 {
			t.Fatalf("year state = %+v, %#v", yearState, yearInfo.UserDefined)
		}
		wantYears := before.Add(730 * 24 * time.Hour)
		if yearState.HighWater.Before(wantYears.Add(-time.Minute)) || yearState.HighWater.After(wantYears.Add(2*time.Minute)) {
			t.Fatalf("two-year high-water = %s, want near %s", yearState.HighWater, wantYears)
		}
		yearRetention := decodeEventHoldRetention(t, eventHoldRetentionRequest(t, http.MethodGet, bucket, "years", yearInfo.VersionID, "", credentials, nil))
		if yearRetention.EventHoldDuration == nil || yearRetention.EventHoldDuration.Years == nil || *yearRetention.EventHoldDuration.Years != 2 {
			t.Fatalf("year retention = %+v", yearRetention)
		}
	}, nil)
}

func TestEventHoldPutObjectRetentionTransitions(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "event-hold-retention-transitions"
		setupEventHoldBucket(t, obj, backend, bucket, eventHoldEnabledConfig)
		ctx := context.Background()
		put := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/transition", "transition payload", credentials, http.Header{
			"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
			"X-Amz-Object-Lock-Event-Hold":               {"ON"},
			"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"10"},
		})
		if put.Code != http.StatusOK {
			t.Fatalf("create event hold object = %d: %s", put.Code, put.Body.String())
		}
		info, err := obj.GetObjectInfo(ctx, bucket, "transition", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		versionID := info.VersionID
		if versionID == "" {
			versionID = types.NullVersionID
		}
		initial := decodeEventHoldRetention(t, eventHoldRetentionRequest(t, http.MethodGet, bucket, "transition", versionID, "", credentials, nil))

		// ON -> ON shortening keeps the old effective date as high-water.
		shortenBody := `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>2</Days></EventHoldDuration></Retention>`
		shortenAt := time.Now().UTC()
		shorten := eventHoldRetentionRequest(t, http.MethodPut, bucket, "transition", versionID, shortenBody, credentials, nil)
		if shorten.Code != http.StatusNoContent {
			t.Fatalf("shortening retention update = %d: %s", shorten.Code, shorten.Body.String())
		}
		shortInfo, err := obj.GetObjectInfo(ctx, bucket, "transition", types.ObjectOptions{VersionID: versionID})
		if err != nil {
			t.Fatal(err)
		}
		shortState, ok, _ := eventHoldMetadata(shortInfo)
		if !ok || shortState.State != "ON" || shortState.Duration.Days == nil || *shortState.Duration.Days != 2 {
			t.Fatalf("shortened state = %+v, present=%v metadata=%#v", shortState, ok, shortInfo.UserDefined)
		}
		shortRetention := decodeEventHoldRetention(t, eventHoldRetentionRequest(t, http.MethodGet, bucket, "transition", versionID, "", credentials, nil))
		if shortRetention.RetainUntilDate.Before(initial.RetainUntilDate) || shortRetention.RetainUntilDate.Before(shortenAt.Add(8*24*time.Hour)) {
			t.Fatalf("shortening moved retention backwards: initial=%s after=%s now=%s", initial.RetainUntilDate, shortRetention.RetainUntilDate, shortenAt)
		}

		// Extension advances the effective date.
		extendBody := `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>30</Days></EventHoldDuration></Retention>`
		extendAt := time.Now().UTC()
		extend := eventHoldRetentionRequest(t, http.MethodPut, bucket, "transition", versionID, extendBody, credentials, nil)
		if extend.Code != http.StatusNoContent {
			t.Fatalf("extension retention update = %d: %s", extend.Code, extend.Body.String())
		}
		extended := decodeEventHoldRetention(t, eventHoldRetentionRequest(t, http.MethodGet, bucket, "transition", versionID, "", credentials, nil))
		if extended.RetainUntilDate.Before(extendAt.Add(29*24*time.Hour)) || extended.RetainUntilDate.Before(shortRetention.RetainUntilDate) {
			t.Fatalf("extension did not extend: %s", extended.RetainUntilDate)
		}

		// ON -> OFF finalizes a fixed final retention date.
		releaseBody := `<Retention><EventHold>OFF</EventHold></Retention>`
		releaseAt := time.Now().UTC()
		release := eventHoldRetentionRequest(t, http.MethodPut, bucket, "transition", versionID, releaseBody, credentials, nil)
		if release.Code != http.StatusNoContent {
			t.Fatalf("OFF release = %d: %s", release.Code, release.Body.String())
		}
		releasedInfo, err := obj.GetObjectInfo(ctx, bucket, "transition", types.ObjectOptions{VersionID: versionID})
		if err != nil {
			t.Fatal(err)
		}
		releasedState, ok, _ := eventHoldMetadata(releasedInfo)
		if !ok || releasedState.State != "OFF" || releasedState.ReleasedAt.Before(releaseAt.Add(-time.Minute)) || releasedState.HighWater.Before(releaseAt.Add(29*24*time.Hour)) {
			t.Fatalf("released state = %+v metadata=%#v", releasedState, releasedInfo.UserDefined)
		}
		released := decodeEventHoldRetention(t, eventHoldRetentionRequest(t, http.MethodGet, bucket, "transition", versionID, "", credentials, nil))
		if released.EventHold != "OFF" || released.RetainUntilDate.Before(releasedState.HighWater.Add(-time.Second)) || released.RetainUntilDate.After(releasedState.HighWater.Add(time.Second)) {
			t.Fatalf("released GET retention = %+v, state=%+v", released, releasedState)
		}
		if releasedInfo.UserDefined["x-amz-object-lock-mode"] != "GOVERNANCE" || releasedInfo.UserDefined["x-amz-object-lock-retain-until-date"] == "" {
			t.Fatalf("ON->OFF did not store fixed retention: %#v", releasedInfo.UserDefined)
		}

		// OFF -> ON clears stale release state and carries final date as floor.
		reactivateBody := `<Retention><Mode>COMPLIANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>5</Days></EventHoldDuration></Retention>`
		reactivate := eventHoldRetentionRequest(t, http.MethodPut, bucket, "transition", versionID, reactivateBody, credentials, nil)
		if reactivate.Code != http.StatusNoContent {
			t.Fatalf("OFF->ON = %d: %s", reactivate.Code, reactivate.Body.String())
		}
		reactInfo, err := obj.GetObjectInfo(ctx, bucket, "transition", types.ObjectOptions{VersionID: versionID})
		if err != nil {
			t.Fatal(err)
		}
		reactState, ok, _ := eventHoldMetadata(reactInfo)
		if !ok || reactState.State != "ON" || reactState.Mode != objectlock.RetCompliance ||
			!reactState.ReleasedAt.IsZero() || reactState.ExplicitMin.Before(releasedState.HighWater.Add(-time.Second)) ||
			reactState.HighWater.Before(releasedState.HighWater.Add(-time.Second)) ||
			reactState.Duration.Days == nil || *reactState.Duration.Days != 5 {
			t.Fatalf("OFF->ON state = %+v, prior final=%s metadata=%#v", reactState, releasedState.HighWater, reactInfo.UserDefined)
		}

		// Invalid transitions fail closed with typed S3 InvalidRequest, not MalformedXML,
		// and leave stored state untouched.
		beforeInvalid := reactInfo.UserDefined[eventHoldMetadataKey]
		for _, tc := range []struct {
			name string
			body string
		}{
			{name: "off-on-missing-mode-duration", body: `<Retention><EventHold>ON</EventHold></Retention>`},
			{name: "on-duration-without-mode", body: `<Retention><EventHold>ON</EventHold><EventHoldDuration><Days>1</Days></EventHoldDuration></Retention>`},
			{name: "oo-both-units", body: `<Retention><Mode>COMPLIANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>1</Days><Years>1</Years></EventHoldDuration></Retention>`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resp := eventHoldRetentionRequest(t, http.MethodPut, bucket, "transition", versionID, tc.body, credentials, nil)
				if resp.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, resp) != "InvalidRequest" {
					t.Fatalf("invalid transition = %d: %s", resp.Code, resp.Body.String())
				}
				current, err := obj.GetObjectInfo(ctx, bucket, "transition", types.ObjectOptions{VersionID: versionID})
				if err != nil {
					t.Fatal(err)
				}
				if current.UserDefined[eventHoldMetadataKey] != beforeInvalid {
					t.Fatalf("invalid transition mutated event state: %s -> %s", beforeInvalid, current.UserDefined[eventHoldMetadataKey])
				}
			})
		}
		{
			// OFF without an active ON is rejected after release; verify with a fresh object.
			freshKey := "fresh-release"
			freshPut := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+freshKey, "fresh", credentials, http.Header{
				"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
				"X-Amz-Object-Lock-Event-Hold":               {"ON"},
				"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"1"},
			})
			if freshPut.Code != http.StatusOK {
				t.Fatalf("fresh event object = %d: %s", freshPut.Code, freshPut.Body.String())
			}
			freshInfo, err := obj.GetObjectInfo(ctx, bucket, freshKey, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			release := eventHoldRetentionRequest(t, http.MethodPut, bucket, freshKey, freshInfo.VersionID, releaseBody, credentials, nil)
			if release.Code != http.StatusNoContent {
				t.Fatalf("first release = %d: %s", release.Code, release.Body.String())
			}
			second := eventHoldRetentionRequest(t, http.MethodPut, bucket, freshKey, freshInfo.VersionID, releaseBody, credentials, nil)
			if second.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, second) != "InvalidRequest" {
				t.Fatalf("second OFF release = %d: %s", second.Code, second.Body.String())
			}
		}

		// Fresh handler instance reading the persisted metadata behaves identically.
		freshAPI := testHandlerWithObjectAPI(func() types.ObjectLayer { return obj })
		restarted := decodeEventHoldRetention(t, eventHoldRetentionRequestWithAPI(freshAPI, t, http.MethodGet, bucket, "transition", versionID, "", credentials, nil))
		if restarted.EventHold != "ON" || restarted.Mode != objectlock.RetCompliance || restarted.EventHoldDuration == nil ||
			restarted.EventHoldDuration.Days == nil || *restarted.EventHoldDuration.Days != 5 {
			t.Fatalf("restarted GET retention = %+v", restarted)
		}
	}, nil)
}

func TestEventHoldDeleteBulkGovernanceComplianceLegalHold(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "event-hold-delete-paths"
		setupEventHoldBucket(t, obj, backend, bucket, eventHoldEnabledConfig)
		ctx := context.Background()
		putEvent := func(key, mode string, legalHold bool) types.ObjectInfo {
			t.Helper()
			headers := http.Header{
				"X-Amz-Object-Lock-Mode":                     {mode},
				"X-Amz-Object-Lock-Event-Hold":               {"ON"},
				"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"5"},
			}
			if legalHold {
				headers.Set("X-Amz-Object-Lock-Legal-Hold", "ON")
			}
			resp := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, key+" payload", credentials, headers)
			if resp.Code != http.StatusOK {
				t.Fatalf("create %s = %d: %s", key, resp.Code, resp.Body.String())
			}
			info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		deleteVersion := func(key, versionID string, user auth.Credentials, bypass bool) *httptest.ResponseRecorder {
			t.Helper()
			headers := make(http.Header)
			if bypass {
				headers.Set(xhttp.AmzObjectLockBypassGovernance, "true")
			}
			target := "http://openstor.test/" + bucket + "/" + key + "?versionId=" + url.QueryEscape(versionID)
			return serveEventHoldRequest(t, router, http.MethodDelete, target, "", user, headers)
		}
		remaining := func(key, versionID string) bool {
			_, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: versionID})
			return err == nil
		}

		deleteOnly := objectLockSecurityUser(t, obj, "event-delete-only", bucket, "s3:DeleteObject", "s3:DeleteObjectVersion")
		deleteBypass := objectLockSecurityUser(t, obj, "event-delete-bypass", bucket, "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention")
		all := append([]string{"s3:DeleteObject", "s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"}, "s3:GetObject")

		gov := putEvent("gov-event", "GOVERNANCE", false)
		denied := deleteVersion("gov-event", gov.VersionID, deleteOnly, false)
		if denied.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, denied) != "InvalidRequest" {
			t.Fatalf("governance delete without bypass = %d: %s", denied.Code, denied.Body.String())
		}
		if !remaining("gov-event", gov.VersionID) {
			t.Fatal("denied governance delete removed object")
		}
		unauthorizedBypass := deleteVersion("gov-event", gov.VersionID, deleteOnly, true)
		if unauthorizedBypass.Code != http.StatusForbidden || objectLockSecurityErrorCode(t, unauthorizedBypass) != "AccessDenied" {
			t.Fatalf("unauthorized governance bypass = %d: %s", unauthorizedBypass.Code, unauthorizedBypass.Body.String())
		}
		if !remaining("gov-event", gov.VersionID) {
			t.Fatal("unauthorized governance bypass removed object")
		}
		allowed := deleteVersion("gov-event", gov.VersionID, deleteBypass, true)
		if allowed.Code != http.StatusNoContent {
			t.Fatalf("authorized governance bypass = %d: %s", allowed.Code, allowed.Body.String())
		}
		if remaining("gov-event", gov.VersionID) {
			t.Fatal("authorized governance bypass did not delete object")
		}

		comp := putEvent("comp-event", "COMPLIANCE", false)
		compDenied := deleteVersion("comp-event", comp.VersionID, deleteBypass, true)
		if compDenied.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, compDenied) != "InvalidRequest" {
			t.Fatalf("compliance bypass delete = %d: %s", compDenied.Code, compDenied.Body.String())
		}
		if !remaining("comp-event", comp.VersionID) {
			t.Fatal("compliance object was deleted with bypass")
		}

		legal := putEvent("legal-event", "GOVERNANCE", true)
		legalDenied := deleteVersion("legal-event", legal.VersionID, deleteBypass, true)
		if legalDenied.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, legalDenied) != "InvalidRequest" {
			t.Fatalf("legal hold delete = %d: %s", legalDenied.Code, legalDenied.Body.String())
		}
		if !remaining("legal-event", legal.VersionID) {
			t.Fatal("legal hold object was deleted")
		}

		govBulk := putEvent("gov-bulk", "GOVERNANCE", false)
		free := func(key string) types.ObjectInfo {
			resp := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, "free", credentials, nil)
			if resp.Code != http.StatusOK {
				t.Fatalf("put free %s = %d: %s", key, resp.Code, resp.Body.String())
			}
			info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		freeInfo := free("free-bulk")
		body := "<Delete>" +
			deleteItemXML("gov-bulk", "", govBulk.VersionID) +
			deleteItemXML("comp-event", "", comp.VersionID) +
			deleteItemXML("legal-event", "", legal.VersionID) +
			deleteItemXML("free-bulk", "", freeInfo.VersionID) +
			"</Delete>"
		result := serveModernDeleteBatch(t, router, bucket, body, deleteBypass, http.Header{xhttp.AmzObjectLockBypassGovernance: {"true"}})
		if len(result.DeletedObjects) != 2 {
			t.Fatalf("bulk Deleted = %+v, want gov-bulk and free-bulk", result.DeletedObjects)
		}
		if len(result.Errors) != 2 || result.Errors[0].Key != "comp-event" || result.Errors[1].Key != "legal-event" {
			t.Fatalf("bulk Errors = %+v, want comp-event and legal-event", result.Errors)
		}
		for _, errEntry := range result.Errors {
			if errEntry.Code != currentHandler().errorCodes().ToAPIErr(ErrObjectLocked).Code {
				t.Fatalf("bulk error code = %q, want ObjectLocked code", errEntry.Code)
			}
		}
		if !remaining("comp-event", comp.VersionID) || !remaining("legal-event", legal.VersionID) {
			t.Fatalf("bulk delete removed protected object: compVersion=%q legalVersion=%q result=%+v", comp.VersionID, legal.VersionID, result)
		}
		if remaining("gov-bulk", govBulk.VersionID) || remaining("free-bulk", freeInfo.VersionID) {
			t.Fatal("bulk delete failed to remove authorized object")
		}
		_ = all

		// Unversioned bulk delete without VersionId must still enforce event hold.
		unversioned := "event-hold-unversioned-delete"
		if err := obj.MakeBucketWithLocation(ctx, unversioned, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		unversionedConfig := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><DefaultEventHold><Days>1</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`
		if err := globalBucketMetadataSys.Update(unversioned, objectLockConfig, []byte(unversionedConfig)); err != nil {
			t.Fatal(err)
		}
		created := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+unversioned+"/locked", "unversioned locked", credentials, http.Header{
			"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
			"X-Amz-Object-Lock-Event-Hold":               {"ON"},
			"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"5"},
		})
		if created.Code != http.StatusOK {
			t.Fatalf("create unversioned locked = %d: %s", created.Code, created.Body.String())
		}
		singleDenied := serveEventHoldRequest(t, router, http.MethodDelete, "http://openstor.test/"+unversioned+"/locked", "", deleteBypass, nil)
		if singleDenied.Code == http.StatusNoContent {
			t.Fatalf("unversioned delete without bypass succeeded: %s", singleDenied.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, unversioned, "locked", types.ObjectOptions{}); err != nil {
			t.Fatalf("denied unversioned single delete removed object: %v", err)
		}
		bulkNoVersion := serveModernDeleteBatch(t, router, unversioned, "<Delete>"+deleteItemXML("locked", "", "")+"</Delete>", credentials, nil)
		if len(bulkNoVersion.DeletedObjects) != 0 || len(bulkNoVersion.Errors) != 1 || bulkNoVersion.Errors[0].Key != "locked" {
			t.Fatalf("unversioned bulk delete without bypass = %+v", bulkNoVersion)
		}
		if _, err := obj.GetObjectInfo(ctx, unversioned, "locked", types.ObjectOptions{}); err != nil {
			t.Fatalf("denied unversioned bulk delete removed object: %v", err)
		}
	}, nil)
}

func TestEventHoldSideEffectFreeReadsAndCopyNonDisclosure(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "event-hold-read-side-effect"
		setupEventHoldBucket(t, obj, backend, bucket, eventHoldEnabledConfig)
		ctx := context.Background()
		put := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/source", "source payload", credentials, http.Header{
			"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
			"X-Amz-Object-Lock-Event-Hold":               {"ON"},
			"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"5"},
		})
		if put.Code != http.StatusOK {
			t.Fatalf("create source = %d: %s", put.Code, put.Body.String())
		}
		info, err := obj.GetObjectInfo(ctx, bucket, "source", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		storedBefore := info.UserDefined[eventHoldMetadataKey]
		if storedBefore == "" {
			t.Fatalf("missing event state: %#v", info.UserDefined)
		}
		for i := 0; i < 3; i++ {
			if resp := eventHoldGetObject(t, router, http.MethodGet, bucket, "source", credentials); resp.Code != http.StatusOK {
				t.Fatalf("GET source = %d: %s", resp.Code, resp.Body.String())
			}
			if resp := eventHoldGetObject(t, router, http.MethodHead, bucket, "source", credentials); resp.Code != http.StatusOK {
				t.Fatalf("HEAD source = %d: %s", resp.Code, resp.Body.String())
			}
			if resp := eventHoldRetentionRequest(t, http.MethodGet, bucket, "source", info.VersionID, "", credentials, nil); resp.Code != http.StatusOK {
				t.Fatalf("GET retention = %d: %s", resp.Code, resp.Body.String())
			}
		}
		after, err := obj.GetObjectInfo(ctx, bucket, "source", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if after.UserDefined[eventHoldMetadataKey] != storedBefore {
			t.Fatalf("reads mutated stored event state: %s -> %s", storedBefore, after.UserDefined[eventHoldMetadataKey])
		}
		// Cross-object copy must not leak source event-hold state.
		copyResp := copyTestRequest(t, router, credentials, "/"+bucket+"/copy", map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/source",
		})
		if copyResp.Code != http.StatusOK || strings.Contains(copyResp.Body.String(), "<Error>") {
			t.Fatalf("cross copy = %d: %s", copyResp.Code, copyResp.Body.String())
		}
		copied, err := obj.GetObjectInfo(ctx, bucket, "copy", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, hasState, raw := eventHoldMetadata(copied); hasState {
			t.Fatalf("cross copy leaked source event-hold state: %s", raw)
		}
		for key := range copied.UserDefined {
			if strings.EqualFold(key, eventHoldMetadataKey) || strings.Contains(strings.ToLower(key), "x-openstor-internal-encrypted") {
				t.Fatalf("cross copy leaked internal metadata %q", key)
			}
		}
	}, nil)
}

func TestEventHoldMultipartInitiationAndCompletion(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "event-hold-multipart"
		setupEventHoldBucket(t, obj, backend, bucket, eventHoldEnabledConfig)
		ctx := context.Background()
		invalid := serveEventHoldRequest(t, router, http.MethodPost, "http://openstor.test/"+bucket+"/bad-mp?uploads=", "", credentials, http.Header{
			"X-Amz-Object-Lock-Mode":       {"GOVERNANCE"},
			"X-Amz-Object-Lock-Event-Hold": {"ON"},
		})
		if invalid.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, invalid) != "InvalidRequest" {
			t.Fatalf("invalid multipart initiation = %d: %s", invalid.Code, invalid.Body.String())
		}
		client := multipartVersionClient{
			t: t, router: router, credentials: credentials, bucket: bucket,
			extraHeaders: map[string]string{
				"X-Amz-Object-Lock-Mode":                     "GOVERNANCE",
				"X-Amz-Object-Lock-Event-Hold":               "ON",
				"X-Amz-Object-Lock-Event-Hold-Duration-Days": "3",
			},
		}
		initiated, _ := client.create("mp", checksum.CRC64NVME, checksum.FULL_OBJECT, time.Time{})
		client.extraHeaders = nil
		part, _ := client.putPart("mp", initiated.UploadID, 1, checksum.CRC64NVME, checksum.FULL_OBJECT, []byte("multipart event hold payload"))
		complete := client.complete("mp", initiated.UploadID, checksum.CRC64NVME, checksum.FULL_OBJECT, []types.PartInfo{part}, nil)
		if complete.Code != http.StatusOK || strings.Contains(complete.Body.String(), "<Error>") {
			t.Fatalf("complete multipart = %d: %s", complete.Code, complete.Body.String())
		}
		info, err := obj.GetObjectInfo(ctx, bucket, "mp", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		state, ok, raw := eventHoldMetadata(info)
		if !ok || state.State != "ON" || state.Duration.Days == nil || *state.Duration.Days != 3 {
			t.Fatalf("completed multipart event state = %+v present=%v raw=%s metadata=%#v", state, ok, raw, info.UserDefined)
		}
		if !state.HighWater.After(time.Now().UTC().Add(70 * time.Hour)) {
			t.Fatalf("completed multipart high-water = %s", state.HighWater)
		}
		retention := decodeEventHoldRetention(t, eventHoldRetentionRequest(t, http.MethodGet, bucket, "mp", info.VersionID, "", credentials, nil))
		if retention.EventHold != "ON" || retention.EventHoldDuration == nil || retention.EventHoldDuration.Days == nil || *retention.EventHoldDuration.Days != 3 {
			t.Fatalf("completed multipart GET retention = %+v", retention)
		}
	}, nil)
}

func TestEventHoldCopyDefaultsAndClearDeletesState(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "event-hold-copy-default"
		setupEventHoldBucket(t, obj, backend, bucket, eventHoldEnabledConfig)
		ctx := context.Background()
		put := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/source", "source", credentials, http.Header{
			"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
			"X-Amz-Object-Lock-Event-Hold":               {"ON"},
			"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"5"},
		})
		if put.Code != http.StatusOK {
			t.Fatalf("put source = %d: %s", put.Code, put.Body.String())
		}
		// Configure destination default event-only; cross-copy creates new destination state.
		defaultConfig := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><DefaultEventHold><Days>2</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`
		if err := globalBucketMetadataSys.Update(bucket, objectLockConfig, []byte(defaultConfig)); err != nil {
			t.Fatal(err)
		}
		copyResp := copyTestRequest(t, router, credentials, "/"+bucket+"/copy-default", map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/source",
		})
		if copyResp.Code != http.StatusOK || strings.Contains(copyResp.Body.String(), "<Error>") {
			t.Fatalf("cross copy with default = %d: %s", copyResp.Code, copyResp.Body.String())
		}
		copied, err := obj.GetObjectInfo(ctx, bucket, "copy-default", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		state, ok, raw := eventHoldMetadata(copied)
		if !ok || state.Mode != objectlock.RetCompliance || state.State != "ON" || state.Duration.Days == nil || *state.Duration.Days != 2 {
			t.Fatalf("cross copy event state = %+v present=%v raw=%s", state, ok, raw)
		}

		// Self-copy without lock headers preserves source state instead of merging defaults.
		source := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/self", "self", credentials, http.Header{
			"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
			"X-Amz-Object-Lock-Event-Hold":               {"ON"},
			"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"6"},
		})
		if source.Code != http.StatusOK {
			t.Fatalf("put self source = %d: %s", source.Code, source.Body.String())
		}
		selfResp := copyTestRequest(t, router, credentials, "/"+bucket+"/self", map[string]string{
			xhttp.AmzCopySource:        "/" + bucket + "/self",
			xhttp.AmzMetadataDirective: "REPLACE",
			"X-Amz-Meta-New":           "replacement",
		})
		if selfResp.Code != http.StatusOK || strings.Contains(selfResp.Body.String(), "<Error>") {
			t.Fatalf("self copy = %d: %s", selfResp.Code, selfResp.Body.String())
		}
		selfInfo, err := obj.GetObjectInfo(ctx, bucket, "self", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		selfState, ok, raw := eventHoldMetadata(selfInfo)
		if !ok || selfState.Mode != objectlock.RetGovernance || selfState.Duration.Days == nil || *selfState.Duration.Days != 6 {
			t.Fatalf("self copy event state = %+v present=%v raw=%s", selfState, ok, raw)
		}
		if selfInfo.UserDefined["X-Amz-Meta-New"] != "replacement" && selfInfo.UserDefined["x-amz-meta-new"] != "replacement" {
			t.Fatalf("self copy metadata replacement missing: %#v", selfInfo.UserDefined)
		}

		// Clear released fixed retention using governance bypass deletes internal state.
		putClear := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/clear", "clear", credentials, http.Header{
			"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
			"X-Amz-Object-Lock-Event-Hold":               {"ON"},
			"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"1"},
		})
		if putClear.Code != http.StatusOK {
			t.Fatalf("put clear object = %d: %s", putClear.Code, putClear.Body.String())
		}
		clearInfo, err := obj.GetObjectInfo(ctx, bucket, "clear", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		release := eventHoldRetentionRequest(t, http.MethodPut, bucket, "clear", clearInfo.VersionID, `<Retention><EventHold>OFF</EventHold></Retention>`, credentials, nil)
		if release.Code != http.StatusNoContent {
			t.Fatalf("release = %d: %s", release.Code, release.Body.String())
		}
		clearBody := `<Retention></Retention>`
		clearResp := eventHoldRetentionRequest(t, http.MethodPut, bucket, "clear", clearInfo.VersionID, clearBody, credentials, http.Header{xhttp.AmzObjectLockBypassGovernance: {"true"}})
		if clearResp.Code != http.StatusNoContent {
			t.Fatalf("clear released retention = %d: %s", clearResp.Code, clearResp.Body.String())
		}
		afterClear, err := obj.GetObjectInfo(ctx, bucket, "clear", types.ObjectOptions{VersionID: clearInfo.VersionID})
		if err != nil {
			t.Fatal(err)
		}
		if _, hasState, raw := eventHoldMetadata(afterClear); hasState {
			t.Fatalf("cleared retention left event state: %s", raw)
		}
		if afterClear.UserDefined["x-amz-object-lock-mode"] != "" || afterClear.UserDefined["x-amz-object-lock-retain-until-date"] != "" {
			t.Fatalf("cleared retention left static lock metadata: %#v", afterClear.UserDefined)
		}
	}, nil)
}

func TestEventHoldSelfCopyPreservesAuthoritativeState(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "event-hold-self-copy-preserve"
		setupEventHoldBucket(t, obj, backend, bucket, eventHoldEnabledConfig)
		ctx := context.Background()
		putEvent := func(key string, days string) types.ObjectInfo {
			t.Helper()
			resp := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, key+" payload", credentials, http.Header{
				"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
				"X-Amz-Object-Lock-Event-Hold":               {"ON"},
				"X-Amz-Object-Lock-Event-Hold-Duration-Days": {days},
			})
			if resp.Code != http.StatusOK {
				t.Fatalf("put event %s = %d: %s", key, resp.Code, resp.Body.String())
			}
			info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		selfCopy := func(key string) types.ObjectInfo {
			t.Helper()
			resp := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Self":          "replaced",
			})
			if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
				t.Fatalf("self-copy %s = %d: %s", key, resp.Code, resp.Body.String())
			}
			info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}

		// ON shortening retains the prior high-water; self-copy must not lower it
		// back to now + the shortened duration.
		initial := putEvent("short-on", "30")
		initialState, ok, _ := eventHoldMetadata(initial)
		if !ok || initialState.HighWater.Before(time.Now().UTC().Add(29*24*time.Hour)) {
			t.Fatalf("initial shortened-ON fixture = %+v", initialState)
		}
		shorten := eventHoldRetentionRequest(t, http.MethodPut, bucket, "short-on", initial.VersionID,
			`<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>2</Days></EventHoldDuration></Retention>`, credentials, nil)
		if shorten.Code != http.StatusNoContent {
			t.Fatalf("shorten ON retention = %d: %s", shorten.Code, shorten.Body.String())
		}
		beforeShortSelf, err := obj.GetObjectInfo(ctx, bucket, "short-on", types.ObjectOptions{VersionID: initial.VersionID})
		if err != nil {
			t.Fatal(err)
		}
		shortStateBefore, ok, rawBefore := eventHoldMetadata(beforeShortSelf)
		if !ok || shortStateBefore.Duration.Days == nil || *shortStateBefore.Duration.Days != 2 ||
			shortStateBefore.HighWater.Before(initialState.HighWater.Add(-time.Second)) {
			t.Fatalf("shortened state before self-copy = %+v raw=%s", shortStateBefore, rawBefore)
		}
		afterShortSelf := selfCopy("short-on")
		shortStateAfter, ok, rawAfter := eventHoldMetadata(afterShortSelf)
		if !ok || !shortStateAfter.HighWater.Equal(shortStateBefore.HighWater) || rawAfter != rawBefore {
			t.Fatalf("self-copy lowered shortened ON high-water: before=%+v raw=%s after=%+v raw=%s", shortStateBefore, rawBefore, shortStateAfter, rawAfter)
		}
		if want := shortStateBefore.HighWater.UTC().Format(iso8601TimeFormat); afterShortSelf.UserDefined["x-amz-object-lock-retain-until-date"] != want {
			t.Fatalf("self-copy lowered static ON retain-until: %q, want %s", afterShortSelf.UserDefined["x-amz-object-lock-retain-until-date"], want)
		}

		// Released OFF state must keep its final date and release timestamp.
		releasedInfo := putEvent("off-released", "10")
		release := eventHoldRetentionRequest(t, http.MethodPut, bucket, "off-released", releasedInfo.VersionID, `<Retention><EventHold>OFF</EventHold></Retention>`, credentials, nil)
		if release.Code != http.StatusNoContent {
			t.Fatalf("release OFF = %d: %s", release.Code, release.Body.String())
		}
		offBeforeInfo, err := obj.GetObjectInfo(ctx, bucket, "off-released", types.ObjectOptions{VersionID: releasedInfo.VersionID})
		if err != nil {
			t.Fatal(err)
		}
		offBefore, ok, offRawBefore := eventHoldMetadata(offBeforeInfo)
		if !ok || offBefore.State != "OFF" || offBefore.ReleasedAt.IsZero() || offBefore.HighWater.IsZero() {
			t.Fatalf("released OFF state = %+v raw=%s", offBefore, offRawBefore)
		}
		offAfterInfo := selfCopy("off-released")
		offAfter, ok, offRawAfter := eventHoldMetadata(offAfterInfo)
		if !ok || !offAfter.HighWater.Equal(offBefore.HighWater) || !offAfter.ReleasedAt.Equal(offBefore.ReleasedAt) || offRawAfter != offRawBefore {
			t.Fatalf("self-copy rewrote released OFF state: before=%+v raw=%s after=%+v raw=%s", offBefore, offRawBefore, offAfter, offRawAfter)
		}

		// Empty-duration explicit fixed OFF state must not be replaced with now
		// or extended by now + duration on self-copy.
		plain := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/off-empty", "plain payload", credentials, nil)
		if plain.Code != http.StatusOK {
			t.Fatalf("put plain OFF target = %d: %s", plain.Code, plain.Body.String())
		}
		plainInfo, err := obj.GetObjectInfo(ctx, bucket, "off-empty", types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		fixedDate := time.Now().UTC().Add(45 * 24 * time.Hour).Truncate(time.Second)
		offBody := `<Retention><Mode>GOVERNANCE</Mode><EventHold>OFF</EventHold><RetainUntilDate>` + fixedDate.Format(time.RFC3339) + `</RetainUntilDate></Retention>`
		setOff := eventHoldRetentionRequest(t, http.MethodPut, bucket, "off-empty", plainInfo.VersionID, offBody, credentials, nil)
		if setOff.Code != http.StatusNoContent {
			t.Fatalf("set explicit OFF = %d: %s", setOff.Code, setOff.Body.String())
		}
		emptyBeforeInfo, err := obj.GetObjectInfo(ctx, bucket, "off-empty", types.ObjectOptions{VersionID: plainInfo.VersionID})
		if err != nil {
			t.Fatal(err)
		}
		emptyBefore, ok, emptyRawBefore := eventHoldMetadata(emptyBeforeInfo)
		if !ok || emptyBefore.State != "OFF" || emptyBefore.Duration.Days != nil || emptyBefore.Duration.Years != nil ||
			!emptyBefore.HighWater.Equal(fixedDate) || emptyBefore.ReleasedAt.IsZero() {
			t.Fatalf("empty-duration OFF state = %+v raw=%s", emptyBefore, emptyRawBefore)
		}
		emptyAfterInfo := selfCopy("off-empty")
		emptyAfter, ok, emptyRawAfter := eventHoldMetadata(emptyAfterInfo)
		if !ok || !emptyAfter.HighWater.Equal(fixedDate) || !emptyAfter.ReleasedAt.Equal(emptyBefore.ReleasedAt) ||
			emptyAfter.Duration.Days != nil || emptyAfter.Duration.Years != nil || emptyRawAfter != emptyRawBefore {
			t.Fatalf("self-copy rewrote empty-duration OFF state: before=%+v raw=%s after=%+v raw=%s", emptyBefore, emptyRawBefore, emptyAfter, emptyRawAfter)
		}
		if want := fixedDate.Format(iso8601TimeFormat); emptyAfterInfo.UserDefined["x-amz-object-lock-retain-until-date"] != want {
			t.Fatalf("self-copy changed empty-duration OFF static date: %q, want %s", emptyAfterInfo.UserDefined["x-amz-object-lock-retain-until-date"], want)
		}
	}, nil)
}

func TestEventHoldReadHeadersSurviveMissingOrInvalidStaticMode(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "event-hold-read-static-edge"
		setupEventHoldBucket(t, obj, backend, bucket, eventHoldEnabledConfig)
		ctx := context.Background()
		plainRead := objectLockSecurityUser(t, obj, "event-read-edge-plain", bucket, "s3:GetObject")
		retentionRead := objectLockSecurityUser(t, obj, "event-read-edge-retention", bucket, "s3:GetObject", "s3:GetObjectRetention")

		for _, tc := range []struct {
			name       string
			key        string
			mutateMeta map[string]string
		}{
			{name: "missing-static-mode", key: "missing-static", mutateMeta: map[string]string{
				strings.ToLower(xhttp.AmzObjectLockMode):            "",
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): "",
			}},
			{name: "invalid-static-mode", key: "invalid-static", mutateMeta: map[string]string{
				strings.ToLower(xhttp.AmzObjectLockMode): "NOT_A_MODE",
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				put := serveEventHoldRequest(t, router, http.MethodPut, "http://openstor.test/"+bucket+"/"+tc.key, "dynamic payload", credentials, http.Header{
					"X-Amz-Object-Lock-Mode":                     {"GOVERNANCE"},
					"X-Amz-Object-Lock-Event-Hold":               {"ON"},
					"X-Amz-Object-Lock-Event-Hold-Duration-Days": {"5"},
				})
				if put.Code != http.StatusOK {
					t.Fatalf("put = %d: %s", put.Code, put.Body.String())
				}
				info, err := obj.GetObjectInfo(ctx, bucket, tc.key, types.ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				beforeState, ok, _ := eventHoldMetadata(info)
				if !ok || beforeState.HighWater.IsZero() {
					t.Fatalf("fixture missing event state: %#v", info.UserDefined)
				}
				if _, err = obj.PutObjectMetadata(ctx, bucket, tc.key, types.ObjectOptions{
					VersionID:   info.VersionID,
					UserDefined: tc.mutateMeta,
				}); err != nil {
					t.Fatalf("mutate static lock metadata: %v", err)
				}

				for _, method := range []string{http.MethodGet, http.MethodHead} {
					allowed := eventHoldGetObject(t, router, method, bucket, tc.key, retentionRead)
					if allowed.Code != http.StatusOK {
						t.Fatalf("%s authorized = %d: %s", method, allowed.Code, allowed.Body.String())
					}
					if got := getPartWireHeader(allowed.Header(), "X-Amz-Object-Lock-Event-Hold"); got != "ON" {
						t.Fatalf("%s event-hold = %q, want ON", method, got)
					}
					if got := getPartWireHeader(allowed.Header(), "X-Amz-Object-Lock-Event-Hold-Duration-Days"); got != "5" {
						t.Fatalf("%s event duration = %q, want 5", method, got)
					}
					if got := getPartWireHeader(allowed.Header(), "X-Amz-Object-Lock-Mode"); got != "GOVERNANCE" {
						t.Fatalf("%s mode = %q, want GOVERNANCE", method, got)
					}
					if got := getPartWireHeader(allowed.Header(), "X-Amz-Object-Lock-Retain-Until-Date"); got == "" {
						t.Fatalf("%s missing computed retain-until header", method)
					}
					for name := range allowed.Header() {
						if strings.Contains(strings.ToLower(name), "x-openstor-internal") {
							t.Fatalf("%s leaked internal metadata header %q", method, name)
						}
					}
					denied := eventHoldGetObject(t, router, method, bucket, tc.key, plainRead)
					if denied.Code != http.StatusOK {
						t.Fatalf("%s plain = %d: %s", method, denied.Code, denied.Body.String())
					}
					for _, name := range []string{
						"X-Amz-Object-Lock-Mode",
						"X-Amz-Object-Lock-Retain-Until-Date",
						"X-Amz-Object-Lock-Event-Hold",
						"X-Amz-Object-Lock-Event-Hold-Duration-Days",
					} {
						if got := getPartWireHeader(denied.Header(), name); got != "" {
							t.Fatalf("%s plain leaked %s=%q", method, name, got)
						}
					}
				}
			})
		}

		// GetPart computes the same dynamic headers from authoritative event state
		// even when static mode metadata is missing, and hides them without permission.
		state, err := objectlock.NewEventHoldState(objectlock.RetGovernance, objectlock.EventHoldDuration{Days: func() *uint64 { v := uint64(5); return &v }()}, time.Time{}, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := state.Encode()
		if err != nil {
			t.Fatal(err)
		}
		getPartMeta := map[string]string{strings.ToLower(eventHoldMetadataKey): encoded}
		uploadID, payload, part := initGetPartWireUpload(t, obj, bucket, "dynamic-part", types.ObjectOptions{UserDefined: getPartMeta})
		completeGetPartWireUpload(t, obj, bucket, "dynamic-part", uploadID, part, types.ObjectOptions{UserDefined: getPartMeta})

		response := serveGetPartWireRequest(t, router, getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "dynamic-part", uploadID, 1, nil), retentionRead, nil))
		if response.Code != http.StatusOK || response.Body.String() != payload {
			t.Fatalf("retention GetPart = %d %q: %s", response.Code, response.Body.String(), response.Body.String())
		}
		if got := getPartWireHeader(response.Header(), "X-Amz-Object-Lock-Event-Hold"); got != "ON" {
			t.Fatalf("retention GetPart event-hold = %q, want ON", got)
		}
		if got := getPartWireHeader(response.Header(), "X-Amz-Object-Lock-Event-Hold-Duration-Days"); got != "5" {
			t.Fatalf("retention GetPart duration = %q, want 5", got)
		}
		if got := getPartWireHeader(response.Header(), "X-Amz-Object-Lock-Mode"); got != "GOVERNANCE" {
			t.Fatalf("retention GetPart mode = %q, want GOVERNANCE", got)
		}
		if got := getPartWireHeader(response.Header(), "X-Amz-Object-Lock-Retain-Until-Date"); got == "" {
			t.Fatal("retention GetPart missing computed retain-until header")
		}
		plainResponse := serveGetPartWireRequest(t, router, getPartWireRequest(t, "v4", http.MethodGet, getPartTarget(bucket, "dynamic-part", uploadID, 1, nil), plainRead, nil))
		if plainResponse.Code != http.StatusOK || plainResponse.Body.String() != payload {
			t.Fatalf("plain GetPart = %d %q", plainResponse.Code, plainResponse.Body.String())
		}
		for _, name := range []string{
			"X-Amz-Object-Lock-Mode",
			"X-Amz-Object-Lock-Retain-Until-Date",
			"X-Amz-Object-Lock-Event-Hold",
			"X-Amz-Object-Lock-Event-Hold-Duration-Days",
		} {
			if got := getPartWireHeader(plainResponse.Header(), name); got != "" {
				t.Fatalf("plain GetPart leaked %s=%q", name, got)
			}
		}
	}, nil)
}

func TestEventHoldFSUnsupportedTopology(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend != FSTestStr {
			return
		}
		api := currentHandler()
		config := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><DefaultEventHold><Days>7</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`
		request := objectLockSecurityRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"?object-lock=", config, credentials, nil)
		request = setURLVarsOnRequest(request, map[string]string{"bucket": bucket})
		response := httptest.NewRecorder()
		api.PutBucketObjectLockConfigHandler(response, request)
		if response.Code != http.StatusNotImplemented || !strings.Contains(response.Header().Get(xhttp.ContentType), "application/xml") ||
			objectLockSecurityErrorCode(t, response) != api.errorCodes().ToAPIErr(ErrNotImplemented).Code {
			t.Fatalf("FS object-lock event default topology = %d %q %s, want XML NotImplemented", response.Code, response.Header().Get(xhttp.ContentType), response.Body.String())
		}
	}, nil)
}
