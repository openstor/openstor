// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package lock

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	xhttp "github.com/openstor/openstor/internal/xhttp"
)

func testEventHoldDurationDays(days uint64) EventHoldDuration {
	return EventHoldDuration{Days: &days}
}

func testEventHoldDurationYears(years uint64) EventHoldDuration {
	return EventHoldDuration{Years: &years}
}

func TestEventHoldModelRoundTripAndValidation(t *testing.T) {
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	state, err := NewEventHoldState(RetGovernance, testEventHoldDurationDays(7), now.Add(72*time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	if state.Mode != RetGovernance || state.State != EventHoldOn || state.ExplicitMin != now.Add(72*time.Hour) ||
		state.HighWater != now.Add(7*24*time.Hour) || !state.ReleasedAt.IsZero() {
		t.Fatalf("new state = %+v", state)
	}
	encoded, err := state.Encode()
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"Mode":"GOVERNANCE"`, `"State":"ON"`, `"Days":7`, `"ExplicitMin"`, `"HighWater"`, `"ReleasedAt"`} {
		if !strings.Contains(encoded, field) {
			t.Fatalf("encoded event hold %q missing %s", encoded, field)
		}
	}
	decoded, err := DecodeEventHoldState(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Mode != state.Mode || decoded.State != state.State || !decoded.ExplicitMin.Equal(state.ExplicitMin) ||
		!decoded.HighWater.Equal(state.HighWater) || !decoded.ReleasedAt.Equal(state.ReleasedAt) || decoded.Duration.Days == nil || *decoded.Duration.Days != 7 {
		t.Fatalf("decoded state = %+v, want %+v", decoded, state)
	}
	meta := map[string]string{"x-openstor-internal-s3-event-hold-v1": encoded, "unrelated": "keep"}
	fromMeta, ok, err := GetEventHoldStateMeta(meta)
	if err != nil || !ok || fromMeta.State != EventHoldOn {
		t.Fatalf("GetEventHoldStateMeta = %+v, %v, %v", fromMeta, ok, err)
	}
	if _, err := DecodeEventHoldState(`{"Mode":"INVALID","State":"ON"}`); err == nil {
		t.Fatal("malformed event hold metadata was accepted")
	}
	if _, err := DecodeEventHoldState(`not-json`); err == nil {
		t.Fatal("invalid event hold JSON was accepted")
	}
}

func TestEventHoldDurationValidationAndYearConversion(t *testing.T) {
	zero, bothDays, bothYears := uint64(0), uint64(1), uint64(2)
	tooManyDays, tooManyYears := uint64(36501), uint64(101)
	for _, tc := range []struct {
		name     string
		duration EventHoldDuration
		wantErr  bool
		wantDays int64
	}{
		{name: "days", duration: testEventHoldDurationDays(36500), wantDays: 36500},
		{name: "years", duration: testEventHoldDurationYears(100), wantDays: 36500},
		{name: "two-years", duration: testEventHoldDurationYears(2), wantDays: 730},
		{name: "zero-days", duration: EventHoldDuration{Days: &zero}, wantErr: true},
		{name: "zero-years", duration: EventHoldDuration{Years: &zero}, wantErr: true},
		{name: "both", duration: EventHoldDuration{Days: &bothDays, Years: &bothYears}, wantErr: true},
		{name: "too-many-days", duration: EventHoldDuration{Days: &tooManyDays}, wantErr: true},
		{name: "too-many-years", duration: EventHoldDuration{Years: &tooManyYears}, wantErr: true},
		{name: "neither", duration: EventHoldDuration{}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			days, err := tc.duration.TotalDays()
			if (err != nil) != tc.wantErr || !tc.wantErr && days != tc.wantDays {
				t.Fatalf("TotalDays = %d, %v; want %d, error=%v", days, err, tc.wantDays, tc.wantErr)
			}
		})
	}
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	state, err := NewEventHoldState(RetGovernance, testEventHoldDurationYears(2), time.Time{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(730 * 24 * time.Hour); !state.HighWater.Equal(want) {
		t.Fatalf("two-year high-water = %s, want %s", state.HighWater, want)
	}
}

func TestEventHoldXMLParsingAndBucketDefaults(t *testing.T) {
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	valid := `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>7</Days></EventHoldDuration></Retention>`
	parsed, err := ParseObjectRetentionAt(strings.NewReader(valid), now)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Mode != RetGovernance || parsed.EventHold != EventHoldOn || parsed.EventHoldDuration == nil ||
		parsed.EventHoldDuration.Days == nil || *parsed.EventHoldDuration.Days != 7 {
		t.Fatalf("parsed retention = %+v", parsed)
	}
	output, err := xml.Marshal(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "<EventHold>ON</EventHold>") || !strings.Contains(string(output), "<EventHoldDuration><Days>7</Days></EventHoldDuration>") {
		t.Fatalf("marshaled retention = %s", output)
	}

	for _, tc := range []struct {
		name    string
		body    string
		wantErr error
	}{
		{name: "on-without-mode", body: `<Retention><EventHold>ON</EventHold><EventHoldDuration><Days>7</Days></EventHoldDuration></Retention>`, wantErr: ErrInvalidEventHold},
		{name: "on-without-duration", body: `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold></Retention>`, wantErr: ErrInvalidEventHold},
		{name: "on-both-duration-units", body: `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>1</Days><Years>1</Years></EventHoldDuration></Retention>`, wantErr: ErrInvalidEventHold},
		{name: "off-with-duration", body: `<Retention><EventHold>OFF</EventHold><EventHoldDuration><Days>1</Days></EventHoldDuration></Retention>`, wantErr: ErrInvalidEventHold},
		{name: "on-date-before-floor", body: `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>10</Days></EventHoldDuration><RetainUntilDate>` + now.Add(5*24*time.Hour).Format(time.RFC3339) + `</RetainUntilDate></Retention>`, wantErr: ErrPastObjectLockRetainDate},
		{name: "on-date-at-floor", body: `<Retention><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>10</Days></EventHoldDuration><RetainUntilDate>` + now.Add(10*24*time.Hour).Format(time.RFC3339) + `</RetainUntilDate></Retention>`},
		{name: "duration-without-state", body: `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>` + now.Add(20*24*time.Hour).Format(time.RFC3339) + `</RetainUntilDate><EventHoldDuration><Days>1</Days></EventHoldDuration></Retention>`, wantErr: ErrInvalidEventHold},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseObjectRetentionAt(strings.NewReader(tc.body), now)
			if (err != nil) != (tc.wantErr != nil) || tc.wantErr != nil && err != tc.wantErr {
				t.Fatalf("ParseObjectRetentionAt error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	configPayload := `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><DefaultEventHold><Days>7</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`
	config, err := ParseObjectLockConfig(strings.NewReader(configPayload))
	if err != nil {
		t.Fatal(err)
	}
	retention, err := config.ToRetention()
	if err != nil {
		t.Fatal(err)
	}
	if !retention.LockEnabled || retention.Mode != RetGovernance || retention.Validity != 0 || retention.EventHold == nil ||
		retention.EventHold.Days == nil || *retention.EventHold.Days != 7 {
		t.Fatalf("event-only ToRetention = %+v", retention)
	}
	combinedPayload := `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days><DefaultEventHold><Years>2</Years></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`
	combined, err := ParseObjectLockConfig(strings.NewReader(combinedPayload))
	if err != nil {
		t.Fatal(err)
	}
	combinedRetention, err := combined.ToRetention()
	if err != nil {
		t.Fatal(err)
	}
	if combinedRetention.EventHold == nil || combinedRetention.EventHold.Years == nil || *combinedRetention.EventHold.Years != 2 || combinedRetention.Validity != 30*24*time.Hour {
		t.Fatalf("combined ToRetention = %+v", combinedRetention)
	}
	for _, payload := range []string{
		`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode></DefaultRetention></Rule></ObjectLockConfiguration>`,
		`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><DefaultEventHold><Days>1</Days><Years>1</Years></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`,
		`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days><DefaultEventHold><Days>0</Days></DefaultEventHold></DefaultRetention></Rule></ObjectLockConfiguration>`,
	} {
		if _, err := ParseObjectLockConfig(strings.NewReader(payload)); err == nil {
			t.Fatalf("invalid bucket object lock config accepted: %s", payload)
		}
	}
}

func TestEventHoldStateTransitions(t *testing.T) {
	t0 := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	d10 := testEventHoldDurationDays(10)
	initial, err := NewEventHoldState(RetGovernance, d10, time.Time{}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if want := t0.Add(10 * 24 * time.Hour); !initial.HighWater.Equal(want) {
		t.Fatalf("initial high-water = %s, want %s", initial.HighWater, want)
	}
	meta := map[string]string{
		"x-amz-object-lock-mode":              string(RetGovernance),
		"x-amz-object-lock-retain-until-date": initial.HighWater.Format(time.RFC3339),
		EventHoldMetadataKey:                  mustEncodeEventHold(t, initial),
	}

	// Side-effect-free reads: repeated evaluation never rewrites metadata and
	// advances dynamic effective date without persisting a high-water change.
	before := meta[EventHoldMetadataKey]
	later := t0.Add(24 * time.Hour)
	effective, ok, err := EvaluateRetention(meta, later)
	if err != nil || !ok || effective.EventHold != EventHoldOn {
		t.Fatalf("EvaluateRetention = %+v, %v, %v", effective, ok, err)
	}
	if want := later.Add(10 * 24 * time.Hour); !effective.RetainUntilDate.Equal(want) {
		t.Fatalf("dynamic effective = %s, want %s", effective.RetainUntilDate, want)
	}
	if meta[EventHoldMetadataKey] != before {
		t.Fatalf("read mutated event-hold metadata: %s -> %s", before, meta[EventHoldMetadataKey])
	}

	// Shortening under the retention transition keeps the old effective date.
	shortRequest := &ObjectRetention{Mode: RetGovernance, EventHold: EventHoldOn, EventHoldDuration: durationPtr(testEventHoldDurationDays(2))}
	shortened, err := TransitionRetention(meta, shortRequest, later)
	if err != nil {
		t.Fatal(err)
	}
	if shortened.Clear || shortened.EventHoldState == nil || shortened.EventHoldState.State != EventHoldOn {
		t.Fatalf("shortened transition = %+v", shortened)
	}
	if shortened.Retention.RetainUntilDate.Before(later.Add(10 * 24 * time.Hour)) {
		t.Fatalf("shortening moved retention backward: %s", shortened.Retention.RetainUntilDate)
	}
	shortenedMeta := transitionMetadata(meta, shortened)
	effective, ok, err = EvaluateRetention(shortenedMeta, later)
	if err != nil || !ok || effective.RetainUntilDate.Before(later.Add(10*24*time.Hour)) {
		t.Fatalf("shortened effective = %+v, %v, %v", effective, ok, err)
	}

	// Extension moves the high-water forward.
	extendRequest := &ObjectRetention{Mode: RetGovernance, EventHold: EventHoldOn, EventHoldDuration: durationPtr(testEventHoldDurationDays(30))}
	extended, err := TransitionRetention(shortenedMeta, extendRequest, later)
	if err != nil {
		t.Fatal(err)
	}
	if want := later.Add(30 * 24 * time.Hour); extended.Retention.RetainUntilDate.Before(want) || extended.EventHoldState == nil || extended.EventHoldState.HighWater.Before(want) {
		t.Fatalf("extended transition = %+v, want >= %s", extended, want)
	}

	// ON -> OFF finalizes fixed retention from explicit minimum, high-water,
	// and release time plus stored duration.
	explicitMin := t0.Add(40 * 24 * time.Hour)
	withExplicit := map[string]string{
		"x-amz-object-lock-mode":              string(RetGovernance),
		"x-amz-object-lock-retain-until-date": explicitMin.Format(time.RFC3339),
		EventHoldMetadataKey:                  mustEncodeEventHold(t, mustNewEventHoldState(t, RetGovernance, d10, explicitMin, t0)),
	}
	releaseAt := t0.Add(2 * 24 * time.Hour)
	release, err := TransitionRetention(withExplicit, &ObjectRetention{EventHold: EventHoldOff}, releaseAt)
	if err != nil {
		t.Fatal(err)
	}
	if release.EventHoldState == nil || release.EventHoldState.State != EventHoldOff || !release.EventHoldState.ReleasedAt.Equal(releaseAt) {
		t.Fatalf("release state = %+v", release.EventHoldState)
	}
	if !release.Retention.RetainUntilDate.Equal(explicitMin) || !release.StaticRetainUntilDate.Equal(explicitMin) {
		t.Fatalf("release final = %+v static=%s, want %s", release.Retention, release.StaticRetainUntilDate, explicitMin)
	}
	if release.EventHoldState.HighWater != explicitMin {
		t.Fatalf("release high-water = %s, want %s", release.EventHoldState.HighWater, explicitMin)
	}

	// OFF -> ON clears released state, carries prior final date as explicit
	// minimum, and requires a new mode+duration.
	releasedMeta := transitionMetadata(withExplicit, release)
	reactivated, err := TransitionRetention(releasedMeta, &ObjectRetention{Mode: RetCompliance, EventHold: EventHoldOn, EventHoldDuration: durationPtr(testEventHoldDurationYears(1))}, releaseAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if reactivated.EventHoldState == nil || reactivated.EventHoldState.State != EventHoldOn ||
		!reactivated.EventHoldState.ReleasedAt.IsZero() || reactivated.EventHoldState.Mode != RetCompliance {
		t.Fatalf("reactivated = %+v", reactivated.EventHoldState)
	}
	if reactivated.EventHoldState.ExplicitMin.Before(explicitMin) || reactivated.Retention.RetainUntilDate.Before(explicitMin) {
		t.Fatalf("OFF->ON lost prior final floor: %+v", reactivated)
	}
	releasedFinal, parseErr := time.Parse(time.RFC3339Nano, releasedMeta["x-amz-object-lock-retain-until-date"])
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	if !reactivated.EventHoldState.ExplicitMin.Equal(releasedFinal) {
		t.Fatalf("OFF->ON explicit minimum %s did not carry prior final %s", reactivated.EventHoldState.ExplicitMin, releasedFinal)
	}
	if _, err := TransitionRetention(releasedMeta, &ObjectRetention{EventHold: EventHoldOn}, releaseAt); err == nil {
		t.Fatal("OFF->ON without mode+duration was accepted")
	}
	if _, err := TransitionRetention(map[string]string{}, &ObjectRetention{EventHold: EventHoldOff}, releaseAt); err == nil {
		t.Fatal("OFF release without an active ON hold was accepted")
	}

	// Explicit RetainUntilDate with ON acts as a floor.
	floor := t0.Add(90 * 24 * time.Hour)
	floored, err := TransitionRetention(map[string]string{}, &ObjectRetention{
		Mode: RetGovernance, EventHold: EventHoldOn, EventHoldDuration: durationPtr(testEventHoldDurationDays(3)),
		RetainUntilDate: RetentionDate{floor},
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if !floored.Retention.RetainUntilDate.Equal(floor) || !floored.EventHoldState.ExplicitMin.Equal(floor) {
		t.Fatalf("explicit floor = %+v", floored)
	}
}

func TestEventHoldTransitionGovernanceCompliance(t *testing.T) {
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	future := now.Add(10 * 24 * time.Hour)
	for _, mode := range []RetMode{RetGovernance, RetCompliance} {
		meta := map[string]string{
			"x-amz-object-lock-mode":              string(mode),
			"x-amz-object-lock-retain-until-date": future.Format(time.RFC3339),
		}
		short := &ObjectRetention{Mode: mode, RetainUntilDate: RetentionDate{now.Add(2 * 24 * time.Hour)}}
		transition, err := TransitionRetention(meta, short, now)
		if mode == RetCompliance {
			if err != ErrObjectLocked {
				t.Fatalf("compliance shortening error = %v, want ErrObjectLocked", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if !transition.GovernanceBypassRequired {
			t.Fatalf("governance shortening did not require explicit bypass: %+v", transition)
		}
		clear, err := TransitionRetention(meta, &ObjectRetention{}, now)
		if err != nil || !clear.GovernanceBypassRequired || !clear.Clear {
			t.Fatalf("governance clear = %+v, %v", clear, err)
		}
	}
	// ON -> OFF under COMPLIANCE preserves protection through the final date.
	state := mustNewEventHoldState(t, RetCompliance, testEventHoldDurationDays(5), time.Time{}, now)
	meta := map[string]string{
		"x-amz-object-lock-mode":              string(RetCompliance),
		"x-amz-object-lock-retain-until-date": now.Add(5 * 24 * time.Hour).Format(time.RFC3339),
		EventHoldMetadataKey:                  mustEncodeEventHold(t, state),
	}
	released, err := TransitionRetention(meta, &ObjectRetention{EventHold: EventHoldOff}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if released.Retention.Mode != RetCompliance || released.Retention.RetainUntilDate.Before(now.Add(5*24*time.Hour)) {
		t.Fatalf("compliance release = %+v", released)
	}
	if _, err := TransitionRetention(meta, &ObjectRetention{EventHold: EventHoldOff, Mode: RetGovernance, RetainUntilDate: RetentionDate{now.Add(20 * 24 * time.Hour)}}, now); err != ErrObjectLocked {
		t.Fatalf("compliance mode change error = %v, want ErrObjectLocked", err)
	}
}

func TestEventHoldHeaderParsingAndFiltering(t *testing.T) {
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	header := http.Header{
		"X-Amz-Object-Lock-Mode":                      {"GOVERNANCE"},
		"X-Amz-Object-Lock-Event-Hold":                {"ON"},
		"X-Amz-Object-Lock-Event-Hold-Duration-Years": {"2"},
	}
	request, err := ParseObjectLockRequestHeadersAt(header, now)
	if err != nil {
		t.Fatal(err)
	}
	if request.EventHold != EventHoldOn || request.EventHoldDuration == nil || request.EventHoldDuration.Years == nil || *request.EventHoldDuration.Years != 2 {
		t.Fatalf("header request = %+v", request)
	}
	if !HasObjectLockRequestHeaders(header) || !IsObjectLockRequested(header) || !IsObjectLockRetentionRequested(header) {
		t.Fatal("event hold headers not recognized as object lock request")
	}
	for _, bad := range []http.Header{
		{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"1"}},
		{"X-Amz-Object-Lock-Mode": {"GOVERNANCE"}, "X-Amz-Object-Lock-Event-Hold": {"ON"}},
		{"X-Amz-Object-Lock-Mode": {"GOVERNANCE"}, "X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"1"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1"}},
		{"X-Amz-Object-Lock-Event-Hold": {"OFF"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"1"}},
		{"X-Amz-Object-Lock-Event-Hold": {"on"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"1"}, xhttp.AmzObjectLockMode: {"GOVERNANCE"}},
	} {
		if _, err := ParseObjectLockRequestHeadersAt(bad, now); err == nil {
			t.Fatalf("invalid lock headers accepted: %#v", bad)
		}
	}
	meta := map[string]string{
		"x-amz-object-lock-mode":               string(RetGovernance),
		"x-amz-object-lock-retain-until-date":  now.Add(24 * time.Hour).Format(time.RFC3339),
		"x-amz-object-lock-legal-hold":         "ON",
		"X-OpenStor-Internal-s3-event-hold-v1": `{"Mode":"GOVERNANCE","State":"ON","Duration":{"Days":5}}`,
		"x-amz-meta-keep":                      "value",
	}
	filtered := FilterObjectLockMetadata(meta, true, false)
	for key := range filtered {
		lower := strings.ToLower(key)
		if lower == "x-amz-object-lock-mode" || lower == "x-amz-object-lock-retain-until-date" ||
			lower == strings.ToLower(EventHoldMetadataKey) {
			t.Fatalf("filtered retention leaked %q: %#v", key, filtered)
		}
	}
	if filtered["x-amz-object-lock-legal-hold"] != "ON" || filtered["x-amz-meta-keep"] != "value" {
		t.Fatalf("filtering removed unrelated metadata: %#v", filtered)
	}
}

func durationPtr(v EventHoldDuration) *EventHoldDuration { return &v }

func mustNewEventHoldState(t *testing.T, mode RetMode, duration EventHoldDuration, explicitMin, now time.Time) EventHoldState {
	t.Helper()
	state, err := NewEventHoldState(mode, duration, explicitMin, now)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func mustEncodeEventHold(t *testing.T, state EventHoldState) string {
	t.Helper()
	encoded, err := state.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func transitionMetadata(existing map[string]string, transition RetentionTransition) map[string]string {
	out := make(map[string]string, len(existing)+2)
	for k, v := range existing {
		out[k] = v
	}
	delete(out, "x-amz-object-lock-mode")
	delete(out, "x-amz-object-lock-retain-until-date")
	delete(out, EventHoldMetadataKey)
	if !transition.Clear && transition.StaticMode.Valid() {
		out["x-amz-object-lock-mode"] = string(transition.StaticMode)
		out["x-amz-object-lock-retain-until-date"] = transition.StaticRetainUntilDate.Format(time.RFC3339Nano)
	}
	if transition.EventHoldState != nil {
		encoded, err := transition.EventHoldState.Encode()
		if err != nil {
			panic(fmt.Sprintf("encode transition state: %v", err))
		}
		out[EventHoldMetadataKey] = encoded
	}
	return out
}

func TestEventHoldMalformedOffStateFailsClosed(t *testing.T) {
	for _, raw := range []string{
		`{"Mode":"GOVERNANCE","State":"OFF","Duration":{"Days":5},"ExplicitMin":"2030-01-02T00:00:00Z","HighWater":"0001-01-01T00:00:00Z","ReleasedAt":"2030-01-02T00:00:00Z"}`,
		`{"Mode":"GOVERNANCE","State":"OFF","Duration":{"Days":5},"ExplicitMin":"2030-01-02T00:00:00Z","HighWater":"2030-01-02T00:00:00Z","ReleasedAt":"0001-01-01T00:00:00Z"}`,
		`{"Mode":"GOVERNANCE","State":"OFF","Duration":{},"ExplicitMin":"0001-01-01T00:00:00Z","HighWater":"0001-01-01T00:00:00Z","ReleasedAt":"0001-01-01T00:00:00Z"}`,
	} {
		if _, err := DecodeEventHoldState(raw); err == nil {
			t.Fatalf("malformed OFF state decoded without error: %s", raw)
		}
		meta := map[string]string{
			"x-amz-object-lock-mode":              string(RetGovernance),
			"x-amz-object-lock-retain-until-date": "2030-01-02T00:00:00Z",
			EventHoldMetadataKey:                  raw,
		}
		if _, _, err := EvaluateRetention(meta, time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
			t.Fatalf("malformed OFF state evaluated without error: %s", raw)
		}
	}
	released := `{"Mode":"GOVERNANCE","State":"OFF","Duration":{"Days":5},"ExplicitMin":"2030-01-02T00:00:00Z","HighWater":"2030-01-02T00:00:00Z","ReleasedAt":"2030-01-01T00:00:00Z"}`
	if _, err := DecodeEventHoldState(released); err != nil {
		t.Fatalf("valid released OFF state rejected: %v", err)
	}
	if _, err := DecodeEventHoldState(`{"Mode":"GOVERNANCE","State":"OFF","Duration":{},"ExplicitMin":"2030-01-02T00:00:00Z","HighWater":"2030-01-02T00:00:00Z","ReleasedAt":"2030-01-01T00:00:00Z"}`); err != nil {
		t.Fatalf("valid empty-duration explicit OFF state rejected: %v", err)
	}
}

func TestEventHoldHeaderDurationScalarValidation(t *testing.T) {
	if value, err := parseEventHoldDurationScalar([]string{" 5 "}); err != nil || value != 5 {
		t.Fatalf("valid scalar = %d / %v", value, err)
	}
	if value, err := parseEventHoldDurationScalar([]string{"0"}); err != nil || value != 0 {
		t.Fatalf("zero scalar = %d / %v", value, err)
	}
	for _, values := range [][]string{{}, {"1", "2"}, {"x"}, {"-1"}, {"1,2"}, {"18446744073709551616"}} {
		if _, err := parseEventHoldDurationScalar(values); err != ErrInvalidEventHold {
			t.Fatalf("invalid values %v err = %v", values, err)
		}
	}
}

func TestEventHoldTotalDaysRejectsInt64Overflow(t *testing.T) {
	maxInt64 := uint64(^uint64(0) >> 1)
	days := maxInt64
	if _, err := (EventHoldDuration{Days: &days}).TotalDays(); err == nil {
		t.Fatal("uint64 days overflow accepted")
	}
	years := maxInt64/365 + 1
	if _, err := (EventHoldDuration{Years: &years}).TotalDays(); err == nil {
		t.Fatal("uint64 years overflow accepted")
	}
}
