/*
 * Copyright 2026 soulteary.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package lock

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// EventHoldMetadataKey is the versioned internal metadata key containing the
// authoritative Object Lock event hold state.
const EventHoldMetadataKey = "X-OpenStor-Internal-s3-event-hold-v1"

// NormalizeCopiedEventHoldMetadata validates and canonicalizes event-hold
// state for a same-object copy. Self-copy preserves the authoritative
// high-water and final release state; destination-time release recomputation
// is not an ordinary copy operation.
func NormalizeCopiedEventHoldMetadata(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	state, err := DecodeEventHoldState(value)
	if err != nil {
		return "", fmt.Errorf("decode event-hold metadata: %w", err)
	}
	encoded, err := state.Encode()
	if err != nil {
		return "", fmt.Errorf("encode event-hold metadata: %w", err)
	}
	return encoded, nil
}

const (
	// AmzObjectLockEventHold is the event-hold state request header.
	AmzObjectLockEventHold = "X-Amz-Object-Lock-Event-Hold"
	// AmzObjectLockEventHoldDurationDays is the event-hold days header.
	AmzObjectLockEventHoldDurationDays = "X-Amz-Object-Lock-Event-Hold-Duration-Days"
	// AmzObjectLockEventHoldDurationYears is the event-hold years header.
	AmzObjectLockEventHoldDurationYears = "X-Amz-Object-Lock-Event-Hold-Duration-Years"
)

// EventHoldStatus is an object event-hold state.
type EventHoldStatus string

const (
	// EventHoldOn enables variable event-based retention.
	EventHoldOn EventHoldStatus = "ON"
	// EventHoldOff releases event-based retention into fixed retention.
	EventHoldOff EventHoldStatus = "OFF"
)

// Valid reports whether the event-hold state is supported.
func (s EventHoldStatus) Valid() bool {
	return s == EventHoldOn || s == EventHoldOff
}

// EventHoldDuration contains exactly one event-hold duration unit.
type EventHoldDuration struct {
	Days  *uint64 `xml:"Days,omitempty" json:"Days,omitempty"`
	Years *uint64 `xml:"Years,omitempty" json:"Years,omitempty"`
}

// Validate verifies that exactly one positive bounded duration unit is set.
func (d EventHoldDuration) Validate() error {
	if (d.Days == nil) == (d.Years == nil) {
		return ErrInvalidEventHold
	}
	if d.Days != nil {
		if *d.Days == 0 || *d.Days > maximumRetentionDays {
			return ErrInvalidEventHold
		}
		return nil
	}
	if *d.Years == 0 || *d.Years > maximumRetentionYears {
		return ErrInvalidEventHold
	}
	return nil
}

// TotalDays returns the duration in days, converting each year to 365 days.
func (d EventHoldDuration) TotalDays() (int64, error) {
	if err := d.Validate(); err != nil {
		return 0, err
	}
	const maxInt64 = int64(^uint64(0) >> 1)
	if d.Days != nil {
		if *d.Days > uint64(maxInt64) {
			return 0, ErrInvalidEventHold
		}
		return int64(*d.Days), nil
	}
	if *d.Years > uint64(maxInt64/365) {
		return 0, ErrInvalidEventHold
	}
	return int64(*d.Years) * 365, nil
}

// Copy returns an independent copy of the duration.
func (d EventHoldDuration) Copy() EventHoldDuration { return d.clone() }

func (d EventHoldDuration) clone() EventHoldDuration {
	var out EventHoldDuration
	if d.Days != nil {
		v := *d.Days
		out.Days = &v
	}
	if d.Years != nil {
		v := *d.Years
		out.Years = &v
	}
	return out
}

func (d EventHoldDuration) empty() bool {
	return d.Days == nil && d.Years == nil
}

// EventHoldState is the authoritative dynamic retention state persisted in the
// versioned internal metadata key.
type EventHoldState struct {
	Mode        RetMode           `json:"Mode"`
	State       EventHoldStatus   `json:"State"`
	Duration    EventHoldDuration `json:"Duration"`
	ExplicitMin time.Time         `json:"ExplicitMin"`
	HighWater   time.Time         `json:"HighWater"`
	ReleasedAt  time.Time         `json:"ReleasedAt"`
}

// Encode serializes the state as canonical JSON.
func (s EventHoldState) Encode() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("encode event-hold state: %w", err)
	}
	return string(encoded), nil
}

// DecodeEventHoldState parses and validates persisted event-hold state.
func DecodeEventHoldState(value string) (EventHoldState, error) {
	var state EventHoldState
	decoder := json.NewDecoder(strings.NewReader(value))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return EventHoldState{}, fmt.Errorf("decode event-hold state: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return EventHoldState{}, fmt.Errorf("decode event-hold state: trailing content")
	}
	if err := state.Validate(); err != nil {
		return EventHoldState{}, err
	}
	state.ExplicitMin = state.ExplicitMin.UTC()
	state.HighWater = state.HighWater.UTC()
	state.ReleasedAt = state.ReleasedAt.UTC()
	return state, nil
}

// Validate verifies state invariants, including duration bounds for active holds.
func (s EventHoldState) Validate() error {
	if !s.Mode.Valid() || !s.State.Valid() {
		return ErrInvalidEventHold
	}
	if s.State == EventHoldOn {
		if err := s.Duration.Validate(); err != nil {
			return err
		}
	} else {
		if s.HighWater.IsZero() || s.ReleasedAt.IsZero() {
			return ErrInvalidEventHold
		}
		if !s.Duration.empty() {
			if err := s.Duration.Validate(); err != nil {
				return err
			}
		}
	}
	return nil
}

// GetEventHoldStateMeta returns persisted event-hold state from metadata using
// a case-insensitive key lookup.
func GetEventHoldStateMeta(meta map[string]string) (EventHoldState, bool, error) {
	value, ok := lookupObjectLockMetadata(meta, EventHoldMetadataKey)
	if !ok {
		return EventHoldState{}, false, nil
	}
	state, err := DecodeEventHoldState(value)
	if err != nil {
		return EventHoldState{}, true, err
	}
	return state, true, nil
}

// NewEventHoldState creates an active event hold placed at now with an
// optional explicit minimum retention floor.
func NewEventHoldState(mode RetMode, duration EventHoldDuration, explicitMin, now time.Time) (EventHoldState, error) {
	if !mode.Valid() {
		return EventHoldState{}, ErrInvalidEventHold
	}
	days, err := duration.TotalDays()
	if err != nil {
		return EventHoldState{}, err
	}
	now = now.UTC()
	explicitMin = explicitMin.UTC()
	effective := maxTime(explicitMin, now.Add(time.Duration(days)*24*time.Hour))
	return EventHoldState{
		Mode:        mode,
		State:       EventHoldOn,
		Duration:    duration.clone(),
		ExplicitMin: explicitMin,
		HighWater:   effective,
		ReleasedAt:  time.Time{},
	}, nil
}

// EffectiveRetainUntil computes the side-effect-free effective retain-until
// date for the state at now.
func (s EventHoldState) EffectiveRetainUntil(now time.Time) (time.Time, error) {
	if err := s.Validate(); err != nil {
		return time.Time{}, err
	}
	now = now.UTC()
	effective := maxTime(s.ExplicitMin.UTC(), s.HighWater.UTC())
	if s.State == EventHoldOn {
		days, err := s.Duration.TotalDays()
		if err != nil {
			return time.Time{}, err
		}
		effective = maxTime(effective, now.Add(time.Duration(days)*24*time.Hour))
	}
	return effective, nil
}

// EffectiveRetention is the computed object retention view after applying
// event-hold semantics.
type EffectiveRetention struct {
	Mode              RetMode
	RetainUntilDate   time.Time
	EventHold         EventHoldStatus
	EventHoldDuration *EventHoldDuration
	EventHoldState    *EventHoldState
}

// ToObjectRetention converts an effective retention view to its XML model.
func (e EffectiveRetention) ToObjectRetention() ObjectRetention {
	retention := ObjectRetention{
		XMLNS:           "http://s3.amazonaws.com/doc/2006-03-01/",
		Mode:            e.Mode,
		RetainUntilDate: RetentionDate{e.RetainUntilDate},
		EventHold:       e.EventHold,
	}
	if e.EventHoldDuration != nil {
		duration := e.EventHoldDuration.clone()
		retention.EventHoldDuration = &duration
	}
	return retention
}

// EvaluateRetention computes the effective retention of stored metadata without
// mutating it. Malformed persisted event-hold state fails closed with an error.
func EvaluateRetention(meta map[string]string, now time.Time) (EffectiveRetention, bool, error) {
	state, statePresent, stateErr := GetEventHoldStateMeta(meta)
	if stateErr != nil {
		return EffectiveRetention{}, true, stateErr
	}
	fixed := GetObjectRetentionMeta(meta)
	if statePresent {
		now = now.UTC()
		effective, err := state.EffectiveRetainUntil(now)
		if err != nil {
			return EffectiveRetention{}, true, err
		}
		if state.State == EventHoldOff {
			if fixed.Mode.Valid() && !fixed.RetainUntilDate.IsZero() {
				effective = maxTime(effective, fixed.RetainUntilDate.Time.UTC())
			}
		}
		var duration *EventHoldDuration
		if !state.Duration.empty() {
			copied := state.Duration.clone()
			duration = &copied
		}
		stateCopy := state
		return EffectiveRetention{
			Mode:              state.Mode,
			RetainUntilDate:   effective,
			EventHold:         state.State,
			EventHoldDuration: duration,
			EventHoldState:    &stateCopy,
		}, true, nil
	}
	if !fixed.Mode.Valid() {
		return EffectiveRetention{}, false, nil
	}
	return EffectiveRetention{
		Mode:            fixed.Mode,
		RetainUntilDate: fixed.RetainUntilDate.Time.UTC(),
	}, true, nil
}

// RetentionTransition is the result of applying a retention request to stored
// metadata.
type RetentionTransition struct {
	Retention                ObjectRetention
	EventHoldState           *EventHoldState
	StaticMode               RetMode
	StaticRetainUntilDate    time.Time
	Clear                    bool
	GovernanceBypassRequired bool
}

// ValidateRetentionAt validates parsed retention XML or header values at now.
func ValidateRetentionAt(ret *ObjectRetention, now time.Time) error {
	if ret == nil {
		return ErrInvalidEventHold
	}
	now = now.UTC()
	if ret.EventHold != "" && !ret.EventHold.Valid() {
		return ErrInvalidEventHold
	}
	if ret.EventHoldDuration != nil && ret.EventHoldDuration.empty() {
		return ErrInvalidEventHold
	}
	if ret.EventHoldDuration != nil && ret.EventHold != EventHoldOn {
		return ErrInvalidEventHold
	}
	switch ret.EventHold {
	case EventHoldOn:
		if !ret.Mode.Valid() || ret.EventHoldDuration == nil {
			return ErrInvalidEventHold
		}
		days, err := ret.EventHoldDuration.TotalDays()
		if err != nil {
			return err
		}
		if !ret.RetainUntilDate.IsZero() {
			date := ret.RetainUntilDate.Time.UTC()
			if date.Before(now) || date.Before(now.Add(time.Duration(days)*24*time.Hour)) {
				return ErrPastObjectLockRetainDate
			}
		}
		return nil
	case EventHoldOff:
		if ret.EventHoldDuration != nil {
			return ErrInvalidEventHold
		}
		if !ret.Mode.Valid() && ret.Mode != "" {
			return ErrUnknownWORMModeDirective
		}
		if !ret.RetainUntilDate.IsZero() {
			if !ret.Mode.Valid() {
				return ErrMalformedXML
			}
			if ret.RetainUntilDate.Time.UTC().Before(now) {
				return ErrPastObjectLockRetainDate
			}
			return nil
		}
		if ret.Mode != "" {
			return ErrMalformedXML
		}
		return nil
	default:
		if !ret.Mode.Valid() && ret.Mode != "" {
			return ErrUnknownWORMModeDirective
		}
		if ret.Mode == "" && ret.RetainUntilDate.IsZero() {
			return nil
		}
		if ret.Mode.Valid() && ret.RetainUntilDate.IsZero() {
			return ErrMalformedXML
		}
		if !ret.Mode.Valid() && !ret.RetainUntilDate.IsZero() {
			return ErrMalformedXML
		}
		if ret.RetainUntilDate.Time.UTC().Before(now) {
			return ErrPastObjectLockRetainDate
		}
		return nil
	}
}

// TransitionRetention applies one retention request to existing metadata and
// returns the resulting authoritative state and static retention view.
func TransitionRetention(existingMeta map[string]string, request *ObjectRetention, now time.Time) (RetentionTransition, error) {
	now = now.UTC()
	if request == nil {
		request = &ObjectRetention{}
	}
	if request.EventHold != "" || request.Mode != "" || !request.RetainUntilDate.IsZero() || request.EventHoldDuration != nil {
		if err := ValidateRetentionAt(request, now); err != nil {
			return RetentionTransition{}, err
		}
	}
	existing, hasExisting, err := EvaluateRetention(existingMeta, now)
	if err != nil {
		return RetentionTransition{}, err
	}
	existingState := existing.EventHoldState
	existingActive := hasExisting && existing.Mode.Valid() && !existing.RetainUntilDate.IsZero() && !existing.RetainUntilDate.Before(now)

	checkModeAndFloor := func(requestedMode RetMode, requestedDate time.Time, checkDate bool) (bool, error) {
		if !existingActive {
			return false, nil
		}
		switch existing.Mode {
		case RetCompliance:
			if requestedMode != RetCompliance || (checkDate && requestedDate.Before(existing.RetainUntilDate)) {
				return false, ErrObjectLocked
			}
			return false, nil
		case RetGovernance:
			if requestedMode == RetCompliance {
				if checkDate && requestedDate.Before(existing.RetainUntilDate) {
					return true, nil
				}
				return false, nil
			}
			if requestedMode != RetGovernance || (checkDate && requestedDate.Before(existing.RetainUntilDate)) {
				return true, nil
			}
		}
		return false, nil
	}

	switch request.EventHold {
	case EventHoldOn:
		durationDays, err := request.EventHoldDuration.TotalDays()
		if err != nil {
			return RetentionTransition{}, err
		}
		requestedMode := request.Mode
		explicitFloor := request.RetainUntilDate.Time.UTC()
		if existingState != nil && existingState.State == EventHoldOn {
			bypass, err := checkModeAndFloor(requestedMode, time.Time{}, false)
			if err != nil {
				return RetentionTransition{}, err
			}
			explicitMin := maxTime(existingState.ExplicitMin.UTC(), explicitFloor)
			oldEffective := existing.RetainUntilDate
			newEffective := maxTime(explicitMin, oldEffective, now.Add(time.Duration(durationDays)*24*time.Hour))
			state := EventHoldState{
				Mode:        requestedMode,
				State:       EventHoldOn,
				Duration:    request.EventHoldDuration.clone(),
				ExplicitMin: explicitMin,
				HighWater:   newEffective,
				ReleasedAt:  time.Time{},
			}
			if err := state.Validate(); err != nil {
				return RetentionTransition{}, err
			}
			return RetentionTransition{
				Retention: ObjectRetention{
					XMLNS:             "http://s3.amazonaws.com/doc/2006-03-01/",
					Mode:              state.Mode,
					RetainUntilDate:   RetentionDate{state.HighWater},
					EventHold:         EventHoldOn,
					EventHoldDuration: durationPtrValue(*request.EventHoldDuration),
				},
				EventHoldState:           &state,
				StaticMode:               state.Mode,
				StaticRetainUntilDate:    state.HighWater,
				GovernanceBypassRequired: bypass,
			}, nil
		}
		// OFF -> ON or new ON placement: carry prior fixed/final date as floor,
		// clear stale released high-water state, and require mode + duration.
		priorFinal := time.Time{}
		if hasExisting && existing.Mode.Valid() && !existing.RetainUntilDate.IsZero() {
			priorFinal = existing.RetainUntilDate
		}
		bypass, err := checkModeAndFloor(requestedMode, time.Time{}, false)
		if err != nil {
			return RetentionTransition{}, err
		}
		explicitMin := maxTime(priorFinal, explicitFloor)
		effective := maxTime(explicitMin, now.Add(time.Duration(durationDays)*24*time.Hour))
		state := EventHoldState{
			Mode:        requestedMode,
			State:       EventHoldOn,
			Duration:    request.EventHoldDuration.clone(),
			ExplicitMin: explicitMin,
			HighWater:   effective,
			ReleasedAt:  time.Time{},
		}
		if err := state.Validate(); err != nil {
			return RetentionTransition{}, err
		}
		return RetentionTransition{
			Retention: ObjectRetention{
				XMLNS:             "http://s3.amazonaws.com/doc/2006-03-01/",
				Mode:              state.Mode,
				RetainUntilDate:   RetentionDate{state.HighWater},
				EventHold:         EventHoldOn,
				EventHoldDuration: durationPtrValue(*request.EventHoldDuration),
			},
			EventHoldState:           &state,
			StaticMode:               state.Mode,
			StaticRetainUntilDate:    state.HighWater,
			GovernanceBypassRequired: bypass,
		}, nil

	case EventHoldOff:
		requestedDate := request.RetainUntilDate.Time.UTC()
		if existingState != nil && existingState.State == EventHoldOn {
			days, err := existingState.Duration.TotalDays()
			if err != nil {
				return RetentionTransition{}, err
			}
			mode := existingState.Mode
			if request.Mode != "" {
				mode = request.Mode
			}
			bypass, err := checkModeAndFloor(mode, time.Time{}, false)
			if err != nil {
				return RetentionTransition{}, err
			}
			explicitMin := maxTime(existingState.ExplicitMin.UTC(), requestedDate)
			final := maxTime(explicitMin, existingState.HighWater.UTC(), now.Add(time.Duration(days)*24*time.Hour))
			state := EventHoldState{
				Mode:        mode,
				State:       EventHoldOff,
				Duration:    existingState.Duration.clone(),
				ExplicitMin: explicitMin,
				HighWater:   final,
				ReleasedAt:  now,
			}
			if err := state.Validate(); err != nil {
				return RetentionTransition{}, err
			}
			return RetentionTransition{
				Retention: ObjectRetention{
					XMLNS:             "http://s3.amazonaws.com/doc/2006-03-01/",
					Mode:              state.Mode,
					RetainUntilDate:   RetentionDate{final},
					EventHold:         EventHoldOff,
					EventHoldDuration: durationPtrValue(state.Duration),
				},
				EventHoldState:           &state,
				StaticMode:               state.Mode,
				StaticRetainUntilDate:    final,
				GovernanceBypassRequired: bypass,
			}, nil
		}
		if request.RetainUntilDate.IsZero() {
			return RetentionTransition{}, ErrInvalidEventHold
		}
		// OFF with an explicit fixed date on an object without an active ON hold.
		bypass, err := checkModeAndFloor(request.Mode, requestedDate, true)
		if err != nil {
			return RetentionTransition{}, err
		}
		state := EventHoldState{
			Mode:        request.Mode,
			State:       EventHoldOff,
			Duration:    EventHoldDuration{},
			ExplicitMin: requestedDate,
			HighWater:   requestedDate,
			ReleasedAt:  now,
		}
		if existingState != nil {
			state.Duration = existingState.Duration.clone()
			if !existingState.ReleasedAt.IsZero() {
				state.ReleasedAt = existingState.ReleasedAt
			}
		} else {
			state.Duration = EventHoldDuration{}
		}
		if err := state.Validate(); err != nil {
			return RetentionTransition{}, err
		}
		return RetentionTransition{
			Retention: ObjectRetention{
				XMLNS:             "http://s3.amazonaws.com/doc/2006-03-01/",
				Mode:              request.Mode,
				RetainUntilDate:   RetentionDate{requestedDate},
				EventHold:         EventHoldOff,
				EventHoldDuration: durationPtrValue(state.Duration),
			},
			EventHoldState:           &state,
			StaticMode:               request.Mode,
			StaticRetainUntilDate:    requestedDate,
			GovernanceBypassRequired: bypass,
		}, nil

	default:
		// Empty request clears retention.
		if request.Mode == "" && request.RetainUntilDate.IsZero() {
			if existingState != nil && existingState.State == EventHoldOn {
				return RetentionTransition{}, ErrObjectLocked
			}
			bypass := false
			if existingActive {
				switch existing.Mode {
				case RetCompliance:
					return RetentionTransition{}, ErrObjectLocked
				case RetGovernance:
					bypass = true
				}
			}
			return RetentionTransition{
				Clear:                    true,
				GovernanceBypassRequired: bypass,
			}, nil
		}
		if existingState != nil && existingState.State == EventHoldOn {
			return RetentionTransition{}, ErrObjectLocked
		}
		requestedDate := request.RetainUntilDate.Time.UTC()
		bypass, err := checkModeAndFloor(request.Mode, requestedDate, true)
		if err != nil {
			return RetentionTransition{}, err
		}
		var statePtr *EventHoldState
		if existingState != nil {
			state := EventHoldState{
				Mode:        request.Mode,
				State:       EventHoldOff,
				Duration:    existingState.Duration.clone(),
				ExplicitMin: requestedDate,
				HighWater:   requestedDate,
				ReleasedAt:  existingState.ReleasedAt,
			}
			if state.ReleasedAt.IsZero() {
				state.ReleasedAt = now
			}
			if err := state.Validate(); err != nil {
				return RetentionTransition{}, err
			}
			statePtr = &state
		}
		return RetentionTransition{
			Retention: ObjectRetention{
				XMLNS:           "http://s3.amazonaws.com/doc/2006-03-01/",
				Mode:            request.Mode,
				RetainUntilDate: RetentionDate{requestedDate},
			},
			EventHoldState:           statePtr,
			StaticMode:               request.Mode,
			StaticRetainUntilDate:    requestedDate,
			GovernanceBypassRequired: bypass,
		}, nil
	}
}

func durationPtrValue(d EventHoldDuration) *EventHoldDuration {
	copied := d.clone()
	return &copied
}

func maxTime(values ...time.Time) time.Time {
	var max time.Time
	for _, value := range values {
		if value.After(max) {
			max = value
		}
	}
	return max
}

func headerValuesFold(h http.Header, name string) ([]string, bool) {
	var values []string
	present := false
	for key, current := range h {
		if strings.EqualFold(key, name) {
			values = append(values, current...)
			present = true
		}
	}
	return values, present
}

func deleteHeaderFold(h http.Header, name string) {
	for key := range h {
		if strings.EqualFold(key, name) {
			delete(h, key)
		}
	}
}

// HasObjectLockRequestHeaders reports whether any Object Lock request header
// that suppresses bucket default inheritance is present.
func HasObjectLockRequestHeaders(h http.Header) bool {
	for _, name := range []string{
		AmzObjectLockMode,
		AmzObjectLockRetainUntilDate,
		AmzObjectLockLegalHold,
		AmzObjectLockEventHold,
		AmzObjectLockEventHoldDurationDays,
		AmzObjectLockEventHoldDurationYears,
	} {
		if _, present := headerValuesFold(h, name); present {
			return true
		}
	}
	return false
}

func parseEventHoldDurationScalar(values []string) (uint64, error) {
	if len(values) != 1 {
		return 0, ErrInvalidEventHold
	}
	value, err := strconv.ParseUint(strings.TrimSpace(values[0]), 10, 64)
	if err != nil {
		return 0, ErrInvalidEventHold
	}
	return value, nil
}

// ParseEventHoldHeaders parses and validates the event-hold header set.
func ParseEventHoldHeaders(h http.Header) (state EventHoldStatus, duration *EventHoldDuration, present bool, err error) {
	states, hasState := headerValuesFold(h, AmzObjectLockEventHold)
	dayValues, hasDays := headerValuesFold(h, AmzObjectLockEventHoldDurationDays)
	yearValues, hasYears := headerValuesFold(h, AmzObjectLockEventHoldDurationYears)
	present = hasState || hasDays || hasYears
	if !present {
		return "", nil, false, nil
	}
	if !hasState || len(states) != 1 || hasDays && hasYears {
		return "", nil, true, ErrInvalidEventHold
	}
	state = EventHoldStatus(strings.TrimSpace(states[0]))
	if !state.Valid() {
		return "", nil, true, ErrInvalidEventHold
	}
	if state == EventHoldOff {
		if hasDays || hasYears {
			return "", nil, true, ErrInvalidEventHold
		}
		return state, nil, true, nil
	}
	if !hasDays && !hasYears {
		return "", nil, true, ErrInvalidEventHold
	}
	var days, years *uint64
	if hasDays {
		value, parseErr := parseEventHoldDurationScalar(dayValues)
		if parseErr != nil {
			return "", nil, true, ErrInvalidEventHold
		}
		days = &value
	}
	if hasYears {
		value, parseErr := parseEventHoldDurationScalar(yearValues)
		if parseErr != nil {
			return "", nil, true, ErrInvalidEventHold
		}
		years = &value
	}
	d := EventHoldDuration{Days: days, Years: years}
	if err := d.Validate(); err != nil {
		return "", nil, true, err
	}
	return state, &d, true, nil
}

// ParseObjectLockRequestHeadersAt parses fixed and/or event-hold retention
// request headers at now.
func ParseObjectLockRequestHeadersAt(h http.Header, now time.Time) (ObjectRetention, error) {
	var request ObjectRetention
	modeValues, hasMode := headerValuesFold(h, AmzObjectLockMode)
	dateValues, hasDate := headerValuesFold(h, AmzObjectLockRetainUntilDate)
	state, duration, eventPresent, eventErr := ParseEventHoldHeaders(h)
	if eventPresent {
		if eventErr != nil {
			return request, eventErr
		}
		if len(modeValues) > 1 || len(dateValues) > 1 {
			return request, ErrEventHoldInvalidHeaders
		}
		if state == EventHoldOn {
			if !hasMode || len(modeValues) != 1 {
				return request, ErrInvalidEventHold
			}
			mode := parseRetMode(strings.TrimSpace(modeValues[0]))
			if !mode.Valid() {
				return request, ErrUnknownWORMModeDirective
			}
			request.Mode = mode
			request.EventHold = state
			request.EventHoldDuration = duration
			if hasDate {
				if len(dateValues) != 1 {
					return request, ErrInvalidRetentionDate
				}
				parsedDate, err := time.Parse(time.RFC3339, strings.TrimSpace(dateValues[0]))
				if err != nil {
					return request, ErrInvalidRetentionDate
				}
				request.RetainUntilDate = RetentionDate{parsedDate.UTC()}
			}
		} else {
			request.EventHold = state
			if hasMode || hasDate {
				if !hasMode || !hasDate || len(modeValues) != 1 || len(dateValues) != 1 {
					return request, ErrEventHoldInvalidHeaders
				}
				mode := parseRetMode(strings.TrimSpace(modeValues[0]))
				if !mode.Valid() {
					return request, ErrUnknownWORMModeDirective
				}
				parsedDate, err := time.Parse(time.RFC3339, strings.TrimSpace(dateValues[0]))
				if err != nil {
					return request, ErrInvalidRetentionDate
				}
				request.Mode = mode
				request.RetainUntilDate = RetentionDate{parsedDate.UTC()}
			}
		}
		return request, ValidateRetentionAt(&request, now)
	}
	if !hasMode && !hasDate {
		return request, nil
	}
	if !hasMode || !hasDate || len(modeValues) != 1 || len(dateValues) != 1 || strings.TrimSpace(modeValues[0]) == "" || strings.TrimSpace(dateValues[0]) == "" {
		return request, ErrObjectLockInvalidHeaders
	}
	mode := parseRetMode(strings.TrimSpace(modeValues[0]))
	if !mode.Valid() {
		return request, ErrUnknownWORMModeDirective
	}
	parsedDate, err := time.Parse(time.RFC3339, strings.TrimSpace(dateValues[0]))
	if err != nil {
		return request, ErrInvalidRetentionDate
	}
	request.Mode = mode
	request.RetainUntilDate = RetentionDate{parsedDate.UTC()}
	return request, ValidateRetentionAt(&request, now)
}

// EventHoldError identifies a static event-hold validation failure.
type EventHoldError string

// Error returns the event-hold validation failure description.
func (e EventHoldError) Error() string { return string(e) }

// ErrEventHoldInvalidHeaders indicates an incomplete or conflicting Object Lock
// request header set.
const ErrEventHoldInvalidHeaders EventHoldError = "invalid object lock event hold headers"

// ParseObjectRetentionAt parses object retention XML at now.
func ParseObjectRetentionAt(reader io.Reader, now time.Time) (*ObjectRetention, error) {
	body, err := io.ReadAll(io.LimitReader(reader, maxObjectRetentionSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxObjectRetentionSize {
		return nil, ErrMalformedXML
	}
	var ret ObjectRetention
	if err := xmlUnmarshalStrict(bytes.NewReader(body), &ret); err != nil {
		return nil, err
	}
	if err := ValidateRetentionAt(&ret, now); err != nil {
		return &ret, err
	}
	return &ret, nil
}

func xmlUnmarshalStrict(reader io.Reader, target interface{}) error {
	decoder := xml.NewDecoder(reader)
	return decoder.Decode(target)
}
