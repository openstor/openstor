/*
 * OpenStor Cloud Storage, (C) 2026 soulteary
 * Licensed under the Apache License, Version 2.0.
 */

// Package healthconvert converts server hardware collector values into the
// pure wire DTOs owned by the SDK.
package healthconvert

import "encoding/json"

// JSON copies v into T through its JSON wire representation.
func JSON[T any](v any) T {
	var out T
	data, err := json.Marshal(v)
	if err != nil {
		return out
	}
	_ = json.Unmarshal(data, &out)
	return out
}

// JSONPtr copies v into *T, preserving nil for nil input or null JSON.
func JSONPtr[T any](v any) *T {
	if v == nil {
		return nil
	}
	var out *T
	data, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil
	}
	return out
}
