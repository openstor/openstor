/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package types

import (
	"net/http"
	"runtime"
	"strings"
)

// HasPrefix matches a prefix using platform-specific case rules.
func HasPrefix(s, prefix string) bool {
	if runtime.GOOS == "windows" {
		return strings.HasPrefix(strings.ToLower(s), strings.ToLower(prefix))
	}
	return strings.HasPrefix(s, prefix)
}

// HasSuffix matches a suffix using platform-specific case rules.
func HasSuffix(s, suffix string) bool {
	if runtime.GOOS == "windows" {
		return strings.HasSuffix(strings.ToLower(s), strings.ToLower(suffix))
	}
	return strings.HasSuffix(s, suffix)
}

// IsStringEqual compares strings using platform-specific case rules.
func IsStringEqual(s1, s2 string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(s1, s2)
	}
	return s1 == s2
}

// MetadataValueFold returns a nil-safe metadata value, preferring an exact key
// match before falling back to a case-insensitive scan.
func MetadataValueFold(metadata map[string]string, key string) string {
	if metadata == nil {
		return ""
	}
	if value, ok := metadata[key]; ok {
		return value
	}
	for existing, value := range metadata {
		if strings.EqualFold(existing, key) {
			return value
		}
	}
	return ""
}

// CaseInsensitiveMap looks up metadata keys using canonical variants.
type CaseInsensitiveMap map[string]string

// Lookup finds a key case-insensitively.
func (m CaseInsensitiveMap) Lookup(key string) (string, bool) {
	if len(m) == 0 {
		return "", false
	}
	for _, k := range []string{
		key,
		strings.ToLower(key),
		http.CanonicalHeaderKey(key),
	} {
		v, ok := m[k]
		if ok {
			return v, ok
		}
	}
	return "", false
}

// Equals reports whether k1 equals any of keys ignoring case.
func Equals(k1 string, keys ...string) bool {
	for _, k2 := range keys {
		if strings.ToLower(k1) == strings.ToLower(k2) {
			return true
		}
	}
	return false
}
