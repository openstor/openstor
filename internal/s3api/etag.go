// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"errors"
	"strings"
)

var errInvalidStrongETag = errors.New("invalid ETag opaque value")

func validETagOpaque(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		// etagc: %x21 / %x23-7E / obs-text. ETags are opaque and
		// case-sensitive; do not unescape or normalize their contents.
		if value[i] < 0x21 || value[i] == '"' || value[i] == 0x7f {
			return false
		}
	}
	return true
}

// formatStrongETag formats an unquoted opaque value as a strong entity-tag.
// HTTP entity-tags have no escape syntax, so invalid values are rejected
// instead of being reflected with backslash escapes or additional quotes.
func formatStrongETag(value string) (string, error) {
	opaque := strings.ReplaceAll(value, `"`, "")
	if opaque != value || !validETagOpaque(opaque) {
		return "", errInvalidStrongETag
	}
	return `"` + opaque + `"`, nil
}

// formatResponseETag preserves the historical quoted-empty representation
// while rejecting nonempty values that cannot form one valid entity-tag.
func formatResponseETag(value string) (string, error) {
	if value == "" {
		return `""`, nil
	}
	return formatStrongETag(value)
}
