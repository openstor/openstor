// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import "strings"

// deleteMetadataFold deletes every case variant of key from metadata.
func deleteMetadataFold(metadata map[string]string, key string) {
	for existing := range metadata {
		if strings.EqualFold(existing, key) {
			delete(metadata, existing)
		}
	}
}
