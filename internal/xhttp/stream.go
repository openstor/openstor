/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package http

import "net/http"

// SetEventStreamHeaders allows proxies to avoid buffering streamed responses.
func SetEventStreamHeaders(w http.ResponseWriter) {
	w.Header().Set(ContentType, "text/event-stream")
	w.Header().Set(CacheControl, "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
}
