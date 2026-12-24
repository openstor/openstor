/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"net/http"

	xhttp "github.com/openstor/openstor/internal/xhttp"
)

// SetEventStreamHeaders allows proxies to avoid buffering streamed responses.
func SetEventStreamHeaders(w http.ResponseWriter) {
	w.Header().Set(xhttp.ContentType, "text/event-stream")
	w.Header().Set(xhttp.CacheControl, "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
}
