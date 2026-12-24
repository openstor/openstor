// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import "net/http"

// rejectObjectWriteConditions prevents a route that has no destination
// precondition implementation from silently performing an unconditional write.
// Source-copy conditions use different headers and remain supported.
func (s3 *Handler) rejectObjectWriteConditions(api string, next func(http.ResponseWriter, *http.Request)) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("If-Match")) != 0 || len(r.Header.Values("If-None-Match")) != 0 {
			ctx := s3.newContext(r, w, api)
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
			return
		}
		next(w, r)
	}
}

func (s3 *Handler) guardUnsupportedObjectWriteConditions(api string, next func(http.ResponseWriter, *http.Request)) func(http.ResponseWriter, *http.Request) {
	switch api {
	case "copyobjectpart", "putobjectpart", "newmultipartupload", "abortmultipartupload",
		"deletemultipleobjects", "postpolicybucket", "putobjectacl",
		"putobjecttagging", "deleteobjecttagging", "putobjectretention", "putobjectlegalhold", "restoreobject":
		return s3.rejectObjectWriteConditions(api, next)
	default:
		return next
	}
}
