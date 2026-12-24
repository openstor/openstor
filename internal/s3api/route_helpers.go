/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package s3api

import (
	"net/http"
)

func (s3 *Handler) adminRouteRule(method string, h func(http.ResponseWriter, *http.Request), traceHdrs bool, queries map[string]string) RouteRule {
	return RouteRule{
		methods:      []string{method},
		queries:      queries,
		handler:      s3.toOpenStorHandler(s3.bridgeAdminQueryVars(h, queries)),
		traceHeaders: traceHdrs,
	}
}

func (s3 *Handler) adminStreamRouteRule(method string, h func(http.ResponseWriter, *http.Request), queries map[string]string) RouteRule {
	return RouteRule{
		methods:   []string{method},
		queries:   queries,
		handler:   s3.toOpenStorStreamHandler(s3.bridgeAdminQueryVars(h, queries)),
		skipTrace: true,
	}
}

func (s3 *Handler) bridgeAdminQueryVars(h func(http.ResponseWriter, *http.Request), queries map[string]string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		vars := s3.urlVars(r)
		values := r.URL.Query()
		for key := range queries {
			if _, exists := vars[key]; !exists {
				vars[key] = values.Get(key)
			}
		}
		h(w, s3.setURLVarsOnRequest(r, vars))
	}
}
