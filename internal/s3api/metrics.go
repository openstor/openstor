/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package s3api

import "github.com/prometheus/client_golang/prometheus"

// HTTPRequestsDuration tracks time-to-first-byte for S3 requests.
var HTTPRequestsDuration = prometheus.NewHistogramVec(
	prometheus.HistogramOpts{
		Name:    "s3_ttfb_seconds",
		Help:    "Time taken by requests served by current OpenStor server instance",
		Buckets: []float64{.05, .1, .25, .5, 1, 2.5, 5, 10},
	},
	[]string{"api"},
)

// OpenStorVersionInfo exposes the running server build identity.
var OpenStorVersionInfo = prometheus.NewGaugeVec(
	prometheus.GaugeOpts{
		Namespace: "openstor",
		Name:      "version_info",
		Help:      "Version of current OpenStor server instance",
	},
	[]string{"version", "commit"},
)
