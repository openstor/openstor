/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package config

// Console and STS session environment keys. These values are validated at
// startup and exposed only through the public runtime bootstrap document.
const (
	EnvConsolePublicURL        = "OPENSTOR_CONSOLE_PUBLIC_URL"
	EnvConsoleS3PublicURL      = "OPENSTOR_CONSOLE_S3_PUBLIC_URL"
	EnvConsoleSessionDuration  = "OPENSTOR_CONSOLE_SESSION_DURATION"
	EnvConsoleTrustedProxies   = "OPENSTOR_CONSOLE_TRUSTED_PROXIES"
	EnvIAMMaxSessionsPerParent = "OPENSTOR_IAM_MAX_SESSIONS_PER_PARENT"
)

// Session duration defaults and bounds in seconds.
const (
	DefaultConsoleSessionDurationSeconds = 3600
	MinConsoleSessionDurationSeconds     = 900
	MaxConsoleSessionDurationSeconds     = 43200
	DefaultIAMMaxSessionsPerParent       = 64
	MinIAMMaxSessionsPerParent           = 1
	MaxIAMMaxSessionsPerParent           = 1024
)
