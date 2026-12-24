/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"errors"
	"time"
)

var (
	ErrInvalidAccessKeyID = errors.New("The access key ID you provided does not exist in our records")
	ErrAuthentication     = errors.New("Authentication failed, check your access credentials")
	ErrNoAuthToken        = errors.New("JWT token missing")
	ErrDiskStale          = errors.New("disk stale")
)

// DefaultSkewTime - skew time is 15 minutes between openstor peers.
const DefaultSkewTime = 15 * time.Minute
