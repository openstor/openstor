//go:build darwin
// +build darwin

/*
 * Copyright 2026 OpenStor contributors.
 * Licensed under the Apache License, Version 2.0.
 */

package sys

// Darwin exposes memory limits through RLIMIT_DATA, but adjusting them at
// process startup is not needed for server correctness and some macOS
// environments reject raising them. Match the Windows implementation and
// leave Darwin memory limits untouched.
func GetMaxMemoryLimit() (curLimit, maxLimit uint64, err error) {
	return 0, 0, nil
}

func SetMaxMemoryLimit(curLimit, maxLimit uint64) error {
	return nil
}
