//go:build darwin
// +build darwin

/*
 * Copyright 2026 OpenStor contributors.
 * Licensed under the Apache License, Version 2.0.
 */

package sys

import "syscall"

// GetMaxMemoryLimit returns the maximum data-segment limit for the process.
func GetMaxMemoryLimit() (curLimit, maxLimit uint64, err error) {
	var rlimit syscall.Rlimit
	if err = syscall.Getrlimit(syscall.RLIMIT_DATA, &rlimit); err == nil {
		curLimit = rlimit.Cur
		maxLimit = rlimit.Max
	}
	return curLimit, maxLimit, err
}

// SetMaxMemoryLimit sets the maximum data-segment limit for the process.
// Darwin exposes process memory limits through RLIMIT_DATA, and its
// syscall.Rlimit fields are uint64 (unlike the int64 fields used by some
// other BSD targets).
func SetMaxMemoryLimit(curLimit, maxLimit uint64) error {
	return syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: curLimit, Max: maxLimit})
}
