// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

//go:build linux

package fs

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
)

const fsMetadataWriteFailureHelper = "OPENSTOR_TEST_FS_METADATA_WRITE_FAILURE_HELPER"

func TestWriteFSMetadataAtomicWriteFailureClosesTemporaryFile(t *testing.T) {
	if os.Getenv(fsMetadataWriteFailureHelper) == "1" {
		runFSMetadataWriteFailureHelper(t)
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestWriteFSMetadataAtomicWriteFailureClosesTemporaryFile$")
	cmd.Env = append(os.Environ(), fsMetadataWriteFailureHelper+"=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("post-create write failure helper: %v\n%s", err, output)
	}
}

func runFSMetadataWriteFailureHelper(t *testing.T) {
	signal.Ignore(syscall.SIGXFSZ)
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	limit.Cur = 0
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}

	directory := t.TempDir()
	before := fsMetadataOpenDescriptorCount(t)
	err := writeFSMetadataAtomic(filepath.Join(directory, "fs.json"), []byte(`{"version":"write-fails"}`))
	if err == nil {
		t.Fatal("write beyond RLIMIT_FSIZE unexpectedly succeeded")
	}
	if after := fsMetadataOpenDescriptorCount(t); after != before {
		t.Fatalf("descriptors after failed write = %d, want %d", after, before)
	}
	entries, readErr := os.ReadDir(directory)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("failed write left temporary files: %v", entries)
	}
}

func fsMetadataOpenDescriptorCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}
