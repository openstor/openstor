// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package bucket

import (
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
)

func TestObjectReplicationExecutionCloseSourceIdempotent(t *testing.T) {
	closed := 0
	execution := &objectReplicationExecution{
		sourceReader: &types.GetObjectReader{CleanUpFns: []func(){func() { closed++ }}},
	}
	execution.closeSource()
	execution.closeSource()
	if closed != 1 {
		t.Fatalf("source cleanup count = %d, want 1", closed)
	}
	if execution.sourceReader != nil {
		t.Fatal("source reader retained after close")
	}
}
