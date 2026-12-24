/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package types

// SizeSummary aggregates object sizes and replication counters for a scanned item.
type SizeSummary struct {
	TotalSize      int64
	ReplicatedSize int64
	PendingSize    int64
	FailedSize     int64
	ReplicaSize    int64
	PendingCount   uint64
	FailedCount    uint64
}
