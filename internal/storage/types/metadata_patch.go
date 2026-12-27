// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package types

//go:generate msgp -file=$GOFILE

// MetadataPatch carries an explicit metadata update for one existing object
// version. DeleteMetadataKeys stays outside FileInfo so the persistent and RPC
// FileInfo tuple remains the stable 19-field layout.
//
//msgp:tuple MetadataPatch
type MetadataPatch struct {
	FileInfo           FileInfo
	DeleteMetadataKeys []string
}
