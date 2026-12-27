package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/openstor/openstor/internal/storage/xlmeta"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type inspectedObjectMetadata struct {
	DiskRoot       string `json:"diskRoot"`
	MetadataPath   string `json:"metadataPath"`
	PartStateBytes int    `json:"partStateBytes"`
	PartCount      int    `json:"partCount"`
	Algorithm      string `json:"algorithm"`
	Type           string `json:"type"`
}

// runInspectObjectMetadata reads persisted OSXL metadata directly from a disk
// root and reports the authoritative stored multipart part-state size.
func runInspectObjectMetadata(args []string) error {
	if len(args) != 3 {
		return fmt.Errorf("inspect-object-metadata requires <disk-root> <bucket> <key>")
	}
	diskRoot, bucket, key := args[0], args[1], args[2]
	metadataPath := filepath.Join(diskRoot, bucket, filepath.FromSlash(key), "xl.meta")
	data, err := os.ReadFile(metadataPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", metadataPath, err)
	}
	fi, err := xlmeta.GetFileInfo(data, bucket, key, "", false)
	if err != nil {
		return fmt.Errorf("decode persisted metadata %s: %w", metadataPath, err)
	}
	var raw string
	for name, value := range fi.Metadata {
		if strings.EqualFold(name, checksum.PartStateMetadataKey) {
			raw = value
			break
		}
	}
	if raw == "" {
		return fmt.Errorf("persisted metadata %s has no %s entry", metadataPath, checksum.PartStateMetadataKey)
	}
	state, err := checksum.DecodePartState(raw)
	if err != nil {
		return fmt.Errorf("decode persisted part state %s: %w", metadataPath, err)
	}
	return json.NewEncoder(os.Stdout).Encode(inspectedObjectMetadata{
		DiskRoot:       diskRoot,
		MetadataPath:   metadataPath,
		PartStateBytes: len(raw),
		PartCount:      len(state.Parts),
		Algorithm:      state.Algorithm.String(),
		Type:           state.Type.String(),
	})
}
