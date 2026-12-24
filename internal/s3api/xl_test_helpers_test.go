/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package s3api

import (
	"context"
	"os"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
)

func newXLStorageTestSetup() (*xl.XLStorageDiskIDCheck, string, error) {
	diskPath, err := os.MkdirTemp(os.TempDir(), "openstor-")
	if err != nil {
		return nil, "", err
	}
	storage, err := xl.NewLocalXLStorage(diskPath, cmdXLRuntime())
	if err != nil {
		return nil, "", err
	}
	err = storage.WriteAll(context.Background(), types.OpenStorMetaBucket, types.FormatConfigFile, []byte(`{"version":"1","format":"xl","id":"592a41c2-b7cc-4130-b883-c4b5cb15965b","xl":{"version":"3","this":"da017d62-70e3-45f1-8a1a-587707e69ad1","sets":[["e07285a6-8c73-4962-89c6-047fb939f803","33b8d431-482d-4376-b63c-626d229f0a29","cff6513a-4439-4dc1-bcaa-56c9e880c352","da017d62-70e3-45f1-8a1a-587707e69ad1","9c9f21d5-1f15-4737-bce6-835faa0d9626","0a59b346-1424-4fc2-9fa2-a2e80541d0c1","7924a3dc-b69a-4971-9a2e-014966d6aebb","4d2b8dd9-4e48-444b-bdca-c89194b26042"]],"distributionAlgo":"CRCMOD"}}`))
	if err != nil {
		return nil, "", err
	}
	disk := xl.NewXLStorageDiskIDCheck(storage, cmdXLRuntime())
	disk.SetDiskID("da017d62-70e3-45f1-8a1a-587707e69ad1")
	return disk, diskPath, nil
}
