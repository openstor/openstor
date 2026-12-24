/*
 * MinIO Cloud Storage, (C) 2018 MinIO, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package s3api

import (
	"os"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
)

// Tests - types.MkdirAll()
func TestOSMkdirAll(t *testing.T) {
	// create xl.XLStorage test setup
	_, path, err := newXLStorageTestSetup()
	if err != nil {
		t.Fatalf("Unable to create xl.XLStorage test setup, %s", err)
	}
	defer os.RemoveAll(path)

	if err = types.MkdirAll("", 0777); err != types.ErrInvalidArgument {
		t.Fatal("Unexpected error", err)
	}

	if err = types.MkdirAll(types.PathJoin(path, "my-obj-del-0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"), 0777); err != types.ErrFileNameTooLong {
		t.Fatal("Unexpected error", err)
	}

	if err = types.MkdirAll(types.PathJoin(path, "success-vol", "success-object"), 0777); err != nil {
		t.Fatal("Unexpected error", err)
	}
}

// Tests - types.RenameAll()
func TestOSRenameAll(t *testing.T) {
	// create xl.XLStorage test setup
	_, path, err := newXLStorageTestSetup()
	if err != nil {
		t.Fatalf("Unable to create xl.XLStorage test setup, %s", err)
	}
	defer os.RemoveAll(path)

	if err = types.MkdirAll(types.PathJoin(path, "testvolume1"), 0777); err != nil {
		t.Fatal(err)
	}
	if err = types.RenameAll("", "foo"); err != types.ErrInvalidArgument {
		t.Fatal(err)
	}
	if err = types.RenameAll("foo", ""); err != types.ErrInvalidArgument {
		t.Fatal(err)
	}
	if err = types.RenameAll(types.PathJoin(path, "testvolume1"), types.PathJoin(path, "testvolume2")); err != nil {
		t.Fatal(err)
	}
	if err = types.RenameAll(types.PathJoin(path, "testvolume1"), types.PathJoin(path, "testvolume2")); err != types.ErrFileNotFound {
		t.Fatal(err)
	}
	if err = types.RenameAll(types.PathJoin(path, "my-obj-del-0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"), types.PathJoin(path, "testvolume2")); err != types.ErrFileNameTooLong {
		t.Fatal("Unexpected error", err)
	}
	if err = types.RenameAll(types.PathJoin(path, "testvolume1"), types.PathJoin(path, "my-obj-del-0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001")); err != types.ErrFileNameTooLong {
		t.Fatal("Unexpected error", err)
	}
}
