/*
 * MinIO Cloud Storage, (C) 2015-2019 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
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

package types

import (
	"encoding/hex"
	"errors"
	"io"
	"math/rand"
	"net/http"
	"sync"

	"github.com/openstor/openstor/pkg/hash"
)

// GetObjectReader wraps a reader with a lock to provide a ReadCloser that
// unlocks on Close.
type GetObjectReader struct {
	ObjInfo    ObjectInfo
	PReader    io.Reader
	CleanUpFns []func()
	Opts       ObjectOptions
	once       sync.Once
}

// Close calls cleanup actions in reverse order.
func (g *GetObjectReader) Close() error {
	g.once.Do(func() {
		for i := len(g.CleanUpFns) - 1; i >= 0; i-- {
			g.CleanUpFns[i]()
		}
	})
	return nil
}

// Read implements io.Reader.
func (g *GetObjectReader) Read(p []byte) (n int, err error) {
	return g.PReader.Read(p)
}

// SealMD5CurrFn seals an md5sum with an object encryption key.
type SealMD5CurrFn func([]byte) []byte

// PutObjReader wraps an encrypted reader and the underlying hash.Reader.
type PutObjReader struct {
	*hash.Reader
	rawReader *hash.Reader
	sealMD5Fn SealMD5CurrFn

	// FinalizeMetadata adds verified stream metadata before the object or part
	// is committed. Storage calls it only after the input reaches a normal EOF.
	FinalizeMetadata func(map[string]string) error
}

// Finalize invokes the optional metadata finalizer.
func (p *PutObjReader) Finalize(metadata map[string]string) error {
	if p.FinalizeMetadata == nil {
		return nil
	}
	return p.FinalizeMetadata(metadata)
}

// NewPutObjReader returns a new PutObjReader.
func NewPutObjReader(rawReader *hash.Reader) *PutObjReader {
	return &PutObjReader{Reader: rawReader, rawReader: rawReader}
}

// Size returns the absolute number of bytes the Reader will return during
// reading. It returns -1 for unlimited data.
func (p *PutObjReader) Size() int64 {
	return p.Reader.Size()
}

// MD5CurrentHexString returns the current MD5Sum or encrypted MD5Sum as a hex
// encoded string.
func (p *PutObjReader) MD5CurrentHexString() string {
	md5sumCurr := p.rawReader.MD5Current()
	var appendHyphen bool
	if len(md5sumCurr) == 0 {
		md5sumCurr = make([]byte, 16)
		rand.Read(md5sumCurr)
		appendHyphen = true
	}
	if p.sealMD5Fn != nil {
		md5sumCurr = p.sealMD5Fn(md5sumCurr)
	}
	if appendHyphen {
		return hex.EncodeToString(md5sumCurr)[:32] + "-1"
	}
	return hex.EncodeToString(md5sumCurr)
}

// WithEncryptedReader replaces the reader with an encrypted reader and seals
// the current MD5 using sealMD5Fn. The operation is independent of crypto.
func (p *PutObjReader) WithEncryptedReader(encReader *hash.Reader, sealMD5Fn SealMD5CurrFn) (*PutObjReader, error) {
	if p.Reader == nil {
		return nil, errors.New("put-object reader uninitialized")
	}
	p.Reader = encReader
	p.sealMD5Fn = sealMD5Fn
	return p, nil
}

// ObjReaderFn creates a GetObjectReader for a requested object range.
type ObjReaderFn func(inputReader io.Reader, h http.Header, pcfn CheckPreconditionFn, cleanupFns ...func()) (r *GetObjectReader, err error)
