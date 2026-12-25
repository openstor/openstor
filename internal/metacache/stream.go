/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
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

package metacache

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	jsoniter "github.com/json-iterator/go"
	"github.com/klauspost/compress/s2"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/tinylib/msgp/msgp"
)

// metadata stream format:
//
// The stream is s2 compressed.
// https://github.com/klauspost/compress/tree/master/s2#s2-compression
// This ensures integrity and reduces the size typically by at least 50%.
//
// All stream elements are msgpack encoded.
//
// 1 Integer, streamVersion of the writer.
// This can be used for managing breaking changes.
//
// For each element:
// 1. Bool. If false at end of stream.
// 2. String. Name of object. Directories contains a trailing slash.
// 3. Binary. Blob of metadata. Length 0 on directories.
// ... Next element.
//
// Streams can be assumed to be sorted in ascending order.
// If the stream ends before a false boolean it can be assumed it was truncated.

const streamVersion = 1

// Writer provides a serializer of Cache objects.
type Writer struct {
	mw        *msgp.Writer
	creator   func() error
	closer    func() error
	blockSize int

	streamErr error
	streamWg  sync.WaitGroup
}

// NewWriter will create a serializer that will write objects in given order to the output.
// Provide a block size that affects latency. If 0 a default of 128KiB will be used.
// Block size can be up to 4MiB.
func NewWriter(out io.Writer, blockSize int) *Writer {
	if blockSize < 8<<10 {
		blockSize = 128 << 10
	}
	w := Writer{
		mw:        nil,
		blockSize: blockSize,
	}
	w.creator = func() error {
		s2w := s2.NewWriter(out, s2.WriterBlockSize(blockSize), s2.WriterConcurrency(2))
		w.mw = msgp.NewWriter(s2w)
		w.creator = nil
		if err := w.mw.WriteByte(streamVersion); err != nil {
			return err
		}

		w.closer = func() (err error) {
			defer func() {
				cerr := s2w.Close()
				if err == nil && cerr != nil {
					err = cerr
				}
			}()
			if w.streamErr != nil {
				return w.streamErr
			}
			if err = w.mw.WriteBool(false); err != nil {
				return err
			}
			return w.mw.Flush()
		}
		return nil
	}
	return &w
}

// write one or more objects to the stream in order.
// It is favorable to send as many objects as possible in a single write,
// but no more than math.MaxUint32
func (w *Writer) Write(objs ...Entry) error {
	if w == nil {
		return errors.New("Writer: nil writer")
	}
	if len(objs) == 0 {
		return nil
	}
	if w.creator != nil {
		err := w.creator()
		w.creator = nil
		if err != nil {
			return fmt.Errorf("Writer: unable to create writer: %w", err)
		}
		if w.mw == nil {
			return errors.New("Writer: writer not initialized")
		}
	}
	for _, o := range objs {
		if len(o.Name) == 0 {
			return errors.New("Writer: no name provided")
		}
		// Indicate EOS
		err := w.mw.WriteBool(true)
		if err != nil {
			return err
		}
		err = w.mw.WriteString(o.Name)
		if err != nil {
			return err
		}
		err = w.mw.WriteBytes(o.Metadata)
		if err != nil {
			return err
		}
	}

	return nil
}

// stream entries to the output.
// The returned channel should be closed when done.
// Any error is reported when closing the Writer.
func (w *Writer) Stream() (chan<- Entry, error) {
	if w.creator != nil {
		err := w.creator()
		w.creator = nil
		if err != nil {
			return nil, fmt.Errorf("Writer: unable to create writer: %w", err)
		}
		if w.mw == nil {
			return nil, errors.New("Writer: writer not initialized")
		}
	}
	var objs = make(chan Entry, 100)
	w.streamErr = nil
	w.streamWg.Add(1)
	go func() {
		defer w.streamWg.Done()
		for o := range objs {
			if len(o.Name) == 0 || w.streamErr != nil {
				continue
			}
			// Indicate EOS
			err := w.mw.WriteBool(true)
			if err != nil {
				w.streamErr = err
				continue
			}
			err = w.mw.WriteString(o.Name)
			if err != nil {
				w.streamErr = err
				continue
			}
			err = w.mw.WriteBytes(o.Metadata)
			if err != nil {
				w.streamErr = err
				continue
			}
		}
	}()

	return objs, nil
}

// Close and release resources.
func (w *Writer) Close() error {
	if w == nil || w.closer == nil {
		return nil
	}
	w.streamWg.Wait()
	err := w.closer()
	w.closer = nil
	return err
}

// Reset and start writing to new writer.
// Close must have been called before this.
func (w *Writer) Reset(out io.Writer) {
	w.streamErr = nil
	w.creator = func() error {
		s2w := s2.NewWriter(out, s2.WriterBlockSize(w.blockSize), s2.WriterConcurrency(2))
		w.mw = msgp.NewWriter(s2w)
		w.creator = nil
		if err := w.mw.WriteByte(streamVersion); err != nil {
			return err
		}

		w.closer = func() error {
			if w.streamErr != nil {
				return w.streamErr
			}
			if err := w.mw.WriteBool(false); err != nil {
				return err
			}
			if err := w.mw.Flush(); err != nil {
				return err
			}
			return s2w.Close()
		}
		return nil
	}
}

// Reader allows reading a cache stream.
type Reader struct {
	mr      *msgp.Reader
	current Entry
	err     error // stateful error
	closer  func()
	creator func() error
}

// NewReader creates a new cache reader.
// Nothing will be read from the stream yet.
func NewReader(r io.Reader) (*Reader, error) {
	dec := s2.NewReader(r)
	mr := msgp.NewReader(dec)
	m := Reader{
		mr:     mr,
		closer: func() {},
		creator: func() error {
			v, err := mr.ReadByte()
			if err != nil {
				return err
			}
			switch v {
			case streamVersion:
			default:
				return fmt.Errorf("Reader: Unknown version: %d", v)
			}
			return nil
		},
	}
	return &m, nil
}

func (r *Reader) checkInit() {
	if r.creator == nil || r.err != nil {
		return
	}
	r.err = r.creator()
	r.creator = nil
}

// peek will return the name of the next object.
// Will return io.EOF if there are no more objects.
// Should be used sparingly.
func (r *Reader) Peek() (Entry, error) {
	r.checkInit()
	if r.err != nil {
		return Entry{}, r.err
	}
	if r.current.Name != "" {
		return r.current, nil
	}
	if more, err := r.mr.ReadBool(); !more {
		switch err {
		case nil:
			r.err = io.EOF
			return Entry{}, io.EOF
		case io.EOF:
			r.err = io.ErrUnexpectedEOF
			return Entry{}, io.ErrUnexpectedEOF
		}
		r.err = err
		return Entry{}, err
	}

	var err error
	if r.current.Name, err = r.mr.ReadString(); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		r.err = err
		return Entry{}, err
	}
	r.current.Metadata, err = r.mr.ReadBytes(r.current.Metadata[:0])
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	r.err = err
	return r.current, err
}

// next will read one entry from the stream.
// Generally not recommended for fast operation.
func (r *Reader) Next() (Entry, error) {
	r.checkInit()
	if r.err != nil {
		return Entry{}, r.err
	}
	var m Entry
	var err error
	if r.current.Name != "" {
		m.Name = r.current.Name
		m.Metadata = r.current.Metadata
		r.current.Name = ""
		r.current.Metadata = nil
		return m, nil
	}
	if more, err := r.mr.ReadBool(); !more {
		switch err {
		case nil:
			r.err = io.EOF
			return m, io.EOF
		case io.EOF:
			r.err = io.ErrUnexpectedEOF
			return m, io.ErrUnexpectedEOF
		}
		r.err = err
		return m, err
	}
	if m.Name, err = r.mr.ReadString(); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		r.err = err
		return m, err
	}
	m.Metadata, err = r.mr.ReadBytes(nil)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	r.err = err
	return m, err
}

// next will read one entry from the stream.
// Generally not recommended for fast operation.
func (r *Reader) NextEOF() bool {
	r.checkInit()
	if r.err != nil {
		return r.err == io.EOF
	}
	if r.current.Name != "" {
		return false
	}
	_, err := r.Peek()
	if err != nil {
		r.err = err
		return r.err == io.EOF
	}
	return false
}

// forwardTo will forward to the first entry that is >= s.
// Will return io.EOF if end of stream is reached without finding any.
func (r *Reader) ForwardTo(s string) error {
	r.checkInit()
	if r.err != nil {
		return r.err
	}

	if s == "" {
		return nil
	}
	if r.current.Name != "" {
		if r.current.Name >= s {
			return nil
		}
		r.current.Name = ""
		r.current.Metadata = nil
	}
	// temporary name buffer.
	var tmp = make([]byte, 0, 256)
	for {
		if more, err := r.mr.ReadBool(); !more {
			switch err {
			case nil:
				r.err = io.EOF
				return io.EOF
			case io.EOF:
				r.err = io.ErrUnexpectedEOF
				return io.ErrUnexpectedEOF
			}
			r.err = err
			return err
		}
		// Read name without allocating more than 1 buffer.
		sz, err := r.mr.ReadStringHeader()
		if err != nil {
			r.err = err
			return err
		}
		if cap(tmp) < int(sz) {
			tmp = make([]byte, 0, sz+256)
		}
		tmp = tmp[:sz]
		_, err = r.mr.R.ReadFull(tmp)
		if err != nil {
			r.err = err
			return err
		}
		if string(tmp) >= s {
			r.current.Name = string(tmp)
			r.current.Metadata, r.err = r.mr.ReadBytes(nil)
			return r.err
		}
		// Skip metadata
		err = r.mr.Skip()
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return err
		}
	}
}

// readN will return all the requested number of entries in order
// or all if n < 0.
// Will return io.EOF if end of stream is reached.
// If requesting 0 objects nil error will always be returned regardless of at end of stream.
// Use peek to determine if at end of stream.
func (r *Reader) ReadN(n int, inclDeleted, inclDirs bool, prefix string) (EntriesSorted, error) {
	r.checkInit()
	if n == 0 {
		return EntriesSorted{}, nil
	}
	if r.err != nil {
		return EntriesSorted{}, r.err
	}

	var res Entries
	if n > 0 {
		capHint := n
		if capHint > 1024 {
			capHint = 1024
		}
		res = make(Entries, 0, capHint)
	}
	if prefix != "" {
		if err := r.ForwardTo(prefix); err != nil {
			return EntriesSorted{}, err
		}
	}
	next, err := r.Peek()
	if err != nil {
		return EntriesSorted{}, err
	}
	if !next.HasPrefix(prefix) {
		return EntriesSorted{}, io.EOF
	}

	if r.current.Name != "" {
		if (inclDeleted || !r.current.IsLatestDeletemarker()) && r.current.HasPrefix(prefix) && (inclDirs || r.current.IsObject()) {
			res = append(res, r.current)
		}
		r.current.Name = ""
		r.current.Metadata = nil
	}

	for n < 0 || len(res) < n {
		if more, err := r.mr.ReadBool(); !more {
			switch err {
			case nil:
				r.err = io.EOF
				return EntriesSorted{Entries: res}, io.EOF
			case io.EOF:
				r.err = io.ErrUnexpectedEOF
				return EntriesSorted{Entries: res}, io.ErrUnexpectedEOF
			}
			r.err = err
			return EntriesSorted{Entries: res}, err
		}
		var err error
		var meta Entry
		if meta.Name, err = r.mr.ReadString(); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return EntriesSorted{Entries: res}, err
		}
		if !meta.HasPrefix(prefix) {
			r.mr.R.Skip(1)
			return EntriesSorted{Entries: res}, io.EOF
		}
		if meta.Metadata, err = r.mr.ReadBytes(nil); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return EntriesSorted{Entries: res}, err
		}
		if !inclDirs && meta.IsDir() {
			continue
		}
		if !inclDeleted && meta.IsLatestDeletemarker() {
			continue
		}
		res = append(res, meta)
	}
	return EntriesSorted{Entries: res}, nil
}

// readAll will return all remaining objects on the dst channel and close it when done.
// The context allows the operation to be canceled.
func (r *Reader) ReadAll(ctx context.Context, dst chan<- Entry) error {
	r.checkInit()
	if r.err != nil {
		return r.err
	}
	defer close(dst)
	if r.current.Name != "" {
		select {
		case <-ctx.Done():
			r.err = ctx.Err()
			return ctx.Err()
		case dst <- r.current:
		}
		r.current.Name = ""
		r.current.Metadata = nil
	}
	for {
		if more, err := r.mr.ReadBool(); !more {
			switch err {
			case io.EOF:
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return err
		}

		var err error
		var meta Entry
		if meta.Name, err = r.mr.ReadString(); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return err
		}
		if meta.Metadata, err = r.mr.ReadBytes(nil); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return err
		}
		select {
		case <-ctx.Done():
			r.err = ctx.Err()
			return ctx.Err()
		case dst <- meta:
		}
	}
}

// readFn will return all remaining objects
// and provide a callback for each entry read in order
// as long as true is returned on the callback.
func (r *Reader) ReadFn(fn func(entry Entry) bool) error {
	r.checkInit()
	if r.err != nil {
		return r.err
	}
	if r.current.Name != "" {
		fn(r.current)
		r.current.Name = ""
		r.current.Metadata = nil
	}
	for {
		if more, err := r.mr.ReadBool(); !more {
			switch err {
			case io.EOF:
				r.err = io.ErrUnexpectedEOF
				return io.ErrUnexpectedEOF
			case nil:
				r.err = io.EOF
				return io.EOF
			}
			return err
		}

		var err error
		var meta Entry
		if meta.Name, err = r.mr.ReadString(); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return err
		}
		if meta.Metadata, err = r.mr.ReadBytes(nil); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return err
		}
		// Send it!
		if !fn(meta) {
			return nil
		}
	}
}

// readNames will return all the requested number of names in order
// or all if n < 0.
// Will return io.EOF if end of stream is reached.
func (r *Reader) ReadNames(n int) ([]string, error) {
	r.checkInit()
	if r.err != nil {
		return nil, r.err
	}
	if n == 0 {
		return nil, nil
	}
	var res []string
	if n > 0 {
		res = make([]string, 0, n)
	}
	if r.current.Name != "" {
		res = append(res, r.current.Name)
		r.current.Name = ""
		r.current.Metadata = nil
	}
	for n < 0 || len(res) < n {
		if more, err := r.mr.ReadBool(); !more {
			switch err {
			case nil:
				r.err = io.EOF
				return res, io.EOF
			case io.EOF:
				r.err = io.ErrUnexpectedEOF
				return res, io.ErrUnexpectedEOF
			}
			return res, err
		}

		var err error
		var name string
		if name, err = r.mr.ReadString(); err != nil {
			r.err = err
			return res, err
		}
		if err = r.mr.Skip(); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return res, err
		}
		res = append(res, name)
	}
	return res, nil
}

// skip n entries on the input stream.
// If there are less entries left io.EOF is returned.
func (r *Reader) Skip(n int) error {
	r.checkInit()
	if r.err != nil {
		return r.err
	}
	if n <= 0 {
		return nil
	}
	if r.current.Name != "" {
		n--
		r.current.Name = ""
		r.current.Metadata = nil
	}
	for n > 0 {
		if more, err := r.mr.ReadBool(); !more {
			switch err {
			case nil:
				r.err = io.EOF
				return io.EOF
			case io.EOF:
				r.err = io.ErrUnexpectedEOF
				return io.ErrUnexpectedEOF
			}
			return err
		}

		if err := r.mr.Skip(); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return err
		}
		if err := r.mr.Skip(); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			r.err = err
			return err
		}
		n--
	}
	return nil
}

// Close and release resources.
func (r *Reader) Close() error {
	if r == nil || r.closer == nil {
		return nil
	}
	r.closer()
	r.closer = nil
	r.creator = nil
	return nil
}

// BlockWriter collects blocks and provides a callback to store them.
type BlockWriter struct {
	wg           sync.WaitGroup
	streamErr    error
	blockEntries int
}

// NewBlockWriter provides a streaming block writer.
// Each block is the size of the capacity of the input channel.
// The caller should close to indicate the stream has ended.
func NewBlockWriter(in <-chan Entry, nextBlock func(b *Block) error) *BlockWriter {
	w := BlockWriter{blockEntries: cap(in)}
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		var current Block
		var n int
		buf := new(bytes.Buffer)
		block := NewWriter(buf, 1<<20)
		defer block.Close()
		finishBlock := func() {
			if err := block.Close(); err != nil {
				w.streamErr = err
				return
			}
			current.Data = buf.Bytes()
			w.streamErr = nextBlock(&current)
			// Prepare for next
			current.N++
			buf.Reset()
			block.Reset(buf)
			current.First = ""
		}
		for o := range in {
			if len(o.Name) == 0 || w.streamErr != nil {
				continue
			}
			if current.First == "" {
				current.First = o.Name
			}

			if n >= w.blockEntries-1 {
				finishBlock()
				n = 0
			}
			n++

			w.streamErr = block.Write(o)
			if w.streamErr != nil {
				continue
			}
			current.Last = o.Name
		}
		if n > 0 || current.N == 0 {
			current.EOS = true
			finishBlock()
		}
	}()
	return &w
}

// Close the stream.
// The incoming channel must be closed before calling this.
// Returns the first error the occurred during the writing if any.
func (w *BlockWriter) Close() error {
	w.wg.Wait()
	return w.streamErr
}

type Block struct {
	Data  []byte
	N     int
	First string `json:"f"`
	Last  string `json:"l"`
	EOS   bool   `json:"eos,omitempty"`
}

func (b Block) HeaderKV(log *logger.Runtime) map[string]string {
	var json = jsoniter.ConfigCompatibleWithStandardLibrary
	v, err := json.Marshal(b)
	if err != nil {
		if log != nil {
			log.LogIf(context.Background(), err) // Unlikely
		}
		return nil
	}
	return map[string]string{fmt.Sprintf("%s-metacache-part-%d", types.ReservedMetadataPrefixLower, b.N): string(v)}
}

// pastPrefix returns true if the given prefix is before start of the block.
func (b Block) PastPrefix(prefix string) bool {
	if prefix == "" || strings.HasPrefix(b.First, prefix) {
		return false
	}
	// We have checked if prefix matches, so we can do direct compare.
	return b.First > prefix
}

// endedPrefix returns true if the given prefix ends within the block.
func (b Block) EndedPrefix(prefix string) bool {
	if prefix == "" || strings.HasPrefix(b.Last, prefix) {
		return false
	}

	// We have checked if prefix matches, so we can do direct compare.
	return b.Last > prefix
}
