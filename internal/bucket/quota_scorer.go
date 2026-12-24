// MinIO Cloud Storage, (C) 2019 MinIO, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package bucket

import (
	"container/list"
	"errors"
	"math"

	"github.com/openstor/openstor/internal/storage/types"
)

// quotaObjectScorer selects the oldest objects needed to bring a bucket back
// under its quota. Entries are kept sorted by score, highest first.
type quotaObjectScorer struct {
	saveBytes uint64
	now       int64
	maxHits   int
	sizeMult  float64

	queue       list.List
	queuedBytes uint64
	seenBytes   uint64
}

type queuedQuotaObject struct {
	name      string
	versionID string
	size      uint64
	score     float64
}

func newQuotaObjectScorer(saveBytes uint64, now int64, maxHits int) (*quotaObjectScorer, error) {
	if saveBytes == 0 {
		return nil, errors.New("newQuotaObjectScorer: saveBytes = 0")
	}
	if now < 0 {
		return nil, errors.New("newQuotaObjectScorer: now < 0")
	}
	if maxHits <= 0 {
		return nil, errors.New("newQuotaObjectScorer: maxHits <= 0")
	}
	f := quotaObjectScorer{saveBytes: saveBytes, maxHits: maxHits, now: now, sizeMult: 1 / float64(saveBytes)}
	f.queue.Init()
	return &f, nil
}

func (f *quotaObjectScorer) addFileWithObjInfo(objInfo types.ObjectInfo, hits int) {
	file := queuedQuotaObject{
		name:      objInfo.Name,
		versionID: objInfo.VersionID,
		size:      uint64(objInfo.Size),
	}
	f.seenBytes += uint64(objInfo.Size)

	var score float64
	if objInfo.ModTime.IsZero() {
		score = float64(f.now - objInfo.AccTime.Unix())
	} else {
		score = float64(f.now - objInfo.ModTime.Unix())
	}
	szWeight := math.Max(0, math.Min(1, float64(file.size)*f.sizeMult))
	hitsWeight := 1.0 - math.Max(0, math.Min(1.0, float64(hits)/float64(f.maxHits)))
	file.score = score * (1 + 0.25*szWeight + 0.25*hitsWeight)
	if f.queuedBytes < f.saveBytes {
		f.insertFile(file)
		f.trimQueue()
		return
	}
	worstE := f.queue.Back()
	if worstE != nil && file.score < worstE.Value.(queuedQuotaObject).score {
		return
	}
	f.insertFile(file)
	f.trimQueue()
}

func (f *quotaObjectScorer) adjustSaveBytes(n int64) bool {
	if int64(f.saveBytes)+n <= 0 {
		f.saveBytes = 0
		f.trimQueue()
		return false
	}
	if n < 0 {
		f.saveBytes -= ^uint64(n - 1)
	} else {
		f.saveBytes += uint64(n)
	}
	if f.saveBytes == 0 {
		f.queue.Init()
		return false
	}
	if n < 0 {
		f.trimQueue()
	}
	return true
}

func (f *quotaObjectScorer) insertFile(file queuedQuotaObject) {
	e := f.queue.Front()
	for e != nil {
		v := e.Value.(queuedQuotaObject)
		if v.score < file.score {
			break
		}
		e = e.Next()
	}
	f.queuedBytes += file.size
	if e == nil {
		f.queue.PushBack(file)
		return
	}
	f.queue.InsertBefore(file, e)
}

func (f *quotaObjectScorer) trimQueue() {
	for {
		e := f.queue.Back()
		if e == nil {
			return
		}
		v := e.Value.(queuedQuotaObject)
		if f.queuedBytes-v.size < f.saveBytes {
			return
		}
		f.queue.Remove(e)
		f.queuedBytes -= v.size
	}
}

func (f *quotaObjectScorer) fileObjInfos() []types.ObjectInfo {
	res := make([]types.ObjectInfo, 0, f.queue.Len())
	e := f.queue.Front()
	for e != nil {
		qfile := e.Value.(queuedQuotaObject)
		res = append(res, types.ObjectInfo{
			Name:      qfile.name,
			Size:      int64(qfile.size),
			VersionID: qfile.versionID,
		})
		e = e.Next()
	}
	return res
}
