/*
 * MinIO Cloud Storage, (C) 2017-2020 MinIO, Inc.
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

package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/openstor/openstor-kits/sio"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/hash"
)

const (
	SSECustomerKeySize      = 32
	SSEIVSize               = 32
	SSEDAREPackageBlockSize = 64 * 1024
	SSEDAREPackageMetaSize  = 32
)

// WithEncryption sets up an encrypted reader and ETag sealing on a PutObjReader.
func WithEncryption(p *types.PutObjReader, encReader *hash.Reader, objEncKey *ObjectKey) (*types.PutObjReader, error) {
	if objEncKey == nil {
		return nil, errors.New("missing object encryption key")
	}
	return p.WithEncryptedReader(encReader, sealETagFn(*objEncKey))
}

func sealETag(encKey ObjectKey, md5CurrSum []byte) []byte {
	var emptyKey [32]byte
	if bytes.Equal(encKey[:], emptyKey[:]) {
		return md5CurrSum
	}
	return encKey.SealETag(md5CurrSum)
}

func sealETagFn(key ObjectKey) types.SealMD5CurrFn {
	return func(md5sumcurr []byte) []byte {
		return sealETag(key, md5sumcurr)
	}
}

// IsEncryptedMultipart reports whether an object is multipart-encrypted data.
func IsEncryptedMultipart(objInfo types.ObjectInfo) bool {
	if len(objInfo.Parts) == 0 {
		return false
	}
	if !IsMultiPart(objInfo.UserDefined) {
		return false
	}
	for _, part := range objInfo.Parts {
		if _, err := sio.DecryptedSize(uint64(part.Size)); err != nil {
			return false
		}
	}
	return !(objInfo.BackendType == types.BackendErasure && len(objInfo.ETag) == 32)
}

// DecryptedSize returns the size of the object after decryption in bytes.
func DecryptedSize(o *types.ObjectInfo) (int64, error) {
	if _, ok := IsEncrypted(o.UserDefined); !ok {
		return 0, errors.New("Cannot compute decrypted size of an unencrypted object")
	}
	if !IsEncryptedMultipart(*o) {
		size, err := sio.DecryptedSize(uint64(o.Size))
		if err != nil {
			err = ErrObjectTampered
		}
		return int64(size), err
	}
	var size int64
	for _, part := range o.Parts {
		partSize, err := sio.DecryptedSize(uint64(part.Size))
		if err != nil {
			return 0, ErrObjectTampered
		}
		size += int64(partSize)
	}
	return size, nil
}

// EncryptedSize returns the size of the object after encryption.
func EncryptedSize(o types.ObjectInfo) int64 {
	size, err := sio.EncryptedSize(uint64(o.Size))
	if err != nil {
		criticalIf(err)
	}
	return int64(size)
}

// GetDecryptedRange computes the encrypted range corresponding to a decrypted
// HTTP range request.
func GetDecryptedRange(o *types.ObjectInfo, rs *types.HTTPRangeSpec) (encOff, encLength, skipLen int64, seqNumber uint32, partStart int, err error) {
	if _, ok := IsEncrypted(o.UserDefined); !ok {
		err = errors.New("Object is not encrypted")
		return
	}
	if rs == nil {
		return 0, o.Size, 0, 0, 0, nil
	}
	var sizes []int64
	var decObjSize int64
	if IsEncryptedMultipart(*o) {
		sizes = make([]int64, len(o.Parts))
		for i, part := range o.Parts {
			var partSize uint64
			partSize, err = sio.DecryptedSize(uint64(part.Size))
			if err != nil {
				err = ErrObjectTampered
				return
			}
			sizes[i] = int64(partSize)
			decObjSize += int64(partSize)
		}
	} else {
		var partSize uint64
		partSize, err = sio.DecryptedSize(uint64(o.Size))
		if err != nil {
			err = ErrObjectTampered
			return
		}
		sizes = []int64{int64(partSize)}
		decObjSize = sizes[0]
	}

	var off, length int64
	off, length, err = rs.GetOffsetLength(decObjSize)
	if err != nil {
		return
	}
	var partEnd int
	var cumulativeSum, encCumulativeSum int64
	for i, size := range sizes {
		if off < cumulativeSum+size {
			partStart = i
			break
		}
		cumulativeSum += size
		encPartSize, _ := sio.EncryptedSize(uint64(size))
		encCumulativeSum += int64(encPartSize)
	}
	sseDAREEncPackageBlockSize := int64(SSEDAREPackageBlockSize + SSEDAREPackageMetaSize)
	startPkgNum := (off - cumulativeSum) / SSEDAREPackageBlockSize
	skipLen = (off - cumulativeSum) % SSEDAREPackageBlockSize
	encOff = encCumulativeSum + startPkgNum*sseDAREEncPackageBlockSize
	endOffset := off + length - 1
	for i1, size := range sizes[partStart:] {
		i := partStart + i1
		if endOffset < cumulativeSum+size {
			partEnd = i
			break
		}
		cumulativeSum += size
		encPartSize, _ := sio.EncryptedSize(uint64(size))
		encCumulativeSum += int64(encPartSize)
	}
	endPkgNum := (endOffset - cumulativeSum) / SSEDAREPackageBlockSize
	endEncOffset := encCumulativeSum + (endPkgNum+1)*sseDAREEncPackageBlockSize
	lastPartSize, _ := sio.EncryptedSize(uint64(sizes[partEnd]))
	if endEncOffset > encCumulativeSum+int64(lastPartSize) {
		endEncOffset = encCumulativeSum + int64(lastPartSize)
	}
	encLength = endEncOffset - encOff
	seqNumber = uint32(startPkgNum)
	return encOff, encLength, skipLen, seqNumber, partStart, nil
}

// GetActualSize returns the logical object size accounting for compression and
// encryption.
func GetActualSize(o types.ObjectInfo) (int64, error) {
	if o.IsCompressed() {
		sizeStr, ok := o.UserDefined[types.ReservedMetadataPrefix+"actual-size"]
		if !ok {
			return -1, ErrInvalidDecompressedSize
		}
		size, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil {
			return -1, ErrInvalidDecompressedSize
		}
		return size, nil
	}
	if _, ok := IsEncrypted(o.UserDefined); ok {
		return DecryptedSize(&o)
	}
	return o.Size, nil
}

// DecryptObjectKey extracts and decrypts the object encryption key. kms is
// required for SSE-S3 objects.
func DecryptObjectKey(key []byte, bucket, object string, metadata map[string]string, kms KMS) ([]byte, error) {
	switch kind, _ := IsEncrypted(metadata); kind {
	case S3:
		if kms == nil {
			return nil, ErrKMSNotConfigured
		}
		objectKey, err := S3.UnsealObjectKey(kms, metadata, bucket, object)
		if err != nil {
			return nil, err
		}
		return objectKey[:], nil
	case SSEC:
		sealedKey, err := SSEC.ParseMetadata(metadata)
		if err != nil {
			return nil, err
		}
		var objectKey ObjectKey
		if err = objectKey.Unseal(key, sealedKey, SSEC.String(), bucket, object); err != nil {
			return nil, err
		}
		return objectKey[:], nil
	default:
		return nil, ErrObjectTampered
	}
}

// TryDecryptETag decrypts an ETag using a raw object key.
func TryDecryptETag(key []byte, encryptedETag string, ssec bool) string {
	if ssec {
		return encryptedETag[len(encryptedETag)-32:]
	}
	var objectKey ObjectKey
	copy(objectKey[:], key)
	encBytes, err := hex.DecodeString(encryptedETag)
	if err != nil {
		return encryptedETag
	}
	etagBytes, err := objectKey.UnsealETag(encBytes)
	if err != nil {
		return encryptedETag
	}
	return hex.EncodeToString(etagBytes)
}

// GetDecryptedETag decrypts the ETag if the object ETag was encrypted.
func GetDecryptedETag(headers http.Header, objInfo types.ObjectInfo, copySource bool, kms KMS) (decryptedETag string) {
	var (
		key [32]byte
		err error
	)
	if len(objInfo.ETag) == 32 {
		return objInfo.ETag
	}
	if IsMultiPart(objInfo.UserDefined) {
		return objInfo.ETag
	}
	if SSECopy.IsRequested(headers) {
		key, err = SSECopy.ParseHTTP(headers)
		if err != nil {
			return objInfo.ETag
		}
	}
	if SSEC.IsEncrypted(objInfo.UserDefined) && !copySource {
		return objInfo.ETag[len(objInfo.ETag)-32:]
	}
	objectEncryptionKey, err := DecryptObjectKey(key[:], objInfo.Bucket, objInfo.Name, objInfo.UserDefined, kms)
	if err != nil {
		return objInfo.ETag
	}
	return TryDecryptETag(objectEncryptionKey, objInfo.ETag, false)
}

// GetActualETag returns the actual ETag of the stored object, decrypting SSE
// objects.
func GetActualETag(o types.ObjectInfo, h http.Header, kms KMS) string {
	if _, ok := IsEncrypted(o.UserDefined); !ok {
		return o.ETag
	}
	return GetDecryptedETag(h, o, false, kms)
}

// DecryptETag decrypts an object ETag with an object encryption key.
func DecryptETag(key ObjectKey, object types.ObjectInfo) (string, error) {
	if n := strings.Count(object.ETag, "-"); n > 0 {
		if n != 1 {
			return "", ErrObjectTampered
		}
		i := strings.IndexByte(object.ETag, '-')
		if len(object.ETag[:i]) != 32 {
			return "", ErrObjectTampered
		}
		if _, err := hex.DecodeString(object.ETag[:32]); err != nil {
			return "", ErrObjectTampered
		}
		if _, err := strconv.ParseInt(object.ETag[i+1:], 10, 32); err != nil {
			return "", ErrObjectTampered
		}
		return object.ETag, nil
	}
	etag, err := hex.DecodeString(object.ETag)
	if err != nil {
		return "", err
	}
	etag, err = key.UnsealETag(etag)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(etag), nil
}
