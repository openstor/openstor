/*
 * MinIO Cloud Storage, (C) 2015, 2016, 2017, 2018 MinIO, Inc.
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
	"context"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/handlers"
)

const (
	// RFC3339 a subset of the ISO8601 timestamp format. e.g 2014-04-29T18:30:38Z
	iso8601TimeFormat = "2006-01-02T15:04:05.000Z" // Reply date format with nanosecond precision.
	maxDeleteList     = 10000                      // Limit number of objects deleted in a delete call.
	maxUploadsList    = 10000                      // Limit number of uploads in a listUploadsResponse.
	maxPartsList      = 10000                      // Limit number of parts in a listPartsResponse.
)

// LocationResponse - format for location response.
type LocationResponse struct {
	XMLName  xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ LocationConstraint" json:"-"`
	Location string   `xml:",chardata"`
}

// PolicyStatus captures information returned by GetBucketPolicyStatusHandler
type PolicyStatus struct {
	XMLName  xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ PolicyStatus" json:"-"`
	IsPublic string
}

// ListVersionsResponse - format for list bucket versions response.
type ListVersionsResponse struct {
	XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListVersionsResult" json:"-"`

	Name      string
	Prefix    string
	KeyMarker string

	// When response is truncated (the IsTruncated element value in the response
	// is true), you can use the key name in this field as marker in the subsequent
	// request to get next set of objects. Server lists objects in alphabetical
	// order Note: This element is returned only if you have delimiter request parameter
	// specified. If response does not include the NextMaker and it is truncated,
	// you can use the value of the last Key in the response as the marker in the
	// subsequent request to get the next set of object keys.
	NextKeyMarker string `xml:"NextKeyMarker,omitempty"`

	// When the number of responses exceeds the value of MaxKeys,
	// NextVersionIdMarker specifies the first object version not
	// returned that satisfies the search criteria. Use this value
	// for the version-id-marker request parameter in a subsequent request.
	NextVersionIDMarker string `xml:"NextVersionIdMarker"`

	// Marks the last version of the Key returned in a truncated response.
	VersionIDMarker string `xml:"VersionIdMarker"`

	MaxKeys   int
	Delimiter string
	// A flag that indicates whether or not ListObjects returned all of the results
	// that satisfied the search criteria.
	IsTruncated bool

	CommonPrefixes []CommonPrefix
	Versions       []ObjectVersion

	// Encoding type used to encode object keys in the response.
	EncodingType string `xml:"EncodingType,omitempty"`
}

// ListObjectsResponse - format for list objects response.
type ListObjectsResponse struct {
	XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult" json:"-"`

	Name   string
	Prefix string
	Marker string

	// When response is truncated (the IsTruncated element value in the response
	// is true), you can use the key name in this field as marker in the subsequent
	// request to get next set of objects. Server lists objects in alphabetical
	// order Note: This element is returned only if you have delimiter request parameter
	// specified. If response does not include the NextMaker and it is truncated,
	// you can use the value of the last Key in the response as the marker in the
	// subsequent request to get the next set of object keys.
	NextMarker string `xml:"NextMarker,omitempty"`

	MaxKeys   int
	Delimiter string
	// A flag that indicates whether or not ListObjects returned all of the results
	// that satisfied the search criteria.
	IsTruncated bool

	Contents       []Object
	CommonPrefixes []CommonPrefix

	// Encoding type used to encode object keys in the response.
	EncodingType string `xml:"EncodingType,omitempty"`
}

// ListObjectsV2Response - format for list objects response.
type ListObjectsV2Response struct {
	XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult" json:"-"`

	Name       string
	Prefix     string
	StartAfter string `xml:"StartAfter,omitempty"`
	// When response is truncated (the IsTruncated element value in the response
	// is true), you can use the key name in this field as marker in the subsequent
	// request to get next set of objects. Server lists objects in alphabetical
	// order Note: This element is returned only if you have delimiter request parameter
	// specified. If response does not include the NextMaker and it is truncated,
	// you can use the value of the last Key in the response as the marker in the
	// subsequent request to get the next set of object keys.
	ContinuationToken     string `xml:"ContinuationToken,omitempty"`
	NextContinuationToken string `xml:"NextContinuationToken,omitempty"`

	KeyCount  int
	MaxKeys   int
	Delimiter string
	// A flag that indicates whether or not ListObjects returned all of the results
	// that satisfied the search criteria.
	IsTruncated bool

	Contents       []Object
	CommonPrefixes []CommonPrefix

	// Encoding type used to encode object keys in the response.
	EncodingType string `xml:"EncodingType,omitempty"`
}

// Part container for part metadata.
type Part struct {
	PartNumber   int
	LastModified string
	ETag         string
	Size         int64

	ChecksumCRC32     string `xml:"ChecksumCRC32,omitempty"`
	ChecksumCRC32C    string `xml:"ChecksumCRC32C,omitempty"`
	ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME,omitempty"`
	ChecksumSHA1      string `xml:"ChecksumSHA1,omitempty"`
	ChecksumSHA256    string `xml:"ChecksumSHA256,omitempty"`
	ChecksumSHA512    string `xml:"ChecksumSHA512,omitempty"`
	ChecksumMD5       string `xml:"ChecksumMD5,omitempty"`
	ChecksumXXHASH3   string `xml:"ChecksumXXHASH3,omitempty"`
	ChecksumXXHASH64  string `xml:"ChecksumXXHASH64,omitempty"`
	ChecksumXXHASH128 string `xml:"ChecksumXXHASH128,omitempty"`
}

// GetObjectAttributesResponse is the GetObjectAttributes wire response.
// Unrequested fields remain absent through omits.
type GetObjectAttributesResponse struct {
	XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ GetObjectAttributesResponse" json:"-"`

	ETag         string                       `xml:"ETag,omitempty"`
	Checksum     *GetObjectAttributesChecksum `xml:"Checksum,omitempty"`
	ObjectParts  *GetObjectAttributesParts    `xml:"ObjectParts,omitempty"`
	ObjectSize   *int64                       `xml:"ObjectSize,omitempty"`
	StorageClass string                       `xml:"StorageClass,omitempty"`
}

// GetObjectAttributesChecksum is the stored additional checksum state.
type GetObjectAttributesChecksum struct {
	ChecksumCRC32     string `xml:"ChecksumCRC32,omitempty"`
	ChecksumCRC32C    string `xml:"ChecksumCRC32C,omitempty"`
	ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME,omitempty"`
	ChecksumSHA1      string `xml:"ChecksumSHA1,omitempty"`
	ChecksumSHA256    string `xml:"ChecksumSHA256,omitempty"`
	ChecksumSHA512    string `xml:"ChecksumSHA512,omitempty"`
	ChecksumMD5       string `xml:"ChecksumMD5,omitempty"`
	ChecksumXXHASH3   string `xml:"ChecksumXXHASH3,omitempty"`
	ChecksumXXHASH64  string `xml:"ChecksumXXHASH64,omitempty"`
	ChecksumXXHASH128 string `xml:"ChecksumXXHASH128,omitempty"`
	ChecksumType      string `xml:"ChecksumType,omitempty"`
}

// GetObjectAttributesParts carries completed multipart part attributes.
type GetObjectAttributesParts struct {
	PartsCount           int                       `xml:"PartsCount"`
	PartNumberMarker     int                       `xml:"PartNumberMarker"`
	NextPartNumberMarker int                       `xml:"NextPartNumberMarker"`
	MaxParts             int                       `xml:"MaxParts"`
	IsTruncated          bool                      `xml:"IsTruncated"`
	Parts                []GetObjectAttributesPart `xml:"Part,omitempty"`
}

// GetObjectAttributesPart carries one part's number, logical size and checksum.
type GetObjectAttributesPart struct {
	PartNumber        int    `xml:"PartNumber"`
	Size              int64  `xml:"Size"`
	ChecksumCRC32     string `xml:"ChecksumCRC32,omitempty"`
	ChecksumCRC32C    string `xml:"ChecksumCRC32C,omitempty"`
	ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME,omitempty"`
	ChecksumSHA1      string `xml:"ChecksumSHA1,omitempty"`
	ChecksumSHA256    string `xml:"ChecksumSHA256,omitempty"`
	ChecksumSHA512    string `xml:"ChecksumSHA512,omitempty"`
	ChecksumMD5       string `xml:"ChecksumMD5,omitempty"`
	ChecksumXXHASH3   string `xml:"ChecksumXXHASH3,omitempty"`
	ChecksumXXHASH64  string `xml:"ChecksumXXHASH64,omitempty"`
	ChecksumXXHASH128 string `xml:"ChecksumXXHASH128,omitempty"`
}

// ListPartsResponse - format for list parts response.
type ListPartsResponse struct {
	XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListPartsResult" json:"-"`

	Bucket   string
	Key      string
	UploadID string `xml:"UploadId"`

	Initiator Initiator
	Owner     Owner

	// The class of storage used to store the object.
	StorageClass string

	ChecksumAlgorithm string `xml:",omitempty"`
	ChecksumType      string `xml:",omitempty"`

	PartNumberMarker     int
	NextPartNumberMarker int
	MaxParts             int
	IsTruncated          bool

	// List of parts.
	Parts []Part `xml:"Part"`
}

// ListMultipartUploadsResponse - format for list multipart uploads response.
type ListMultipartUploadsResponse struct {
	XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListMultipartUploadsResult" json:"-"`

	Bucket             string
	KeyMarker          string
	UploadIDMarker     string `xml:"UploadIdMarker"`
	NextKeyMarker      string
	NextUploadIDMarker string `xml:"NextUploadIdMarker"`
	Delimiter          string
	Prefix             string
	EncodingType       string `xml:"EncodingType,omitempty"`
	MaxUploads         int
	IsTruncated        bool

	// List of pending uploads.
	Uploads []Upload `xml:"Upload"`

	// Delimed common prefixes.
	CommonPrefixes []CommonPrefix
}

// ListBucketsResponse - format for list buckets response
type ListBucketsResponse struct {
	XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListAllMyBucketsResult" json:"-"`

	Owner Owner

	// Container for one or more buckets.
	Buckets struct {
		Buckets []Bucket `xml:"Bucket"`
	} // Buckets are nested

	ContinuationToken string  `xml:",omitempty"`
	Prefix            *string `xml:",omitempty"`
}

// ListDirectoryBucketsResponse is the empty S3 Express compatibility result.
// OpenStor has no directory-bucket resource type.
type ListDirectoryBucketsResponse struct {
	XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListAllMyDirectoryBucketsResult" json:"-"`
	Buckets struct {
		Buckets []Bucket `xml:"Bucket"`
	}
	ContinuationToken string `xml:",omitempty"`
}

func invalidS3Argument(description string) APIError {
	return APIError{Code: "InvalidArgument", Description: description, HTTPStatusCode: http.StatusBadRequest}
}

// Upload container for in progress multipart upload
type Upload struct {
	Key          string
	UploadID     string `xml:"UploadId"`
	VersionID    string `xml:"VersionId,omitempty"`
	Initiator    Initiator
	Owner        Owner
	StorageClass string
	Initiated    string
}

// CommonPrefix container for prefix response in ListObjectsResponse
type CommonPrefix struct {
	Prefix string
}

// Bucket container for bucket metadata
type Bucket struct {
	Name         string
	CreationDate string // time string of format "2006-01-02T15:04:05.000Z"
}

// ObjectVersion container for object version metadata
type ObjectVersion struct {
	Object
	IsLatest  bool
	VersionID string `xml:"VersionId"`

	isDeleteMarker bool
}

// MarshalXML - marshal ObjectVersion
func (o ObjectVersion) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	if o.isDeleteMarker {
		start.Name.Local = "DeleteMarker"
	} else {
		start.Name.Local = "Version"
	}

	type objectVersionWrapper ObjectVersion
	return e.EncodeElement(objectVersionWrapper(o), start)
}

// StringMap is a map[string]string.
type StringMap map[string]string

// MarshalXML - StringMap marshals into XML.
func (s StringMap) MarshalXML(e *xml.Encoder, start xml.StartElement) error {

	tokens := []xml.Token{start}

	for key, value := range s {
		t := xml.StartElement{}
		t.Name = xml.Name{
			Space: "",
			Local: key,
		}
		tokens = append(tokens, t, xml.CharData(value), xml.EndElement{Name: t.Name})
	}

	tokens = append(tokens, xml.EndElement{
		Name: start.Name,
	})

	for _, t := range tokens {
		if err := e.EncodeToken(t); err != nil {
			return err
		}
	}

	// flush to ensure tokens are written
	return e.Flush()
}

// Object container for object metadata
type Object struct {
	Key          string
	LastModified string // time string of format "2006-01-02T15:04:05.000Z"
	ETag         string
	Size         int64

	// Owner of the object.
	Owner Owner

	// The class of storage used to store the object.
	StorageClass string

	ChecksumAlgorithm string `xml:"ChecksumAlgorithm,omitempty"`
	ChecksumType      string `xml:"ChecksumType,omitempty"`

	// UserMetadata user-defined metadata
	UserMetadata StringMap `xml:"UserMetadata,omitempty"`
}

// CopyObjectResponse container returns ETag and LastModified of the successfully copied object
type CopyObjectResponse struct {
	XMLName      xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ CopyObjectResult" json:"-"`
	LastModified string   // time string of format "2006-01-02T15:04:05.000Z"
	ETag         string   // md5sum of the copied object.
}

// CopyObjectPartResponse container returns ETag and LastModified of the successfully copied object
type CopyObjectPartResponse struct {
	XMLName      xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ CopyPartResult" json:"-"`
	LastModified string   // time string of format "2006-01-02T15:04:05.000Z"
	ETag         string   // md5sum of the copied object part.

	ChecksumCRC32     string `xml:"ChecksumCRC32,omitempty"`
	ChecksumCRC32C    string `xml:"ChecksumCRC32C,omitempty"`
	ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME,omitempty"`
	ChecksumSHA1      string `xml:"ChecksumSHA1,omitempty"`
	ChecksumSHA256    string `xml:"ChecksumSHA256,omitempty"`
	ChecksumSHA512    string `xml:"ChecksumSHA512,omitempty"`
	ChecksumMD5       string `xml:"ChecksumMD5,omitempty"`
	ChecksumXXHASH3   string `xml:"ChecksumXXHASH3,omitempty"`
	ChecksumXXHASH64  string `xml:"ChecksumXXHASH64,omitempty"`
	ChecksumXXHASH128 string `xml:"ChecksumXXHASH128,omitempty"`
	ChecksumType      string `xml:"ChecksumType,omitempty"`
}

// Initiator inherit from Owner struct, fields are same
type Initiator Owner

// Owner - bucket owner/principal
type Owner struct {
	ID          string
	DisplayName string
}

// InitiateMultipartUploadResponse container for InitiateMultiPartUpload response, provides uploadID to start MultiPart upload
type InitiateMultipartUploadResponse struct {
	XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ InitiateMultipartUploadResult" json:"-"`

	Bucket   string
	Key      string
	UploadID string `xml:"UploadId"`
}

// CompleteMultipartUploadResponse container for completed multipart upload response
type CompleteMultipartUploadResponse struct {
	XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ CompleteMultipartUploadResult" json:"-"`

	Location string
	Bucket   string
	Key      string
	ETag     string

	ChecksumCRC32     string `xml:"ChecksumCRC32,omitempty"`
	ChecksumCRC32C    string `xml:"ChecksumCRC32C,omitempty"`
	ChecksumCRC64NVME string `xml:"ChecksumCRC64NVME,omitempty"`
	ChecksumSHA1      string `xml:"ChecksumSHA1,omitempty"`
	ChecksumSHA256    string `xml:"ChecksumSHA256,omitempty"`
	ChecksumSHA512    string `xml:"ChecksumSHA512,omitempty"`
	ChecksumMD5       string `xml:"ChecksumMD5,omitempty"`
	ChecksumXXHASH3   string `xml:"ChecksumXXHASH3,omitempty"`
	ChecksumXXHASH64  string `xml:"ChecksumXXHASH64,omitempty"`
	ChecksumXXHASH128 string `xml:"ChecksumXXHASH128,omitempty"`
	ChecksumType      string `xml:"ChecksumType,omitempty"`
}

// DeleteError structure.
type DeleteError struct {
	Code      string
	Message   string
	Key       string
	VersionID string `xml:"VersionId"`
}

// DeleteObjectsResponse container for multiple object deletes.
type DeleteObjectsResponse struct {
	XMLName xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ DeleteResult" json:"-"`

	// Collection of all deleted objects
	DeletedObjects []types.DeletedObject `xml:"Deleted,omitempty"`

	// Collection of errors deleting certain objects.
	Errors []DeleteError `xml:"Error,omitempty"`
}

// PostResponse container for POST object request when success_action_status is set to 201
type PostResponse struct {
	Bucket   string
	Key      string
	ETag     string
	Location string
}

// returns "https" if the tls boolean is true, "http" otherwise.
func (s3 *Handler) getURLScheme(tls bool) string {
	if tls {
		return httpsScheme
	}
	return httpScheme
}

// getObjectLocation gets the fully qualified URL of an object.
func (s3 *Handler) getObjectLocation(r *http.Request, domains []string, bucket, object string) string {
	// unit tests do not have host set.
	if r.Host == "" {
		return path.Clean(r.URL.Path)
	}
	proto := handlers.GetSourceScheme(r)
	if proto == "" {
		proto = s3.getURLScheme(s3.Config.IsTLS)
	}
	u := &url.URL{
		Host:   r.Host,
		Path:   path.Join(types.SlashSeparator, bucket, object),
		Scheme: proto,
	}
	// If domain is set then we need to use bucket DNS style.
	for _, domain := range domains {
		if strings.HasPrefix(r.Host, bucket+"."+domain) {
			u.Path = path.Join(types.SlashSeparator, object)
			break
		}
	}
	return u.String()
}

// generates ListBucketsResponse from array of BucketInfo which can be
// serialized to match XML and JSON API spec output.
func (s3 *Handler) generateListBucketsResponse(buckets []types.BucketInfo, prefix *string, continuationToken string) ListBucketsResponse {
	listbuckets := make([]Bucket, 0, len(buckets))
	var data = ListBucketsResponse{}
	var owner = Owner{
		ID:          globalOpenStorDefaultOwnerID,
		DisplayName: "openstor",
	}

	for _, bucket := range buckets {
		var listbucket = Bucket{}
		listbucket.Name = bucket.Name
		listbucket.CreationDate = bucket.Created.UTC().Format(iso8601TimeFormat)
		listbuckets = append(listbuckets, listbucket)
	}

	data.Owner = owner
	data.Buckets.Buckets = listbuckets
	data.Prefix = prefix
	data.ContinuationToken = continuationToken

	return data
}

func setListObjectChecksum(content *Object, object types.ObjectInfo) error {
	metadata, ok, err := validateListingObjectChecksum(object)
	if err != nil || !ok {
		return err
	}
	content.ChecksumAlgorithm = metadata.Algorithm.String()
	content.ChecksumType = metadata.Type.String()
	return nil
}

// generates an ListBucketVersions response for the said bucket with other enumerated options.
func (s3 *Handler) generateListVersionsResponse(bucket, prefix, marker, versionIDMarker, delimiter, encodingType string, maxKeys int, resp types.ListObjectVersionsInfo) (ListVersionsResponse, error) {
	versions := make([]ObjectVersion, 0, len(resp.Objects))
	var owner = Owner{
		ID:          globalOpenStorDefaultOwnerID,
		DisplayName: "openstor",
	}
	var data = ListVersionsResponse{}

	for _, object := range resp.Objects {
		var content = ObjectVersion{}
		if object.Name == "" {
			continue
		}
		content.Key = s3.s3EncodeName(object.Name, encodingType)
		content.LastModified = object.ModTime.UTC().Format(iso8601TimeFormat)
		if object.ETag != "" {
			formattedETag, formatErr := formatStrongETag(object.ETag)
			if formatErr != nil {
				return data, formatErr
			}
			content.ETag = formattedETag
		}
		content.Size = object.Size
		if object.StorageClass != "" {
			content.StorageClass = object.StorageClass
		} else {
			content.StorageClass = globalOpenStorDefaultStorageClass
		}
		content.Owner = owner
		content.VersionID = object.VersionID
		if content.VersionID == "" {
			content.VersionID = types.NullVersionID
		}
		content.IsLatest = object.IsLatest
		content.isDeleteMarker = object.DeleteMarker
		if err := setListObjectChecksum(&content.Object, object); err != nil {
			return data, err
		}
		versions = append(versions, content)
	}

	data.Name = bucket
	data.Versions = versions
	data.EncodingType = encodingType
	data.Prefix = s3.s3EncodeName(prefix, encodingType)
	data.KeyMarker = s3.s3EncodeName(marker, encodingType)
	data.Delimiter = s3.s3EncodeName(delimiter, encodingType)
	data.MaxKeys = maxKeys

	data.NextKeyMarker = s3.s3EncodeName(resp.NextMarker, encodingType)
	data.NextVersionIDMarker = resp.NextVersionIDMarker
	data.VersionIDMarker = versionIDMarker
	data.IsTruncated = resp.IsTruncated

	prefixes := make([]CommonPrefix, 0, len(resp.Prefixes))
	for _, prefix := range resp.Prefixes {
		var prefixItem = CommonPrefix{}
		prefixItem.Prefix = s3.s3EncodeName(prefix, encodingType)
		prefixes = append(prefixes, prefixItem)
	}
	data.CommonPrefixes = prefixes
	return data, nil
}

// generates an ListObjectsV1 response for the said bucket with other enumerated options.
func (s3 *Handler) generateListObjectsV1Response(bucket, prefix, marker, delimiter, encodingType string, maxKeys int, resp types.ListObjectsInfo) (ListObjectsResponse, error) {
	contents := make([]Object, 0, len(resp.Objects))
	var owner = Owner{
		ID:          globalOpenStorDefaultOwnerID,
		DisplayName: "openstor",
	}
	var data = ListObjectsResponse{}

	for _, object := range resp.Objects {
		var content = Object{}
		if object.Name == "" {
			continue
		}
		content.Key = s3.s3EncodeName(object.Name, encodingType)
		content.LastModified = object.ModTime.UTC().Format(iso8601TimeFormat)
		content.Size = object.Size
		if object.StorageClass != "" {
			content.StorageClass = object.StorageClass
		} else {
			content.StorageClass = globalOpenStorDefaultStorageClass
		}
		content.Owner = owner
		if object.ETag != "" {
			formattedETag, formatErr := formatStrongETag(object.ETag)
			if formatErr != nil {
				return data, formatErr
			}
			content.ETag = formattedETag
		}
		if err := setListObjectChecksum(&content, object); err != nil {
			return data, err
		}
		contents = append(contents, content)
	}
	data.Name = bucket
	data.Contents = contents

	data.EncodingType = encodingType
	data.Prefix = s3.s3EncodeName(prefix, encodingType)
	data.Marker = s3.s3EncodeName(marker, encodingType)
	data.Delimiter = s3.s3EncodeName(delimiter, encodingType)
	data.MaxKeys = maxKeys
	data.NextMarker = s3.s3EncodeName(resp.NextMarker, encodingType)
	data.IsTruncated = resp.IsTruncated

	prefixes := make([]CommonPrefix, 0, len(resp.Prefixes))
	for _, prefix := range resp.Prefixes {
		var prefixItem = CommonPrefix{}
		prefixItem.Prefix = s3.s3EncodeName(prefix, encodingType)
		prefixes = append(prefixes, prefixItem)
	}
	data.CommonPrefixes = prefixes
	return data, nil
}

// generates an ListObjectsV2 response for the said bucket with other enumerated options.
func (s3 *Handler) generateListObjectsV2Response(bucket, prefix, token, nextToken, startAfter, delimiter, encodingType string, _, isTruncated bool, maxKeys int, objects []types.ObjectInfo, prefixes []string, metadata bool) (ListObjectsV2Response, error) {
	contents := make([]Object, 0, len(objects))
	var owner = Owner{
		ID:          globalOpenStorDefaultOwnerID,
		DisplayName: "openstor",
	}
	var data = ListObjectsV2Response{}

	for _, object := range objects {
		var content = Object{}
		if object.Name == "" {
			continue
		}
		content.Key = s3.s3EncodeName(object.Name, encodingType)
		content.LastModified = object.ModTime.UTC().Format(iso8601TimeFormat)
		content.Size = object.Size
		if object.StorageClass != "" {
			content.StorageClass = object.StorageClass
		} else {
			content.StorageClass = globalOpenStorDefaultStorageClass
		}
		content.Owner = owner
		if object.ETag != "" {
			formattedETag, formatErr := formatStrongETag(object.ETag)
			if formatErr != nil {
				return data, formatErr
			}
			content.ETag = formattedETag
		}
		if err := setListObjectChecksum(&content, object); err != nil {
			return data, err
		}
		if metadata {
			content.UserMetadata = make(StringMap)
			for k, v := range s3.CleanOpenStorInternalMetadataKeys(object.UserDefined) {
				if s3.hasReservedMetadataPrefix(k) {
					// Do not send any internal or legacy wrapped metadata to clients.
					continue
				}
				// https://github.com/google/security-research/security/advisories/GHSA-76wf-9vgp-pj7w
				if types.Equals(k, xhttp.AmzMetaUnencryptedContentLength, xhttp.AmzMetaUnencryptedContentMD5) {
					continue
				}
				content.UserMetadata[k] = v
			}
		}
		contents = append(contents, content)
	}
	data.Name = bucket
	data.Contents = contents

	data.EncodingType = encodingType
	data.StartAfter = s3.s3EncodeName(startAfter, encodingType)
	data.Delimiter = s3.s3EncodeName(delimiter, encodingType)
	data.Prefix = s3.s3EncodeName(prefix, encodingType)
	data.MaxKeys = maxKeys
	data.ContinuationToken = base64.StdEncoding.EncodeToString([]byte(token))
	data.NextContinuationToken = base64.StdEncoding.EncodeToString([]byte(nextToken))
	data.IsTruncated = isTruncated

	commonPrefixes := make([]CommonPrefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		var prefixItem = CommonPrefix{}
		prefixItem.Prefix = s3.s3EncodeName(prefix, encodingType)
		commonPrefixes = append(commonPrefixes, prefixItem)
	}
	data.CommonPrefixes = commonPrefixes
	data.KeyCount = len(data.Contents) + len(data.CommonPrefixes)
	return data, nil
}

// generates CopyObjectResponse from etag and lastModified time.
func (s3 *Handler) generateCopyObjectResponse(etag string, lastModified time.Time) (CopyObjectResponse, error) {
	formattedETag, err := formatResponseETag(etag)
	if err != nil {
		return CopyObjectResponse{}, err
	}
	return CopyObjectResponse{
		ETag:         formattedETag,
		LastModified: lastModified.UTC().Format(iso8601TimeFormat),
	}, nil
}

// generates CopyObjectPartResponse from etag and lastModified time.
func (s3 *Handler) generateCopyObjectPartResponse(etag string, lastModified time.Time) (CopyObjectPartResponse, error) {
	formattedETag, err := formatResponseETag(etag)
	if err != nil {
		return CopyObjectPartResponse{}, err
	}
	return CopyObjectPartResponse{
		ETag:         formattedETag,
		LastModified: lastModified.UTC().Format(iso8601TimeFormat),
	}, nil
}

// generates InitiateMultipartUploadResponse for given bucket, key and uploadID.
func (s3 *Handler) generateInitiateMultipartUploadResponse(bucket, key, uploadID string) InitiateMultipartUploadResponse {
	return InitiateMultipartUploadResponse{
		Bucket:   bucket,
		Key:      key,
		UploadID: uploadID,
	}
}

// generates CompleteMultipartUploadResponse for given bucket, key, location and ETag.
func (s3 *Handler) generateCompleteMultipartUploadResponse(bucket, key, location, etag string) (CompleteMultipartUploadResponse, error) {
	formattedETag, err := formatResponseETag(etag)
	if err != nil {
		return CompleteMultipartUploadResponse{}, err
	}
	return CompleteMultipartUploadResponse{
		Location: location,
		Bucket:   bucket,
		Key:      key,
		// AWS S3 quotes the ETag in XML, make sure we are compatible here.
		ETag: formattedETag,
	}, nil
}

// generates ListPartsResponse from ListPartsInfo.
func (s3 *Handler) generateListPartsResponse(partsInfo types.ListPartsInfo, encodingType string) (ListPartsResponse, error) {
	listPartsResponse := ListPartsResponse{}
	listPartsResponse.Bucket = partsInfo.Bucket
	listPartsResponse.Key = s3.s3EncodeName(partsInfo.Object, encodingType)
	listPartsResponse.UploadID = partsInfo.UploadID
	listPartsResponse.StorageClass = globalOpenStorDefaultStorageClass
	listPartsResponse.ChecksumAlgorithm = partsInfo.ChecksumAlgorithm
	listPartsResponse.ChecksumType = partsInfo.ChecksumType

	// Dumb values not meaningful
	listPartsResponse.Initiator = Initiator{
		ID:          globalOpenStorDefaultOwnerID,
		DisplayName: globalOpenStorDefaultOwnerID,
	}
	listPartsResponse.Owner = Owner{
		ID:          globalOpenStorDefaultOwnerID,
		DisplayName: globalOpenStorDefaultOwnerID,
	}

	listPartsResponse.MaxParts = partsInfo.MaxParts
	listPartsResponse.PartNumberMarker = partsInfo.PartNumberMarker
	listPartsResponse.IsTruncated = partsInfo.IsTruncated
	listPartsResponse.NextPartNumberMarker = partsInfo.NextPartNumberMarker

	listPartsResponse.Parts = make([]Part, len(partsInfo.Parts))
	for index, part := range partsInfo.Parts {
		newPart := Part{}
		newPart.PartNumber = part.PartNumber
		formattedETag, formatErr := formatResponseETag(part.ETag)
		if formatErr != nil {
			return listPartsResponse, formatErr
		}
		newPart.ETag = formattedETag
		newPart.Size = part.Size
		newPart.LastModified = part.LastModified.UTC().Format(time.RFC3339Nano)
		switch part.ChecksumAlgorithm {
		case "CRC32":
			newPart.ChecksumCRC32 = part.Checksum
		case "CRC32C":
			newPart.ChecksumCRC32C = part.Checksum
		case "CRC64NVME":
			newPart.ChecksumCRC64NVME = part.Checksum
		case "SHA1":
			newPart.ChecksumSHA1 = part.Checksum
		case "SHA256":
			newPart.ChecksumSHA256 = part.Checksum
		case "SHA512":
			newPart.ChecksumSHA512 = part.Checksum
		case "MD5":
			newPart.ChecksumMD5 = part.Checksum
		case "XXHASH3":
			newPart.ChecksumXXHASH3 = part.Checksum
		case "XXHASH64":
			newPart.ChecksumXXHASH64 = part.Checksum
		case "XXHASH128":
			newPart.ChecksumXXHASH128 = part.Checksum
		}
		listPartsResponse.Parts[index] = newPart
	}
	return listPartsResponse, nil
}

// generates ListMultipartUploadsResponse for given bucket and ListMultipartsInfo.
func (s3 *Handler) generateListMultipartUploadsResponse(bucket string, multipartsInfo types.ListMultipartsInfo, encodingType string) ListMultipartUploadsResponse {
	listMultipartUploadsResponse := ListMultipartUploadsResponse{}
	listMultipartUploadsResponse.Bucket = bucket
	listMultipartUploadsResponse.Delimiter = s3.s3EncodeName(multipartsInfo.Delimiter, encodingType)
	listMultipartUploadsResponse.IsTruncated = multipartsInfo.IsTruncated
	listMultipartUploadsResponse.EncodingType = encodingType
	listMultipartUploadsResponse.Prefix = s3.s3EncodeName(multipartsInfo.Prefix, encodingType)
	listMultipartUploadsResponse.KeyMarker = s3.s3EncodeName(multipartsInfo.KeyMarker, encodingType)
	listMultipartUploadsResponse.NextKeyMarker = s3.s3EncodeName(multipartsInfo.NextKeyMarker, encodingType)
	listMultipartUploadsResponse.MaxUploads = multipartsInfo.MaxUploads
	listMultipartUploadsResponse.NextUploadIDMarker = multipartsInfo.NextUploadIDMarker
	listMultipartUploadsResponse.UploadIDMarker = multipartsInfo.UploadIDMarker
	listMultipartUploadsResponse.CommonPrefixes = make([]CommonPrefix, len(multipartsInfo.CommonPrefixes))
	for index, commonPrefix := range multipartsInfo.CommonPrefixes {
		listMultipartUploadsResponse.CommonPrefixes[index] = CommonPrefix{
			Prefix: s3.s3EncodeName(commonPrefix, encodingType),
		}
	}
	listMultipartUploadsResponse.Uploads = make([]Upload, len(multipartsInfo.Uploads))
	for index, upload := range multipartsInfo.Uploads {
		newUpload := Upload{}
		newUpload.UploadID = upload.UploadID
		newUpload.VersionID = upload.VersionID
		newUpload.Key = s3.s3EncodeName(upload.Object, encodingType)
		newUpload.Initiated = upload.Initiated.UTC().Format(time.RFC3339Nano)
		listMultipartUploadsResponse.Uploads[index] = newUpload
	}
	return listMultipartUploadsResponse
}

// generate multi objects delete response.
func (s3 *Handler) generateMultiDeleteResponse(quiet bool, deletedObjects []types.DeletedObject, errs []DeleteError) DeleteObjectsResponse {
	deleteResp := DeleteObjectsResponse{}
	if !quiet {
		filtered := make([]types.DeletedObject, 0, len(deletedObjects))
		for _, object := range deletedObjects {
			if object.ObjectName != "" {
				filtered = append(filtered, object)
			}
		}
		deleteResp.DeletedObjects = filtered
	}
	deleteResp.Errors = errs
	return deleteResp
}

func (s3 *Handler) writeResponse(w http.ResponseWriter, statusCode int, response []byte, mType MimeType) {
	s3.setCommonHeaders(w)
	if mType != MimeNone {
		w.Header().Set(xhttp.ContentType, string(mType))
	}
	w.Header().Set(xhttp.ContentLength, strconv.Itoa(len(response)))
	w.WriteHeader(statusCode)
	if response != nil {
		w.Write(response)
		w.(http.Flusher).Flush()
	}
}

// MimeType represents various MIME type used API responses.
type MimeType string

const (
	// Means no response type.
	MimeNone MimeType = ""
	// Means response type is JSON.
	MimeJSON MimeType = "application/json"
	// Means response type is XML.
	MimeXML MimeType = "application/xml"
)

// writeSuccessResponseJSON writes success headers and response if any,
// with content-type set to `application/json`.
func (s3 *Handler) writeSuccessResponseJSON(w http.ResponseWriter, response []byte) {
	s3.writeResponse(w, http.StatusOK, response, MimeJSON)
}

// writeSuccessResponseXML writes success headers and response if any,
// with content-type set to `application/xml`.
func (s3 *Handler) writeSuccessResponseXML(w http.ResponseWriter, response []byte) {
	s3.writeResponse(w, http.StatusOK, response, MimeXML)
}

// writeSuccessNoContent writes success headers with http status 204
func (s3 *Handler) writeSuccessNoContent(w http.ResponseWriter) {
	s3.writeResponse(w, http.StatusNoContent, nil, MimeNone)
}

// writeRedirectSeeOther writes Location header with http status 303
func (s3 *Handler) writeRedirectSeeOther(w http.ResponseWriter, location string) {
	w.Header().Set(xhttp.Location, location)
	s3.writeResponse(w, http.StatusSeeOther, nil, MimeNone)
}

func (s3 *Handler) writeSuccessResponseHeadersOnly(w http.ResponseWriter) {
	s3.writeResponse(w, http.StatusOK, nil, MimeNone)
}

// writeErrorResponse writes error headers
func (s3 *Handler) writeErrorResponse(ctx context.Context, w http.ResponseWriter, err APIError, reqURL *url.URL) {
	switch err.Code {
	case "SlowDown", "XOpenStorServerNotInitialized", "XOpenStorReadQuorum", "XOpenStorWriteQuorum":
		// Set retry-after header to indicate user-agents to retry request after 120secs.
		// https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Retry-After
		w.Header().Set(xhttp.RetryAfter, "120")
	case "InvalidRegion":
		err.Description = fmt.Sprintf("Region does not match; expecting '%s'.", s3.Config.ServerRegion)
	case "AuthorizationHeaderMalformed":
		err.Description = fmt.Sprintf("The authorization header is malformed; the region is wrong; expecting '%s'.", s3.Config.ServerRegion)
	}

	// Generate error response.
	errorResponse := s3.getAPIErrorResponse(ctx, err, reqURL.Path,
		w.Header().Get(xhttp.AmzRequestID), s3.Config.DeploymentID)
	encodedErrorResponse := s3.encodeResponse(errorResponse)
	s3.writeResponse(w, err.HTTPStatusCode, encodedErrorResponse, MimeXML)
}

func (s3 *Handler) writeErrorResponseHeadersOnly(w http.ResponseWriter, err APIError) {
	s3.writeResponse(w, err.HTTPStatusCode, nil, MimeNone)
}

//nolint:unused
func (s3 *Handler) writeErrorResponseString(_ context.Context, w http.ResponseWriter, err APIError, _ *url.URL) {
	// Generate string error response.
	s3.writeResponse(w, err.HTTPStatusCode, []byte(err.Description), MimeNone)
}

// writeErrorResponseJSON - writes error response in JSON format;
// useful for admin APIs.
func (s3 *Handler) writeErrorResponseJSON(ctx context.Context, w http.ResponseWriter, err APIError, reqURL *url.URL) {
	// Generate error response.
	errorResponse := s3.getAPIErrorResponse(ctx, err, reqURL.Path, w.Header().Get(xhttp.AmzRequestID), s3.Config.DeploymentID)
	encodedErrorResponse := s3.encodeResponseJSON(errorResponse)
	s3.writeResponse(w, err.HTTPStatusCode, encodedErrorResponse, MimeJSON)
}

// writeCustomErrorResponseJSON - similar to writeErrorResponseJSON,
// but accepts the error message directly (this allows messages to be
// dynamically generated.)
func (s3 *Handler) writeCustomErrorResponseJSON(ctx context.Context, w http.ResponseWriter, err APIError,
	errBody string, reqURL *url.URL) {

	reqInfo := logger.GetReqInfo(ctx)
	errorResponse := APIErrorResponse{
		Code:       err.Code,
		Message:    errBody,
		Resource:   reqURL.Path,
		BucketName: reqInfo.BucketName,
		Key:        reqInfo.ObjectName,
		RequestID:  w.Header().Get(xhttp.AmzRequestID),
		HostID:     s3.Config.DeploymentID,
	}
	encodedErrorResponse := s3.encodeResponseJSON(errorResponse)
	s3.writeResponse(w, err.HTTPStatusCode, encodedErrorResponse, MimeJSON)
}
