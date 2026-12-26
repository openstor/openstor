/*
 * MinIO Cloud Storage, (C) 2015, 2016 MinIO, Inc.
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
	"encoding/xml"
	"time"
)

// DeletedObject objects deleted
type DeletedObject struct {
	DeleteMarker          bool   `xml:"DeleteMarker,omitempty"`
	DeleteMarkerVersionID string `xml:"DeleteMarkerVersionId,omitempty"`
	ObjectName            string `xml:"Key,omitempty"`
	VersionID             string `xml:"VersionId,omitempty"`

	// OpenStor extensions to support delete marker replication
	// Replication status of DeleteMarker
	DeleteMarkerReplicationStatus string `xml:"DeleteMarkerReplicationStatus,omitempty"`
	// MTime of DeleteMarker on source that needs to be propagated to replica
	DeleteMarkerMTime DeleteMarkerMTime `xml:"DeleteMarkerMTime,omitempty"`
	// Status of versioned delete (of object or DeleteMarker)
	VersionPurgeStatus VersionPurgeStatusType `xml:"VersionPurgeStatus,omitempty"`
	// PurgeTransitioned is nonempty if object is in transition tier
	PurgeTransitioned string `xml:"PurgeTransitioned,omitempty"`
}

// DeleteMarkerMTime is an embedded type containing time.Time for XML marshal
type DeleteMarkerMTime struct {
	time.Time
}

// MarshalXML encodes expiration date if it is non-zero and encodes
// empty string otherwise
func (t DeleteMarkerMTime) MarshalXML(e *xml.Encoder, startElement xml.StartElement) error {
	if t.Time.IsZero() {
		return nil
	}
	return e.EncodeElement(t.Time.Format(time.RFC3339), startElement)
}

// ObjectToDelete carries key name for the object to delete.
type ObjectToDelete struct {
	ObjectName string `xml:"Key"`
	VersionID  string `xml:"VersionId"`
	// ETag is the XML per-item conditional validator; backend execution uses
	// the separate non-XML condition built from it. ETagPresent records XML
	// element presence independently from the trimmed validator value.
	ETag                   string                  `xml:"ETag,omitempty"`
	ETagPresent            bool                    `xml:"-"`
	ObjectIfMatchCondition *ObjectIfMatchCondition `xml:"-"`
	// Replication status of DeleteMarker
	DeleteMarkerReplicationStatus string `xml:"DeleteMarkerReplicationStatus"`
	// Status of versioned delete (of object or DeleteMarker)
	VersionPurgeStatus VersionPurgeStatusType `xml:"VersionPurgeStatus"`
	// Version ID of delete marker
	DeleteMarkerVersionID string `xml:"DeleteMarkerVersionId"`
	// PurgeTransitioned is nonempty if object is in transition tier
	PurgeTransitioned string `xml:"PurgeTransitioned"`
}

// UnmarshalXML tracks whether the optional ETag element was present, including
// an empty or whitespace-only element that must be rejected as an invalid
// validator rather than treated as absent.
func (o *ObjectToDelete) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	type objectToDeleteAlias ObjectToDelete
	aux := struct {
		*objectToDeleteAlias
		ETag *string `xml:"ETag"`
	}{objectToDeleteAlias: (*objectToDeleteAlias)(o)}
	if err := d.DecodeElement(&aux, &start); err != nil {
		return err
	}
	if aux.ETag != nil {
		o.ETagPresent = true
		o.ETag = *aux.ETag
	} else {
		o.ETagPresent = false
		o.ETag = ""
	}
	return nil
}

// DeletedObjectVersionInfo has info on deleted object version.
type DeletedObjectVersionInfo struct {
	DeletedObject

	Bucket string
}
