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

package iampolicy

import (
	"strings"
	"testing"
)

func TestModernActionsRegistry(t *testing.T) {
	for _, action := range []string{
		"s3:GetObjectAttributes",
		"s3:GetObjectVersionAttributes",
		"s3:GetIncompleteUpload",
	} {
		t.Run(action, func(t *testing.T) {
			document := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["` + action + `"],"Resource":["arn:aws:s3:::bucket/*"]}]}`
			parsed, err := ParseConfig(strings.NewReader(document))
			if err != nil {
				t.Fatalf("modern action was rejected: %v", err)
			}
			if !parsed.IsAllowed(Args{Action: Action(action), BucketName: "bucket", ObjectName: "key"}) {
				t.Fatal("registered action did not authorize its object resource")
			}
		})
	}

	wildcard, err := ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject*"],"Resource":["arn:aws:s3:::bucket/*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		action string
		want   bool
	}{
		{action: "s3:GetObjectAttributes", want: true},
		{action: "s3:GetObjectVersionAttributes", want: true},
		{action: "s3:GetIncompleteUpload", want: false},
	} {
		if got := wildcard.IsAllowed(Args{Action: Action(test.action), BucketName: "bucket", ObjectName: "key"}); got != test.want {
			t.Fatalf("wildcard authorization for %s = %v, want %v", test.action, got, test.want)
		}
	}
}

func TestModernConditionRegistry(t *testing.T) {
	tests := []struct {
		name, action, condition string
		valid                   bool
	}{
		{name: "put-conditional-headers", action: "s3:PutObject", condition: `"StringEquals":{"s3:if-match":"etag","s3:if-none-match":"*"}`, valid: true},
		{name: "delete-conditional-headers", action: "s3:DeleteObject", condition: `"StringEquals":{"s3:if-match":"etag","s3:if-none-match":"*"}`, valid: true},
		{name: "put-event-hold", action: "s3:PutObject", condition: `"StringEquals":{"s3:object-lock-event-hold":"ON"},"NumericEquals":{"s3:object-lock-event-hold-duration-days":365}`, valid: true},
		{name: "retention-event-hold", action: "s3:PutObjectRetention", condition: `"StringEquals":{"s3:object-lock-event-hold":"ON"},"NumericEquals":{"s3:object-lock-event-hold-duration-days":365}`, valid: true},
		{name: "attributes-tags", action: "s3:GetObjectAttributes", condition: `"StringEquals":{"s3:ExistingObjectTag/environment":"prod"}`, valid: true},
		{name: "attributes-request-tags-rejected", action: "s3:GetObjectAttributes", condition: `"StringEquals":{"s3:RequestObjectTag/environment":"prod"}`},
		{name: "version-attributes-version", action: "s3:GetObjectVersionAttributes", condition: `"StringEquals":{"s3:versionid":"null"}`, valid: true},
		{name: "version-attributes-existing-tags", action: "s3:GetObjectVersionAttributes", condition: `"StringEquals":{"s3:ExistingObjectTag/environment":"prod"}`, valid: true},
		{name: "version-attributes-request-tags-rejected", action: "s3:GetObjectVersionAttributes", condition: `"StringEquals":{"s3:RequestObjectTag/environment":"prod"}`},
		{name: "incomplete-upload-version", action: "s3:GetIncompleteUpload", condition: `"StringEquals":{"s3:versionid":"null"}`, valid: true},
		{name: "incomplete-upload-existing-tags", action: "s3:GetIncompleteUpload", condition: `"StringEquals":{"s3:ExistingObjectTag/environment":"prod"}`, valid: true},
		{name: "wildcard-all-supported-keys", action: "s3:*", condition: `"StringEquals":{"s3:if-match":"etag","s3:if-none-match":"*","s3:object-lock-event-hold":"ON"},"NumericEquals":{"s3:object-lock-event-hold-duration-days":365}`, valid: true},
		{name: "explicit-version-etag-rejected", action: "s3:DeleteObjectVersion", condition: `"StringEquals":{"s3:if-match":"etag"}`},
		{name: "attributes-event-hold-rejected", action: "s3:GetObjectAttributes", condition: `"StringEquals":{"s3:object-lock-event-hold":"ON"}`},
		{name: "incomplete-upload-etag-rejected", action: "s3:GetIncompleteUpload", condition: `"StringEquals":{"s3:if-match":"etag"}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["` + test.action + `"],"Resource":["arn:aws:s3:::bucket/*"],"Condition":{` + test.condition + `}}]}`
			_, err := ParseConfig(strings.NewReader(document))
			if test.valid && err != nil {
				t.Fatalf("supported action/condition pair was rejected: %v", err)
			}
			if !test.valid && err == nil {
				t.Fatal("unsupported action/condition pair was accepted")
			}
		})
	}
}

func TestActionIsObjectAction(t *testing.T) {
	testCases := []struct {
		action         Action
		expectedResult bool
	}{
		{AbortMultipartUploadAction, true},
		{DeleteObjectAction, true},
		{GetObjectAction, true},
		{ListMultipartUploadPartsAction, true},
		{PutObjectAction, true},
		{CreateBucketAction, false},
	}

	for i, testCase := range testCases {
		result := testCase.action.isObjectAction()

		if testCase.expectedResult != result {
			t.Fatalf("case %v: expected: %v, got: %v", i+1, testCase.expectedResult, result)
		}
	}
}

func TestActionIsValid(t *testing.T) {
	testCases := []struct {
		action         Action
		expectedResult bool
	}{
		{PutObjectAction, true},
		{AbortMultipartUploadAction, true},
		{Action("foo"), false},
	}

	for i, testCase := range testCases {
		result := testCase.action.IsValid()

		if testCase.expectedResult != result {
			t.Fatalf("case %v: expected: %v, got: %v", i+1, testCase.expectedResult, result)
		}
	}
}
