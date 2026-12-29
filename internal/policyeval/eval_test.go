/*
 * OpenStor Cloud Storage, (C) 2026 soulteary
 * Licensed under the Apache License, Version 2.0.
 */

package policyeval

import (
	"strings"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/iampolicy/condition"
)

func parseConditions(t *testing.T, doc string) condition.Functions {
	t.Helper()
	p, err := iampolicy.ParseConfig(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	return p.Statements[0].Conditions
}

func TestEvaluateOperators(t *testing.T) {
	listPolicy := func(cond string) string {
		return `{"Statement":[{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::b","Condition":` + cond + `}]}`
	}
	cases := []struct {
		name string
		doc  string
		vals map[string][]string
		want bool
	}{
		{"string-equals", listPolicy(`{"StringEquals":{"s3:prefix":"a"}}`), map[string][]string{"prefix": {"a"}}, true},
		{"string-not", listPolicy(`{"StringNotEquals":{"s3:prefix":"a"}}`), map[string][]string{"prefix": {"a"}}, false},
		{"string-like", listPolicy(`{"StringLike":{"s3:prefix":"a*"}}`), map[string][]string{"prefix": {"abc"}}, true},
		{"ip", listPolicy(`{"IpAddress":{"aws:SourceIp":"192.168.1.0/24"}}`), map[string][]string{"SourceIp": {"192.168.1.9"}}, true},
		{"not-ip", listPolicy(`{"NotIpAddress":{"aws:SourceIp":"192.168.1.0/24"}}`), map[string][]string{"SourceIp": {"10.0.0.1"}}, true},
		{"null", listPolicy(`{"Null":{"s3:prefix":true}}`), map[string][]string{}, true},
		{"bool", listPolicy(`{"Bool":{"aws:SecureTransport":"true"}}`), map[string][]string{"SecureTransport": {"true"}}, true},
		{"numeric", listPolicy(`{"NumericLessThan":{"s3:max-keys":10}}`), map[string][]string{"max-keys": {"5"}}, true},
		{"date", listPolicy(`{"DateLessThan":{"aws:CurrentTime":"2030-01-01T00:00:00Z"}}`), map[string][]string{"CurrentTime": {"2029-01-01T00:00:00Z"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fns := parseConditions(t, tc.doc)
			if got := Evaluate(fns, tc.vals); got != tc.want {
				t.Fatalf("Evaluate = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEvaluateSubstitutionAndConstructors(t *testing.T) {
	fn, err := condition.NewStringEqualsFunc(condition.S3Prefix, "${aws:username}")
	if err != nil {
		t.Fatal(err)
	}
	if !Evaluate(condition.NewFunctions(fn), map[string][]string{"prefix": {"alice"}, "username": {"alice"}}) {
		t.Fatal("substitution failed")
	}
	if Evaluate(condition.NewFunctions(fn), map[string][]string{"prefix": {"bob"}, "username": {"alice"}}) {
		t.Fatal("mismatched request accepted")
	}
	// base64("bucket/object")
	fn2, err := condition.NewBinaryEqualsFunc(condition.S3XAmzCopySource, "YnVja2V0L29iamVjdA==")
	if err != nil {
		t.Fatal(err)
	}
	if !Evaluate(condition.NewFunctions(fn2), map[string][]string{"x-amz-copy-source": {"bucket/object"}}) {
		t.Fatal("binary equals failed")
	}
}
