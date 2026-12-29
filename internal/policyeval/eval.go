/*
 * OpenStor Cloud Storage, (C) 2026 soulteary
 * Licensed under the Apache License, Version 2.0.
 */

// Package policyeval evaluates parsed condition documents at request time.
// The document AST and parsers live in the SDK; authorization evaluation is
// server-owned.
package policyeval

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/iampolicy/condition"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
)

// Evaluate evaluates all condition functions with request values.
func Evaluate(functions condition.Functions, values map[string][]string) bool {
	for _, f := range functions {
		if !evaluateFunction(f, values) {
			return false
		}
	}
	return true
}

func getValuesByKey(values map[string][]string, key condition.Key) []string {
	name := key.Name()
	if rvalues, ok := values[name]; ok {
		return rvalues
	}
	return values[http.CanonicalHeaderKey(name)]
}

func subst(values map[string][]string) func(string) string {
	return func(v string) string {
		for _, key := range condition.CommonKeys {
			if rvalues, ok := values[key.Name()]; ok && rvalues[0] != "" {
				v = strings.Replace(v, key.VarName(), rvalues[0], -1)
			}
		}
		return v
	}
}

func stringValues(f condition.Function) []string {
	var out []string
	for key, values := range f.ToMap() {
		_ = key
		for _, value := range values.ToSlice() {
			s, err := value.GetString()
			if err == nil {
				out = append(out, s)
			}
		}
	}
	return out
}

func evaluateFunction(f condition.Function, values map[string][]string) bool {
	key := f.Key()
	request := getValuesByKey(values, key)
	rawValues := f.ToMap()[key]
	switch string(f.Name()) {
	case "StringEquals":
		fvalues := set.CreateStringSet(stringValues(f)...).ApplyFunc(subst(values))
		return !fvalues.Intersection(set.CreateStringSet(request...)).IsEmpty()
	case "StringNotEquals":
		fvalues := set.CreateStringSet(stringValues(f)...).ApplyFunc(subst(values))
		return fvalues.Intersection(set.CreateStringSet(request...)).IsEmpty()
	case "StringEqualsIgnoreCase":
		fvalues := set.CreateStringSet(stringValues(f)...).ApplyFunc(subst(values))
		for _, v := range request {
			if !fvalues.FuncMatch(strings.EqualFold, v).IsEmpty() {
				return true
			}
		}
		return false
	case "StringNotEqualsIgnoreCase":
		fvalues := set.CreateStringSet(stringValues(f)...).ApplyFunc(subst(values))
		for _, v := range request {
			if !fvalues.FuncMatch(strings.EqualFold, v).IsEmpty() {
				return false
			}
		}
		return true
	case "StringLike":
		fvalues := set.CreateStringSet(stringValues(f)...).ApplyFunc(subst(values))
		for _, v := range request {
			if !fvalues.FuncMatch(wildcardMatch, v).IsEmpty() {
				return true
			}
		}
		return false
	case "StringNotLike":
		fvalues := set.CreateStringSet(stringValues(f)...).ApplyFunc(subst(values))
		for _, v := range request {
			if !fvalues.FuncMatch(wildcardMatch, v).IsEmpty() {
				return false
			}
		}
		return true
	case "BinaryEquals":
		decoded := make([]string, 0, len(rawValues))
		for _, value := range rawValues.ToSlice() {
			s, _ := value.GetString()
			if b, err := base64.StdEncoding.DecodeString(s); err == nil {
				decoded = append(decoded, string(b))
			}
		}
		fvalues := set.CreateStringSet(decoded...).ApplyFunc(subst(values))
		return !fvalues.Intersection(set.CreateStringSet(request...)).IsEmpty()
	case "IpAddress", "NotIpAddress":
		matched := false
		for _, s := range request {
			ip := net.ParseIP(s)
			if ip == nil {
				panic(fmt.Errorf("invalid IP address '%v'", s))
			}
			for _, value := range stringValues(f) {
				_, network, err := net.ParseCIDR(value)
				if err == nil && network.Contains(ip) {
					matched = true
				}
			}
		}
		if string(f.Name()) == "NotIpAddress" {
			return !matched
		}
		return matched
	case "Null":
		value := false
		for v := range rawValues {
			if b, err := v.GetBool(); err == nil {
				value = b
			}
		}
		if value {
			return len(request) == 0
		}
		return len(request) != 0
	case "Bool":
		if len(request) == 0 {
			return false
		}
		return stringValues(f)[0] == request[0]
	case "NumericEquals", "NumericNotEquals", "NumericLessThan", "NumericLessThanEquals", "NumericGreaterThan", "NumericGreaterThanEquals":
		return numericCompare(string(f.Name()), rawValues, request)
	case "DateEquals", "DateNotEquals", "DateLessThan", "DateLessThanEquals", "DateGreaterThan", "DateGreaterThanEquals":
		return dateCompare(string(f.Name()), rawValues, request)
	default:
		return false
	}
}

func numericCompare(name string, raw condition.ValueSet, request []string) bool {
	if len(request) == 0 {
		return name == "NumericNotEquals"
	}
	rv, err := strconv.Atoi(request[0])
	if err != nil {
		return name == "NumericNotEquals"
	}
	var fval int
	for v := range raw {
		if i, err := v.GetInt(); err == nil {
			fval = i
		}
	}
	switch name {
	case "NumericEquals":
		return fval == rv
	case "NumericNotEquals":
		return fval != rv
	case "NumericLessThan":
		return rv < fval
	case "NumericLessThanEquals":
		return rv <= fval
	case "NumericGreaterThan":
		return rv > fval
	case "NumericGreaterThanEquals":
		return rv >= fval
	}
	return false
}

func dateCompare(name string, raw condition.ValueSet, request []string) bool {
	if len(request) == 0 {
		return name == "DateNotEquals"
	}
	t, err := time.Parse(time.RFC3339, request[0])
	if err != nil {
		return name == "DateNotEquals"
	}
	var fval time.Time
	for v := range raw {
		if s, err := v.GetString(); err == nil {
			if parsed, err := time.Parse(time.RFC3339, s); err == nil {
				fval = parsed
			}
		}
	}
	switch name {
	case "DateEquals":
		return fval.Equal(t)
	case "DateNotEquals":
		return !fval.Equal(t)
	case "DateLessThan":
		return t.Before(fval)
	case "DateLessThanEquals":
		return t.Before(fval) || t.Equal(fval)
	case "DateGreaterThan":
		return t.After(fval)
	case "DateGreaterThanEquals":
		return t.After(fval) || t.Equal(fval)
	}
	return false
}

func wildcardMatch(pattern, name string) bool {
	if pattern == "" {
		return name == pattern
	}
	if pattern == "*" {
		return true
	}
	return deepMatchRune([]rune(name), []rune(pattern))
}

func deepMatchRune(str, pattern []rune) bool {
	for len(pattern) > 0 {
		switch pattern[0] {
		default:
			if len(str) == 0 || str[0] != pattern[0] {
				return false
			}
		case '?':
			if len(str) == 0 {
				return false
			}
		case '*':
			return deepMatchRune(str, pattern[1:]) || (len(str) > 0 && deepMatchRune(str[1:], pattern))
		}
		str = str[1:]
		pattern = pattern[1:]
	}
	return len(str) == 0 && len(pattern) == 0
}
