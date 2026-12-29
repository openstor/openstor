/*
 * OpenStor Cloud Storage, (C) 2026 soulteary
 * Licensed under the Apache License, Version 2.0.
 */

// Package iamauthz holds server-side authorization inputs and policy
// evaluation over the shared SDK document model.
package iamauthz

import (
	"strings"

	"github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor/internal/policyeval"
)

// Args are the arguments to an IAM policy evaluation.
type Args struct {
	AccountName     string                 `json:"account"`
	Groups          []string               `json:"groups"`
	Action          iampolicy.Action       `json:"action"`
	BucketName      string                 `json:"bucket"`
	ConditionValues map[string][]string    `json:"conditions"`
	IsOwner         bool                   `json:"owner"`
	ObjectName      string                 `json:"object"`
	Claims          map[string]interface{} `json:"claims"`
	DenyOnly        bool                   `json:"denyOnly"`
}

// GetPoliciesFromClaims returns the list of policies to be applied for an
// incoming request, extracting the information from input JWT claims.
func GetPoliciesFromClaims(claims map[string]interface{}, policyClaimName string) (set.StringSet, bool) {
	s := set.NewStringSet()
	pname, ok := claims[policyClaimName]
	if !ok {
		return s, false
	}
	pnames, ok := pname.([]interface{})
	if !ok {
		pnameStr, ok := pname.(string)
		if ok {
			for _, pname := range strings.Split(pnameStr, ",") {
				pname = strings.TrimSpace(pname)
				if pname == "" {
					continue
				}
				s.Add(pname)
			}
			return s, true
		}
		return s, false
	}
	for _, pname := range pnames {
		pnameStr, ok := pname.(string)
		if ok {
			for _, pnameStr := range strings.Split(pnameStr, ",") {
				pnameStr = strings.TrimSpace(pnameStr)
				if pnameStr == "" {
					continue
				}
				s.Add(pnameStr)
			}
		}
	}
	return s, true
}

// GetPolicies extracts policies from the argument claims.
func (a Args) GetPolicies(policyClaimName string) (set.StringSet, bool) {
	return GetPoliciesFromClaims(a.Claims, policyClaimName)
}

func statementIsAdmin(statement iampolicy.Statement) bool {
	for action := range statement.Actions {
		if iampolicy.AdminAction(action).IsValid() {
			return true
		}
	}
	return false
}

// StatementIsAllowed checks whether a single policy statement allows the
// request arguments.
func StatementIsAllowed(statement iampolicy.Statement, args Args) bool {
	check := func() bool {
		if !statement.Actions.Match(args.Action) {
			return false
		}
		resource := args.BucketName
		if args.ObjectName != "" {
			if !strings.HasPrefix(args.ObjectName, "/") {
				resource += "/"
			}
			resource += args.ObjectName
		} else {
			resource += "/"
		}
		if !statement.Resources.Match(resource, args.ConditionValues) && !statementIsAdmin(statement) {
			return false
		}
		return policyeval.Evaluate(statement.Conditions, args.ConditionValues)
	}
	return statement.Effect.IsAllowed(check())
}

// IsAllowed checks whether a policy allows the request arguments.
func IsAllowed(iamp iampolicy.Policy, args Args) bool {
	for _, statement := range iamp.Statements {
		if statement.Effect == iampolicy.Deny {
			if !StatementIsAllowed(statement, args) {
				return false
			}
		}
	}
	if args.DenyOnly {
		return true
	}
	if args.IsOwner {
		return true
	}
	for _, statement := range iamp.Statements {
		if statement.Effect == iampolicy.Allow {
			if StatementIsAllowed(statement, args) {
				return true
			}
		}
	}
	return false
}
