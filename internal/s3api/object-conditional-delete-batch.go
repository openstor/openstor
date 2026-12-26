// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"strings"

	"github.com/openstor/openstor/internal/storage/types"
)

type deleteObjectUniqueEntry struct {
	object          types.ObjectToDelete
	condition       *types.ObjectIfMatchCondition
	policyIfMatch   string
	originalIndexes []int
}

func sameObjectIfMatchCondition(left, right *types.ObjectIfMatchCondition) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Any == right.Any && left.ETag == right.ETag
}

func deleteObjectConditionPolicyValue(condition *types.ObjectIfMatchCondition, raw string) string {
	if raw = strings.TrimSpace(raw); raw != "" {
		return raw
	}
	if condition == nil {
		return ""
	}
	if condition.Any {
		return "*"
	}
	return condition.ETag
}

type deleteObjectIdentity struct {
	name      string
	versionID string
}

// validateDeleteObjectsConditions validates per-item ETag conditions and exact
// duplicate equivalence before any mutation. Conflicting conditions for the
// same key/version are a whole-request InvalidRequest.
func (s3 *Handler) validateDeleteObjectsConditions(objects []types.ObjectToDelete) ([]deleteObjectUniqueEntry, []int, bool, APIErrorCode) {
	indexToUnique := make([]int, len(objects))
	uniqueByKey := make(map[deleteObjectIdentity]int, len(objects))
	unique := make([]deleteObjectUniqueEntry, 0, len(objects))
	hasConditional := false
	for index := range objects {
		object := objects[index]
		etagPresent := object.ETagPresent || object.ETag != ""
		rawETag := strings.TrimSpace(object.ETag)
		if etagPresent {
			if rawETag == "" || object.VersionID != "" {
				return nil, nil, false, ErrInvalidRequest
			}
		}
		var condition *types.ObjectIfMatchCondition
		if etagPresent {
			parsed, code := s3.parseObjectIfMatch([]string{rawETag})
			if code != ErrNone {
				return nil, nil, false, code
			}
			condition = parsed
		}
		if object.ObjectIfMatchCondition != nil {
			if condition != nil {
				return nil, nil, false, ErrInvalidRequest
			}
			condition = object.ObjectIfMatchCondition
			if object.VersionID != "" {
				return nil, nil, false, ErrInvalidRequest
			}
			if !condition.Any && condition.ETag == "" {
				return nil, nil, false, ErrInvalidRequest
			}
		}
		if condition != nil {
			hasConditional = true
			object.ETag = rawETag
			object.ETagPresent = etagPresent
			object.ObjectIfMatchCondition = condition
		}
		identity := deleteObjectIdentity{name: object.ObjectName, versionID: object.VersionID}
		if existingIndex, ok := uniqueByKey[identity]; ok {
			if !sameObjectIfMatchCondition(unique[existingIndex].condition, condition) {
				return nil, nil, false, ErrInvalidRequest
			}
			indexToUnique[index] = existingIndex
			unique[existingIndex].originalIndexes = append(unique[existingIndex].originalIndexes, index)
			continue
		}
		uniqueIndex := len(unique)
		uniqueByKey[identity] = uniqueIndex
		indexToUnique[index] = uniqueIndex
		unique = append(unique, deleteObjectUniqueEntry{
			object:          object,
			condition:       condition,
			policyIfMatch:   deleteObjectConditionPolicyValue(condition, rawETag),
			originalIndexes: []int{index},
		})
	}
	return unique, indexToUnique, hasConditional, ErrNone
}
