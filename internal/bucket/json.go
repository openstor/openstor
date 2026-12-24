package bucket

import (
	"encoding/json"
	"errors"
)

// Decode a bounded JSON tree while rejecting duplicate keys, including keys
// inside conditions. encoding/json otherwise silently keeps the last value.
func DecodeUniqueBucketJSON(d *json.Decoder, depth int) (interface{}, error) {
	if depth > 32 {
		return nil, errors.New("policy nesting exceeds limit")
	}
	token, err := d.Token()
	if err != nil {
		return nil, err
	}
	delim, composite := token.(json.Delim)
	if !composite {
		return token, nil
	}
	switch delim {
	case '{':
		result := make(map[string]interface{})
		for d.More() {
			keyToken, err := d.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, errors.New("invalid policy key")
			}
			if _, duplicate := result[key]; duplicate {
				return nil, errors.New("duplicate policy key")
			}
			value, err := DecodeUniqueBucketJSON(d, depth+1)
			if err != nil {
				return nil, err
			}
			result[key] = value
		}
		if end, err := d.Token(); err != nil || end != json.Delim('}') {
			return nil, errors.New("invalid policy object")
		}
		return result, nil
	case '[':
		result := make([]interface{}, 0)
		for d.More() {
			value, err := DecodeUniqueBucketJSON(d, depth+1)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		if end, err := d.Token(); err != nil || end != json.Delim(']') {
			return nil, errors.New("invalid policy array")
		}
		return result, nil
	default:
		return nil, errors.New("invalid policy delimiter")
	}
}

func BucketJSONKeys(object map[string]interface{}, allowed ...string) bool {
	for key := range object {
		if !stringInList(allowed, key) {
			return false
		}
	}
	return true
}

func stringInList(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
