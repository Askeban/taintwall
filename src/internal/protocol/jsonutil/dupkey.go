package jsonutil

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// HasDuplicateKeys validates JSON syntax and returns true if any object at any
// nesting depth contains duplicate keys (F10 anti-smuggling guard).
func HasDuplicateKeys(data []byte) (bool, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	dup, err := checkValue(dec)
	if err != nil || dup {
		return dup, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return false, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
		}
		return false, fmt.Errorf("%w: unexpected trailing token %v", ErrInvalidJSON, tok)
	}
	return false, nil
}

func checkValue(dec *json.Decoder) (bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return false, nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return false, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
			}
			key, ok := kTok.(string)
			if !ok {
				return false, fmt.Errorf("%w: expected string key", ErrInvalidJSON)
			}
			if _, exists := seen[key]; exists {
				return true, nil
			}
			seen[key] = struct{}{}
			if dup, err := checkValue(dec); err != nil || dup {
				return dup, err
			}
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return false, fmt.Errorf("%w: expected '}'", ErrInvalidJSON)
		}
	case '[':
		for dec.More() {
			if dup, err := checkValue(dec); err != nil || dup {
				return dup, err
			}
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return false, fmt.Errorf("%w: expected ']'", ErrInvalidJSON)
		}
	}
	return false, nil
}
