// Package jsonutil provides zero-unmarshal top-level JSON span splicing and strict key validation.
package jsonutil

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

const maxCompoundDepth = 1024

var (
	ErrInvalidJSON   = errors.New("invalid JSON payload")
	ErrNotJSONObject = errors.New("expected top-level JSON object")
	ErrDuplicateKey  = errors.New("duplicate JSON key")
)

// FieldSpan records the exact byte offsets of a top-level JSON object member.
type FieldSpan struct {
	Key        string
	KeyStart   int // byte index of opening '"' of key
	KeyEnd     int // byte index after closing '"' of key
	ValueStart int // byte index of first byte of value
	ValueEnd   int // byte index after last byte of value
}

// LocateTopLevelFields scans a JSON object at top-level depth without unmarshaling
// large nested arrays or objects (such as "messages").
func LocateTopLevelFields(body []byte) ([]FieldSpan, error) {
	n := len(body)
	i := skipWS(body, 0)
	if i >= n || body[i] != '{' {
		return nil, ErrNotJSONObject
	}
	i = skipWS(body, i+1)

	var spans []FieldSpan
	seen := make(map[string]struct{})

	if i < n && body[i] == '}' {
		if skipWS(body, i+1) != n {
			return nil, fmt.Errorf("%w: trailing bytes after object", ErrInvalidJSON)
		}
		return spans, nil
	}

	for {
		if i >= n || body[i] != '"' {
			return nil, fmt.Errorf("%w: expected string key at offset %d", ErrInvalidJSON, i)
		}
		keyStart := i
		keyEnd, err := scanString(body, i)
		if err != nil {
			return nil, err
		}
		var key string
		if err := json.Unmarshal(body[keyStart:keyEnd], &key); err != nil {
			return nil, fmt.Errorf("%w: invalid key at offset %d: %v", ErrInvalidJSON, keyStart, err)
		}
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
		}
		seen[key] = struct{}{}

		i = skipWS(body, keyEnd)
		if i >= n || body[i] != ':' {
			return nil, fmt.Errorf("%w: expected ':' after key %q at offset %d", ErrInvalidJSON, key, i)
		}
		valStart := skipWS(body, i+1)
		if valStart >= n {
			return nil, fmt.Errorf("%w: missing value for key %q", ErrInvalidJSON, key)
		}
		valEnd, err := scanValue(body, valStart)
		if err != nil {
			return nil, err
		}

		spans = append(spans, FieldSpan{
			Key:        key,
			KeyStart:   keyStart,
			KeyEnd:     keyEnd,
			ValueStart: valStart,
			ValueEnd:   valEnd,
		})

		i = skipWS(body, valEnd)
		if i >= n {
			return nil, fmt.Errorf("%w: unexpected EOF", ErrInvalidJSON)
		}
		if body[i] == ',' {
			i = skipWS(body, i+1)
			continue
		}
		if body[i] == '}' {
			if skipWS(body, i+1) != n {
				return nil, fmt.Errorf("%w: trailing bytes after object", ErrInvalidJSON)
			}
			return spans, nil
		}
		return nil, fmt.Errorf("%w: expected ',' or '}' at offset %d", ErrInvalidJSON, i)
	}
}

// SpliceTopLevel replaces or deletes specified top-level JSON keys while copying
// untouched fields (like "messages") verbatim as raw bytes.
func SpliceTopLevel(body []byte, replacements map[string][]byte, deletions map[string]bool) ([]byte, error) {
	for k, rep := range replacements {
		if deletions[k] {
			return nil, fmt.Errorf("%w: key %q specified in both replacements and deletions", ErrInvalidJSON, k)
		}
		trimmed := bytes.TrimSpace(rep)
		if len(trimmed) == 0 {
			return nil, fmt.Errorf("%w: empty replacement value for key %q", ErrInvalidJSON, k)
		}
		if !json.Valid(trimmed) {
			return nil, fmt.Errorf("%w: invalid JSON replacement for key %q", ErrInvalidJSON, k)
		}
	}

	spans, err := LocateTopLevelFields(body)
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	out.Grow(len(body))
	out.WriteByte('{')

	wrote := 0
	replaced := make(map[string]bool, len(replacements))

	for _, sp := range spans {
		if deletions[sp.Key] {
			continue
		}
		if wrote > 0 {
			out.WriteByte(',')
		}
		if rep, ok := replacements[sp.Key]; ok && !deletions[sp.Key] {
			out.Write(body[sp.KeyStart:sp.KeyEnd])
			out.WriteByte(':')
			out.Write(bytes.TrimSpace(rep))
			replaced[sp.Key] = true
		} else {
			out.Write(body[sp.KeyStart:sp.ValueEnd])
		}
		wrote++
	}

	// Append any replacement keys that did not previously exist.
	if len(replaced) < len(replacements) {
		var extraKeys []string
		for k := range replacements {
			if !replaced[k] && !deletions[k] {
				extraKeys = append(extraKeys, k)
			}
		}
		sort.Strings(extraKeys)
		for _, k := range extraKeys {
			if wrote > 0 {
				out.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return nil, err
			}
			out.Write(kb)
			out.WriteByte(':')
			out.Write(bytes.TrimSpace(replacements[k]))
			wrote++
		}
	}

	out.WriteByte('}')
	return out.Bytes(), nil
}

func skipWS(b []byte, i int) int {
	for i < len(b) {
		switch b[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func scanString(b []byte, i int) (int, error) {
	n := len(b)
	if i >= n || b[i] != '"' {
		return 0, fmt.Errorf("%w: expected string quote at %d", ErrInvalidJSON, i)
	}
	i++
	for i < n {
		c := b[i]
		if c == '"' {
			return i + 1, nil
		}
		if c == '\\' {
			i++
			if i >= n {
				return 0, fmt.Errorf("%w: unterminated escape", ErrInvalidJSON)
			}
			switch b[i] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i++
			case 'u':
				if i+4 >= n {
					return 0, fmt.Errorf("%w: truncated unicode escape", ErrInvalidJSON)
				}
				for j := 1; j <= 4; j++ {
					if !isHex(b[i+j]) {
						return 0, fmt.Errorf("%w: invalid unicode hex escape at %d", ErrInvalidJSON, i)
					}
				}
				i += 5
			default:
				return 0, fmt.Errorf("%w: invalid escape \\%c at %d", ErrInvalidJSON, b[i], i)
			}
			continue
		}
		if c < 0x20 {
			return 0, fmt.Errorf("%w: unescaped control byte 0x%02x", ErrInvalidJSON, c)
		}
		i++
	}
	return 0, fmt.Errorf("%w: unterminated string", ErrInvalidJSON)
}

func scanValue(b []byte, i int) (int, error) {
	n := len(b)
	if i >= n {
		return 0, fmt.Errorf("%w: unexpected EOF in value", ErrInvalidJSON)
	}
	switch b[i] {
	case '"':
		return scanString(b, i)
	case '{', '[':
		return scanCompound(b, i)
	case 't':
		if i+4 <= n && string(b[i:i+4]) == "true" {
			return i + 4, nil
		}
		return 0, fmt.Errorf("%w: invalid literal at %d", ErrInvalidJSON, i)
	case 'f':
		if i+5 <= n && string(b[i:i+5]) == "false" {
			return i + 5, nil
		}
		return 0, fmt.Errorf("%w: invalid literal at %d", ErrInvalidJSON, i)
	case 'n':
		if i+4 <= n && string(b[i:i+4]) == "null" {
			return i + 4, nil
		}
		return 0, fmt.Errorf("%w: invalid literal at %d", ErrInvalidJSON, i)
	default:
		if b[i] == '-' || (b[i] >= '0' && b[i] <= '9') {
			return scanNumber(b, i)
		}
		return 0, fmt.Errorf("%w: unexpected byte %q at %d", ErrInvalidJSON, b[i], i)
	}
}

func scanCompound(b []byte, i int) (int, error) {
	n := len(b)
	stack := make([]byte, 0, 16)
	for i < n {
		switch b[i] {
		case '"':
			next, err := scanString(b, i)
			if err != nil {
				return 0, err
			}
			i = next
			continue
		case '{':
			if len(stack) >= maxCompoundDepth {
				return 0, fmt.Errorf("%w: max nesting depth exceeded", ErrInvalidJSON)
			}
			stack = append(stack, '}')
		case '[':
			if len(stack) >= maxCompoundDepth {
				return 0, fmt.Errorf("%w: max nesting depth exceeded", ErrInvalidJSON)
			}
			stack = append(stack, ']')
		case '}', ']':
			if len(stack) == 0 || stack[len(stack)-1] != b[i] {
				return 0, fmt.Errorf("%w: mismatched bracket %q at offset %d", ErrInvalidJSON, b[i], i)
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i + 1, nil
			}
		}
		i++
	}
	return 0, fmt.Errorf("%w: unterminated compound value", ErrInvalidJSON)
}

func scanNumber(b []byte, i int) (int, error) {
	start := i
	n := len(b)
	if i < n && b[i] == '-' {
		i++
	}
	if i >= n {
		return 0, fmt.Errorf("%w: invalid number at %d", ErrInvalidJSON, start)
	}
	if b[i] == '0' {
		i++
	} else if b[i] >= '1' && b[i] <= '9' {
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	} else {
		return 0, fmt.Errorf("%w: invalid number at %d", ErrInvalidJSON, start)
	}
	if i < n && b[i] == '.' {
		i++
		if i >= n || b[i] < '0' || b[i] > '9' {
			return 0, fmt.Errorf("%w: invalid fraction at %d", ErrInvalidJSON, start)
		}
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	if i < n && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < n && (b[i] == '+' || b[i] == '-') {
			i++
		}
		if i >= n || b[i] < '0' || b[i] > '9' {
			return 0, fmt.Errorf("%w: invalid exponent at %d", ErrInvalidJSON, start)
		}
		for i < n && b[i] >= '0' && b[i] <= '9' {
			i++
		}
	}
	return i, nil
}
