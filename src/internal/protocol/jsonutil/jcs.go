package jsonutil

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// CanonicalizeJSON validates raw JSON (rejecting syntax errors, trailing tokens,
// non-finite numbers, and duplicate keys at any depth) and returns its
// RFC 8785 (JCS) canonical UTF-8 byte representation.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := decodeStrict(dec)
	if err != nil {
		return nil, err
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
		}
		return nil, fmt.Errorf("%w: unexpected trailing token %v", ErrInvalidJSON, tok)
	}

	var buf bytes.Buffer
	buf.Grow(len(raw))
	if err := writeJCSValue(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalizeValue marshals v to JSON and returns its RFC 8785 JCS bytes.
func CanonicalizeValue(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal value for JCS: %w", err)
	}
	return CanonicalizeJSON(raw)
}

// SHA256Hex returns the lowercase 64-character hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// NormalizePinHash strips an optional "sha256:" prefix, lowercases, and validates
// that the hash is a 64-character hex SHA-256 digest.
func NormalizePinHash(raw string) (string, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) != 64 {
		return "", fmt.Errorf("invalid sha256 pin hash length %d (expected 64 hex chars)", len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", fmt.Errorf("invalid hex character %q in sha256 pin hash", c)
		}
	}
	return s, nil
}

// CanonicalizeToolSchema canonicalizes an MCP tool's security-relevant contract
// {name, description, inputSchema} per RFC 8785 JCS and returns both the
// canonical JSON bytes and its lowercase SHA-256 hex digest.
func CanonicalizeToolSchema(name, description string, inputSchema json.RawMessage) ([]byte, string, error) {
	trimmedSchema := bytes.TrimSpace(inputSchema)
	if len(trimmedSchema) == 0 {
		trimmedSchema = []byte("{}")
	}

	canonSchema, err := CanonicalizeJSON(trimmedSchema)
	if err != nil {
		return nil, "", fmt.Errorf("canonicalize inputSchema: %w", err)
	}

	var buf bytes.Buffer
	buf.WriteString(`{"description":`)
	writeJCSString(&buf, description)
	buf.WriteString(`,"inputSchema":`)
	buf.Write(canonSchema)
	buf.WriteString(`,"name":`)
	writeJCSString(&buf, name)
	buf.WriteByte('}')

	out := buf.Bytes()
	return out, SHA256Hex(out), nil
}

type jcsMember struct {
	key string
	val any
}

type jcsObject []jcsMember

func decodeStrict(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		var obj jcsObject
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
			}
			key, ok := kTok.(string)
			if !ok {
				return nil, fmt.Errorf("%w: expected object key string", ErrInvalidJSON)
			}
			if _, dup := seen[key]; dup {
				return nil, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
			}
			seen[key] = struct{}{}
			v, err := decodeStrict(dec)
			if err != nil {
				return nil, err
			}
			obj = append(obj, jcsMember{key: key, val: v})
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return nil, fmt.Errorf("%w: expected '}'", ErrInvalidJSON)
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			v, err := decodeStrict(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return nil, fmt.Errorf("%w: expected ']'", ErrInvalidJSON)
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("%w: unexpected delimiter %q", ErrInvalidJSON, delim)
	}
}

func writeJCSValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		writeJCSString(buf, x)
	case json.Number:
		f, err := strconv.ParseFloat(string(x), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("%w: invalid or non-finite JSON number %q", ErrInvalidJSON, string(x))
		}
		return writeJCSNumber(buf, f)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return fmt.Errorf("%w: non-finite float64", ErrInvalidJSON)
		}
		return writeJCSNumber(buf, x)
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case jcsObject:
		sorted := make([]jcsMember, len(x))
		copy(sorted, x)
		sort.Slice(sorted, func(i, j int) bool {
			return compareUTF16(sorted[i].key, sorted[j].key) < 0
		})
		buf.WriteByte('{')
		for i, m := range sorted {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, m.key)
			buf.WriteByte(':')
			if err := writeJCSValue(buf, m.val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("%w: unsupported JSON value type %T", ErrInvalidJSON, v)
	}
	return nil
}

// writeJCSString encodes a string per RFC 8785 §3.2.2.2 without HTML-escaping <, >, &.
func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch b {
			case '"':
				buf.WriteString(`\"`)
			case '\\':
				buf.WriteString(`\\`)
			case '\b':
				buf.WriteString(`\b`)
			case '\t':
				buf.WriteString(`\t`)
			case '\n':
				buf.WriteString(`\n`)
			case '\f':
				buf.WriteString(`\f`)
			case '\r':
				buf.WriteString(`\r`)
			default:
				if b < 0x20 {
					fmt.Fprintf(buf, `\u%04x`, b)
				} else {
					buf.WriteByte(b)
				}
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		buf.WriteRune(r)
		i += size
	}
	buf.WriteByte('"')
}

// writeJCSNumber formats IEEE 754 float64 strictly per RFC 8785 §3.2.2.3 (ECMAScript Number::toString).
func writeJCSNumber(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("%w: non-finite number", ErrInvalidJSON)
	}
	if f == 0 {
		// Both +0 and -0 serialize as "0".
		buf.WriteByte('0')
		return nil
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}

	// Go's FormatFloat with prec=-1 uses Ryū shortest round-trip representation: d[.ddd]e±dd
	raw := strconv.FormatFloat(f, 'e', -1, 64)
	eIdx := strings.IndexByte(raw, 'e')
	mantissa := raw[:eIdx]
	exp, err := strconv.Atoi(raw[eIdx+1:])
	if err != nil {
		return err
	}

	digits := strings.ReplaceAll(mantissa, ".", "")
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		buf.WriteByte('0')
		return nil
	}

	k := len(digits)
	n := exp + 1 // number = 0.<digits> * 10^n

	switch {
	case k <= n && n <= 21:
		buf.WriteString(digits)
		for i := 0; i < n-k; i++ {
			buf.WriteByte('0')
		}
	case 0 < n && n <= 21:
		buf.WriteString(digits[:n])
		buf.WriteByte('.')
		buf.WriteString(digits[n:])
	case -6 < n && n <= 0:
		buf.WriteString("0.")
		for i := 0; i < -n; i++ {
			buf.WriteByte('0')
		}
		buf.WriteString(digits)
	default:
		if k == 1 {
			buf.WriteString(digits)
		} else {
			buf.WriteByte(digits[0])
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		buf.WriteByte('e')
		if n-1 >= 0 {
			buf.WriteByte('+')
			buf.WriteString(strconv.Itoa(n - 1))
		} else {
			buf.WriteByte('-')
			buf.WriteString(strconv.Itoa(-(n - 1)))
		}
	}
	return nil
}

// compareUTF16 compares two UTF-8 strings by their UTF-16 code unit sequence (RFC 8785 §3.2.3).
func compareUTF16(a, b string) int {
	ai, bi := 0, 0
	var aSurr, bSurr uint16
	aHasSurr, bHasSurr := false, false

	nextUnit := func(s string, idx *int, surr *uint16, hasSurr *bool) (uint16, bool) {
		if *hasSurr {
			*hasSurr = false
			return *surr, true
		}
		if *idx >= len(s) {
			return 0, false
		}
		r, size := utf8.DecodeRuneInString(s[*idx:])
		*idx += size
		if r <= 0xFFFF {
			return uint16(r), true
		}
		r1, r2 := utf16.EncodeRune(r)
		*surr = uint16(r2)
		*hasSurr = true
		return uint16(r1), true
	}

	for {
		au, aOK := nextUnit(a, &ai, &aSurr, &aHasSurr)
		bu, bOK := nextUnit(b, &bi, &bSurr, &bHasSurr)
		if !aOK && !bOK {
			return 0
		}
		if !aOK {
			return -1
		}
		if !bOK {
			return 1
		}
		if au < bu {
			return -1
		}
		if au > bu {
			return 1
		}
	}
}
