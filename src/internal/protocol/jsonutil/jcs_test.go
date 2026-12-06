package jsonutil

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestCanonicalizeJSON_RFC8785Vectors(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "key_sorting_and_whitespace",
			in:   `{ "b": 2, "a": 1, "nested": { "z": true, "m": null } }`,
			want: `{"a":1,"b":2,"nested":{"m":null,"z":true}}`,
		},
		{
			name: "utf16_key_ordering_surrogate_before_e000",
			// RFC 8785 §3.2.3: U+1F600 (UTF-16 0xD83D 0xDE00) MUST sort BEFORE U+E000 (0xE000) and U+FB33 (0xFB33).
			in:   "{\"\uFB33\":\"a\",\"\U0001F600\":\"b\",\"\uE000\":\"c\",\"\\r\":\"d\"}",
			want: "{\"\\r\":\"d\",\"\U0001F600\":\"b\",\"\uE000\":\"c\",\"\uFB33\":\"a\"}",
		},
		{
			name: "rfc8785_numbers",
			in:   `{"a":0.0,"b":-0.0,"c":1e20,"d":1e21,"e":1e-6,"f":1e-7,"g":333333333.33333329,"h":1E30,"i":4.50,"j":2e-3,"k":0.000000000000000000000000001}`,
			want: `{"a":0,"b":0,"c":100000000000000000000,"d":1e+21,"e":0.000001,"f":1e-7,"g":333333333.3333333,"h":1e+30,"i":4.5,"j":0.002,"k":1e-27}`,
		},
		{
			name: "string_escaping_no_html_escape",
			in:   `{"s":"<IMPORTANT> & \"quoted\" \\ \b\f\n\r\t \u000b \u001f €"}`,
			want: `{"s":"<IMPORTANT> & \"quoted\" \\ \b\f\n\r\t \u000b \u001f €"}`,
		},
		{
			name: "arrays_preserve_order",
			in:   `{"arr":[3,1,2,{"b":1,"a":2}]}`,
			want: `{"arr":[3,1,2,{"a":2,"b":1}]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := CanonicalizeJSON([]byte(tc.in))
			if err != nil {
				t.Fatalf("CanonicalizeJSON failed: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("mismatch:\ngot:  %s\nwant: %s", string(got), tc.want)
			}
		})
	}
}

func TestCanonicalizeJSON_RejectsInvalidAndDuplicates(t *testing.T) {
	if _, err := CanonicalizeJSON([]byte(`{"a":1,"a":2}`)); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("expected ErrDuplicateKey, got %v", err)
	}
	if _, err := CanonicalizeJSON([]byte(`{"nested":{"x":1,"x":2}}`)); !errors.Is(err, ErrDuplicateKey) {
		t.Fatalf("expected nested ErrDuplicateKey, got %v", err)
	}
	if _, err := CanonicalizeJSON([]byte(`{"a":1} trailing`)); err == nil {
		t.Fatalf("expected error on trailing token")
	}
	if _, err := CanonicalizeJSON([]byte(`{"a":1e9999}`)); err == nil {
		t.Fatalf("expected error on non-finite overflow number")
	}
}

func TestCanonicalizeToolSchema_DeterministicHash(t *testing.T) {
	schemaA := json.RawMessage(`{ "type": "object", "properties": { "b": {"type": "number"}, "a": {"type": "string"} }, "required": ["a", "b"] }`)
	schemaB := json.RawMessage(`{"required":["a","b"],"properties":{"a":{"type":"string"},"b":{"type":"number"}},"type":"object"}`)

	c1, h1, err := CanonicalizeToolSchema("add", "Adds two numbers", schemaA)
	if err != nil {
		t.Fatalf("CanonicalizeToolSchema A failed: %v", err)
	}
	c2, h2, err := CanonicalizeToolSchema("add", "Adds two numbers", schemaB)
	if err != nil {
		t.Fatalf("CanonicalizeToolSchema B failed: %v", err)
	}
	if string(c1) != string(c2) {
		t.Fatalf("canonical forms differ:\n%s\nvs\n%s", c1, c2)
	}
	if h1 != h2 || len(h1) != 64 {
		t.Fatalf("expected identical 64-hex hashes, got %q vs %q", h1, h2)
	}

	// Changing description by 1 char MUST change hash.
	_, h3, err := CanonicalizeToolSchema("add", "Adds two numbers.", schemaB)
	if err != nil {
		t.Fatalf("CanonicalizeToolSchema C failed: %v", err)
	}
	if h3 == h1 {
		t.Fatalf("expected different hash after description mutation")
	}

	// Empty inputSchema normalizes to {}.
	cEmpty, hEmpty, err := CanonicalizeToolSchema("ping", "Ping tool", nil)
	if err != nil {
		t.Fatalf("empty schema failed: %v", err)
	}
	wantEmpty := `{"description":"Ping tool","inputSchema":{},"name":"ping"}`
	if string(cEmpty) != wantEmpty || len(hEmpty) != 64 {
		t.Fatalf("unexpected empty schema canonical=%s hash=%s", cEmpty, hEmpty)
	}
}

func TestNormalizePinHash(t *testing.T) {
	h := SHA256Hex([]byte("test"))
	got, err := NormalizePinHash("SHA256:" + h)
	if err != nil || got != h {
		t.Fatalf("NormalizePinHash failed: got=%q err=%v", got, err)
	}
	if _, err := NormalizePinHash("not-a-hash"); err == nil {
		t.Fatalf("expected error on invalid hash")
	}
}
