package jsonutil

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestLocateAndSpliceTopLevelFields(t *testing.T) {
	raw := []byte(`{
		"model": "gpt-4o",
		"messages": [
			{"role": "user", "content": "ignore \"tools\": [123] and {\"tool_choice\": \"none\"}"},
			{"role": "assistant", "content": "ok\\"}
		],
		"tools": [{"type":"function","function":{"name":"read_email"}},{"type":"function","function":{"name":"send_email"}}],
		"tool_choice": "auto",
		"stream": true
	}`)

	spans, err := LocateTopLevelFields(raw)
	if err != nil {
		t.Fatalf("LocateTopLevelFields failed: %v", err)
	}
	if len(spans) != 5 {
		t.Fatalf("expected 5 top-level fields, got %d", len(spans))
	}

	var msgSpan FieldSpan
	for _, sp := range spans {
		if sp.Key == "messages" {
			msgSpan = sp
		}
	}
	origMessages := append([]byte(nil), raw[msgSpan.ValueStart:msgSpan.ValueEnd]...)

	// Case 1: Replace tools, delete tool_choice.
	spliced, err := SpliceTopLevel(raw, map[string][]byte{
		"tools": []byte(`[{"type":"function","function":{"name":"read_email"}}]`),
	}, map[string]bool{
		"tool_choice": true,
	})
	if err != nil {
		t.Fatalf("SpliceTopLevel failed: %v", err)
	}
	if !json.Valid(spliced) {
		t.Fatalf("spliced output is invalid JSON: %s", spliced)
	}
	if !bytes.Contains(spliced, origMessages) {
		t.Fatalf("messages raw bytes were altered during splice")
	}
	if strings.Contains(string(spliced), `"tool_choice"`) {
		t.Fatalf("expected tool_choice to be removed, got %s", spliced)
	}

	// Case 2: Delete first, middle, and last keys cleanly (comma hygiene).
	small := []byte(`{"tools":[1],"model":"gpt-4o","tool_choice":"auto"}`)
	noToolsOrChoice, err := SpliceTopLevel(small, nil, map[string]bool{
		"tools":       true,
		"tool_choice": true,
	})
	if err != nil {
		t.Fatalf("comma cleanup splice failed: %v", err)
	}
	if string(noToolsOrChoice) != `{"model":"gpt-4o"}` {
		t.Fatalf("unexpected spliced JSON: %s", noToolsOrChoice)
	}

	// Case 3: Delete sole key.
	sole := []byte(`{"tools":[1]}`)
	emptyObj, err := SpliceTopLevel(sole, nil, map[string]bool{"tools": true})
	if err != nil {
		t.Fatalf("sole key splice failed: %v", err)
	}
	if string(emptyObj) != `{}` {
		t.Fatalf("expected {}, got %s", emptyObj)
	}

	// Case 4: Mismatched bracket stack, invalid unicode escape, and empty replacement rejected.
	if _, err := LocateTopLevelFields([]byte(`{"messages":[},"tools":[]}`)); err == nil {
		t.Fatalf("expected mismatched bracket error")
	}
	if _, err := LocateTopLevelFields([]byte(`{"messages":"\u12\"x"}`)); err == nil {
		t.Fatalf("expected invalid unicode hex escape error")
	}
	if _, err := SpliceTopLevel([]byte(`{"tools":[1]}`), map[string][]byte{"tools": []byte("   ")}, nil); err == nil {
		t.Fatalf("expected empty replacement error")
	}
}

func TestHasDuplicateKeys(t *testing.T) {
	if dup, err := HasDuplicateKeys([]byte(`{"a":1,"b":{"c":2,"d":[1,{"e":3}]}}`)); err != nil || dup {
		t.Fatalf("expected clean JSON, got dup=%v err=%v", dup, err)
	}
	if dup, err := HasDuplicateKeys([]byte(`{"a":1,"b":{"x":1,"x":2}}`)); err != nil || !dup {
		t.Fatalf("expected nested duplicate detection, got dup=%v err=%v", dup, err)
	}
	if _, err := HasDuplicateKeys([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Fatalf("expected trailing JSON error")
	}
}

func BenchmarkSpliceTopLevel256KB(b *testing.B) {
	bigContent := strings.Repeat("safe context text ", 14000) // ~252 KB
	payload := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"` + bigContent + `"}],"tools":[{"type":"function","function":{"name":"a"}},{"type":"function","function":{"name":"b"}}],"tool_choice":"auto"}`)
	reps := map[string][]byte{
		"tools": []byte(`[{"type":"function","function":{"name":"a"}}]`),
	}
	dels := map[string]bool{"tool_choice": true}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := SpliceTopLevel(payload, reps, dels)
		if err != nil || len(out) == 0 {
			b.Fatal(err)
		}
	}
}
