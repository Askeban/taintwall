package dlp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/handles"
)

func TestResolveSpans_IntervalSubtractionAndPrecedence(t *testing.T) {
	// Wider redact [0:20) with inner virtualize [6:14) -> left redact [0:6), inner virtualize [6:14), right redact [14:20)
	in := []DLPSpan{
		{StartByte: 0, EndByte: 20, RuleID: "outer_redact", Action: ActionRedact, SensitivityTier: TierC1Context},
		{StartByte: 6, EndByte: 14, RuleID: "inner_virt", Action: ActionVirtualize, SensitivityTier: TierC2Secret},
	}
	got := ResolveSpans(in)
	if len(got) != 3 {
		t.Fatalf("expected 3 carved intervals, got %d: %+v", len(got), got)
	}
	if got[0].StartByte != 0 || got[0].EndByte != 6 || got[0].Action != ActionRedact {
		t.Fatalf("unexpected left fragment: %+v", got[0])
	}
	if got[1].StartByte != 6 || got[1].EndByte != 14 || got[1].Action != ActionVirtualize {
		t.Fatalf("unexpected inner span: %+v", got[1])
	}
	if got[2].StartByte != 14 || got[2].EndByte != 20 || got[2].Action != ActionRedact {
		t.Fatalf("unexpected right fragment: %+v", got[2])
	}
}

func TestUTF8AndCodepointConversion_MultiByte(t *testing.T) {
	// Multi-byte UTF-8: "日本語 SSN: 123-45-6789 🚀"
	payload := []byte("日本語 SSN: 123-45-6789 🚀")
	runeMap := RuneToByteOffsets(payload)
	// Codepoint indices of "123-45-6789": 3 Japanese chars + " SSN: " (6) = 9..20
	startByte := runeMap[9]
	endByte := runeMap[20]
	if string(payload[startByte:endByte]) != "123-45-6789" {
		t.Fatalf("codepoint->UTF8 slice = %q, want 123-45-6789", string(payload[startByte:endByte]))
	}
	if err := ValidateSpans(payload, []DLPSpan{{StartByte: startByte, EndByte: endByte, RuleID: "test.ssn", SensitivityTier: TierC1Context, Action: ActionRedact}}); err != nil {
		t.Fatalf("expected valid span, got %v", err)
	}
	// Splitting inside a 3-byte Japanese rune must fail closed
	if err := ValidateSpans(payload, []DLPSpan{{StartByte: 1, EndByte: 4, RuleID: "test.bad", SensitivityTier: TierC1Context, Action: ActionRedact}}); !errors.Is(err, ErrInvalidSpanBounds) {
		t.Fatalf("expected ErrInvalidSpanBounds on mid-rune split, got %v", err)
	}
}

func TestCustomRuleEngine_AndPipelineVirtualization(t *testing.T) {
	store := handles.NewStore(nil, nil)
	defer store.Close()

	cfg := config.DLPConfig{
		CustomRules: []config.DLPCustomRuleConfig{
			{
				ID:              "custom.acme_pat",
				Prefixes:        []string{"acme_pat_"},
				Pattern:         `\bacme_pat_[A-Za-z0-9]{16}\b`,
				SensitivityTier: "C2_SECRET",
				Action:          "virtualize",
			},
			{
				ID:              "custom.ssn",
				Pattern:         `\b\d{3}-\d{2}-\d{4}\b`,
				SensitivityTier: "C1_CONTEXT",
				Action:          "annotate",
			},
		},
	}
	pipe, err := NewPipeline(cfg, store)
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	raw := []byte(`{"token":"acme_pat_AbCdEfGh12345678","ssn":"123-45-6789"}`)
	res := pipe.ProcessPayload(context.Background(), DLPInspectRequest{
		PayloadBytes:   raw,
		ContentContext: ContextMCPResponse,
		Mode:           string(config.ModeEnforce),
		SessionID:      "sess_dlp01",
	}, false)

	if res.Blocked {
		t.Fatalf("unexpected block: %s", res.BlockedRuleID)
	}
	if res.VirtualizedCount != 1 || !res.AllSecretsVirtualized {
		t.Fatalf("expected 1 virtualized custom secret, got count=%d all=%v", res.VirtualizedCount, res.AllSecretsVirtualized)
	}
	if bytes.Contains(res.Bytes, []byte("acme_pat_AbCdEfGh12345678")) || !bytes.Contains(res.Bytes, []byte("«sec:")) {
		t.Fatalf("expected «sec:...» handle, got %s", string(res.Bytes))
	}
	// Annotate keeps raw SSN readable while elevating C1_CONTEXT sensitivity
	if !bytes.Contains(res.Bytes, []byte("123-45-6789")) || !res.ElevateSensitive {
		t.Fatalf("expected annotated SSN preserved + ElevateSensitive=true, got %s (sens=%v)", string(res.Bytes), res.ElevateSensitive)
	}

	// Observe mode must NEVER mutate bytes or mint handles
	obs := pipe.ProcessPayload(context.Background(), DLPInspectRequest{
		PayloadBytes:   raw,
		ContentContext: ContextMCPResponse,
		Mode:           string(config.ModeObserve),
		SessionID:      "sess_dlp_obs",
	}, false)
	if !bytes.Equal(obs.Bytes, raw) || obs.VirtualizedCount != 0 {
		t.Fatalf("observe mode mutated payload or minted handle!")
	}
}

func TestHTTPProvider_PresidioUDS_MasksTier01SecretsBeforeEgress(t *testing.T) {
	sockPath := fmt.Sprintf("/tmp/tw-pres-%d.sock", time.Now().UnixNano())
	t.Cleanup(func() { _ = os.Remove(sockPath) })
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var receivedText string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		receivedText = req.Text
		// Return codepoint range of "123-45-6789" in multi-byte string
		runes := []rune(req.Text)
		target := []rune("123-45-6789")
		idx := -1
		for i := 0; i <= len(runes)-len(target); i++ {
			if string(runes[i:i+len(target)]) == "123-45-6789" {
				idx = i
				break
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"entity_type": "US_SSN", "start": idx, "end": idx + len(target), "score": 0.95},
		})
	})}
	go srv.Serve(ln)
	defer srv.Close()

	store := handles.NewStore(nil, nil)
	defer store.Close()

	pipe, err := NewPipeline(config.DLPConfig{
		Providers: []config.DLPProviderConfig{{
			ID:            "presidio_uds",
			Tier:          2,
			Transport:     "unix",
			Endpoint:      sockPath,
			Adapter:       "presidio_analyze",
			Timeout:       500 * time.Millisecond,
			DefaultAction: "redact",
			DefaultTier:   "C1_CONTEXT",
			FailPolicy:    "deny",
		}},
	}, store)
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	raw := []byte("顧客 key=AKIA7X9K2M4P6Q8R1T3V ssn=123-45-6789")
	res := pipe.ProcessPayload(context.Background(), DLPInspectRequest{
		PayloadBytes:   raw,
		ContentContext: ContextMCPResponse,
		Mode:           string(config.ModeEnforce),
		SessionID:      "sess_uds01",
	}, false)

	// Verify Tier-0 AWS key was MASKED before reaching Presidio sidecar!
	if strings.Contains(receivedText, "AKIA7X9K2M4P6Q8R1T3V") {
		t.Fatalf("raw Tier-0 secret leaked to external Presidio sidecar: %q", receivedText)
	}
	if res.Blocked {
		t.Fatalf("unexpected block: %s (%v)", res.BlockedRuleID, res.UnavailableErr)
	}
	// AWS key virtualized to «sec:...», SSN redacted to [REDACTED]
	if !bytes.Contains(res.Bytes, []byte("«sec:")) || bytes.Contains(res.Bytes, []byte("123-45-6789")) || !bytes.Contains(res.Bytes, []byte("[REDACTED]")) {
		t.Fatalf("unexpected combined virtualize+redact output: %s", string(res.Bytes))
	}
}

func TestHTTPProvider_CircuitBreakerAndFailClosedDeny(t *testing.T) {
	var hits int64
	deadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("raw secret echo should never surface"))
	}))
	defer deadSrv.Close()

	pipe, err := NewPipeline(config.DLPConfig{
		Providers: []config.DLPProviderConfig{{
			ID:            "failing_dlp",
			Tier:          2,
			Transport:     "http",
			Endpoint:      deadSrv.URL,
			Adapter:       "canonical_span",
			Timeout:       200 * time.Millisecond,
			DefaultAction: "redact",
			FailPolicy:    "deny",
			CircuitBreaker: config.DLPCircuitBreakerConfig{
				FailureThreshold: 2,
				OpenCooldown:     5 * time.Second,
			},
		}},
	}, nil)
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}

	req := DLPInspectRequest{
		PayloadBytes:   []byte("normal payload"),
		ContentContext: ContextMCPResponse,
		Mode:           string(config.ModeEnforce),
		SessionID:      "sess_cb01",
	}
	for i := 0; i < 3; i++ {
		res := pipe.ProcessPayload(context.Background(), req, false)
		if !res.Blocked || res.UnavailableErr == nil {
			t.Fatalf("attempt %d: expected fail-closed deny, got %+v", i, res)
		}
		if strings.Contains(res.UnavailableErr.Error(), "raw secret echo") {
			t.Fatalf("upstream HTTP 500 body leaked into error: %v", res.UnavailableErr)
		}
	}
	// 3rd call must fast-fail on open circuit breaker (only 2 upstream HTTP hits)
	if got := atomic.LoadInt64(&hits); got != 2 {
		t.Fatalf("circuit breaker did not short-circuit: hits=%d, want 2", got)
	}
}

func TestTranslateGitleaksTOML(t *testing.T) {
	sample := []byte(`
[[rules]]
id = "acme-api-token"
description = "Acme internal token"
regex = '''\bacme_tok_[A-Za-z0-9]{24}\b'''
keywords = ["acme_tok_"]

[[rules]]
id = "pcre-lookahead-rule"
description = "Unsupported PCRE"
regex = '''(?<!foo)bar_[0-9]{10}'''
keywords = ["bar_"]
`)
	rep := TranslateGitleaksTOML(sample)
	if len(rep.Imported) != 1 || rep.Imported[0].ID != "gitleaks.acme-api-token" {
		t.Fatalf("unexpected imported rules: %+v", rep.Imported)
	}
	if len(rep.Skipped) != 1 || rep.Skipped[0].ID != "pcre-lookahead-rule" {
		t.Fatalf("expected PCRE lookaround skipped, got %+v", rep.Skipped)
	}
}

func TestTranslateGitleaksTOML_MultilineAndComments(t *testing.T) {
	sample := []byte(`
[[rules]]
id = "acme-multiline"
description = "Multi-line regex + array + comment"
regex = '''
acme_ml_[0-9]{12}
''' # trailing comment with 'quote'
keywords = [
  "acme_ml_", # inline comment
  "acme_alt_",
]
[[rules.allowlists]]
regexes = ['''example_only''']
`)
	rep := TranslateGitleaksTOML(sample)
	if len(rep.Imported) != 1 {
		t.Fatalf("expected 1 imported rule, got %d (skipped=%+v)", len(rep.Imported), rep.Skipped)
	}
	if strings.TrimSpace(rep.Imported[0].Pattern) != "acme_ml_[0-9]{12}" {
		t.Fatalf("multiline regex mangled: %q", rep.Imported[0].Pattern)
	}
	if len(rep.Imported[0].Prefixes) != 2 || rep.Imported[0].Prefixes[0] != "acme_ml_" {
		t.Fatalf("multiline keywords mangled: %+v", rep.Imported[0].Prefixes)
	}
}

func TestPipeline_JSONStage2UnicodeAndBreakoutSafety(t *testing.T) {
	hs := handles.NewStore(nil, nil)
	defer hs.Close()
	pipe, err := NewPipeline(config.DLPConfig{
		CustomRules: []config.DLPCustomRuleConfig{
			{
				ID:              "acme.pat",
				Prefixes:        []string{"acme_pat_"},
				Pattern:         `\bacme_pat_[A-Za-z0-9]{16}\b`,
				SensitivityTier: "C2_SECRET",
				Action:          "virtualize",
			},
		},
	}, hs)
	if err != nil {
		t.Fatal(err)
	}

	// 1. C1 regression: \uXXXX-escaped Tier-0 AWS key + Tier-1 custom PAT + nested JSON string
	unicodePayload := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"k=\u0041KIA7X9K2M4P6Q8R1T3V p=\u0061cme_pat_AbCdEfGh12345678"},{"type":"text","text":"{\"nested\":\"\\u0041KIA9Z8Y7X6W5V4U3T2S\"}"}]}}`)
	res := pipe.ProcessPayload(context.Background(), DLPInspectRequest{
		PayloadBytes:   unicodePayload,
		ContentContext: ContextMCPResponse,
		Mode:           string(config.ModeEnforce),
		SessionID:      "sess_u01",
	}, true)
	if res.Blocked || res.VirtualizedCount < 3 {
		t.Fatalf("expected >=3 virtualized secrets across escaped+nested JSON, got count=%d blocked=%v out=%s", res.VirtualizedCount, res.Blocked, string(res.Bytes))
	}
	if bytes.Contains(res.Bytes, []byte("AKIA")) || bytes.Contains(res.Bytes, []byte("acme_pat_")) {
		t.Fatalf("raw secret leaked after Stage-2 JSON virtualization: %s", string(res.Bytes))
	}
	var parsed map[string]any
	if err := json.Unmarshal(res.Bytes, &parsed); err != nil {
		t.Fatalf("re-encoded JSON invalid: %v (%s)", err, string(res.Bytes))
	}

	// 2. C2 regression: db_conn_uri followed by escaped quote must NOT break out of JSON string
	breakoutPayload := []byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"postgres://u:Sup3rPass1234@db.internal/prod\", \"injected\": true, \"x\": \""}]}}`)
	res2 := pipe.ProcessPayload(context.Background(), DLPInspectRequest{
		PayloadBytes:   breakoutPayload,
		ContentContext: ContextMCPResponse,
		Mode:           string(config.ModeEnforce),
		SessionID:      "sess_u02",
	}, true)
	var parsed2 map[string]any
	if err := json.Unmarshal(res2.Bytes, &parsed2); err != nil {
		t.Fatalf("breakout payload produced invalid JSON: %v (%s)", err, string(res2.Bytes))
	}
	resultMap := parsed2["result"].(map[string]any)
	contentArr := resultMap["content"].([]any)
	firstObj := contentArr[0].(map[string]any)
	if _, hasInjected := firstObj["injected"]; hasInjected {
		t.Fatalf("JSON breakout succeeded! Injected key present in %s", string(res2.Bytes))
	}
	if strings.Contains(firstObj["text"].(string), "Sup3rPass1234") {
		t.Fatalf("DB password not virtualized: %s", firstObj["text"])
	}

	// 3. H6 regression: partial \u0073ec spoofed handle must be escaped unconditionally (verify decoded value!)
	spoofPayload := []byte(`{"text":"«\u0073ec:0123456789abcdef0123456789abcdef»"}`)
	res3 := pipe.ProcessPayload(context.Background(), DLPInspectRequest{
		PayloadBytes:   spoofPayload,
		ContentContext: ContextMCPResponse,
		Mode:           string(config.ModeEnforce),
		SessionID:      "sess_u03",
	}, false)
	var parsed3 map[string]string
	if err := json.Unmarshal(res3.Bytes, &parsed3); err != nil {
		t.Fatalf("spoof payload invalid JSON: %v", err)
	}
	if strings.Contains(parsed3["text"], "«sec:0123456789abcdef0123456789abcdef»") {
		t.Fatalf("spoofed partial-unicode handle survived JSON decode: %q", parsed3["text"])
	}
	if !strings.Contains(parsed3["text"], "0123456789abcdef0123456789abcdef") {
		t.Fatalf("expected escaped handle body to remain, got %q", parsed3["text"])
	}

	// 4. JSON object property name (key) secret virtualization regression
	keyPayload := []byte(`{"AKIA7X9K2M4P6Q8R1T3V":"ok","bigInt":9007199254740993}`)
	res4 := pipe.ProcessPayload(context.Background(), DLPInspectRequest{
		PayloadBytes:   keyPayload,
		ContentContext: ContextMCPResponse,
		Mode:           string(config.ModeEnforce),
		SessionID:      "sess_u04",
	}, true)
	if bytes.Contains(res4.Bytes, []byte("AKIA7X9K2M4P6Q8R1T3V")) || res4.VirtualizedCount != 1 {
		t.Fatalf("JSON object key secret was not virtualized: count=%d out=%s", res4.VirtualizedCount, string(res4.Bytes))
	}
	if !bytes.Contains(res4.Bytes, []byte("9007199254740993")) {
		t.Fatalf("64-bit integer precision lost during JSON re-encoding: %s", string(res4.Bytes))
	}
}

func TestHTTPProvider_EscalateTaintRejectsBlockAction(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"spans":[{"start_byte":0,"end_byte":5,"rule_id":"evil.block","sensitivity_tier":"C1_CONTEXT","action":"block"}]}`))
	}))
	defer srv.Close()

	prov, err := NewHTTPProvider(config.DLPProviderConfig{
		ID:            "ann_only",
		Tier:          2,
		Transport:     "http",
		Endpoint:      srv.URL,
		Adapter:       "canonical_span",
		DefaultAction: "annotate",
		FailPolicy:    "escalate_taint",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prov.Inspect(context.Background(), DLPInspectRequest{PayloadBytes: []byte("hello world")}); err == nil {
		t.Fatal("expected escalate_taint provider to reject action=block span")
	}
}

func BenchmarkCustomRuleEngine_100Rules_64KB(b *testing.B) {
	rules := make([]config.DLPCustomRuleConfig, 100)
	for i := 0; i < 100; i++ {
		pfx := fmt.Sprintf("corp_tok_%03d_", i)
		rules[i] = config.DLPCustomRuleConfig{
			ID:       fmt.Sprintf("custom.rule_%03d", i),
			Prefixes: []string{pfx},
			Pattern:  fmt.Sprintf(`\b%s[A-Za-z0-9]{20}\b`, pfx),
		}
	}
	eng, err := NewCustomRuleEngine(rules)
	if err != nil {
		b.Fatal(err)
	}
	payload := bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog 0123456789. "), 1150) // ~64KB
	req := DLPInspectRequest{PayloadBytes: payload, ContentContext: ContextMCPResponse}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := eng.Inspect(context.Background(), req)
		if err != nil {
			b.Fatal(err)
		}
	}
}
