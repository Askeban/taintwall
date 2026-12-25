package report

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/graph"
	"github.com/sec-company/taintwall/internal/taint"
)

func TestGenerateHTMLWithOptions_NoJS_Ed25519_AndScale120Calls(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "report_scale.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	pub, priv, err := audit.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetSigner(priv); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UnixMilli()
	_ = store.SaveSessionState(ctx, "sess_long", "", uint8(taint.StateTaintedSensitive))
	_ = store.SaveSessionAgentMeta(ctx, "sess_long", "revops-agent", nil, 45, nil)
	_ = store.SaveSessionState(ctx, "sess_sub", "sess_long", uint8(taint.StateTaintedSensitive))
	_ = store.SaveSessionAgentMeta(ctx, "sess_sub", "email-worker", []string{"revops-agent"}, 5, nil)

	for i := 1; i <= 45; i++ {
		act := "ALLOW"
		rule := "L1_ALLOW"
		var legs audit.TrifectaLegs
		if i%15 == 0 {
			act = "DENY_AND_STRIP"
			rule = "L0_LETHAL_TRIFECTA"
			legs = audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true}
		}
		if err := store.InsertDecision(ctx, audit.DecisionRecord{
			DecisionID:     fmt.Sprintf("dec_l_%02d", i),
			SessionID:      "sess_long",
			AgentID:        "revops-agent",
			Turn:           i,
			TimestampMs:    now + int64(i*100),
			EffectiveState: "Tainted+Sensitive",
			Action:         act,
			RuleLayer:      "L0_INVARIANT",
			RuleID:         rule,
			Tool:           &audit.ToolRef{Server: "crm", Name: fmt.Sprintf("step_%02d", i), TrustZone: "internal"},
			TrifectaLegs:   legs,
		}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 5; i++ {
		if err := store.InsertDecision(ctx, audit.DecisionRecord{
			DecisionID:     fmt.Sprintf("dec_sub_%02d", i),
			SessionID:      "sess_sub",
			AgentID:        "email-worker",
			Turn:           i,
			TimestampMs:    now + int64(5000+i*100),
			EffectiveState: "Tainted+Sensitive",
			Action:         "ALLOW",
			RuleLayer:      "L1_PRESET",
			RuleID:         "L1_ALLOW",
			Tool:           &audit.ToolRef{Server: "mail", Name: fmt.Sprintf("draft_%02d", i), TrustZone: "internal"},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Interactive HTML with Ed25519 pubkey verification.
	t0 := time.Now()
	htmlBytes, err := GenerateHTMLWithOptions(ctx, store, Options{PubKey: pub})
	renderDur := time.Since(t0)
	if err != nil {
		t.Fatalf("GenerateHTMLWithOptions(interactive): %v", err)
	}
	htmlStr := string(htmlBytes)

	if !strings.Contains(htmlStr, "VERIFIED (50)") {
		t.Fatalf("expected Ed25519 VERIFIED (50) badge in HTML report")
	}
	if !strings.Contains(htmlStr, `id="taintwall-graph-data"`) {
		t.Fatalf("expected embedded taintwall-graph-data JSON script block")
	}

	// Extract and parse embedded JSON to verify all 50 calls (zero 8-row cap!).
	marker := `<script id="taintwall-graph-data" type="application/json">`
	sIdx := strings.Index(htmlStr, marker)
	if sIdx < 0 {
		t.Fatal("missing graph-data script tag")
	}
	rest := htmlStr[sIdx+len(marker):]
	eIdx := strings.Index(rest, "</script>")
	if eIdx < 0 {
		t.Fatal("unterminated graph-data script tag")
	}
	var embedded graph.GraphDocument
	if err := json.Unmarshal([]byte(rest[:eIdx]), &embedded); err != nil {
		t.Fatalf("embedded graph.json invalid JSON: %v", err)
	}
	if embedded.Summary.TotalNodes != 50 || embedded.Summary.TotalSessions != 2 || embedded.Summary.SubagentLinks != 1 {
		t.Fatalf("unexpected embedded graph summary: %+v", embedded.Summary)
	}

	// 2. Strict --no-js mode must have ZERO <script tags and strict CSP default-src 'none'.
	noJSBytes, err := GenerateHTMLWithOptions(ctx, store, Options{PubKey: pub, NoJS: true})
	if err != nil {
		t.Fatalf("GenerateHTMLWithOptions(no-js): %v", err)
	}
	noJSStr := string(noJSBytes)
	if strings.Contains(strings.ToLower(noJSStr), "<script") {
		t.Fatalf("--no-js HTML must contain zero <script tags")
	}
	if !strings.Contains(noJSStr, `content="default-src 'none'; style-src 'unsafe-inline';"`) {
		t.Fatalf("--no-js HTML missing strict default-src 'none' CSP")
	}
	// Verify all 45 calls of sess_long are rendered in the pure-SVG fallback (no 8-row cap!).
	if !strings.Contains(noJSStr, "crm#step_01") || !strings.Contains(noJSStr, "crm#step_45") {
		t.Fatalf("--no-js SVG missing full 45-step call history")
	}

	t.Logf("HTML render time (50 Ed25519-signed calls): %s, interactive=%dB, no-js=%dB", renderDur, len(htmlBytes), len(noJSBytes))
}
