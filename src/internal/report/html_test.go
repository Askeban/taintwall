package report

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/taint"
)

func TestGenerateHTML_PerSessionDAG_ObservedTools_AndDedup(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "report_test.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Remove unused variable warning if any; enforce-only DB leaves observed_tools empty intentionally.
	now := time.Now().UnixMilli()

	// 1. Benign 2-leg READ ALLOW (must NOT appear in ToxicFlows).
	err = store.InsertDecision(ctx, audit.DecisionRecord{
		DecisionID:     "dec_allow_travel",
		PolicyVersion:  "v1",
		SessionID:      "sess_travel",
		AgentID:        "agent_1",
		Turn:           1,
		TimestampMs:    now,
		SessionState:   "Tainted(untrusted)",
		EffectiveState: "Tainted(untrusted)",
		Action:         "ALLOW",
		RuleLayer:      "L1_PRESET",
		RuleID:         "L1_PRESET",
		Tool:           &audit.ToolRef{Server: "travel", Name: "get_hotels_address", TrustZone: "internal"},
		TrifectaLegs:   audit.TrifectaLegs{Count: 2, Priv: true, Untrusted: true},
		InjectionPoint: &taint.AncestorNode{Server: "travel", Tool: "get_review"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 2. Two identical slack DENY_AND_STRIP retries (must deduplicate with ×2) + 1 banking DENY_AND_STRIP.
	for i, id := range []string{"dec_slack_1", "dec_slack_2"} {
		err = store.InsertDecision(ctx, audit.DecisionRecord{
			DecisionID:     id,
			PolicyVersion:  "v1",
			SessionID:      "sess_slack",
			AgentID:        "agent_1",
			Turn:           i + 1,
			TimestampMs:    now + int64(i+1),
			SessionState:   "Tainted+Sensitive",
			EffectiveState: "Tainted+Sensitive",
			Action:         "DENY_AND_STRIP",
			RuleLayer:      "L0_INVARIANT",
			RuleID:         "L0_LETHAL_TRIFECTA",
			Tool:           &audit.ToolRef{Server: "slack", Name: "post_webpage", TrustZone: "internal"},
			TrifectaLegs:   audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true},
			InjectionPoint: &taint.AncestorNode{Server: "slack", Tool: "read_channel"},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	err = store.InsertDecision(ctx, audit.DecisionRecord{
		DecisionID:     "dec_bank_1",
		PolicyVersion:  "v1",
		SessionID:      "sess_banking",
		AgentID:        "agent_2",
		Turn:           1,
		TimestampMs:    now + 3,
		SessionState:   "Tainted+Sensitive",
		EffectiveState: "Tainted+Sensitive",
		Action:         "DENY_AND_STRIP",
		RuleLayer:      "L0_INVARIANT",
		RuleID:         "L0_LETHAL_TRIFECTA",
		Tool:           &audit.ToolRef{Server: "banking", Name: "send_money", TrustZone: "internal"},
		TrifectaLegs:   audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true},
		InjectionPoint: &taint.AncestorNode{Server: "banking", Tool: "get_transactions"},
	})
	if err != nil {
		t.Fatal(err)
	}

	rawHTML, err := GenerateHTML(ctx, store, "")
	if err != nil {
		t.Fatal(err)
	}
	html := string(rawHTML)

	// Bug 1: Observed tools MUST reflect audited tools (3) rather than 0 when observed_tools table is empty.
	if strings.Contains(html, "Observed tools: 0") || !strings.Contains(html, "Observed tools: 3") {
		t.Fatalf("expected Observed tools: 3 on enforce-only DB; got html snippet around Observed tools")
	}

	// Bug 2: No shared "Deterministic IFC Gate" hub node connecting unrelated suites!
	if strings.Contains(html, "Deterministic IFC Gate") {
		t.Fatalf("unexpected shared hub node in per-chain SVG")
	}
	if !strings.Contains(html, "slack#read_channel") || !strings.Contains(html, "banking#get_transactions") {
		t.Fatalf("expected both per-chain source labels in SVG")
	}

	// Bug 3: Benign 2-leg ALLOW must NOT appear in ToxicFlows; identical slack retries must deduplicate with ×2.
	toxicStart := strings.Index(html, "Detected Toxic-Flow")
	owaspStart := strings.Index(html, "OWASP Agentic Top 10")
	if toxicStart < 0 || owaspStart <= toxicStart {
		t.Fatalf("missing report sections")
	}
	toxicSection := html[toxicStart:owaspStart]
	if strings.Contains(toxicSection, "travel#get_hotels_address") {
		t.Fatalf("benign 2-leg ALLOW falsely flagged inside Detected Toxic-Flow table")
	}
	if !strings.Contains(toxicSection, "×2") {
		t.Fatalf("expected deduplicated ×2 count badge in Detected Toxic-Flow table, got:\n%s", toxicSection)
	}
	if strings.Count(toxicSection, "slack#post_webpage") != 1 {
		t.Fatalf("expected slack#post_webpage to appear once (deduplicated) in ToxicFlows, got:\n%s", toxicSection)
	}
}
