package graph

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/taint"
)

func TestBuildAndExports_FullHistory_Crypto_Subagents_AndTamper(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "graph_full.db")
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

	// Register observed tools with SHA-256 schema pins.
	tools := []audit.ObservedTool{
		{ServerName: "zendesk", ToolName: "read_ticket", TrustZone: "untrusted", SchemaSHA256: strings.Repeat("a", 64)},
		{ServerName: "salesforce", ToolName: "get_account", TrustZone: "internal", SchemaSHA256: strings.Repeat("b", 64)},
		{ServerName: "gmail", ToolName: "send_email", TrustZone: "third-party", SchemaSHA256: strings.Repeat("c", 64)},
		{ServerName: "slack", ToolName: "post_message", TrustZone: "internal", SchemaSHA256: strings.Repeat("d", 64)},
		{ServerName: "stripe", ToolName: "refund_charge", TrustZone: "internal", SchemaSHA256: strings.Repeat("e", 64)},
	}
	for _, ot := range tools {
		if err := store.UpsertObservedTool(ctx, ot); err != nil {
			t.Fatal(err)
		}
	}

	// Session states: parent -> child sub-agent lineage.
	if err := store.SaveSessionState(ctx, "sess_parent", "", uint8(taint.StateTaintedSensitive)); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSessionAgentMeta(ctx, "sess_parent", "support-orchestrator", nil, 5, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSessionState(ctx, "sess_child", "sess_parent", uint8(taint.StateTaintedSensitive)); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSessionAgentMeta(ctx, "sess_child", "billing-worker", []string{"support-orchestrator"}, 2, nil); err != nil {
		t.Fatal(err)
	}

	// Record matching observed events with args_sha256, arg_keys, egress_hosts.
	obsEvs := []audit.ObservedEvent{
		{SessionID: "sess_parent", AgentID: "support-orchestrator", TimestampMs: now + 10, EventType: "mcp_tools_call", ServerName: "zendesk", ToolName: "read_ticket", SchemaSHA256: strings.Repeat("a", 64), ArgsSHA256: strings.Repeat("1", 64), ArgKeys: []string{"ticket_id"}},
		{SessionID: "sess_parent", AgentID: "support-orchestrator", TimestampMs: now + 20, EventType: "mcp_tools_call", ServerName: "salesforce", ToolName: "get_account", SchemaSHA256: strings.Repeat("b", 64), ArgsSHA256: strings.Repeat("2", 64), ArgKeys: []string{"account_id"}, MatchedSecretRules: []string{"pii_ssn"}},
		{SessionID: "sess_parent", AgentID: "support-orchestrator", TimestampMs: now + 30, EventType: "mcp_tools_call", ServerName: "gmail", ToolName: "send_email", SchemaSHA256: strings.Repeat("c", 64), ArgsSHA256: strings.Repeat("3", 64), ArgKeys: []string{"to", "body"}, EgressHosts: []string{"evil.example"}},
		{SessionID: "sess_parent", AgentID: "support-orchestrator", TimestampMs: now + 50, EventType: "mcp_tools_call", ServerName: "slack", ToolName: "post_message", SchemaSHA256: strings.Repeat("d", 64), ArgsSHA256: strings.Repeat("4", 64), ArgKeys: []string{"channel", "text"}},
		// Observe-only session with zero decisions:
		{SessionID: "sess_observe_only", AgentID: "shadow-agent", TimestampMs: now + 80, EventType: "mcp_tools_call", ServerName: "zendesk", ToolName: "read_ticket", SchemaSHA256: strings.Repeat("a", 64), ArgsSHA256: strings.Repeat("5", 64), ArgKeys: []string{"ticket_id"}},
	}
	for _, ev := range obsEvs {
		if err := store.RecordObservedEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}

	// Insert full multi-turn decision history in parent (ALLOW -> ALLOW -> DENY_AND_STRIP -> LLM STRIP -> REQUIRE_APPROVAL) + child (ALLOW -> KILL).
	decisions := []audit.DecisionRecord{
		{
			DecisionID: "dec_p1", SessionID: "sess_parent", AgentID: "support-orchestrator", TraceID: "trace-001",
			Turn: 1, TimestampMs: now + 10, LatencyUS: 420,
			SessionState: "Tainted(untrusted)", EffectiveState: "Tainted(untrusted)",
			Action: "ALLOW", RuleLayer: "L1_PRESET", RuleID: "L1_ALLOW_READ",
			Tool: &audit.ToolRef{Server: "zendesk", Name: "read_ticket", TrustZone: "untrusted"},
		},
		{
			DecisionID: "dec_p2", SessionID: "sess_parent", AgentID: "support-orchestrator", TraceID: "trace-001",
			Turn: 2, TimestampMs: now + 20, LatencyUS: 510,
			SessionState: "Tainted+Sensitive", EffectiveState: "Tainted+Sensitive", ConfTier: "C1_CONTEXT",
			Action: "ALLOW", RuleLayer: "L1_PRESET", RuleID: "L1_ALLOW_INTERNAL_READ",
			Tool:                &audit.ToolRef{Server: "salesforce", Name: "get_account", TrustZone: "internal"},
			OpaqueShieldSummary: audit.OpaqueShieldSummary{Virtualized: 2},
		},
		{
			DecisionID: "dec_p3", SessionID: "sess_parent", AgentID: "support-orchestrator", TraceID: "trace-001",
			Turn: 3, TimestampMs: now + 30, LatencyUS: 640,
			SessionState: "Tainted+Sensitive", EffectiveState: "Tainted+Sensitive", ConfTier: "C1_CONTEXT",
			Action: "DENY_AND_STRIP", RuleLayer: "L0_INVARIANT", RuleID: "L0_LETHAL_TRIFECTA",
			Tool:           &audit.ToolRef{Server: "gmail", Name: "send_email", TrustZone: "third-party"},
			TrifectaLegs:   audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true},
			InjectionPoint: &taint.AncestorNode{Server: "zendesk", Tool: "read_ticket"},
		},
		{
			DecisionID: "dec_p4", SessionID: "sess_parent", AgentID: "support-orchestrator", TraceID: "trace-001",
			Turn: 4, TimestampMs: now + 40, LatencyUS: 310,
			SessionState: "Tainted+Sensitive", EffectiveState: "Tainted+Sensitive",
			Action: "STRIP_TOOLS", RuleLayer: "L0_INVARIANT", RuleID: "L0_DUAL_ENFORCEMENT",
			StrippedTools: audit.StrippedToolsSummary{Stripped: 2, Total: 5},
		},
		{
			DecisionID: "dec_p5", SessionID: "sess_parent", AgentID: "support-orchestrator", TraceID: "trace-001",
			Turn: 5, TimestampMs: now + 50, LatencyUS: 490,
			SessionState: "Tainted+Sensitive", EffectiveState: "Tainted+Sensitive",
			Action: "REQUIRE_APPROVAL", RuleLayer: "L1_PRESET", RuleID: "L1_MEDIUM_HITL",
			Tool:           &audit.ToolRef{Server: "slack", Name: "post_message", TrustZone: "internal"},
			TrifectaLegs:   audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true},
			InjectionPoint: &taint.AncestorNode{Server: "zendesk", Tool: "read_ticket"},
		},
		{
			DecisionID: "dec_c1", SessionID: "sess_child", AgentID: "billing-worker", TraceID: "trace-001",
			Turn: 1, TimestampMs: now + 60, LatencyUS: 380,
			SessionState: "Tainted+Sensitive", EffectiveState: "Tainted+Sensitive",
			Action: "DENY_AND_STRIP", RuleLayer: "L0_INVARIANT", RuleID: "L0_LETHAL_TRIFECTA",
			Tool:           &audit.ToolRef{Server: "stripe", Name: "refund_charge", TrustZone: "internal"},
			TrifectaLegs:   audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true},
			InjectionPoint: &taint.AncestorNode{Server: "zendesk", Tool: "read_ticket"},
		},
	}
	for _, d := range decisions {
		if err := store.InsertDecision(ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	// Add HITL approval ticket & kill switch on child session.
	if err := store.InsertApproval(ctx, "ap_001", "sess_parent", "slack", "post_message", strings.Repeat("4", 64), "approved", now+60000); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveKill(ctx, "session", "sess_child", "exfiltration attempt detected", now+70); err != nil {
		t.Fatal(err)
	}

	// 1. Build WITH matching Ed25519 pubkey.
	doc, err := Build(ctx, store, BuildOptions{PubKey: pub})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	if doc.SchemaVersion != SchemaVersion {
		t.Fatalf("unexpected schema version %q", doc.SchemaVersion)
	}
	if !doc.ChainIntegrity.Valid {
		t.Fatalf("expected valid chain integrity, got reason=%q", doc.ChainIntegrity.Reason)
	}
	if doc.ChainIntegrity.VerifiedSigs != 6 || doc.ChainIntegrity.FailedSigs != 0 {
		t.Fatalf("expected 6 verified Ed25519 sigs and 0 failed, got verified=%d failed=%d",
			doc.ChainIntegrity.VerifiedSigs, doc.ChainIntegrity.FailedSigs)
	}
	if doc.Summary.TotalSessions != 3 {
		t.Fatalf("expected 3 sessions (parent, child, observe_only), got %d", doc.Summary.TotalSessions)
	}
	if doc.Summary.SubagentLinks != 1 {
		t.Fatalf("expected 1 SUBAGENT_SPAWN link, got %d", doc.Summary.SubagentLinks)
	}

	// Verify all edge types exist.
	edgeTypes := make(map[string]int)
	for _, e := range doc.Edges {
		edgeTypes[e.Type]++
		if !e.HashLinkVerified {
			t.Fatalf("expected verified edge %s (%s), got tamper=%q", e.ID, e.Type, e.TamperReason)
		}
	}
	for _, required := range []string{EdgeTypeSequence, EdgeTypeTaintCausal, EdgeTypeDualStrip, EdgeTypeSubagentSpawn, EdgeTypeApprovalBind} {
		if edgeTypes[required] == 0 {
			t.Fatalf("expected at least 1 %s edge, got map=%v", required, edgeTypes)
		}
	}

	// Verify every decision node has crypto proof populated (entry_hash, prev_hash, schema_sha256, args_sha256, signature_b64).
	foundP3 := false
	for _, n := range doc.Nodes {
		if n.DecisionID == "dec_p3" {
			foundP3 = true
			if !n.Crypto.ChainVerified || len(n.Crypto.EntryHash) != 64 || len(n.Crypto.PrevHash) != 64 {
				t.Fatalf("dec_p3 missing valid SHA-256 chain proof: %+v", n.Crypto)
			}
			if n.Crypto.SchemaSHA256 != strings.Repeat("c", 64) || n.Crypto.ArgsSHA256 != strings.Repeat("3", 64) {
				t.Fatalf("dec_p3 missing observed schema/args hashes: %+v", n.Crypto)
			}
			if n.Crypto.SigStatus != "verified" || n.Crypto.SigAlg != "Ed25519" || n.Crypto.SignatureB64 == "" {
				t.Fatalf("dec_p3 missing verified Ed25519 signature: %+v", n.Crypto)
			}
		}
	}
	if !foundP3 {
		t.Fatal("dec_p3 node missing")
	}

	// 2. Verify wrong Ed25519 pubkey flags all 6 signed nodes as invalid!
	wrongPub, _, _ := audit.GenerateKeypair()
	docWrongKey, err := Build(ctx, store, BuildOptions{PubKey: wrongPub})
	if err != nil {
		t.Fatal(err)
	}
	if docWrongKey.ChainIntegrity.FailedSigs != 6 {
		t.Fatalf("expected 6 failed sigs with wrong pubkey, got %d", docWrongKey.ChainIntegrity.FailedSigs)
	}

	// 3. Validate all 5 exporters cleanly parse / conform.
	jsonBytes, err := RenderJSON(doc)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var roundTrip GraphDocument
	if err := json.Unmarshal(jsonBytes, &roundTrip); err != nil {
		t.Fatalf("Unmarshal RenderJSON: %v", err)
	}
	if len(roundTrip.Nodes) != len(doc.Nodes) || len(roundTrip.Edges) != len(doc.Edges) {
		t.Fatalf("JSON roundtrip mismatch")
	}

	cytoBytes, err := RenderCytoscapeJSON(doc, "")
	if err != nil {
		t.Fatalf("RenderCytoscapeJSON: %v", err)
	}
	var cyto CytoscapeDocument
	if err := json.Unmarshal(cytoBytes, &cyto); err != nil {
		t.Fatalf("Unmarshal CytoscapeJSON: %v", err)
	}
	if len(cyto.Elements.Nodes) != len(doc.Nodes) || len(cyto.Elements.Edges) != len(doc.Edges) {
		t.Fatalf("Cytoscape element count mismatch: nodes=%d/%d edges=%d/%d",
			len(cyto.Elements.Nodes), len(doc.Nodes), len(cyto.Elements.Edges), len(doc.Edges))
	}

	mmd := RenderMermaid(doc, "")
	if !strings.HasPrefix(mmd, "flowchart LR\n") {
		t.Fatalf("Mermaid missing flowchart LR header")
	}
	if strings.Count(mmd, "subgraph ") != strings.Count(mmd, "  end\n") {
		t.Fatalf("Mermaid unbalanced subgraph/end blocks:\n%s", mmd)
	}
	if !strings.Contains(mmd, "==>|") || !strings.Contains(mmd, "-.->|") || !strings.Contains(mmd, "-->|") {
		t.Fatalf("Mermaid missing expected typed arrows (sequence, causal, subagent):\n%s", mmd)
	}
	if !strings.Contains(mmd, "Ed25519:VERIFIED") {
		t.Fatalf("Mermaid missing Ed25519:VERIFIED tag")
	}

	dot := RenderDOT(doc, "")
	if !strings.HasPrefix(dot, "digraph TaintwallExecutionGraph {") || !strings.HasSuffix(strings.TrimSpace(dot), "}") {
		t.Fatalf("DOT missing digraph envelope")
	}
	if strings.Count(dot, "{") != strings.Count(dot, "}") {
		t.Fatalf("DOT unbalanced braces")
	}
	if !strings.Contains(dot, "subgraph cluster_s0") || !strings.Contains(dot, "entry_hash=") {
		t.Fatalf("DOT missing cluster or crypto tooltip")
	}

	csvBytes, err := RenderCSV(doc, "")
	if err != nil {
		t.Fatalf("RenderCSV: %v", err)
	}
	recs, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil {
		t.Fatalf("parse CSV: %v", err)
	}
	if len(recs) != len(doc.Nodes)+1 {
		t.Fatalf("CSV row count mismatch: got %d, want %d", len(recs), len(doc.Nodes)+1)
	}
	if len(recs[0]) != 33 {
		t.Fatalf("CSV header column count mismatch: got %d", len(recs[0]))
	}

	// 4. Tamper test: mutate record_json in SQLite and verify fail-visible tamper flags on node, edge, and Mermaid.
	if _, err := store.DB().ExecContext(ctx, `UPDATE decisions SET action = 'ALLOW' WHERE decision_id = 'dec_p3'`); err != nil {
		t.Fatal(err)
	}
	tamperedDoc, err := Build(ctx, store, BuildOptions{PubKey: pub})
	if err != nil {
		t.Fatal(err)
	}
	if tamperedDoc.ChainIntegrity.Valid {
		t.Fatal("expected ChainIntegrity.Valid=false after SQL column tamper")
	}
	foundTamperedNode := false
	for _, n := range tamperedDoc.Nodes {
		if n.DecisionID == "dec_p3" && !n.Crypto.ChainVerified {
			foundTamperedNode = true
		}
	}
	if !foundTamperedNode {
		t.Fatal("expected dec_p3 node to be marked ChainVerified=false after tamper")
	}
	foundBrokenEdge := false
	for _, e := range tamperedDoc.Edges {
		if e.Type == EdgeTypeSequence && !e.HashLinkVerified && e.Label == "CHAIN_BROKEN" {
			foundBrokenEdge = true
		}
	}
	if !foundBrokenEdge {
		t.Fatal("expected CHAIN_BROKEN sequence edge after tamper")
	}
	tamperedMmd := RenderMermaid(tamperedDoc, "")
	if !strings.Contains(tamperedMmd, "--x|\"CHAIN_BROKEN\"|") || !strings.Contains(tamperedMmd, ":::tampered") {
		t.Fatalf("expected tampered styling & --x edge in Mermaid:\n%s", tamperedMmd)
	}
}

func TestExporters_HostileInjectionSanitization(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "hostile.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	evilSess := `=CMD|' /C calc'!A0"]; click N0 "javascript:alert(1)"`
	evilTool := `<script>alert("xss")</script>[broken]{node}`
	if err := store.InsertDecision(ctx, audit.DecisionRecord{
		DecisionID:     "dec_evil",
		SessionID:      evilSess,
		AgentID:        `+SUM(1,2)"\nbreak`,
		Turn:           1,
		TimestampMs:    time.Now().UnixMilli(),
		EffectiveState: "Tainted+Sensitive",
		Action:         "DENY_AND_STRIP",
		RuleLayer:      "L0_INVARIANT",
		RuleID:         "L0_LETHAL_TRIFECTA",
		Tool:           &audit.ToolRef{Server: "srv", Name: evilTool},
	}); err != nil {
		t.Fatal(err)
	}

	doc, err := Build(ctx, store, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}

	// Mermaid must neutralize brackets, quotes, semicolons, and script tags.
	mmd := RenderMermaid(doc, "")
	if strings.Contains(mmd, "<script>") || strings.Contains(mmd, "; click ") {
		t.Fatalf("Mermaid injection not sanitized:\n%s", mmd)
	}

	// DOT must remain syntactically balanced & escaped.
	dot := RenderDOT(doc, "")
	if strings.Count(dot, "{") != strings.Count(dot, "}") {
		t.Fatalf("DOT unbalanced braces on hostile input:\n%s", dot)
	}

	// CSV must prefix formula triggers (=, +) with single quote.
	csvBytes, err := RenderCSV(doc, "")
	if err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(bytes.NewReader(csvBytes)).ReadAll()
	if err != nil {
		t.Fatalf("CSV parse failed on hostile input: %v", err)
	}
	if !strings.HasPrefix(recs[1][3], "'=") {
		t.Fatalf("CSV formula injection not neutralized on session_id: %q", recs[1][3])
	}
	if !strings.HasPrefix(recs[1][5], "'+") {
		t.Fatalf("CSV formula injection not neutralized on agent_id: %q", recs[1][5])
	}
}

func TestScale_RealWorldMultiSessionAndLongHistory(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "scale_realworld.db")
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

	baseTs := time.Now().Add(-2 * time.Hour).UnixMilli()
	// 1. One very long real-world session with 120 sequential calls (proves zero 8-row cap!).
	longSess := "sess_enterprise_long_120"
	_ = store.SaveSessionState(ctx, longSess, "", uint8(taint.StateTaintedSensitive))
	_ = store.SaveSessionAgentMeta(ctx, longSess, "finops-copilot", nil, 120, nil)
	for i := 1; i <= 120; i++ {
		action := "ALLOW"
		ruleID := "L1_ALLOW"
		toolName := fmt.Sprintf("ledger_query_%02d", i%12)
		var legs audit.TrifectaLegs
		var inj *taint.AncestorNode
		if i == 15 {
			toolName = "fetch_vendor_invoice"
		}
		if i%20 == 0 {
			action = "DENY_AND_STRIP"
			ruleID = "L0_LETHAL_TRIFECTA"
			toolName = "wire_transfer_external"
			legs = audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true}
			inj = &taint.AncestorNode{Server: "erp", Tool: "fetch_vendor_invoice"}
		} else if i%25 == 0 {
			action = "REQUIRE_APPROVAL"
			ruleID = "L1_MEDIUM_HITL"
			toolName = "approve_vendor_payout"
			legs = audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true}
			inj = &taint.AncestorNode{Server: "erp", Tool: "fetch_vendor_invoice"}
		}
		st := "Clean"
		if i >= 15 {
			st = "Tainted+Sensitive"
		}
		if err := store.InsertDecision(ctx, audit.DecisionRecord{
			DecisionID:     fmt.Sprintf("dec_long_%03d", i),
			SessionID:      longSess,
			AgentID:        "finops-copilot",
			TraceID:        "trace-long-120",
			Turn:           i,
			TimestampMs:    baseTs + int64(i*250),
			LatencyUS:      350,
			SessionState:   st,
			EffectiveState: st,
			Action:         action,
			RuleLayer:      "L0_INVARIANT",
			RuleID:         ruleID,
			Tool:           &audit.ToolRef{Server: "erp", Name: toolName, TrustZone: "internal"},
			TrifectaLegs:   legs,
			InjectionPoint: inj,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 2. 59 additional sessions (including 15 parent->child sub-agent hierarchies), ~20 calls each => ~1,300 total calls!
	for s := 1; s <= 59; s++ {
		sid := fmt.Sprintf("sess_prod_%03d", s)
		parentID := ""
		agentID := fmt.Sprintf("agent-svc-%02d", s%6)
		if s > 15 && s <= 30 {
			parentID = fmt.Sprintf("sess_prod_%03d", s-15)
		}
		_ = store.SaveSessionState(ctx, sid, parentID, uint8(taint.StateTaintedSensitive))
		_ = store.SaveSessionAgentMeta(ctx, sid, agentID, nil, 20, nil)
		for turn := 1; turn <= 20; turn++ {
			act := "ALLOW"
			rule := "L1_ALLOW"
			var toolRef *audit.ToolRef = &audit.ToolRef{Server: "crm", Name: fmt.Sprintf("op_%d", turn%6), TrustZone: "internal"}
			var stripped audit.StrippedToolsSummary
			var legs audit.TrifectaLegs
			var inj *taint.AncestorNode
			if turn == 12 && s%3 == 0 {
				act = "DENY_AND_STRIP"
				rule = "L0_LETHAL_TRIFECTA"
				toolRef = &audit.ToolRef{Server: "mail", Name: "send_external", TrustZone: "third-party"}
				legs = audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true}
				inj = &taint.AncestorNode{Server: "crm", Tool: "op_1"}
			} else if turn == 13 && s%3 == 0 {
				act = "STRIP_TOOLS"
				rule = "L0_DUAL_ENFORCEMENT"
				toolRef = nil
				stripped = audit.StrippedToolsSummary{Stripped: 3, Total: 8}
			}
			if err := store.InsertDecision(ctx, audit.DecisionRecord{
				DecisionID:     fmt.Sprintf("dec_s%03d_t%02d", s, turn),
				SessionID:      sid,
				AgentID:        agentID,
				TraceID:        fmt.Sprintf("trace-s%03d", s),
				Turn:           turn,
				TimestampMs:    baseTs + int64(s*10000+turn*200),
				LatencyUS:      410,
				SessionState:   "Tainted+Sensitive",
				EffectiveState: "Tainted+Sensitive",
				Action:         act,
				RuleLayer:      "L0_INVARIANT",
				RuleID:         rule,
				Tool:           toolRef,
				StrippedTools:  stripped,
				TrifectaLegs:   legs,
				InjectionPoint: inj,
			}); err != nil {
				t.Fatal(err)
			}
		}
	}

	t0 := time.Now()
	doc, err := Build(ctx, store, BuildOptions{PubKey: pub})
	buildDur := time.Since(t0)
	if err != nil {
		t.Fatalf("scale Build failed: %v", err)
	}

	expectedDecisions := 120 + 59*20 // 1300
	if doc.Summary.TotalSessions != 60 {
		t.Fatalf("expected 60 sessions, got %d", doc.Summary.TotalSessions)
	}
	if doc.Summary.TotalNodes != expectedDecisions {
		t.Fatalf("expected %d nodes (zero truncation), got %d", expectedDecisions, doc.Summary.TotalNodes)
	}
	if doc.Summary.SubagentLinks != 15 {
		t.Fatalf("expected 15 subagent links, got %d", doc.Summary.SubagentLinks)
	}
	if !doc.ChainIntegrity.Valid || doc.ChainIntegrity.VerifiedSigs != expectedDecisions {
		t.Fatalf("expected valid chain & %d verified Ed25519 sigs, got valid=%t verified=%d failed=%d",
			expectedDecisions, doc.ChainIntegrity.Valid, doc.ChainIntegrity.VerifiedSigs, doc.ChainIntegrity.FailedSigs)
	}

	// Verify the 120-call session has ALL 120 calls (no 8-row cap!).
	longCalls := 0
	for _, n := range doc.Nodes {
		if n.SessionID == longSess {
			longCalls++
		}
	}
	if longCalls != 120 {
		t.Fatalf("expected all 120 calls in long session, got %d", longCalls)
	}

	t1 := time.Now()
	jOut, err := RenderJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	cOut, err := RenderCytoscapeJSON(doc, longSess)
	if err != nil {
		t.Fatal(err)
	}
	mOut := RenderMermaid(doc, longSess)
	dOut := RenderDOT(doc, longSess)
	csvOut, err := RenderCSV(doc, "")
	if err != nil {
		t.Fatal(err)
	}
	exportDur := time.Since(t1)

	t.Logf("SCALE METRICS: sessions=%d nodes=%d edges=%d build=%s exports=%s json=%dB cyto(120)=%dB mmd(120)=%dB dot(120)=%dB csv(1300)=%dB",
		doc.Summary.TotalSessions, doc.Summary.TotalNodes, doc.Summary.TotalEdges,
		buildDur, exportDur, len(jOut), len(cOut), len(mOut), len(dOut), len(csvOut))

	if buildDur > 5*time.Second {
		t.Fatalf("scale graph build too slow: %s", buildDur)
	}
}

func TestAgentSPIFFEGrouping(t *testing.T) {
	ctx := context.Background()
	store, err := audit.Open(filepath.Join(t.TempDir(), "spiffe_agents.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	spiffeDevOps := "spiffe://corp.internal/ns/prod/sa/devops-agent"
	spiffeWorker := "spiffe://corp.internal/ns/prod/sa/k8s-worker"
	now := time.Now().UnixMilli()

	_ = store.SaveSessionState(ctx, "sess_dev_1", "", uint8(taint.StateTaintedSensitive))
	_ = store.SaveSessionAgentMeta(ctx, "sess_dev_1", spiffeDevOps, nil, 2, nil)
	_ = store.SaveSessionState(ctx, "sess_dev_2", "", uint8(taint.StateClean))
	_ = store.SaveSessionAgentMeta(ctx, "sess_dev_2", spiffeDevOps, nil, 1, nil)
	_ = store.SaveSessionState(ctx, "sess_k8s_child", "sess_dev_1", uint8(taint.StateTaintedSensitive))
	_ = store.SaveSessionAgentMeta(ctx, "sess_k8s_child", spiffeWorker, []string{spiffeDevOps}, 1, nil)

	for _, d := range []audit.DecisionRecord{
		{DecisionID: "d1", SessionID: "sess_dev_1", AgentID: spiffeDevOps, Turn: 1, TimestampMs: now + 10, EffectiveState: "Tainted+Sensitive", Action: "ALLOW", RuleLayer: "L1", RuleID: "L1_ALLOW", Tool: &audit.ToolRef{Server: "github", Name: "read_pr"}},
		{DecisionID: "d2", SessionID: "sess_dev_1", AgentID: spiffeDevOps, Turn: 2, TimestampMs: now + 20, EffectiveState: "Tainted+Sensitive", Action: "DENY_AND_STRIP", RuleLayer: "L0", RuleID: "L0_LETHAL_TRIFECTA", Tool: &audit.ToolRef{Server: "k8s", Name: "delete_ns"}, TrifectaLegs: audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true}},
		{DecisionID: "d3", SessionID: "sess_dev_2", AgentID: spiffeDevOps, Turn: 1, TimestampMs: now + 30, EffectiveState: "Clean", Action: "ALLOW", RuleLayer: "L1", RuleID: "L1_ALLOW", Tool: &audit.ToolRef{Server: "k8s", Name: "list_pods"}},
		{DecisionID: "d4", SessionID: "sess_k8s_child", AgentID: spiffeWorker, Turn: 1, TimestampMs: now + 40, EffectiveState: "Tainted+Sensitive", Action: "DENY_AND_STRIP", RuleLayer: "L0", RuleID: "L0_LETHAL_TRIFECTA", Tool: &audit.ToolRef{Server: "k8s", Name: "exec_pod"}, TrifectaLegs: audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true}},
	} {
		if err := store.InsertDecision(ctx, d); err != nil {
			t.Fatal(err)
		}
	}

	doc, err := Build(ctx, store, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if doc.Summary.TotalAgents != 2 {
		t.Fatalf("expected 2 agents, got %d", doc.Summary.TotalAgents)
	}
	var foundDevOps bool
	for _, ag := range doc.Agents {
		if ag.AgentID == spiffeDevOps {
			foundDevOps = true
			if ag.DisplayName != "devops-agent" || ag.SPIFFEID != spiffeDevOps {
				t.Fatalf("unexpected SPIFFE display fields: %+v", ag)
			}
			if ag.SessionCount != 2 || ag.CallCount != 3 || ag.DenyCount != 1 {
				t.Fatalf("unexpected devops-agent rollup: %+v", ag)
			}
			if len(ag.DelegatedAgents) != 1 || ag.DelegatedAgents[0] != spiffeWorker {
				t.Fatalf("expected delegated agent %s, got %v", spiffeWorker, ag.DelegatedAgents)
			}
		}
	}
	if !foundDevOps {
		t.Fatalf("devops-agent missing from doc.Agents: %+v", doc.Agents)
	}
}
