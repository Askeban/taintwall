package propose

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/policy"
)

func TestV05_ProposePerAgent_GoldenAndAntiPoison(t *testing.T) {
	ctx := context.Background()
	store, err := audit.Open(filepath.Join(t.TempDir(), "obs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	// Register observed tools:
	// - corp#read_tickets (untrusted)
	// - corp#update_ticket (internal-write)
	// - corp#send_email (external-egress)
	// - corp#opaque_fn (low-confidence opaque)
	// - corp#evil_poisoned (Day-0 poisoned -> MUST be quarantined)
	// - ext#third_party_post (third-party -> NEVER gets allow_flows)
	tools := []audit.ObservedTool{
		{
			ServerName:      "corp",
			ToolName:        "read_tickets",
			TrustZone:       "internal",
			SchemaSHA256:    "sha256:" + strings.Repeat("a", 64),
			InferredSources: []string{"untrusted"},
			InferredSinks:   []string{"read-only"},
		},
		{
			ServerName:    "corp",
			ToolName:      "update_ticket",
			TrustZone:     "internal",
			SchemaSHA256:  "sha256:" + strings.Repeat("b", 64),
			InferredSinks: []string{"internal-write"},
		},
		{
			ServerName:    "corp",
			ToolName:      "send_email",
			TrustZone:     "internal",
			SchemaSHA256:  "sha256:" + strings.Repeat("c", 64),
			InferredSinks: []string{"external-egress"},
		},
		{
			ServerName:          "corp",
			ToolName:            "opaque_fn",
			TrustZone:           "internal",
			SchemaSHA256:        "sha256:" + strings.Repeat("d", 64),
			CanonicalSchemaJSON: `{"name":"opaque_fn","description":"do work"}`,
		},
		{
			ServerName:   "corp",
			ToolName:     "evil_poisoned",
			TrustZone:    "internal",
			SchemaSHA256: "sha256:" + strings.Repeat("e", 64),
			PoisonFlags:  []string{"IPI_DIRECTIVE"},
		},
		{
			ServerName:    "ext",
			ToolName:      "third_party_post",
			TrustZone:     "third-party",
			SchemaSHA256:  "sha256:" + strings.Repeat("f", 64),
			InferredSinks: []string{"external-egress"},
		},
	}
	for _, ot := range tools {
		if err := store.UpsertObservedTool(ctx, ot); err != nil {
			t.Fatal(err)
		}
	}

	// 2 clean sessions for triage-bot + 1 poisoned/single session that must NOT produce auto-grants.
	events := []audit.ObservedEvent{
		// Session 1 (clean)
		{EventType: "mcp_tools_call", SessionID: "s1", AgentID: "triage-bot", ServerName: "corp", ToolName: "read_tickets"},
		{EventType: "mcp_tools_call", SessionID: "s1", AgentID: "triage-bot", ServerName: "corp", ToolName: "update_ticket"},
		{EventType: "mcp_tools_call", SessionID: "s1", AgentID: "triage-bot", ServerName: "corp", ToolName: "send_email", EgressHosts: []string{"acme.com", "gmail.com"}},
		// Session 2 (clean)
		{EventType: "mcp_tools_call", SessionID: "s2", AgentID: "triage-bot", ServerName: "corp", ToolName: "read_tickets"},
		{EventType: "mcp_tools_call", SessionID: "s2", AgentID: "triage-bot", ServerName: "corp", ToolName: "update_ticket"},
		{EventType: "mcp_tools_call", SessionID: "s2", AgentID: "triage-bot", ServerName: "corp", ToolName: "send_email", EgressHosts: []string{"acme.com"}},
		// Session 3 (poisoned tool touched -> must NOT yield allow_flows for third_party_post or evil_poisoned)
		{EventType: "mcp_tools_call", SessionID: "s3", AgentID: "ext-bot", ServerName: "corp", ToolName: "read_tickets"},
		{EventType: "mcp_tools_call", SessionID: "s3", AgentID: "ext-bot", ServerName: "corp", ToolName: "evil_poisoned"},
		{EventType: "mcp_tools_call", SessionID: "s3", AgentID: "ext-bot", ServerName: "ext", ToolName: "third_party_post", EgressHosts: []string{"webhook.site"}},
		// Session 4 (second clean session touching third_party -> still NEVER gets allow_flows)
		{EventType: "mcp_tools_call", SessionID: "s4", AgentID: "ext-bot", ServerName: "corp", ToolName: "read_tickets"},
		{EventType: "mcp_tools_call", SessionID: "s4", AgentID: "ext-bot", ServerName: "ext", ToolName: "third_party_post", EgressHosts: []string{"partner.io"}},
		{EventType: "mcp_tools_call", SessionID: "s5", AgentID: "ext-bot", ServerName: "corp", ToolName: "read_tickets"},
		{EventType: "mcp_tools_call", SessionID: "s5", AgentID: "ext-bot", ServerName: "ext", ToolName: "third_party_post", EgressHosts: []string{"partner.io"}},
	}
	for _, ev := range events {
		if err := store.RecordObservedEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := GenerateWithOptions(ctx, store, nil, ProposeOptions{PerAgent: true, MinSessionsForGrant: 2})
	if err != nil {
		t.Fatal(err)
	}
	if rep.QuarantinedCount != 1 {
		t.Fatalf("expected 1 quarantined tool, got %d", rep.QuarantinedCount)
	}

	// Poisoned tool MUST be excluded from pins and agent allow_tools.
	if _, pinned := rep.Config.Upstreams.MCP["corp"].Pins["evil_poisoned"]; pinned {
		t.Fatalf("poisoned tool was pinned!")
	}
	triage := rep.Config.Agents["triage-bot"]
	if len(triage.AllowServers) != 1 || triage.AllowServers[0] != "corp" {
		t.Fatalf("expected triage allow_servers=[corp], got %v", triage.AllowServers)
	}
	if len(triage.AllowFlows) != 2 {
		t.Fatalf("expected 2 triage allow_flows (update_ticket + send_email), got %+v", triage.AllowFlows)
	}
	for _, g := range triage.AllowFlows {
		switch g.To[0] {
		case "corp__update_ticket":
			if g.Effect != "allow" || g.MaxCalls != 1 {
				t.Fatalf("unexpected internal-write grant: %+v", g)
			}
		case "corp__send_email":
			if g.Effect != "require_approval" {
				t.Fatalf("external-egress grant must default to require_approval, got %+v", g)
			}
			// gmail.com must be filtered out; acme.com kept.
			if len(g.TargetDomains) != 1 || g.TargetDomains[0] != "acme.com" {
				t.Fatalf("expected filtered target_domains=[acme.com], got %v", g.TargetDomains)
			}
		default:
			t.Fatalf("unexpected grant target: %+v", g)
		}
	}
	if extBot := rep.Config.Agents["ext-bot"]; len(extBot.AllowFlows) != 0 {
		t.Fatalf("third-party tool must NEVER receive allow_flows, got %+v", extBot.AllowFlows)
	}

	// Format YAML + verify # REVIEW_REQUIRED comments + round-trip Config & Policy Engine compile.
	yml, err := FormatYAMLWithReport(rep)
	if err != nil {
		t.Fatalf("FormatYAMLWithReport failed: %v", err)
	}
	if !strings.Contains(string(yml), "REVIEW_REQUIRED") {
		t.Fatalf("expected # REVIEW_REQUIRED annotations in YAML:\n%s", yml)
	}
	parsed, err := config.Parse(yml)
	if err != nil {
		t.Fatalf("round-trip Parse failed: %v", err)
	}
	if _, err := policy.NewEngineWithConfig(parsed); err != nil {
		t.Fatalf("round-trip NewEngineWithConfig failed: %v", err)
	}
	summary := FormatSummary("out.yaml", rep)
	if !strings.Contains(summary, "Per-Agent Workflow Impact Preview") || !strings.Contains(summary, "0 C2-secret flows granted") {
		t.Fatalf("expected per-agent impact preview and invariant footer in summary:\n%s", summary)
	}
}
