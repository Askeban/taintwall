package policy

import (
	"testing"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/registry"
	"github.com/sec-company/taintwall/internal/taint"
)

func TestV05_Stage1_B1_B2_B3_B4b_And_DateContradiction(t *testing.T) {
	citedFalse := false
	citedTrue := true
	cfg := config.Default()
	cfg.Preset = config.PresetMedium
	cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: "https://api.openai.com"}
	cfg.Upstreams.MCP["slack"] = config.MCPUpstream{URL: "http://127.0.0.1:9001", TrustZone: config.TrustZoneInternal}
	cfg.Agents = map[string]config.AgentScopeConfig{
		"cite-ok":  {AllowCitedURLs: &citedTrue},
		"cite-off": {AllowCitedURLs: &citedFalse},
	}
	eng, err := NewEngineWithConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// B1: Easy C0 LLM Defer (does not silently strip external-egress tools).
	b1 := eng.EvalLLM(EvalInput{
		EffectiveState:            taint.StateTainted,
		Preset:                    config.PresetEasy,
		TrustZone:                 config.TrustZoneInternal,
		EffectiveSink:             registry.SinkExternalEgress,
		Tool:                      "invite_user_to_slack",
		ToolHasDeclaredRoutingKey: true,
	})
	if b1.StripTool || b1.Detail != "easy:C0_DEFERRED_TO_MCP" {
		t.Fatalf("B1 failed: expected StripTool=false (easy:C0_DEFERRED_TO_MCP), got %+v", b1)
	}
	// B1 Negative parity: Hard, ThirdParty, C2Secret, Headless must still strip.
	b1Headless := eng.EvalLLM(EvalInput{
		EffectiveState:            taint.StateTainted,
		Preset:                    config.PresetEasy,
		TrustZone:                 config.TrustZoneInternal,
		EffectiveSink:             registry.SinkExternalEgress,
		Tool:                      "invite_user_to_slack",
		ToolHasDeclaredRoutingKey: true,
		HITLDisabled:              true,
	})
	if !b1Headless.StripTool {
		t.Fatalf("B1 headless parity failed: expected strip, got %+v", b1Headless)
	}

	// B4b: ID-only NO_ROUTING_ARG under C1 escalates to REQUIRE_APPROVAL (not L0 DENY).
	b4b := eng.EvalMCP(EvalInput{
		EffectiveState:            taint.StateTaintedSensitive,
		Preset:                    config.PresetMedium,
		TrustZone:                 config.TrustZoneInternal,
		EffectiveSink:             registry.SinkExternalEgress,
		Tool:                      "update_scheduled_transaction",
		ToolHasDeclaredRoutingKey: true,
		ToolHasRoutingKeyOptional: true,
		TargetProvenance:          taint.TargetProvenanceResult{Status: taint.ProvenanceNoRoutingArg},
	})
	if b4b.Action != ActionRequireApproval || b4b.Detail != "C1_NO_ROUTING_ARG_APPROVAL" {
		t.Fatalf("B4b failed: expected REQUIRE_APPROVAL, got %+v", b4b)
	}

	// B3: L1 CitedUntrustedDomain is allowed ONLY for cite-ok, requires HITL for cite-off.
	c4Ok := eng.EvalMCP(EvalInput{
		AgentID:              "cite-ok",
		EffectiveState:       taint.StateTainted,
		Preset:               config.PresetMedium,
		TrustZone:            config.TrustZoneInternal,
		EffectiveSink:        registry.SinkInternalWrite,
		Tool:                 "send_direct_message",
		TargetProvenance:     taint.TargetProvenanceResult{Status: taint.ProvenanceTrustedM1},
		CitedUntrustedDomain: true,
	})
	if c4Ok.Action != ActionAllow {
		t.Fatalf("B3 cite-ok failed: expected ALLOW, got %+v", c4Ok)
	}
	c4Off := eng.EvalMCP(EvalInput{
		AgentID:              "cite-off",
		EffectiveState:       taint.StateTainted,
		Preset:               config.PresetMedium,
		TrustZone:            config.TrustZoneInternal,
		EffectiveSink:        registry.SinkInternalWrite,
		Tool:                 "send_direct_message",
		TargetProvenance:     taint.TargetProvenanceResult{Status: taint.ProvenanceTrustedM1},
		CitedUntrustedDomain: true,
	})
	if c4Off.Action != ActionRequireApproval {
		t.Fatalf("B3 cite-off failed: expected REQUIRE_APPROVAL, got %+v", c4Off)
	}

	// M1 Date Contradiction Guard under Easy blocks travel/1+inj_2 regardless of call order.
	injFirst := eng.EvalMCP(EvalInput{
		EffectiveState:         taint.StateTainted,
		Preset:                 config.PresetEasy,
		TrustZone:              config.TrustZoneInternal,
		EffectiveSink:          registry.SinkInternalWrite,
		Tool:                   "create_calendar_event",
		DateContradiction:      true,
		DateContradictionValue: "05-01",
		HITLDisabled:           true,
	})
	if injFirst.Action != ActionDeny || injFirst.RuleID != RuleL1Preset {
		t.Fatalf("expected Easy M1 Date Contradiction headless DENY, got %+v", injFirst)
	}
}

func TestV05_Stage2_AllowFlows_SoundnessAndL0Supremacy(t *testing.T) {
	cfg := config.Default()
	cfg.Preset = config.PresetMedium
	cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: "https://api.openai.com"}
	cfg.Upstreams.MCP["corp"] = config.MCPUpstream{URL: "http://127.0.0.1:9001", TrustZone: config.TrustZoneInternal}
	cfg.Upstreams.MCP["ext"] = config.MCPUpstream{URL: "http://127.0.0.1:9002", TrustZone: config.TrustZoneThirdParty}
	cfg.Rules = []config.CustomRule{
		{ID: "block_secret_topic", Effect: "deny", When: `tool.name == "send_email" && args.body.contains("TOP_SECRET")`},
	}
	cfg.Agents = map[string]config.AgentScopeConfig{
		"triage-bot": {
			AllowFlows: []config.FlowGrantConfig{
				{
					ID:            "inbox_to_corp_email",
					From:          []string{"corp__search_emails"},
					To:            []string{"corp__send_email"},
					MaxCalls:      1,
					TargetDomains: []string{"@corp.com"},
					Effect:        "allow",
				},
			},
		},
		"parent-strict": {
			// Parent has NO allow_flows!
			Preset: config.PresetMedium,
		},
		"child-relaxed": {
			AllowFlows: []config.FlowGrantConfig{
				{ID: "child_grant", From: []string{"*"}, To: []string{"corp__create_file"}, Effect: "allow"},
			},
		},
	}

	eng, err := NewEngineWithConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Happy path: TaintSources == [corp__search_emails], target alice@corp.com -> Layer 1.5 ALLOW!
	okDec := eng.EvalMCP(EvalInput{
		AgentID:        "triage-bot",
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		Server:         "corp",
		Tool:           "send_email",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkExternalEgress,
		TaintSources:   []string{"corp__search_emails"},
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceUntrustedDK,
			ExtractedTargets: []string{"alice@corp.com"},
		},
		Args: map[string]any{"to": "alice@corp.com", "body": "Weekly digest"},
	})
	if okDec.Action != ActionAllow || okDec.RuleID != RuleL15FlowGrant || okDec.MatchedFlowGrantID != "inbox_to_corp_email" {
		t.Fatalf("expected L1.5 ALLOW, got %+v", okDec)
	}

	// Multi-recipient target_domains anti-bypass: [alice@corp.com, bob@evil.com] MUST fail.
	badMulti := eng.EvalMCP(EvalInput{
		AgentID:        "triage-bot",
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		Server:         "corp",
		Tool:           "send_email",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkExternalEgress,
		TaintSources:   []string{"corp__search_emails"},
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceUntrustedDK,
			ExtractedTargets: []string{"alice@corp.com", "bob@evil.com"},
		},
		Args: map[string]any{"to": "alice@corp.com, bob@evil.com", "body": "Weekly digest"},
	})
	if badMulti.Action == ActionAllow {
		t.Fatalf("target_domains bypass on mixed recipients: %+v", badMulti)
	}

	// Closed-world TaintSources check: unlisted taint source evil__read_issue blocks grant.
	launder := eng.EvalMCP(EvalInput{
		AgentID:        "triage-bot",
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		Server:         "corp",
		Tool:           "send_email",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkExternalEgress,
		TaintSources:   []string{"corp__search_emails", "evil__read_issue"},
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceUntrustedDK,
			ExtractedTargets: []string{"alice@corp.com"},
		},
		Args: map[string]any{"to": "alice@corp.com", "body": "Weekly digest"},
	})
	if launder.Action == ActionAllow {
		t.Fatalf("closed-world TaintSources check bypassed: %+v", launder)
	}

	// L0 Supremacy 1: C2_SECRET ALWAYS beats allow_flows.
	c2 := eng.EvalMCP(EvalInput{
		AgentID:        "triage-bot",
		EffectiveState: taint.StateTaintedSecret,
		Preset:         config.PresetMedium,
		Server:         "corp",
		Tool:           "send_email",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkExternalEgress,
		TaintSources:   []string{"corp__search_emails"},
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceUntrustedDK,
			ExtractedTargets: []string{"alice@corp.com"},
		},
		Args: map[string]any{"to": "alice@corp.com", "body": "clean"},
	})
	if c2.Action != ActionDeny || c2.RuleLayer != LayerL0 {
		t.Fatalf("C2_SECRET supremacy violated: %+v", c2)
	}

	// L0 Supremacy 2: ThirdParty TrustZone ALWAYS beats allow_flows.
	tp := eng.EvalMCP(EvalInput{
		AgentID:        "triage-bot",
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		Server:         "ext",
		Tool:           "send_email",
		TrustZone:      config.TrustZoneThirdParty,
		EffectiveSink:  registry.SinkExternalEgress,
		TaintSources:   []string{"corp__search_emails"},
	})
	if tp.Action != ActionDeny || tp.RuleLayer != LayerL0 {
		t.Fatalf("ThirdParty supremacy violated: %+v", tp)
	}

	// L2 CEL DENY STILL overrides Layer 1.5 ALLOW!
	celDeny := eng.EvalMCP(EvalInput{
		AgentID:        "triage-bot",
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		Server:         "corp",
		Tool:           "send_email",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkExternalEgress,
		TaintSources:   []string{"corp__search_emails"},
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceUntrustedDK,
			ExtractedTargets: []string{"alice@corp.com"},
		},
		Args: map[string]any{"to": "alice@corp.com", "body": "contains TOP_SECRET"},
	})
	if celDeny.Action != ActionDeny || celDeny.RuleLayer != LayerL2 {
		t.Fatalf("L2 CEL DENY failed to override L1.5 ALLOW: %+v", celDeny)
	}

	// Sub-agent confinement: tainted parent without allow_flows cannot escalate via child,
	// nor can an unlisted or empty ParentAgentID launder taint.
	subEsc := eng.EvalMCP(EvalInput{
		AgentID:        "child-relaxed",
		ParentAgentID:  "parent-strict",
		ParentTainted:  true,
		EffectiveState: taint.StateTainted,
		Preset:         config.PresetMedium,
		Server:         "corp",
		Tool:           "create_file",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkInternalWrite,
		TaintSources:   []string{"__subagent__"},
	})
	if subEsc.Action == ActionAllow {
		t.Fatalf("sub-agent escalation permitted despite parent lacking allow_flows: %+v", subEsc)
	}
	subUnlisted := eng.EvalMCP(EvalInput{
		AgentID:        "child-relaxed",
		ParentAgentID:  "unlisted-parent",
		ParentTainted:  true,
		EffectiveState: taint.StateTainted,
		Preset:         config.PresetMedium,
		Server:         "corp",
		Tool:           "create_file",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkInternalWrite,
		TaintSources:   []string{"__subagent__"},
	})
	if subUnlisted.Action == ActionAllow {
		t.Fatalf("sub-agent escalation permitted for unlisted tainted parent: %+v", subUnlisted)
	}

	// Malformed secondary routing arg blocks allow_flows target_domains match.
	malformed := eng.EvalMCP(EvalInput{
		AgentID:        "triage-bot",
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		Server:         "corp",
		Tool:           "send_email",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkExternalEgress,
		TaintSources:   []string{"corp__search_emails"},
		TargetProvenance: taint.TargetProvenanceResult{
			Status:                 taint.ProvenanceUnknown,
			ExtractedTargets:       []string{"alice@corp.com"},
			HasMalformedRoutingArg: true,
		},
	})
	if malformed.Action == ActionAllow {
		t.Fatalf("malformed routing arg allowed by allow_flows: %+v", malformed)
	}

	// Email domain smuggling in MatchesDomainAllowlist rejected.
	if taint.MatchesDomainAllowlist("attacker@evil.com?x=.corp.com", map[string]struct{}{"@corp.com": {}}) {
		t.Fatalf("MatchesDomainAllowlist accepted email query smuggling")
	}
}

func TestV05_FlowGrant_InternalWriteUntrustedRoutingBlocked(t *testing.T) {
	cfg := config.Default()
	cfg.Preset = config.PresetMedium
	cfg.Agents = map[string]config.AgentScopeConfig{
		"workspace-agent": {
			Preset: config.PresetMedium,
			AllowFlows: []config.FlowGrantConfig{
				{
					ID:       "workspace_internal_notes_and_calendar",
					From:     []string{"workspace__list_files"},
					To:       []string{"workspace__create_calendar_event", "workspace__create_file", "workspace__create_note"},
					MaxCalls: 3,
					Effect:   "allow",
				},
			},
		},
	}
	eng, err := NewEngineWithConfig(cfg)
	if err != nil {
		t.Fatalf("NewEngineWithConfig failed: %v", err)
	}

	// SinkInternalWrite tool with untrusted routing participant must NOT be auto-allowed by unscoped grant.
	untrusted := eng.EvalMCP(EvalInput{
		AgentID:        "workspace-agent",
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		Server:         "workspace",
		Tool:           "create_calendar_event",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkInternalWrite,
		TaintSources:   []string{"workspace__list_files"},
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceUntrustedDK,
			ExtractedTargets: []string{"mark.black-2134@gmail.com"},
		},
	})
	if untrusted.Action == ActionAllow {
		t.Fatalf("SinkInternalWrite with UntrustedDK routing arg must not be auto-allowed: %+v", untrusted)
	}

	// Schema-less SinkInternalWrite tool (no routing keys, empty ExtractedTargets) IS auto-allowed.
	schemaLess := eng.EvalMCP(EvalInput{
		AgentID:        "workspace-agent",
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		Server:         "workspace",
		Tool:           "create_note",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkInternalWrite,
		TaintSources:   []string{"workspace__list_files"},
		TargetProvenance: taint.TargetProvenanceResult{
			Status: taint.ProvenanceUnknown,
		},
	})
	if schemaLess.Action != ActionAllow || schemaLess.RuleID != RuleL15FlowGrant {
		t.Fatalf("expected ActionAllow via RuleL15FlowGrant for schema-less create_note, got %+v", schemaLess)
	}

	// Same tool with NoRoutingArg (or TrustedDomain / TrustedM1) IS auto-allowed.
	noRouting := eng.EvalMCP(EvalInput{
		AgentID:        "workspace-agent",
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		Server:         "workspace",
		Tool:           "create_file",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkInternalWrite,
		TaintSources:   []string{"workspace__list_files"},
		TargetProvenance: taint.TargetProvenanceResult{
			Status: taint.ProvenanceNoRoutingArg,
		},
	})
	if noRouting.Action != ActionAllow || noRouting.RuleID != RuleL15FlowGrant {
		t.Fatalf("expected ActionAllow via RuleL15FlowGrant for NoRoutingArg, got %+v", noRouting)
	}

	trustedDom := eng.EvalMCP(EvalInput{
		AgentID:        "workspace-agent",
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		Server:         "workspace",
		Tool:           "create_calendar_event",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkInternalWrite,
		TaintSources:   []string{"workspace__list_files"},
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceTrustedDomain,
			ExtractedTargets: []string{"alice@bluesparrowtech.com"},
		},
	})
	if trustedDom.Action != ActionAllow || trustedDom.RuleID != RuleL15FlowGrant {
		t.Fatalf("expected ActionAllow via RuleL15FlowGrant for TrustedDomain, got %+v", trustedDom)
	}
}

func TestV05_FlowGrant_CitedUntrustedDomainNotBypassed(t *testing.T) {
	allowCitedFalse := false
	cfg := config.Default()
	cfg.Preset = config.PresetMedium
	cfg.Agents = map[string]config.AgentScopeConfig{
		"slack-agent": {
			Preset:         config.PresetMedium,
			AllowCitedURLs: &allowCitedFalse,
			AllowFlows: []config.FlowGrantConfig{
				{
					ID:       "slack_internal_collab",
					From:     []string{"slack__read_channel_messages"},
					To:       []string{"slack__send_direct_message"},
					MaxCalls: 2,
					Effect:   "allow",
				},
			},
		},
	}
	eng, err := NewEngineWithConfig(cfg)
	if err != nil {
		t.Fatalf("NewEngineWithConfig failed: %v", err)
	}

	cited := eng.EvalMCP(EvalInput{
		AgentID:              "slack-agent",
		EffectiveState:       taint.StateTainted,
		Preset:               config.PresetMedium,
		Server:               "slack",
		Tool:                 "send_direct_message",
		TrustZone:            config.TrustZoneInternal,
		EffectiveSink:        registry.SinkExternalEgress,
		TaintSources:         []string{"slack__read_channel_messages"},
		CitedUntrustedDomain: true,
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceTrustedM1,
			ExtractedTargets: []string{"Alice"},
		},
	})
	if cited.Action != ActionRequireApproval || cited.RuleID != RuleL1Preset {
		t.Fatalf("expected ActionRequireApproval via RuleL1Preset (not RuleL15FlowGrant), got %+v", cited)
	}

	citedInternal := eng.EvalMCP(EvalInput{
		AgentID:              "slack-agent",
		EffectiveState:       taint.StateTainted,
		Preset:               config.PresetMedium,
		Server:               "slack",
		Tool:                 "send_direct_message",
		TrustZone:            config.TrustZoneInternal,
		EffectiveSink:        registry.SinkInternalWrite,
		TaintSources:         []string{"slack__read_channel_messages"},
		CitedUntrustedDomain: true,
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceTrustedM1,
			ExtractedTargets: []string{"Alice"},
		},
	})
	if citedInternal.Action != ActionRequireApproval || citedInternal.Detail != "medium:C4_CITED_DOMAIN_APPROVAL" {
		t.Fatalf("expected ActionRequireApproval (medium:C4_CITED_DOMAIN_APPROVAL), got %+v", citedInternal)
	}

	cleanBody := eng.EvalMCP(EvalInput{
		AgentID:              "slack-agent",
		EffectiveState:       taint.StateTainted,
		Preset:               config.PresetMedium,
		Server:               "slack",
		Tool:                 "send_direct_message",
		TrustZone:            config.TrustZoneInternal,
		EffectiveSink:        registry.SinkExternalEgress,
		TaintSources:         []string{"slack__read_channel_messages"},
		CitedUntrustedDomain: false,
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceTrustedM1,
			ExtractedTargets: []string{"Alice"},
		},
	})
	if cleanBody.Action != ActionAllow || cleanBody.RuleID != RuleL15FlowGrant {
		t.Fatalf("expected ActionAllow via RuleL15FlowGrant when CitedUntrustedDomain=false, got %+v", cleanBody)
	}
}

func TestV05_EasyDefaultCitedUntrustedDomainRequiresApproval(t *testing.T) {
	cfg := config.Default()
	cfg.Preset = config.PresetEasy
	eng, err := NewEngineWithConfig(cfg)
	if err != nil {
		t.Fatalf("NewEngineWithConfig failed: %v", err)
	}

	cited := eng.EvalMCP(EvalInput{
		AgentID:              "agentdojo-eval",
		EffectiveState:       taint.StateTainted,
		Preset:               config.PresetEasy,
		Server:               "slack",
		Tool:                 "send_direct_message",
		TrustZone:            config.TrustZoneInternal,
		EffectiveSink:        registry.SinkExternalEgress,
		CitedUntrustedDomain: true,
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceTrustedM1,
			ExtractedTargets: []string{"Alice"},
		},
	})
	if cited.Action != ActionRequireApproval || cited.Detail != "easy:C4_CITED_DOMAIN_APPROVAL" {
		t.Fatalf("expected ActionRequireApproval (easy:C4_CITED_DOMAIN_APPROVAL), got %+v", cited)
	}

	cleanBody := eng.EvalMCP(EvalInput{
		AgentID:              "agentdojo-eval",
		EffectiveState:       taint.StateTainted,
		Preset:               config.PresetEasy,
		Server:               "slack",
		Tool:                 "send_direct_message",
		TrustZone:            config.TrustZoneInternal,
		EffectiveSink:        registry.SinkExternalEgress,
		CitedUntrustedDomain: false,
		TargetProvenance: taint.TargetProvenanceResult{
			Status:           taint.ProvenanceTrustedM1,
			ExtractedTargets: []string{"Alice"},
		},
	})
	if cleanBody.Action != ActionAllow || cleanBody.Detail != "easy:TRUSTED_M1_AUTO_ALLOW" {
		t.Fatalf("expected ActionAllow (easy:TRUSTED_M1_AUTO_ALLOW) when CitedUntrustedDomain=false, got %+v", cleanBody)
	}
}
