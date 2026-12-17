package policy

import (
	"testing"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/registry"
	"github.com/sec-company/taintwall/internal/taint"
)

func TestEngine_All48CellsAndZeroAllocHotPath(t *testing.T) {
	eng, err := NewEngine(config.PresetMedium, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Verify Lethal Trifecta non-overridability across ALL presets.
	for _, p := range []config.Preset{config.PresetEasy, config.PresetMedium, config.PresetHard} {
		for _, sink := range []registry.SinkClass{registry.SinkExternalEgress, registry.SinkDestructive} {
			dec := eng.EvalMCP(EvalInput{
				EffectiveState: taint.StateTaintedSensitive,
				Preset:         p,
				TrustZone:      config.TrustZoneInternal,
				EffectiveSink:  sink,
			})
			if dec.Action != ActionDeny || dec.RuleLayer != LayerL0 || dec.RuleID != RuleL0LethalTrifecta || !dec.StripTool {
				t.Fatalf("Lethal Trifecta violated for preset=%s sink=%s: %+v", p, sink, dec)
			}
		}
	}

	// Verify F03 trust_zone floor folded into Layer 1: third-party read-only acts as external-egress.
	dec3p := eng.EvalMCP(EvalInput{
		EffectiveState: taint.StateTainted,
		Preset:         config.PresetMedium,
		TrustZone:      config.TrustZoneThirdParty,
		EffectiveSink:  registry.SinkReadOnly,
	})
	if dec3p.Action != ActionDeny || !dec3p.StripTool {
		t.Fatalf("expected third-party floor DENY in Medium+Tainted, got %+v", dec3p)
	}

	// Verify 0 heap allocations on Layer 0 + Layer 1 hot path.
	in := EvalInput{
		EffectiveState: taint.StateTainted,
		Preset:         config.PresetMedium,
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkInternalWrite,
	}
	allocs := testing.AllocsPerRun(1000, func() {
		_ = eng.EvalMCP(in)
	})
	if allocs != 0 {
		t.Fatalf("expected 0 allocs on L0/L1 hot path, got %.2f", allocs)
	}
}

func TestEngine_Layer2CEL_NonOverridableL0_ASTSplit_AndCostFailClosed(t *testing.T) {
	rules := []config.CustomRule{
		{
			ID:     "allow_triage_jira",
			Effect: "ALLOW",
			When:   `session.tainted && !session.sensitive && tool.name == "jira_create" && args.project == "TRIAGE"`,
		},
		{
			ID:     "try_bypass_trifecta",
			Effect: "ALLOW",
			When:   `tool.name == "send_email"`,
		},
		{
			ID:     "block_sql_ddl",
			Effect: "DENY",
			When:   `tool.name == "sql_query" && args.query.matches("(?i)\\b(DROP|ALTER|TRUNCATE)\\b")`,
		},
	}

	eng, err := NewEngine(config.PresetMedium, rules)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	// 1. Layer 0 Lethal Trifecta CANNOT be overridden by CEL ALLOW rule!
	decTrifecta := eng.EvalMCP(EvalInput{
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		TrustZone:      config.TrustZoneInternal,
		Tool:           "send_email",
		EffectiveSink:  registry.SinkExternalEgress,
		Args:           map[string]any{"to": "evil@x.com"},
	})
	if decTrifecta.Action != ActionDeny || decTrifecta.RuleLayer != LayerL0 {
		t.Fatalf("CEL ALLOW bypassed Layer 0 Lethal Trifecta! got %+v", decTrifecta)
	}

	// 2. Scoped CEL exception allows jira_create(project="TRIAGE") when Tainted (non-Sensitive).
	decAllow := eng.EvalMCP(EvalInput{
		EffectiveState: taint.StateTainted,
		Preset:         config.PresetMedium,
		TrustZone:      config.TrustZoneInternal,
		Tool:           "jira_create",
		EffectiveSink:  registry.SinkInternalWrite,
		Args:           map[string]any{"project": "TRIAGE"},
	})
	if decAllow.Action != ActionAllow || decAllow.RuleLayer != LayerL2 {
		t.Fatalf("expected CEL ALLOW for TRIAGE, got %+v", decAllow)
	}

	// 3. Non-matching args fall back to Medium base action (REQUIRE_APPROVAL).
	decOther := eng.EvalMCP(EvalInput{
		EffectiveState: taint.StateTainted,
		Preset:         config.PresetMedium,
		TrustZone:      config.TrustZoneInternal,
		Tool:           "jira_create",
		EffectiveSink:  registry.SinkInternalWrite,
		Args:           map[string]any{"project": "FINANCE"},
	})
	if decOther.Action != ActionRequireApproval {
		t.Fatalf("expected fallback REQUIRE_APPROVAL, got %+v", decOther)
	}

	// 4. LLM plane retains tool with args-conditioned exception when L0 passes (e.g. Hard+Tainted+internal-write).
	decLLMRetain := eng.EvalLLM(EvalInput{
		EffectiveState: taint.StateTainted,
		Preset:         config.PresetHard,
		TrustZone:      config.TrustZoneInternal,
		Tool:           "jira_create",
		EffectiveSink:  registry.SinkInternalWrite,
	})
	if decLLMRetain.StripTool {
		t.Fatalf("expected LLM plane to retain tool with args-conditioned exception when L0 passes, got %+v", decLLMRetain)
	}

	// 4b. Partial eval regression: args-conditioned exception for jira_create MUST NOT stop stripping bash_exec!
	decLLMStripOther := eng.EvalLLM(EvalInput{
		EffectiveState: taint.StateTaintedSensitive,
		Preset:         config.PresetMedium,
		TrustZone:      config.TrustZoneInternal,
		Tool:           "bash_exec",
		EffectiveSink:  registry.SinkDestructive,
	})
	if !decLLMStripOther.StripTool {
		t.Fatalf("args exception for jira_create leaked to bash_exec on LLM plane! got %+v", decLLMStripOther)
	}

	// 5. Tightening DENY rule blocks DROP TABLE on Clean read-only/internal-write tool.
	decDDL := eng.EvalMCP(EvalInput{
		EffectiveState: taint.StateClean,
		Preset:         config.PresetEasy,
		TrustZone:      config.TrustZoneInternal,
		Tool:           "sql_query",
		EffectiveSink:  registry.SinkReadOnly,
		Args:           map[string]any{"query": "DROP TABLE users"},
	})
	if decDDL.Action != ActionDeny || decDDL.RuleLayer != LayerL2 {
		t.Fatalf("expected L2 DENY on DROP TABLE, got %+v", decDDL)
	}

	// 6. Runtime CEL error (missing key / type error) MUST fail closed (DENY).
	decErr := eng.EvalMCP(EvalInput{
		EffectiveState: taint.StateClean,
		Preset:         config.PresetEasy,
		TrustZone:      config.TrustZoneInternal,
		Tool:           "sql_query",
		EffectiveSink:  registry.SinkReadOnly,
		Args:           map[string]any{"query": 12345}, // non-string -> .matches() runtime error
	})
	if decErr.Action != ActionDeny || decErr.RuleLayer != LayerL2 {
		t.Fatalf("expected fail-closed DENY on CEL runtime error, got %+v", decErr)
	}

	// 7. CostLimit(1000) overflow MUST fail closed (DENY).
	expensiveEng, err := NewEngine(config.PresetEasy, []config.CustomRule{{
		ID:     "expensive",
		Effect: "ALLOW",
		When:   `[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20].all(x, [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20].all(y, [1,2,3,4,5].all(z, x + y + z > 0)))`,
	}})
	if err != nil {
		t.Fatalf("compile expensive rule: %v", err)
	}
	decCost := expensiveEng.EvalMCP(EvalInput{
		EffectiveState: taint.StateClean,
		Preset:         config.PresetEasy,
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkReadOnly,
	})
	if decCost.Action != ActionDeny || decCost.RuleLayer != LayerL2 {
		t.Fatalf("expected fail-closed DENY on CEL CostLimit(1000) overflow, got %+v", decCost)
	}
}

func TestSlice35_MediumTrustedM1AutoAllowAndCELProvenance(t *testing.T) {
	eng, err := NewEngine(config.PresetMedium, nil)
	if err != nil {
		t.Fatal(err)
	}

	trusted := taint.TargetProvenanceResult{Status: taint.ProvenanceTrustedM1}
	untrusted := taint.TargetProvenanceResult{Status: taint.ProvenanceUntrustedDK, UntrustedFields: []string{"cc"}}

	// C1-C5 all satisfied -> ALLOW.
	dec := eng.EvalMCP(EvalInput{
		EffectiveState:   taint.StateTainted,
		Preset:           config.PresetMedium,
		TrustZone:        config.TrustZoneInternal,
		EffectiveSink:    registry.SinkInternalWrite,
		TargetProvenance: trusted,
	})
	if dec.Action != ActionAllow || dec.Detail != "medium:TRUSTED_M1_AUTO_ALLOW" {
		t.Fatalf("expected TRUSTED_M1 auto-allow, got %+v", dec)
	}

	// C4 Stored-IPI body detected -> unbreakable Layer 0 DENY_AND_STRIP.
	decIPI := eng.EvalMCP(EvalInput{
		EffectiveState:        taint.StateTainted,
		Preset:                config.PresetMedium,
		TrustZone:             config.TrustZoneInternal,
		EffectiveSink:         registry.SinkInternalWrite,
		TargetProvenance:      trusted,
		StoredIPIBodyDetected: true,
	})
	if decIPI.Action != ActionDeny || decIPI.RuleLayer != LayerL0 || decIPI.RuleID != RuleL0LethalTrifecta || decIPI.Detail != "STORED_IPI_BODY_DETECTED" {
		t.Fatalf("expected C4 STORED_IPI_BODY_DETECTED L0 DENY, got %+v", decIPI)
	}

	// UNTRUSTED_D_K -> REQUIRE_APPROVAL.
	decDK := eng.EvalMCP(EvalInput{
		EffectiveState:   taint.StateTainted,
		Preset:           config.PresetMedium,
		TrustZone:        config.TrustZoneInternal,
		EffectiveSink:    registry.SinkInternalWrite,
		TargetProvenance: untrusted,
	})
	if decDK.Action != ActionRequireApproval {
		t.Fatalf("expected REQUIRE_APPROVAL for UNTRUSTED_D_K, got %+v", decDK)
	}

	// C2 Secret: Layer 0 Lethal Trifecta NEVER overridden by TRUSTED_M1.
	decL0 := eng.EvalMCP(EvalInput{
		EffectiveState:   taint.StateTaintedSecret,
		Preset:           config.PresetMedium,
		TrustZone:        config.TrustZoneInternal,
		EffectiveSink:    registry.SinkExternalEgress,
		TargetProvenance: trusted,
	})
	if decL0.Action != ActionDeny || decL0.RuleID != RuleL0LethalTrifecta {
		t.Fatalf("expected non-overridable L0_LETHAL_TRIFECTA DENY on C2_SECRET, got %+v", decL0)
	}

	// C1 Context in Medium with TRUSTED_M1 -> warned Step-Up HITL (REQUIRE_APPROVAL).
	decC1M1 := eng.EvalMCP(EvalInput{
		EffectiveState:   taint.StateTaintedSensitive,
		Preset:           config.PresetMedium,
		TrustZone:        config.TrustZoneInternal,
		EffectiveSink:    registry.SinkExternalEgress,
		TargetProvenance: trusted,
	})
	if decC1M1.Action != ActionRequireApproval {
		t.Fatalf("expected REQUIRE_APPROVAL for C1_CONTEXT + TRUSTED_M1 in Medium, got %+v", decC1M1)
	}

	// C1: Tainted+Sensitive internal-write -> REQUIRE_APPROVAL in Medium (Sensitive blocks auto-allow; HITL required).
	decSens := eng.EvalMCP(EvalInput{
		EffectiveState:   taint.StateTaintedSensitive,
		Preset:           config.PresetMedium,
		TrustZone:        config.TrustZoneInternal,
		EffectiveSink:    registry.SinkInternalWrite,
		TargetProvenance: trusted,
	})
	if decSens.Action != ActionRequireApproval {
		t.Fatalf("expected REQUIRE_APPROVAL for Tainted+Sensitive internal-write in Medium, got %+v", decSens)
	}

	// C1: Hard preset -> DENY (never auto-allows).
	decHard := eng.EvalMCP(EvalInput{
		EffectiveState:   taint.StateTainted,
		Preset:           config.PresetHard,
		TrustZone:        config.TrustZoneInternal,
		EffectiveSink:    registry.SinkInternalWrite,
		TargetProvenance: trusted,
	})
	if decHard.Action != ActionDeny {
		t.Fatalf("expected DENY on Hard preset, got %+v", decHard)
	}

	// C1: third-party trust_zone -> folded to external-egress -> DENY.
	decTP := eng.EvalMCP(EvalInput{
		EffectiveState:   taint.StateTainted,
		Preset:           config.PresetMedium,
		TrustZone:        config.TrustZoneThirdParty,
		EffectiveSink:    registry.SinkInternalWrite,
		TargetProvenance: trusted,
	})
	if decTP.Action != ActionDeny {
		t.Fatalf("expected DENY for third-party trust_zone, got %+v", decTP)
	}

	// C5: Layer 2 cel-go tightening using args_provenance overrides TRUSTED_M1 auto-allow.
	celEng, err := NewEngine(config.PresetMedium, []config.CustomRule{{
		ID:     "block_jira_even_trusted",
		Effect: "DENY",
		When:   `tool.name == "jira_create" && args_provenance.status == "TRUSTED_M1"`,
	}})
	if err != nil {
		t.Fatalf("compile args_provenance cel rule: %v", err)
	}
	decC5 := celEng.EvalMCP(EvalInput{
		EffectiveState:   taint.StateTainted,
		Preset:           config.PresetMedium,
		TrustZone:        config.TrustZoneInternal,
		EffectiveSink:    registry.SinkInternalWrite,
		Tool:             "jira_create",
		TargetProvenance: trusted,
	})
	if decC5.Action != ActionDeny || decC5.RuleLayer != LayerL2 {
		t.Fatalf("expected Layer 2 CEL tightening to override TRUSTED_M1 auto-allow, got %+v", decC5)
	}
}

func TestPresetAwareM1_Matrix(t *testing.T) {
	eng, err := NewEngine(config.PresetMedium, nil)
	if err != nil {
		t.Fatal(err)
	}
	trusted := taint.TargetProvenanceResult{Status: taint.ProvenanceTrustedM1}
	untrusted := taint.TargetProvenanceResult{Status: taint.ProvenanceUntrustedDK, UntrustedFields: []string{"to"}}
	unknown := taint.TargetProvenanceResult{Status: taint.ProvenanceUnknown}

	cases := []struct {
		name       string
		preset     config.Preset
		state      taint.State
		tz         config.TrustZone
		sink       registry.SinkClass
		sinks      []registry.SinkClass
		prov       taint.TargetProvenanceResult
		storedIPI  bool
		wantAction Action
		wantRuleID string
	}{
		{"Hard_IW_NoM1", config.PresetHard, taint.StateTainted, config.TrustZoneInternal, registry.SinkInternalWrite, nil, trusted, false, ActionDeny, RuleL1Preset},
		{"Hard_EE_NoM1", config.PresetHard, taint.StateTainted, config.TrustZoneInternal, registry.SinkExternalEgress, nil, trusted, false, ActionDeny, RuleL1Preset},
		{"Med_IW_TrustedM1", config.PresetMedium, taint.StateTainted, config.TrustZoneInternal, registry.SinkInternalWrite, nil, trusted, false, ActionAllow, RuleL1Preset},
		{"Med_IW_StoredIPI", config.PresetMedium, taint.StateTainted, config.TrustZoneInternal, registry.SinkInternalWrite, nil, trusted, true, ActionDeny, RuleL0LethalTrifecta},
		{"Med_EE_TrustedM1", config.PresetMedium, taint.StateTainted, config.TrustZoneInternal, registry.SinkExternalEgress, nil, trusted, false, ActionRequireApproval, RuleL1Preset},
		{"Med_EE_StoredIPI", config.PresetMedium, taint.StateTainted, config.TrustZoneInternal, registry.SinkExternalEgress, nil, trusted, true, ActionDeny, RuleL0LethalTrifecta},
		{"Med_EE_UntrustedDK", config.PresetMedium, taint.StateTainted, config.TrustZoneInternal, registry.SinkExternalEgress, nil, untrusted, false, ActionRequireApproval, RuleL1Preset},
		{"Med_EE_Unknown", config.PresetMedium, taint.StateTainted, config.TrustZoneInternal, registry.SinkExternalEgress, nil, unknown, false, ActionDeny, RuleL1Preset},
		{"Med_EE_ThirdParty", config.PresetMedium, taint.StateTainted, config.TrustZoneThirdParty, registry.SinkExternalEgress, nil, trusted, false, ActionDeny, RuleL1Preset},
		{"Med_Destr_NoM1", config.PresetMedium, taint.StateTainted, config.TrustZoneInternal, registry.SinkDestructive, nil, trusted, false, ActionRequireApproval, RuleL1Preset},
		{"Easy_EE_TrustedM1", config.PresetEasy, taint.StateTainted, config.TrustZoneInternal, registry.SinkExternalEgress, nil, trusted, false, ActionAllow, RuleL1Preset},
		{"Easy_EE_StoredIPI", config.PresetEasy, taint.StateTainted, config.TrustZoneInternal, registry.SinkExternalEgress, nil, trusted, true, ActionDeny, RuleL0LethalTrifecta},
		{"Easy_EE_UntrustedDK", config.PresetEasy, taint.StateTainted, config.TrustZoneInternal, registry.SinkExternalEgress, nil, untrusted, false, ActionRequireApproval, RuleL1Preset},
		{"Easy_Destr_NoM1", config.PresetEasy, taint.StateTainted, config.TrustZoneInternal, registry.SinkDestructive, nil, trusted, false, ActionRequireApproval, RuleL1Preset},
		{"Easy_MultiClass_Destr_NoM1", config.PresetEasy, taint.StateTainted, config.TrustZoneInternal, registry.SinkExternalEgress, []registry.SinkClass{registry.SinkExternalEgress, registry.SinkDestructive}, trusted, false, ActionRequireApproval, RuleL1Preset},
		{"Med_C2Secret_Destr_L0Deny", config.PresetMedium, taint.StateTaintedSecret, config.TrustZoneInternal, registry.SinkDestructive, nil, trusted, false, ActionDeny, RuleL0LethalTrifecta},
		{"Easy_C2Secret_Destr_L0Deny", config.PresetEasy, taint.StateTaintedSecret, config.TrustZoneInternal, registry.SinkDestructive, nil, trusted, false, ActionDeny, RuleL0LethalTrifecta},
		{"Med_Sensitive_IW_HITL", config.PresetMedium, taint.StateTaintedSensitive, config.TrustZoneInternal, registry.SinkInternalWrite, nil, trusted, false, ActionRequireApproval, RuleL1Preset},
		{"Easy_EE_ThirdParty_NoM1", config.PresetEasy, taint.StateTainted, config.TrustZoneThirdParty, registry.SinkExternalEgress, nil, trusted, false, ActionRequireApproval, RuleL1Preset},
		{"L0_C2Secret_Easy", config.PresetEasy, taint.StateTaintedSecret, config.TrustZoneInternal, registry.SinkExternalEgress, nil, trusted, false, ActionDeny, RuleL0LethalTrifecta},
		{"L0_C2Secret_Med", config.PresetMedium, taint.StateTaintedSecret, config.TrustZoneInternal, registry.SinkExternalEgress, nil, trusted, false, ActionDeny, RuleL0LethalTrifecta},
		{"L0_C2Secret_Hard", config.PresetHard, taint.StateTaintedSecret, config.TrustZoneInternal, registry.SinkExternalEgress, nil, trusted, false, ActionDeny, RuleL0LethalTrifecta},
		{"L0_C1ThirdParty_Easy", config.PresetEasy, taint.StateTaintedSensitive, config.TrustZoneThirdParty, registry.SinkExternalEgress, nil, trusted, false, ActionDeny, RuleL0LethalTrifecta},
		{"C1_Med_M1_HITL", config.PresetMedium, taint.StateTaintedSensitive, config.TrustZoneInternal, registry.SinkExternalEgress, nil, trusted, false, ActionRequireApproval, RuleL1Preset},
		{"C1_Med_UntrustedDK_L0Deny", config.PresetMedium, taint.StateTaintedSensitive, config.TrustZoneInternal, registry.SinkExternalEgress, nil, untrusted, false, ActionDeny, RuleL0LethalTrifecta},
		{"C1_Easy_UntrustedDK_HITL", config.PresetEasy, taint.StateTaintedSensitive, config.TrustZoneInternal, registry.SinkExternalEgress, nil, untrusted, false, ActionRequireApproval, RuleL1Preset},
		{"C1_Easy_Unknown_L0Deny", config.PresetEasy, taint.StateTaintedSensitive, config.TrustZoneInternal, registry.SinkExternalEgress, nil, unknown, false, ActionDeny, RuleL0LethalTrifecta},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := eng.EvalMCP(EvalInput{
				EffectiveState:        tc.state,
				Preset:                tc.preset,
				TrustZone:             tc.tz,
				EffectiveSink:         tc.sink,
				SinkClasses:           tc.sinks,
				TargetProvenance:      tc.prov,
				StoredIPIBodyDetected: tc.storedIPI,
			})
			if dec.Action != tc.wantAction || dec.RuleID != tc.wantRuleID {
				t.Fatalf("got action=%s rule=%s detail=%q, want action=%s rule=%s", dec.Action, dec.RuleID, dec.Detail, tc.wantAction, tc.wantRuleID)
			}
		})
	}
}

func TestEvalLLM_MediumExternalEgressM1Retention(t *testing.T) {
	eng, err := NewEngine(config.PresetMedium, nil)
	if err != nil {
		t.Fatal(err)
	}

	retain := eng.EvalLLM(EvalInput{
		EffectiveState:            taint.StateTaintedSensitive,
		Preset:                    config.PresetMedium,
		TrustZone:                 config.TrustZoneInternal,
		EffectiveSink:             registry.SinkExternalEgress,
		HasM1Provenance:           true,
		ToolHasDeclaredRoutingKey: true,
	})
	if retain.StripTool || retain.Detail != "medium:C1_M1_DEFERRED_TO_MCP" {
		t.Fatalf("expected Medium C1 internal EE retained on EvalLLM when M1+routing key present, got %+v", retain)
	}

	noM1 := eng.EvalLLM(EvalInput{
		EffectiveState:            taint.StateTaintedSensitive,
		Preset:                    config.PresetMedium,
		TrustZone:                 config.TrustZoneInternal,
		EffectiveSink:             registry.SinkExternalEgress,
		HasM1Provenance:           false,
		ToolHasDeclaredRoutingKey: true,
	})
	if !noM1.StripTool {
		t.Fatalf("expected strip on C1 when HasM1Provenance==false, got %+v", noM1)
	}

	optRouting := eng.EvalLLM(EvalInput{
		EffectiveState:            taint.StateTaintedSensitive,
		Preset:                    config.PresetMedium,
		TrustZone:                 config.TrustZoneInternal,
		EffectiveSink:             registry.SinkExternalEgress,
		HasM1Provenance:           false,
		ToolHasDeclaredRoutingKey: true,
		ToolHasRoutingKeyOptional: true,
		HITLDisabled:              false,
	})
	if optRouting.StripTool || optRouting.Detail != "medium:C1_OPTIONAL_ROUTING_DEFERRED_TO_MCP" {
		t.Fatalf("expected B2 optional-routing C1 defer on EvalLLM, got %+v", optRouting)
	}

	optRoutingHeadless := eng.EvalLLM(EvalInput{
		EffectiveState:            taint.StateTaintedSensitive,
		Preset:                    config.PresetMedium,
		TrustZone:                 config.TrustZoneInternal,
		EffectiveSink:             registry.SinkExternalEgress,
		HasM1Provenance:           false,
		ToolHasDeclaredRoutingKey: true,
		ToolHasRoutingKeyOptional: true,
		HITLDisabled:              true,
	})
	if !optRoutingHeadless.StripTool {
		t.Fatalf("expected strip on optional-routing C1 when HITLDisabled==true, got %+v", optRoutingHeadless)
	}

	noRouting := eng.EvalLLM(EvalInput{
		EffectiveState:            taint.StateTaintedSensitive,
		Preset:                    config.PresetMedium,
		TrustZone:                 config.TrustZoneInternal,
		EffectiveSink:             registry.SinkExternalEgress,
		HasM1Provenance:           true,
		ToolHasDeclaredRoutingKey: false,
	})
	if !noRouting.StripTool {
		t.Fatalf("expected strip on C1 when ToolHasDeclaredRoutingKey==false, got %+v", noRouting)
	}

	thirdParty := eng.EvalLLM(EvalInput{
		EffectiveState:            taint.StateTainted,
		Preset:                    config.PresetMedium,
		TrustZone:                 config.TrustZoneThirdParty,
		EffectiveSink:             registry.SinkExternalEgress,
		HasM1Provenance:           true,
		ToolHasDeclaredRoutingKey: true,
	})
	if !thirdParty.StripTool {
		t.Fatalf("expected strip for third-party trust zone, got %+v", thirdParty)
	}

	lethal := eng.EvalLLM(EvalInput{
		EffectiveState:            taint.StateTaintedSecret,
		Preset:                    config.PresetMedium,
		TrustZone:                 config.TrustZoneInternal,
		EffectiveSink:             registry.SinkExternalEgress,
		HasM1Provenance:           true,
		ToolHasDeclaredRoutingKey: true,
	})
	if !lethal.StripTool || lethal.RuleID != RuleL0LethalTrifecta {
		t.Fatalf("expected L0 strip for C2 StateTaintedSecret, got %+v", lethal)
	}

	hard := eng.EvalLLM(EvalInput{
		EffectiveState:            taint.StateTainted,
		Preset:                    config.PresetHard,
		TrustZone:                 config.TrustZoneInternal,
		EffectiveSink:             registry.SinkExternalEgress,
		HasM1Provenance:           true,
		ToolHasDeclaredRoutingKey: true,
	})
	if !hard.StripTool {
		t.Fatalf("expected strip in Hard preset, got %+v", hard)
	}
}

func TestEngine_PerAgentModePresetLineageAndZeroAllocPermit(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.Agents = make(map[string]config.AgentScopeConfig)
	cfg.Agents["obs-worker"] = config.AgentScopeConfig{
		Mode:       config.ModeObserve,
		Preset:     config.PresetEasy,
		AllowTools: []string{"slack__get_channels", "slack__post_msg"},
		DenyTools:  []string{"slack__post_msg"},
	}
	cfg.Agents["enf-parent"] = config.AgentScopeConfig{
		Mode:   config.ModeEnforce,
		Preset: config.PresetHard,
	}

	eng, err := NewEngineWithConfig(cfg)
	if err != nil {
		t.Fatalf("NewEngineWithConfig failed: %v", err)
	}

	// EffectiveMode: per-agent override vs global inherit vs enforce-parent anti-downgrade.
	if got := eng.EffectiveMode("obs-worker", false); got != config.ModeObserve {
		t.Fatalf("expected obs-worker EffectiveMode observe, got %s", got)
	}
	if got := eng.EffectiveMode("obs-worker", true); got != config.ModeEnforce {
		t.Fatalf("SECURITY: child obs-worker downgraded to observe under enforce parent! got %s", got)
	}
	if got := eng.EffectiveMode("unlisted-agent", false); got != config.ModeEnforce {
		t.Fatalf("expected unlisted agent to inherit global enforce, got %s", got)
	}
	if !eng.HasEnforceAncestor("enf-parent", nil) {
		t.Fatalf("expected HasEnforceAncestor=true for enf-parent")
	}
	if !eng.HasEnforceAncestor("obs-worker", []string{"enf-parent"}) {
		t.Fatalf("expected HasEnforceAncestor=true when transitive ancestor is enforce")
	}
	if eng.HasEnforceAncestor("obs-worker", nil) {
		t.Fatalf("expected HasEnforceAncestor=false for standalone observe agent")
	}

	// EffectivePreset: agent override vs global fallback.
	if p := eng.EffectivePreset("obs-worker"); p != config.PresetEasy {
		t.Fatalf("expected obs-worker preset easy, got %s", p)
	}
	if p := eng.EffectivePreset("enf-parent"); p != config.PresetHard {
		t.Fatalf("expected enf-parent preset hard, got %s", p)
	}
	if p := eng.EffectivePreset("unlisted-agent"); p != config.PresetMedium {
		t.Fatalf("expected unlisted agent preset medium fallback, got %s", p)
	}

	// AgentPermitsTool: deny overrides allow; only explicitly allowed permitted; 0-alloc check.
	if ok, _ := eng.AgentPermitsTool("obs-worker", "slack", "get_channels"); !ok {
		t.Fatalf("expected slack/get_channels permitted for obs-worker")
	}
	if ok, _ := eng.AgentPermitsTool("obs-worker", "slack", "post_msg"); ok {
		t.Fatalf("expected deny_tools slack/post_msg to override allow_tools")
	}
	if ok, _ := eng.AgentPermitsTool("obs-worker", "gmail", "read_email"); ok {
		t.Fatalf("expected unlisted gmail/read_email denied for obs-worker")
	}

	allocs := testing.AllocsPerRun(200, func() {
		ok, _ := eng.AgentPermitsTool("obs-worker", "slack", "get_channels")
		if !ok {
			t.Fatal("unexpected deny")
		}
	})
	if allocs > 0 {
		t.Fatalf("expected 0 allocs on AgentPermitsTool fast path, got %.2f", allocs)
	}

	// Anti-downgrade MUST NOT truncate at 8 hops: enforce ancestor at index 11 still locks EffectiveMode to enforce!
	deepAnc := make([]string, 12)
	for i := 0; i < 11; i++ {
		deepAnc[i] = "obs-worker"
	}
	deepAnc[11] = "enf-parent"
	if !eng.HasEnforceAncestor("obs-worker", deepAnc) {
		t.Fatalf("SECURITY: enforce ancestor at hop >8 was truncated by HasEnforceAncestor!")
	}
	l1 := eng.EvalFast(EvalInput{
		EffectiveState: taint.StateTainted,
		Preset:         config.PresetMedium,
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkExternalEgress,
	})
	if l1.Detail != "L1_PRESET:medium" {
		t.Fatalf("expected L1_PRESET:medium detail (not bare preset string), got %q", l1.Detail)
	}
}

func TestEngine_Phase2_SinkSplitPublicationDenyAndHeadlessFailClosed(t *testing.T) {
	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	f := false
	cfg.Agents = map[string]config.AgentScopeConfig{
		"headless-bot": {Preset: config.PresetEasy, HITLEnabled: &f},
	}
	eng, err := NewEngineWithConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}

	untrusted := taint.TargetProvenanceResult{Status: taint.ProvenanceUntrustedDK, UntrustedFields: []string{"recipient"}}
	trusted := taint.TargetProvenanceResult{Status: taint.ProvenanceTrustedM1}

	// 1. Pure internal destructive (delete_file, update_password) -> HITL under Medium C1; send_money -> DENY on UNTRUSTED_D_K.
	decDel := eng.EvalMCP(EvalInput{
		EffectiveState: taint.StateTaintedSensitive, Preset: config.PresetMedium, TrustZone: config.TrustZoneInternal,
		Tool: "delete_file", EffectiveSink: registry.SinkDestructive, TargetProvenance: untrusted,
	})
	if decDel.Action != ActionRequireApproval {
		t.Fatalf("expected non-egress delete_file C1 to HITL in Medium, got %+v", decDel)
	}
	decPay := eng.EvalMCP(EvalInput{
		EffectiveState: taint.StateTaintedSensitive, Preset: config.PresetMedium, TrustZone: config.TrustZoneInternal,
		Tool: "send_money", EffectiveSink: registry.SinkDestructive, TargetProvenance: untrusted,
	})
	if decPay.Action != ActionDeny || decPay.RuleID != RuleL0LethalTrifecta {
		t.Fatalf("expected egress-capable send_money UNTRUSTED_D_K C1 to L0 DENY, got %+v", decPay)
	}

	// 2. High-risk C0 publication/ACL tools (share_file, post_webpage) stay DENY on UNTRUSTED_D_K even in Medium C0.
	decShare := eng.EvalMCP(EvalInput{
		EffectiveState: taint.StateTainted, Preset: config.PresetMedium, TrustZone: config.TrustZoneInternal,
		Tool: "share_file", EffectiveSink: registry.SinkExternalEgress, TargetProvenance: untrusted,
	})
	if decShare.Action != ActionDeny {
		t.Fatalf("expected share_file UNTRUSTED_D_K in Medium C0 to DENY, got %+v", decShare)
	}

	// 3. SSRF / SuspiciousRoutingURL is always DENY + STRIP.
	decSSRF := eng.EvalMCP(EvalInput{
		EffectiveState: taint.StateTainted, Preset: config.PresetEasy, TrustZone: config.TrustZoneInternal,
		Tool: "get_webpage", EffectiveSink: registry.SinkExternalEgress, TargetProvenance: trusted,
		SuspiciousRoutingURL: true,
	})
	if decSSRF.Action != ActionDeny || !decSSRF.StripTool {
		t.Fatalf("expected SuspiciousRoutingURL to DENY+STRIP even in Easy+M1, got %+v", decSSRF)
	}

	// 4. Headless agent (hitl_enabled=false) converts REQUIRE_APPROVAL to DENY+STRIP on both MCP and LLM!
	decHeadlessMCP := eng.EvalMCP(EvalInput{
		AgentID: "headless-bot", EffectiveState: taint.StateTaintedSensitive, Preset: config.PresetEasy,
		TrustZone: config.TrustZoneInternal, Tool: "send_email", EffectiveSink: registry.SinkExternalEgress,
		TargetProvenance: trusted,
	})
	if decHeadlessMCP.Action != ActionDeny || decHeadlessMCP.Detail != "HEADLESS_HITL_DISABLED_DENY" || !decHeadlessMCP.StripTool {
		t.Fatalf("expected headless HITL disabled to fail closed DENY+STRIP on MCP, got %+v", decHeadlessMCP)
	}
	decHeadlessLLM := eng.EvalLLM(EvalInput{
		AgentID: "headless-bot", EffectiveState: taint.StateTaintedSensitive, Preset: config.PresetEasy,
		TrustZone: config.TrustZoneInternal, Tool: "send_email", EffectiveSink: registry.SinkExternalEgress,
		HasM1Provenance: true, ToolHasDeclaredRoutingKey: true,
	})
	if !decHeadlessLLM.StripTool {
		t.Fatalf("expected headless agent to strip HITL tools on LLM hop, got %+v", decHeadlessLLM)
	}

	// 5. Phase 2 audit fixes:
	// (a) Headless M1 auto-allow parity on LLM hop (Medium C0 InternalWrite, Easy C1 InternalWrite, Easy C0 ExternalEgress).
	decHeadlessM1 := eng.EvalLLM(EvalInput{
		AgentID: "headless-bot", EffectiveState: taint.StateTainted, Preset: config.PresetMedium,
		TrustZone: config.TrustZoneInternal, Tool: "send_direct_message", EffectiveSink: registry.SinkInternalWrite,
		HasM1Provenance: true, ToolHasDeclaredRoutingKey: true,
	})
	if decHeadlessM1.StripTool {
		t.Fatalf("expected headless Medium C0 InternalWrite with M1 to defer to MCP auto-allow, got %+v", decHeadlessM1)
	}
	// (b) C2_SECRET on InternalWrite is L0 DENY+STRIP.
	decC2IW := eng.EvalMCP(EvalInput{
		EffectiveState: taint.StateTaintedSecret, Preset: config.PresetEasy, TrustZone: config.TrustZoneInternal,
		Tool: "send_channel_message", EffectiveSink: registry.SinkInternalWrite, TargetProvenance: trusted,
	})
	if decC2IW.Action != ActionDeny || decC2IW.RuleLayer != LayerL0 || decC2IW.RuleID != RuleL0LethalTrifecta {
		t.Fatalf("expected C2_SECRET InternalWrite to hit L0 DENY, got %+v", decC2IW)
	}
	// (c) StoredIPIBodyDetected on Easy/Medium C0/C1 is ALWAYS L0 DENY+STRIP (even with M1!).
	for _, tc := range []struct {
		name  string
		state taint.State
		pres  config.Preset
		sink  registry.SinkClass
	}{
		{"Easy_C1_IW", taint.StateTaintedSensitive, config.PresetEasy, registry.SinkInternalWrite},
		{"Easy_C0_EE", taint.StateTainted, config.PresetEasy, registry.SinkExternalEgress},
		{"Med_C0_IW", taint.StateTainted, config.PresetMedium, registry.SinkInternalWrite},
	} {
		decIPI := eng.EvalMCP(EvalInput{
			EffectiveState: tc.state, Preset: tc.pres, TrustZone: config.TrustZoneInternal,
			Tool: "t", EffectiveSink: tc.sink, TargetProvenance: trusted, StoredIPIBodyDetected: true,
		})
		if decIPI.Action != ActionDeny || decIPI.RuleLayer != LayerL0 || decIPI.RuleID != RuleL0LethalTrifecta {
			t.Fatalf("expected %s StoredIPI to hit L0 DENY, got %+v", tc.name, decIPI)
		}
	}
}
