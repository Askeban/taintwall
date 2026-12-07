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
		EffectiveState: taint.StateTainted,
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

	// C4 Stored-IPI body detected -> fail closed to REQUIRE_APPROVAL.
	decIPI := eng.EvalMCP(EvalInput{
		EffectiveState:        taint.StateTainted,
		Preset:                config.PresetMedium,
		TrustZone:             config.TrustZoneInternal,
		EffectiveSink:         registry.SinkInternalWrite,
		TargetProvenance:      trusted,
		StoredIPIBodyDetected: true,
	})
	if decIPI.Action != ActionRequireApproval || decIPI.Detail != "STORED_IPI_BODY_DETECTED" {
		t.Fatalf("expected C4 STORED_IPI_BODY_DETECTED REQUIRE_APPROVAL, got %+v", decIPI)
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

	// C2: Layer 0 Lethal Trifecta NEVER overridden by TRUSTED_M1.
	decL0 := eng.EvalMCP(EvalInput{
		EffectiveState:   taint.StateTaintedSensitive,
		Preset:           config.PresetMedium,
		TrustZone:        config.TrustZoneInternal,
		EffectiveSink:    registry.SinkExternalEgress,
		TargetProvenance: trusted,
	})
	if decL0.Action != ActionDeny || decL0.RuleID != RuleL0LethalTrifecta {
		t.Fatalf("expected non-overridable L0_LETHAL_TRIFECTA DENY, got %+v", decL0)
	}

	// C1: Tainted+Sensitive internal-write -> DENY (Sensitive blocks auto-allow).
	decSens := eng.EvalMCP(EvalInput{
		EffectiveState:   taint.StateTaintedSensitive,
		Preset:           config.PresetMedium,
		TrustZone:        config.TrustZoneInternal,
		EffectiveSink:    registry.SinkInternalWrite,
		TargetProvenance: trusted,
	})
	if decSens.Action != ActionDeny {
		t.Fatalf("expected DENY for Tainted+Sensitive internal-write, got %+v", decSens)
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
