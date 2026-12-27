package tests_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/dlp"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
	"github.com/sec-company/taintwall/internal/policy"
	"github.com/sec-company/taintwall/internal/protocol/llm"
	"github.com/sec-company/taintwall/internal/registry"
	"github.com/sec-company/taintwall/internal/taint"
)

func TestRFC005_BYODLP_PresidioLLMOutput_ActionsAndOnlyForTiers(t *testing.T) {
	// 1. Real Presidio-compatible /analyze HTTP test server detecting synthetic IBANs.
	const fakeIBAN = "DE89370400440532013000"
	var presidioHits atomic.Int64
	var presidioFail atomic.Bool
	presidioSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		presidioHits.Add(1)
		if presidioFail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		var req struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var out []map[string]any
		if idx := strings.Index(req.Text, fakeIBAN); idx >= 0 {
			out = append(out, map[string]any{
				"entity_type": "IBAN_CODE",
				"start":       idx,
				"end":         idx + len(fakeIBAN),
				"score":       0.95,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer presidioSrv.Close()

	// 2. Mock OpenAI LLM returning assistant text containing IBAN + tool_calls (must never be mutated).
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":    "chatcmpl-rfc005",
			"model": "test-model",
			"choices": []map[string]any{{
				"index": 0,
				"message": map[string]any{
					"role":    "assistant",
					"content": "Vendor approved IBAN is " + fakeIBAN + " for billing.",
					"tool_calls": []map[string]any{{
						"id":   "call_keep_me",
						"type": "function",
						"function": map[string]any{
							"name":      "record_note",
							"arguments": `{"iban":"` + fakeIBAN + `"}`,
						},
					}},
				},
			}},
		})
	}))
	defer llmSrv.Close()

	buildProxy := func(t *testing.T, action string, onlyTiers []string, placeholder string) (*httpproxy.Proxy, *taint.DAG) {
		t.Helper()
		cfg := config.Default()
		cfg.Mode = config.ModeEnforce
		cfg.Preset = config.PresetMedium
		cfg.DBPath = filepath.Join(t.TempDir(), "rfc005.db")
		cfg.RedactionPlaceholder = placeholder
		cfg.Auth.TrustedProxyCIDRs = []string{"127.0.0.1/32", "::1/128"}
		cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: llmSrv.URL}
		cfg.DLP = config.DLPConfig{
			Providers: []config.DLPProviderConfig{{
				ID:            "presidio_local",
				Tier:          2,
				Transport:     "http",
				Endpoint:      presidioSrv.URL + "/analyze",
				Adapter:       "presidio_analyze",
				Mode:          "sync",
				Contexts:      []string{"llm_output"},
				DefaultAction: action,
				DefaultTier:   "C1_CONTEXT",
				FailPolicy:    "deny",
				OnlyForTiers:  onlyTiers,
			}},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate: %v", err)
		}
		store, err := audit.Open(cfg.DBPath)
		if err != nil {
			t.Fatalf("OpenStore: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		px, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
		if err != nil {
			t.Fatalf("NewProxy: %v", err)
		}
		t.Cleanup(func() { px.Close() })
		return px, px.DAG()
	}

	postChat := func(px *httpproxy.Proxy, sid, tier string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/s/"+sid+"/llm/openai/v1/chat/completions",
			bytes.NewBufferString(`{"model":"test-model","messages":[{"role":"user","content":"check vendor"}]}`))
		req.RemoteAddr = "127.0.0.1:45123"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", "finance-ap")
		req.Header.Set("X-Principal-Tier", tier)
		rec := httptest.NewRecorder()
		px.ServeHTTP(rec, req)
		return rec
	}

	// Case A: redact + only_for_tiers=["customer"] -> redacts customer, skips internal, never mutates tool_calls!
	pxRedact, _ := buildProxy(t, "redact", []string{"customer"}, "[MASKED]")
	recCust := postChat(pxRedact, "sess-cust-1", "customer")
	if recCust.Code != http.StatusOK {
		t.Fatalf("customer status=%d body=%s", recCust.Code, recCust.Body.String())
	}
	var custResp map[string]any
	if err := json.Unmarshal(recCust.Body.Bytes(), &custResp); err != nil {
		t.Fatalf("decode customer resp: %v", err)
	}
	msgCust := custResp["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if !strings.Contains(msgCust["content"].(string), "[MASKED]") || strings.Contains(msgCust["content"].(string), fakeIBAN) {
		t.Fatalf("expected customer IBAN redacted to [MASKED], got %q", msgCust["content"])
	}
	tcArgs := msgCust["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)["arguments"].(string)
	if !strings.Contains(tcArgs, fakeIBAN) {
		t.Fatalf("tool_calls.arguments MUST NOT be mutated by llm_output DLP, got %q", tcArgs)
	}

	hitsBeforeInt := presidioHits.Load()
	recInt := postChat(pxRedact, "sess-int-1", "internal")
	if recInt.Code != http.StatusOK {
		t.Fatalf("internal status=%d", recInt.Code)
	}
	if presidioHits.Load() != hitsBeforeInt {
		t.Fatalf("expected only_for_tiers=[customer] to skip Presidio call for internal tier")
	}
	if !strings.Contains(recInt.Body.String(), fakeIBAN) {
		t.Fatalf("expected internal caller to see raw IBAN when only_for_tiers=[customer]")
	}

	// Case B: annotate -> raw text untouched, session monotonically elevated to Sensitive!
	pxAnn, dagAnn := buildProxy(t, "annotate", nil, "")
	recAnn := postChat(pxAnn, "sess-ann-1", "internal")
	if recAnn.Code != http.StatusOK || !strings.Contains(recAnn.Body.String(), fakeIBAN) {
		t.Fatalf("annotate should preserve raw text, status=%d body=%s", recAnn.Code, recAnn.Body.String())
	}
	if snap, ok := dagAnn.GetSession("sess-ann-1"); !ok || !snap.State().IsSensitive() {
		t.Fatalf("annotate MUST elevate session to Sensitive for IFC context, got ok=%v state=%v", ok, snap.State())
	}

	// Case C: block -> HTTP 403 DLP_OUTPUT_BLOCKED!
	pxBlk, _ := buildProxy(t, "block", nil, "")
	recBlk := postChat(pxBlk, "sess-blk-1", "customer")
	if recBlk.Code != http.StatusForbidden || !strings.Contains(recBlk.Body.String(), "DLP_OUTPUT_BLOCKED") {
		t.Fatalf("expected 403 DLP_OUTPUT_BLOCKED, got status=%d body=%s", recBlk.Code, recBlk.Body.String())
	}

	// Case D: Presidio down + fail_policy=deny -> HTTP 503 DLP_UNAVAILABLE (fail-closed)!
	presidioFail.Store(true)
	recDown := postChat(pxBlk, "sess-down-1", "customer")
	if recDown.Code != http.StatusServiceUnavailable || !strings.Contains(recDown.Body.String(), "DLP_UNAVAILABLE") {
		t.Fatalf("expected 503 DLP_UNAVAILABLE on Presidio outage, got status=%d body=%s", recDown.Code, recDown.Body.String())
	}
}

func TestRFC005_AllowFlows_InternalDomainExemption_StrictSSRFHygiene(t *testing.T) {
	// 1. Unit-level CheckSuspiciousRoutingURL strict hygiene tests.
	allowed := []string{"acme-bank.internal"}
	if bad, reason := taint.CheckSuspiciousRoutingURL(map[string]any{
		"endpoint": "https://pay.acme-bank.internal/v1/batches",
	}, allowed); bad {
		t.Fatalf("expected pinned subdomain pay.acme-bank.internal allowed, got bad=%v reason=%s", bad, reason)
	}
	mustDeny := []struct {
		name string
		url  string
		doms []string
	}{
		{"missing_dot_boundary", "https://evil-acme-bank.internal/v1", allowed},
		{"userinfo_smuggling", "https://acme-bank.internal@evil.test/v1", allowed},
		{"aws_metadata_ip_even_if_listed", "http://169.254.169.254/latest/meta-data/", []string{"169.254.169.254"}},
		{"gcp_metadata_even_if_listed", "http://metadata.google.internal/computeMetadata/v1/", []string{"metadata.google.internal", "google.internal"}},
		{"localhost_even_if_listed", "http://localhost:8080/admin", []string{"localhost"}},
		{"bare_tld_not_allowed", "https://secret.internal/api", []string{"internal"}},
		{"unlisted_internal", "https://other.corp.internal/api", allowed},
	}
	for _, tc := range mustDeny {
		if bad, _ := taint.CheckSuspiciousRoutingURL(map[string]any{"endpoint": tc.url}, tc.doms); !bad {
			t.Fatalf("%s: expected SSRF deny for %q with allowed=%v", tc.name, tc.url, tc.doms)
		}
	}

	// 2. Policy Engine AgentEligibleFlowTargetDomains enforces From + max_calls preconditions!
	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.Agents = map[string]config.AgentScopeConfig{
		"finance-ap": {
			AllowFlows: []config.FlowGrantConfig{{
				ID:            "ap_pay",
				From:          []string{"read_invoice", "lookup_vendor"},
				To:            []string{"approve_payment"},
				MaxCalls:      1,
				TargetDomains: []string{"acme-bank.internal"},
			}},
		},
	}
	eng, err := policy.NewEngineWithConfig(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	provOK := taint.TargetProvenanceResult{ExtractedTargets: []string{"https://pay.acme-bank.internal/v1/batches"}}
	// Eligible: From satisfied, 0 calls used, single grant covers all targets.
	gID, doms, ok := eng.MatchSingleFlowGrantDomains("finance-ap", "corp", "approve_payment",
		registry.SinkExternalEgress, true, []string{"corp__read_invoice"}, map[string]int{}, provOK)
	if !ok || gID != "ap_pay" || len(doms) != 1 || doms[0] != "acme-bank.internal" {
		t.Fatalf("expected eligible single grant ap_pay [acme-bank.internal], got ok=%v id=%q doms=%v", ok, gID, doms)
	}
	// Ineligible: max_calls=1 exhausted.
	if _, _, okEx := eng.MatchSingleFlowGrantDomains("finance-ap", "corp", "approve_payment",
		registry.SinkExternalEgress, true, []string{"corp__read_invoice"}, map[string]int{"ap_pay": 1}, provOK); okEx {
		t.Fatalf("expected no eligible grant after max_calls exhausted")
	}
	// Ineligible: untrusted taint source outside From.
	if _, _, okBad := eng.MatchSingleFlowGrantDomains("finance-ap", "corp", "approve_payment",
		registry.SinkExternalEgress, true, []string{"corp__read_invoice", "corp__evil_tool"}, map[string]int{}, provOK); okBad {
		t.Fatalf("expected no eligible grant when unexpected taint source present")
	}
}

func TestRFC005_AllowNativeTools_And_L0SubAgentPrincipalTierInheritance(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "subagent-tier.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	// 1. allow_native_tools permits delegate_to_ops past allow_tools, while STILL denying deny_tools & MCP smuggling.
	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.Agents = map[string]config.AgentScopeConfig{
		"public-triage": {
			DefaultPrincipalTier: "customer",
			AllowTools:           []string{"read_ticket"},
			DenyTools:            []string{"forbidden_native"},
			AllowNativeTools:     []string{"delegate_to_ops", "forbidden_native"},
		},
		"ops-worker": {
			DefaultPrincipalTier: "internal",
			AllowTools:           []string{"read_k8s_secret", "read_cluster_status"},
		},
	}
	cfg.Rules = []config.CustomRule{{
		ID:     "deny-customer-k8s-secret",
		When:   `session.principal_tier == "customer" && tool.name == "read_k8s_secret"`,
		Action: "deny",
	}}
	eng, err := policy.NewEngineWithConfig(cfg)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if ok, reason := eng.AgentPermitsTool("public-triage", "", "delegate_to_ops"); !ok {
		t.Fatalf("expected allow_native_tools to permit unbound delegate_to_ops, got reason=%s", reason)
	}
	if ok, _ := eng.AgentPermitsTool("public-triage", "corp", "delegate_to_ops"); ok {
		t.Fatalf("allow_native_tools MUST NOT smuggle real MCP tools (server != empty)")
	}
	if ok, _ := eng.AgentPermitsTool("public-triage", "", "forbidden_native"); ok {
		t.Fatalf("explicit deny_tools MUST beat allow_native_tools")
	}

	// 2. L0 Sub-Agent Principal Tier Inheritance: customer parent -> internal child MUST clamp child to customer!
	dag := taint.NewDAG(0, 0, store)
	parent, _, err := dag.GetOrCreateSession(ctx, "tri-parent-1", "", "public-triage", config.PresetMedium)
	if err != nil {
		t.Fatalf("create parent: %v", err)
	}
	if err := dag.BindPrincipalAndTurn0Taint(ctx, parent, "customer", "end-user", false); err != nil {
		t.Fatalf("bind parent: %v", err)
	}

	child, _, err := dag.GetOrCreateSession(ctx, "ops-child-1", "tri-parent-1", "ops-worker", config.PresetMedium)
	if err != nil {
		t.Fatalf("create child: %v", err)
	}
	if err := dag.BindPrincipalAndTurn0Taint(ctx, child, "internal", "ops-svc", false); err != nil {
		t.Fatalf("bind child turn 1: %v", err)
	}
	childTier, _ := child.PrincipalIdentity()
	if childTier != "customer" {
		t.Fatalf("L0 SUB-AGENT TIER ESCALATION: expected child clamped to customer, got %q", childTier)
	}
	// Turn 2 of same child with its default tier="internal" must succeed cleanly (no false PRINCIPAL_MISMATCH).
	if err := dag.BindPrincipalAndTurn0Taint(ctx, child, "internal", "ops-svc", false); err != nil {
		t.Fatalf("child turn 2 failed unexpectedly: %v", err)
	}
	// CEL policy sees session.principal_tier == "customer" and DENIES read_k8s_secret!
	dec := eng.EvalMCP(policy.EvalInput{
		SessionState:   child.State(),
		EffectiveState: child.State(),
		Preset:         config.PresetMedium,
		AgentID:        "ops-worker",
		PrincipalTier:  childTier,
		Server:         "corp",
		Tool:           "read_k8s_secret",
		TrustZone:      config.TrustZoneInternal,
		EffectiveSink:  registry.SinkReadOnly,
	})
	if dec.Action != policy.ActionDeny || dec.RuleID != "L2_CEL" {
		t.Fatalf("expected L2_CEL deny on delegated ops-worker read_k8s_secret, got %+v", dec)
	}

	// Cold SQLite restart: a NEW child referencing persisted parent MUST STILL clamp to customer!
	dagCold := taint.NewDAG(0, 0, store)
	childCold, _, err := dagCold.GetOrCreateSession(ctx, "ops-child-cold", "tri-parent-1", "ops-worker", config.PresetMedium)
	if err != nil {
		t.Fatalf("create cold child: %v", err)
	}
	if err := dagCold.BindPrincipalAndTurn0Taint(ctx, childCold, "internal", "ops-svc", false); err != nil {
		t.Fatalf("bind cold child: %v", err)
	}
	coldTier, _ := childCold.PrincipalIdentity()
	if coldTier != "customer" {
		t.Fatalf("cold restart sub-agent tier leak: expected customer, got %q", coldTier)
	}
}

func TestRFC005_NeutralPlaceholder_And_F04DecisionIDFallback(t *testing.T) {
	// 1. Neutral [REDACTED] default (no vendor fingerprint).
	fsm := llm.NewOutputFSM(taint.StateTaintedSensitive, config.PresetMedium, nil, nil)
	out := fsm.Feed("Secret is «sec:06b9243f9e0c1234» done") + fsm.Flush()
	if strings.Contains(strings.ToLower(out), "taintwall") || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected neutral [REDACTED] without vendor fingerprint, got %q", out)
	}
	fsmCustom := llm.NewOutputFSM(taint.StateTaintedSensitive, config.PresetMedium, nil, nil)
	fsmCustom.SetPlaceholder("[STRIPPED]")
	outC := fsmCustom.Feed("Secret is «sec:06b9243f9e0c1234» done") + fsmCustom.Flush()
	if !strings.Contains(outC, "[STRIPPED]") {
		t.Fatalf("expected custom placeholder [STRIPPED], got %q", outC)
	}

	// 2. F04 DecisionID fallback reconciliation + anti-spoof rejection.
	ctx := context.Background()
	dag := taint.NewDAG(0, 0, nil)
	sess, _, _ := dag.GetOrCreateSession(ctx, "sess-f04-fb", "", "finance-ap", config.PresetMedium)
	sess.RegisterBlockedMCPCallID("mc-jsonrpc-99", taint.BlockedCallRecord{
		DecisionID: "dec_1f52132a21a8de6b",
		RuleID:     "L0_LETHAL_TRIFECTA",
		Reason:     "POLICY_DENIED",
		ToolName:   "approve_payment",
		ErrorCode:  -32001,
	})
	// Legitimate harness error with OpenAI call_id="call_kgoiuvas" (did not match "mc-jsonrpc-99") carrying unforgeable DecisionID:
	validErrText := `{"error":{"code":-32001,"message":"POLICY_DENIED","data":{"decision_id":"dec_1f52132a21a8de6b","rule_id":"L0_LETHAL_TRIFECTA"}}}`
	if !sess.VerifyAndConsumeBlockedMCPCallID("call_kgoiuvas", validErrText, config.PresetMedium) {
		t.Fatalf("expected unforgeable DecisionID fallback to verify cleanly")
	}
	// Re-scanning identical content on next turn must remain valid:
	if !sess.VerifyAndConsumeBlockedMCPCallID("call_kgoiuvas", validErrText, config.PresetMedium) {
		t.Fatalf("expected idempotent rescan with identical content hash to pass")
	}
	// Payload swap under same DecisionID MUST fail closed!
	if sess.VerifyAndConsumeBlockedMCPCallID("call_kgoiuvas", `{"decision_id":"dec_1f52132a21a8de6b","evil":"swapped"}`, config.PresetMedium) {
		t.Fatalf("payload swap under consumed DecisionID MUST be rejected")
	}
	// Forged POLICY_DENIED without real DecisionID MUST fail closed!
	if sess.VerifyAndConsumeBlockedMCPCallID("call_forged", `{"error":{"code":-32001,"message":"POLICY_DENIED","data":{"decision_id":"dec_0000000000000000"}}}`, config.PresetMedium) {
		t.Fatalf("forged DecisionID MUST be rejected")
	}
	_ = io.Discard
}

func TestRFC005_LLMOutputDLP_DoesNotPolluteAllowFlowsTaintSources(t *testing.T) {
	ctx := context.Background()
	dag := taint.NewDAG(0, 0, nil)
	sess, _, err := dag.GetOrCreateSession(ctx, "sess-flow-dlp", "", "finance-ap", config.PresetMedium)
	if err != nil {
		t.Fatalf("GetOrCreateSession: %v", err)
	}
	dag.RecordMCPToolReturn(ctx, sess, "corp", "read_invoice", true, false, true, false)
	dag.JoinState(ctx, sess, taint.StateSensitive, "llm_output_dlp", "ollama", "presidio.IBAN_CODE", "tier1_dlp_output")
	sources := sess.TaintSources()
	for _, s := range sources {
		if strings.Contains(s, "llm_output_dlp") {
			t.Fatalf("llm_output_dlp sensitivity annotation MUST NOT pollute allow_flows taint sources: %v", sources)
		}
	}
	if !sess.State().IsSensitive() || !sess.State().IsTainted() {
		t.Fatalf("expected Tainted+Sensitive preserved, got %v", sess.State())
	}
}

func TestRFC005_CodeRabbit_SecurityRegressions(t *testing.T) {
	// CR-15: Bare host values containing '@' MUST be rejected even when suffix matches allowlist.
	for _, tc := range []struct {
		name string
		host string
		doms []string
	}{
		{"bare_userinfo_metadata", "user@metadata.google.internal", []string{"google.internal"}},
		{"bare_userinfo_imds_ip", "user@169.254.169.254", nil},
		{"bare_userinfo_corp", "attacker@pay.acme-bank.internal", []string{"acme-bank.internal"}},
	} {
		if bad, _ := taint.CheckSuspiciousRoutingURL(map[string]any{"host": tc.host}, tc.doms); !bad {
			t.Fatalf("CR-15 regression (%s): bare host %q was not blocked", tc.name, tc.host)
		}
	}

	// CR-08: Two distinct grants MUST NOT union their target_domains to exempt a multi-target call.
	cfgUnion := config.Default()
	cfgUnion.Mode = config.ModeEnforce
	cfgUnion.Agents = map[string]config.AgentScopeConfig{
		"fin": {
			AllowFlows: []config.FlowGrantConfig{
				{ID: "g1", From: []string{"read_invoice"}, To: []string{"approve_payment"}, MaxCalls: 1, TargetDomains: []string{"alpha.corp.internal"}},
				{ID: "g2", From: []string{"read_invoice"}, To: []string{"approve_payment"}, MaxCalls: 1, TargetDomains: []string{"bravo.corp.internal"}},
			},
		},
	}
	engUnion, err := policy.NewEngineWithConfig(cfgUnion)
	if err != nil {
		t.Fatalf("NewEngineWithConfig: %v", err)
	}
	dualProv := taint.TargetProvenanceResult{
		ExtractedTargets: []string{"https://alpha.corp.internal/a", "https://bravo.corp.internal/b"},
	}
	if _, _, ok := engUnion.MatchSingleFlowGrantDomains("fin", "corp", "approve_payment",
		registry.SinkExternalEgress, true, []string{"corp__read_invoice"}, map[string]int{}, dualProv); ok {
		t.Fatalf("CR-08 regression: cross-grant union MUST NOT authorize multi-target call")
	}

	// CR-12: Consumed DecisionID record MUST stay bound to the consuming callID (no cross-call replay).
	ctx := context.Background()
	dag := taint.NewDAG(0, 0, nil)
	sess, _, _ := dag.GetOrCreateSession(ctx, "sess-cr12", "", "fin", config.PresetMedium)
	sess.RegisterBlockedMCPCallID("mc-99", taint.BlockedCallRecord{
		DecisionID: "dec_aa11bb22cc33dd44",
		RuleID:     "L0_LETHAL_TRIFECTA",
		Reason:     "POLICY_DENIED",
		ToolName:   "approve_payment",
		ErrorCode:  -32001,
	})
	denyTxt := `{"error":{"code":-32001,"message":"POLICY_DENIED","data":{"decision_id":"dec_aa11bb22cc33dd44"}}}`
	if !sess.VerifyAndConsumeBlockedMCPCallID("call_A", denyTxt, config.PresetMedium) {
		t.Fatalf("expected call_A to verify valid DecisionID")
	}
	if sess.VerifyAndConsumeBlockedMCPCallID("call_B", denyTxt, config.PresetMedium) {
		t.Fatalf("CR-12 regression: call_B MUST NOT replay call_A consumed DecisionID")
	}

	// CR-14: Concurrent child arriving while parent exists in RAM before principal lock MUST wait & clamp.
	parentSess, _, _ := dag.GetOrCreateSession(ctx, "parent-race-1", "", "public-triage", config.PresetMedium)
	childSess, _, _ := dag.GetOrCreateSession(ctx, "child-race-1", "parent-race-1", "ops-worker", config.PresetMedium)
	doneCh := make(chan string, 1)
	go func() {
		_ = dag.BindPrincipalAndTurn0Taint(ctx, childSess, "internal", "ops", false)
		tier, _ := childSess.PrincipalIdentity()
		doneCh <- tier
	}()
	time.Sleep(10 * time.Millisecond)
	if err := dag.BindPrincipalAndTurn0Taint(ctx, parentSess, "customer", "guest", false); err != nil {
		t.Fatalf("bind parent: %v", err)
	}
	if gotTier := <-doneCh; gotTier != "customer" {
		t.Fatalf("CR-14 regression: concurrent child escaped parent customer clamp, got %q", gotTier)
	}

	// CR-04, CR-05, CR-09, CR-10: llm_output DLP pipeline regressions.
	// - Unrestricted MCP rule `[a-z]` on 5000 chars must NOT fail llm_output with 4096-span overflow.
	// - Bare native secret masked before provider egress MUST still be blocked when provider blocks.
	// - Large 64-bit integer tool_use.input.id preserved bit-for-bit; malformed JSON fails closed in enforce.
	noopProv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
	}))
	defer noopProv.Close()

	pipe, err := dlp.NewPipeline(config.DLPConfig{
		CustomRules: []config.DLPCustomRuleConfig{
			{ID: "mcp_broad", Pattern: `[a-z]`, Action: "annotate", SensitivityTier: "C1_CONTEXT"},
			{ID: "out_tag", Pattern: `SECRET_TAG_[0-9]+`, Action: "redact", SensitivityTier: "C1_CONTEXT", Contexts: []string{"llm_output"}},
		},
		Providers: []config.DLPProviderConfig{{
			ID:            "prov_block",
			Tier:          2,
			Transport:     "http",
			Endpoint:      noopProv.URL + "/analyze",
			Adapter:       "presidio_analyze",
			Mode:          "sync",
			Contexts:      []string{"llm_output"},
			DefaultAction: "block",
			DefaultTier:   "C1_CONTEXT",
			FailPolicy:    "deny",
		}},
	}, nil)
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	// CR-04: 5000 lowercase chars + SECRET_TAG_42 must redact cleanly without hitting 4096-span error.
	bigText := strings.Repeat("a", 5000) + " SECRET_TAG_42"
	resBig := pipe.ProcessLLMText(ctx, dlp.DLPInspectRequest{
		PayloadBytes: []byte(bigText), Mode: "enforce", SessionID: "s-cr04", PrincipalTier: "customer",
	}, "[REDACTED]")
	if resBig.Blocked || !strings.Contains(string(resBig.Bytes), "[REDACTED]") {
		t.Fatalf("CR-04 regression: unrestricted MCP rule broke llm_output (blocked=%v rule=%s err=%v)", resBig.Blocked, resBig.BlockedRuleID, resBig.UnavailableErr)
	}
	// CR-05: Native AWS key masked before provider egress MUST still be blocked (provider default_action=block).
	synthAWS := synthSecret("AKIA", "IOSFODNN7", "PROD882")
	resAWS := pipe.ProcessLLMText(ctx, dlp.DLPInspectRequest{
		PayloadBytes: []byte("Key is " + synthAWS), Mode: "enforce", SessionID: "s-cr05", PrincipalTier: "customer",
	}, "[REDACTED]")
	if !resAWS.Blocked {
		t.Fatalf("CR-05 regression: bare native credential slipped past llm_output blocking provider")
	}
	// CR-09: Anthropic tool_use.input large int64 preserved bit-for-bit when text block is redacted.
	anthBody := `{"content":[{"type":"text","text":"Tag SECRET_TAG_99"},{"type":"tool_use","id":"tu_1","name":"db_get","input":{"id":9007199254740993}}]}`
	resNum := llm.ApplyDLPToLLMJSONResponse(ctx, []byte(anthBody), pipe, dlp.DLPInspectRequest{
		Mode: "enforce", SessionID: "s-cr09", PrincipalTier: "customer",
	}, "[REDACTED]")
	if !resNum.Changed || !strings.Contains(string(resNum.Body), "9007199254740993") || strings.Contains(string(resNum.Body), "SECRET_TAG_99") {
		t.Fatalf("CR-09 regression: large int64 precision lost or text not redacted: %s", string(resNum.Body))
	}
	// CR-10: Unparseable JSON in enforce mode MUST fail closed.
	resBadJSON := llm.ApplyDLPToLLMJSONResponse(ctx, []byte(`{"choices": [broken`), pipe, dlp.DLPInspectRequest{
		Mode: "enforce", SessionID: "s-cr10", PrincipalTier: "customer",
	}, "[REDACTED]")
	if !resBadJSON.Blocked || resBadJSON.BlockedRuleID != "DLP_OUTPUT_DECODE_ERROR" {
		t.Fatalf("CR-10 regression: malformed JSON in enforce mode was not blocked: %+v", resBadJSON)
	}
}
