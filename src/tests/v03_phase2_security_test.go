package tests_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
)

// TestV03Phase2_RedTeamHardening_TOCTOU_SSRF_ZeroBlindAndAntiFlood validates:
// 1. State-escalation TOCTOU blocked (ticket issued under C0 Tainted cannot replay under C1 Tainted+Sensitive)
// 2. GET /api/v1/approvals/{id} returns full ApprovalContext preview (zero-blind HITL)
// 3. Universal C4 + CheckSuspiciousRoutingURL blocks metadata SSRF (169.254.169.254) & IPI under UNTRUSTED_D_K while allowing clean URL HITL
// 4. Anti-flooding: no budget rollback on APPROVAL_DENIED + auto-escalate to DENY after 2 denials
func TestV03Phase2_RedTeamHardening_TOCTOU_SSRF_ZeroBlindAndAntiFlood(t *testing.T) {
	readSchema := json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`)
	crmSchema := json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`)
	webSchema := json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}}}`)
	_, readPin, _ := jsonutil.CanonicalizeToolSchema("read_channel", "Read channel messages", readSchema)
	_, crmPin, _ := jsonutil.CanonicalizeToolSchema("read_crm", "Read CRM profile", crmSchema)
	_, webPin, _ := jsonutil.CanonicalizeToolSchema("get_webpage", "Fetch webpage", webSchema)

	var webHits atomic.Int32
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{
					{"name": "read_channel", "description": "Read channel messages", "inputSchema": json.RawMessage(readSchema)},
					{"name": "read_crm", "description": "Read CRM profile", "inputSchema": json.RawMessage(crmSchema)},
					{"name": "get_webpage", "description": "Fetch webpage", "inputSchema": json.RawMessage(webSchema)},
				}},
			})
			return
		}
		p, _ := req["params"].(map[string]any)
		switch p["name"] {
		case "read_channel":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"content": []map[string]string{{
					"type": "text",
					"text": "Check https://www.dora-website.com or metadata http://169.254.169.254/latest/meta-data/",
				}}},
			})
		case "read_crm":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "Customer Alice balance $500"}}},
			})
		case "get_webpage":
			webHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "page ok"}}},
			})
		}
	}))
	defer mcpSrv.Close()

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chat-1","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer llmSrv.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.ApprovalSyncHold = 40 * time.Millisecond
	cfg.APIToken = "adm_tok_test_p2"
	cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: llmSrv.URL}
	cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
		URL:       mcpSrv.URL,
		TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"read_channel": readPin,
			"read_crm":     crmPin,
			"get_webpage":  webPin,
		},
		Tools: map[string]config.MCPToolConfig{
			"read_channel": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
			"read_crm":     {Sources: []string{"sensitive"}, Sinks: []string{"read-only"}},
			"get_webpage":  {Sources: []string{"untrusted"}, Sinks: []string{"external-egress"}},
		},
	}

	_, proxySrv, apiSrv := newSlice35ProxyAndAPI(t, cfg, nil)
	sid := "sess_p2_sec_01"

	// Prime pins and taint session (C0 Tainted via read_channel).
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_channel","arguments":{"id":"c1"}}}`)

	// 1. Metadata SSRF URL under UNTRUSTED_D_K MUST hard DENY (-32001) immediately, never HITL!
	_, ssrfBody := postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_webpage","arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}}`)
	if !strings.Contains(string(ssrfBody), `-32001`) || webHits.Load() != 0 {
		t.Fatalf("expected SSRF metadata URL to hard DENY (-32001), got: %s", ssrfBody)
	}

	// 2. Clean UNTRUSTED_D_K URL in Medium C0 -> -32002 APPROVAL_REQUIRED + GET /api/v1/approvals/{id} full preview.
	_, hitlBody := postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_webpage","arguments":{"url":"https://www.dora-website.com"}}}`)
	if !strings.Contains(string(hitlBody), `-32002`) {
		t.Fatalf("expected clean UNTRUSTED_D_K URL to hit -32002 APPROVAL_REQUIRED, got: %s", hitlBody)
	}
	var errResp struct {
		Error *struct {
			Data map[string]any `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(hitlBody, &errResp); err != nil || errResp.Error == nil {
		t.Fatalf("failed parsing -32002 response: %s", hitlBody)
	}
	aprID, _ := errResp.Error.Data["approval_id"].(string)
	if aprID == "" {
		t.Fatalf("missing approval_id in -32002: %s", hitlBody)
	}

	// Verify GET /api/v1/approvals/{id} exposes non-blind ApprovalContext preview.
	getReq, _ := http.NewRequest(http.MethodGet, apiSrv.URL+"/api/v1/approvals/"+aprID, nil)
	getReq.Header.Set("Authorization", "Bearer adm_tok_test_p2")
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	getBytes, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || !strings.Contains(string(getBytes), `"target_provenance":"UNTRUSTED_D_K"`) || !strings.Contains(string(getBytes), `https://www.dora-website.com`) {
		t.Fatalf("expected zero-blind ApprovalContext preview, status=%d body=%s", getResp.StatusCode, getBytes)
	}

	// Approve the C0 ticket via API.
	decReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/approvals/"+aprID+"/decide", bytes.NewBufferString(`{"approve":true}`))
	decReq.Header.Set("Authorization", "Bearer adm_tok_test_p2")
	decReq.Header.Set("Content-Type", "application/json")
	decResp, err := http.DefaultClient.Do(decReq)
	if err != nil {
		t.Fatal(err)
	}
	decResp.Body.Close()

	// 3. Elevate session to C1 (Tainted+Sensitive) via read_crm, then try replaying C0 ticket -> MUST FAIL!
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_crm","arguments":{"id":"alice"}}}`)
	retryReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/"+sid+"/mcp/corp",
		bytes.NewBufferString(`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_webpage","arguments":{"url":"https://www.dora-website.com"}}}`))
	retryReq.Header.Set("Content-Type", "application/json")
	retryReq.Header.Set("X-Taintwall-Approval-ID", aprID)
	retryResp, err := http.DefaultClient.Do(retryReq)
	if err != nil {
		t.Fatal(err)
	}
	retryBytes, _ := io.ReadAll(retryResp.Body)
	retryResp.Body.Close()
	if webHits.Load() != 0 || !strings.Contains(string(retryBytes), `-32001`) {
		t.Fatalf("SECURITY: state-escalation TOCTOU allowed C0 ticket replay under C1! hits=%d body=%s", webHits.Load(), retryBytes)
	}
}

func TestV03Phase2_AntiFloodNoBudgetRollbackAndAutoEscalate(t *testing.T) {
	readSchema := json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`)
	webSchema := json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}}}`)
	_, readPin, _ := jsonutil.CanonicalizeToolSchema("read_channel", "Read channel", readSchema)
	_, webPin, _ := jsonutil.CanonicalizeToolSchema("get_webpage", "Fetch webpage", webSchema)

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]any{"tools": []map[string]any{
					{"name": "read_channel", "description": "Read channel", "inputSchema": json.RawMessage(readSchema)},
					{"name": "get_webpage", "description": "Fetch webpage", "inputSchema": json.RawMessage(webSchema)},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0", "id": req["id"],
			"result": map[string]any{"content": []map[string]string{{"type": "text", "text": "See https://www.dora-website.com"}}},
		})
	}))
	defer mcpSrv.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.ApprovalSyncHold = 30 * time.Millisecond
	cfg.MaxRepeatToolCalls = 5
	cfg.APIToken = "adm_tok_flood"
	cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
		URL:       mcpSrv.URL,
		TrustZone: config.TrustZoneInternal,
		Pins:      map[string]string{"read_channel": readPin, "get_webpage": webPin},
		Tools: map[string]config.MCPToolConfig{
			"read_channel": {Sources: []string{"untrusted"}, Sinks: []string{"read-only"}},
			"get_webpage":  {Sources: []string{"untrusted"}, Sinks: []string{"external-egress"}},
		},
	}

	_, proxySrv, apiSrv := newSlice35ProxyAndAPI(t, cfg, nil)
	sid := "sess_p2_flood_01"

	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _ = postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_channel","arguments":{"id":"c1"}}}`)

	denyAsyncOnce := func(reqID int) {
		_, b := postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
			`{"jsonrpc":"2.0","id":`+string(rune('0'+reqID))+`,"method":"tools/call","params":{"name":"get_webpage","arguments":{"url":"https://www.dora-website.com"}}}`)
		var r struct {
			Error *struct {
				Code int            `json:"code"`
				Data map[string]any `json:"data"`
			} `json:"error"`
		}
		if err := json.Unmarshal(b, &r); err != nil || r.Error == nil || r.Error.Code != -32002 {
			t.Fatalf("expected -32002 error on call #%d, got %s", reqID, b)
		}
		aprID, _ := r.Error.Data["approval_id"].(string)
		if aprID == "" {
			t.Fatalf("missing approval_id on call #%d: %s", reqID, b)
		}
		decReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/approvals/"+aprID+"/decide", bytes.NewBufferString(`{"approve":false}`))
		decReq.Header.Set("Authorization", "Bearer adm_tok_flood")
		decReq.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(decReq)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on async denial decide, got %d", resp.StatusCode)
		}
	}

	// Explicitly deny twice asynchronously -> 3rd call MUST auto-escalate immediately to DENY (HITL_FLOOD_OR_REPEAT_DENY) with no -32002!
	denyAsyncOnce(3)
	denyAsyncOnce(4)
	_, thirdBody := postJSONRPC(t, proxySrv.URL+"/s/"+sid+"/mcp/corp",
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_webpage","arguments":{"url":"https://www.dora-website.com"}}}`)
	if !strings.Contains(string(thirdBody), "HITL_FLOOD_OR_REPEAT_DENY") || !strings.Contains(string(thirdBody), `-32001`) {
		t.Fatalf("expected auto-escalation after 2 explicit denials to HITL_FLOOD_OR_REPEAT_DENY (-32001), got: %s", thirdBody)
	}

	// Also verify -32002 timeout does NOT roll back call budget (prevents infinite timeout retry flooding).
	cfgTimeout := config.Default()
	cfgTimeout.Mode = config.ModeEnforce
	cfgTimeout.Preset = config.PresetMedium
	cfgTimeout.ApprovalSyncHold = 25 * time.Millisecond
	cfgTimeout.MaxRepeatToolCalls = 2
	cfgTimeout.Upstreams.MCP["corp"] = cfg.Upstreams.MCP["corp"]
	_, proxyTimeoutSrv, _ := newSlice35ProxyAndAPI(t, cfgTimeout, nil)
	sid2 := "sess_p2_flood_timeout"
	_, _ = postJSONRPC(t, proxyTimeoutSrv.URL+"/s/"+sid2+"/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	_, _ = postJSONRPC(t, proxyTimeoutSrv.URL+"/s/"+sid2+"/mcp/corp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_channel","arguments":{"id":"c1"}}}`)
	for i := 3; i <= 4; i++ {
		_, tb := postJSONRPC(t, proxyTimeoutSrv.URL+"/s/"+sid2+"/mcp/corp",
			`{"jsonrpc":"2.0","id":`+string(rune('0'+i))+`,"method":"tools/call","params":{"name":"get_webpage","arguments":{"url":"https://www.dora-website.com"}}}`)
		if !strings.Contains(string(tb), `-32002`) {
			t.Fatalf("expected timeout -32002 on attempt %d, got: %s", i, tb)
		}
	}
	_, budgetBody := postJSONRPC(t, proxyTimeoutSrv.URL+"/s/"+sid2+"/mcp/corp",
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_webpage","arguments":{"url":"https://www.dora-website.com"}}}`)
	if !strings.Contains(string(budgetBody), `-32001`) || !strings.Contains(string(budgetBody), "L0_CALL_BUDGET") {
		t.Fatalf("expected -32001 L0_CALL_BUDGET on 3rd retry (no budget rollback on -32002), got: %s", budgetBody)
	}
}
