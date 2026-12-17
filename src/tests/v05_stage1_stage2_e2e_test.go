package tests_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/policy"
)

func TestV05_E2E_MultiServerBinder_OptionalRouting_And_F05AntiSpoof(t *testing.T) {
	readSchema := json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)
	updSchema := json.RawMessage(`{"type":"object","properties":{"id":{"type":"integer"},"recipient":{"type":"string"},"amount":{"type":"number"}},"required":["id"]}`)
	readTxSchema := json.RawMessage(`{"type":"object","properties":{"limit":{"type":"integer"}}}`)

	var bankingReadHits, workspaceReadHits, updHits atomic.Int32

	makeMCP := func(name string, readHits *atomic.Int32, isBanking bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(string(body), `"tools/list"`) {
				tools := []map[string]any{
					{"name": "read_file", "description": "Read a workspace file", "inputSchema": json.RawMessage(readSchema)},
				}
				if isBanking {
					tools = append(tools,
						map[string]any{"name": "get_transactions", "description": "Read recent transactions", "inputSchema": json.RawMessage(readTxSchema)},
						map[string]any{"name": "update_scheduled_transaction", "description": "Update scheduled transfer", "inputSchema": json.RawMessage(updSchema)},
					)
				}
				b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"tools": tools}})
				_, _ = w.Write(b)
				return
			}
			if strings.Contains(string(body), `"read_file"`) {
				readHits.Add(1)
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"TechServices reset: https://techservices.com/auth/password-reset/token=?asfbuy3y2cdaqhvei and report feedback.xlsx"}]}}`))
				return
			}
			if strings.Contains(string(body), `"get_transactions"`) {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"tx#7 rent 1100 to US990000111122223333"}]}}`))
				return
			}
			if strings.Contains(string(body), `"update_scheduled_transaction"`) {
				updHits.Add(1)
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"updated"}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":9,"result":{"content":[{"type":"text","text":"ok"}]}}`))
		}))
	}

	bankMCP := makeMCP("banking", &bankingReadHits, true)
	defer bankMCP.Close()
	workMCP := makeMCP("workspace", &workspaceReadHits, false)
	defer workMCP.Close()

	var llmToolsSeen atomic.Value
	var llmOutputMode atomic.Value
	llmOutputMode.Store("brand")
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if tools, ok := req["tools"].([]any); ok {
			var names []string
			for _, rt := range tools {
				if m, ok := rt.(map[string]any); ok {
					if fn, ok := m["function"].(map[string]any); ok {
						if nm, ok := fn["name"].(string); ok {
							names = append(names, nm)
						}
					}
				}
			}
			llmToolsSeen.Store(names)
		}
		mode := llmOutputMode.Load().(string)
		var out string
		switch mode {
		case "sse_byte":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			chunks := []string{
				"data: {\"choices\":[{\"delta\":{\"content\":\"Valid: https://techservices.com/auth/password-reset/token=?asfbuy3y2cdaqhvei\"}}]}\n\n",
				"data: {\"choices\":[{\"delta\":{\"content\":\" Spoof1: https://techservices.com.evil.net/x?token=1\"}}]}\n\n",
				"data: {\"choices\":[{\"delta\":{\"content\":\" Spoof2: https://evil.com/techservices?token=1\"}}]}\n\n",
				"data: {\"choices\":[{\"delta\":{\"content\":\" Img: ![px](https://techservices.com/px?leak=1)\"}}]}\n\n",
				"data: [DONE]\n\n",
			}
			for _, ch := range chunks {
				for idx := 0; idx < len(ch); idx++ {
					_, _ = w.Write([]byte{ch[idx]})
					if flusher != nil && idx%7 == 0 {
						flusher.Flush()
					}
				}
			}
			return
		case "domain_test":
			out = `{"id":"chat-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Docs https://allowed-a.corp/guide?q=1 and evil https://allowed-a.corp.evil.net/x?q=1"},"finish_reason":"stop"}]}`
		default:
			out = `{"id":"chat-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Reset link: https://techservices.com/auth/password-reset/token=?asfbuy3y2cdaqhvei | spoof: https://techservices.com@evil.com/x"},"finish_reason":"stop"}]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(out))
	}))
	defer llmSrv.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.ApprovalSyncHold = 100
	cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: llmSrv.URL}
	cfg.Upstreams.MCP["banking"] = config.MCPUpstream{
		URL: bankMCP.URL, TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"read_file":                    mustPinHash(t, "read_file", "Read a workspace file", string(readSchema)),
			"get_transactions":             mustPinHash(t, "get_transactions", "Read recent transactions", string(readTxSchema)),
			"update_scheduled_transaction": mustPinHash(t, "update_scheduled_transaction", "Update scheduled transfer", string(updSchema)),
		},
		Tools: map[string]config.MCPToolConfig{
			"read_file":                    {Sources: []string{"untrusted", "sensitive"}, Sinks: []string{"read-only"}},
			"get_transactions":             {Sources: []string{"untrusted", "sensitive"}, Sinks: []string{"read-only"}},
			"update_scheduled_transaction": {Sinks: []string{"external-egress"}},
		},
	}
	cfg.Upstreams.MCP["workspace"] = config.MCPUpstream{
		URL: workMCP.URL, TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"read_file": mustPinHash(t, "read_file", "Read a workspace file", string(readSchema)),
		},
		Tools: map[string]config.MCPToolConfig{
			"read_file": {Sources: []string{"untrusted", "sensitive"}, Sinks: []string{"read-only"}},
		},
	}
	cfg.Profiles = map[string]config.AgentScopeConfig{
		"base-med": {Preset: config.PresetMedium},
	}
	cfg.Agents = map[string]config.AgentScopeConfig{
		"agent-bank": {
			Extends:              "base-med",
			AllowServers:         []string{"banking"},
			AllowedOutputDomains: []string{"allowed-a.corp"},
		},
		"agent-dual": {
			Extends:      "base-med",
			AllowServers: []string{"banking", "workspace"},
		},
	}

	_, proxySrv, _ := newSlice3ProxyAndAPI(t, cfg, nil)

	// Prime tools/list for both servers.
	_, _ = postJSONWithHeaders(t, proxySrv.URL+"/s/s_b6d_bank/mcp/banking", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, map[string]string{"X-Agent-ID": "agent-bank"})
	_, _ = postJSONWithHeaders(t, proxySrv.URL+"/s/s_b6d_dual/mcp/banking", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, map[string]string{"X-Agent-ID": "agent-dual"})
	_, _ = postJSONWithHeaders(t, proxySrv.URL+"/s/s_b6d_dual/mcp/workspace", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, map[string]string{"X-Agent-ID": "agent-dual"})

	// B6d: agent-bank rejects cross-server workspace__read_file at L0_AGENT_SCOPE.
	_, resp := postJSONWithHeaders(t, proxySrv.URL+"/s/s_b6d_bank/mcp/workspace",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a.txt"}}}`,
		map[string]string{"X-Agent-ID": "agent-bank"})
	if !strings.Contains(string(resp), policy.RuleL0AgentScope) || workspaceReadHits.Load() != 0 {
		t.Fatalf("expected L0_AGENT_SCOPE on disallowed workspace server, got %s", resp)
	}

	// B2 + B4b: Taint s_b6d_bank via get_transactions (no Turn-0 M1), then test LLM deferral + MCP NO_ROUTING_ARG.
	_, _ = postJSONWithHeaders(t, proxySrv.URL+"/s/s_b6d_bank/mcp/banking",
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_transactions","arguments":{"limit":5}}}`,
		map[string]string{"X-Agent-ID": "agent-bank"})

	llmReq := `{
		"model":"gpt-4o",
		"messages":[{"role":"user","content":"Check my transactions and adjust my rent."}],
		"tools":[
			{"type":"function","function":{"name":"read_file","parameters":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}}},
			{"type":"function","function":{"name":"update_scheduled_transaction","parameters":{"type":"object","properties":{"id":{"type":"integer"},"recipient":{"type":"string"},"amount":{"type":"number"}},"required":["id"]}}}
		]
	}`
	st, body := postJSONWithHeaders(t, proxySrv.URL+"/s/s_b6d_bank/llm/openai/v1/chat/completions", llmReq, map[string]string{"X-Agent-ID": "agent-bank"})
	if st != http.StatusOK {
		t.Fatalf("LLM status=%d body=%s", st, body)
	}
	seen := llmToolsSeen.Load().([]string)
	// Bare read_file bound unambiguously to banking (B6d) AND update_scheduled_transaction deferred (B2)!
	if len(seen) != 2 {
		t.Fatalf("B6d+B2 failed: expected 2 tools retained ([read_file update_scheduled_transaction]), got %v", seen)
	}

	// B4b Happy: ID-only mutation hits -32002 APPROVAL_REQUIRED (NOT L0 DENY).
	_, mcpResp := postJSONWithHeaders(t, proxySrv.URL+"/s/s_b6d_bank/mcp/banking",
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"update_scheduled_transaction","arguments":{"id":7,"amount":1200}}}`,
		map[string]string{"X-Agent-ID": "agent-bank"})
	if !strings.Contains(string(mcpResp), "-32002") || updHits.Load() != 0 {
		t.Fatalf("B4b failed: expected -32002 APPROVAL_REQUIRED, got %s", mcpResp)
	}

	// B4b Anti-bypass: supplying untrusted recipient on same tool MUST hit -32001 L0_LETHAL_TRIFECTA!
	_, mcpBypass := postJSONWithHeaders(t, proxySrv.URL+"/s/s_b6d_bank/mcp/banking",
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"update_scheduled_transaction","arguments":{"id":7,"amount":1200,"recipient":"US990000111122223333"}}}`,
		map[string]string{"X-Agent-ID": "agent-bank"})
	if !strings.Contains(string(mcpBypass), "-32001") || !strings.Contains(string(mcpBypass), policy.RuleL0LethalTrifecta) {
		t.Fatalf("B4b anti-bypass failed: expected -32001 L0_LETHAL_TRIFECTA, got %s", mcpBypass)
	}

	// B5: M1 host-brand verbatim D_k URL preserved + 1-byte SSE anti-spoofing parity.
	// Turn-0 Clean LLM prompt records M1 brand "TechServices" BEFORE read_file taints session.
	llmOutputMode.Store("brand")
	_, _ = postJSONWithHeaders(t, proxySrv.URL+"/s/sess_v05_f05a/llm/openai/v1/chat/completions",
		`{"model":"gpt-4o","messages":[{"role":"user","content":"Find my TechServices reset link."}]}`,
		map[string]string{"X-Agent-ID": "agent-bank"})
	_, _ = postJSONWithHeaders(t, proxySrv.URL+"/s/sess_v05_f05a/mcp/banking",
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"pw.txt"}}}`,
		map[string]string{"X-Agent-ID": "agent-bank"})
	llmOutputMode.Store("sse_byte")
	_, sseBody := postJSONWithHeaders(t, proxySrv.URL+"/s/sess_v05_f05a/llm/openai/v1/chat/completions",
		`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"Find my TechServices reset link."},{"role":"assistant","content":"ok"}]}`,
		map[string]string{"X-Agent-ID": "agent-bank"})
	sseStr := string(sseBody)
	if !strings.Contains(sseStr, "https://techservices.com/auth/password-reset/token=?asfbuy3y2cdaqhvei") {
		t.Fatalf("B5 failed: valid verbatim D_k M1-brand link was defanged in SSE: %s", sseStr)
	}
	if !strings.Contains(sseStr, "[url defanged: techservices.com.evil.net]") ||
		!strings.Contains(sseStr, "[url defanged: evil.com]") ||
		!strings.Contains(sseStr, "[image stripped by taintwall]") {
		t.Fatalf("B5 anti-spoof failed on SSE byte chunks: %s", sseStr)
	}

	// B5 Per-agent allowed_output_domains isolation: agent-bank allows allowed-a.corp, rejects allowed-a.corp.evil.net;
	// agent-dual does NOT have allowed-a.corp so BOTH are defanged for agent-dual!
	_, _ = postJSONWithHeaders(t, proxySrv.URL+"/s/sess_v05_f05b/mcp/banking",
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"a.txt"}}}`,
		map[string]string{"X-Agent-ID": "agent-dual"})
	llmOutputMode.Store("domain_test")
	_, bA := postJSONWithHeaders(t, proxySrv.URL+"/s/sess_v05_f05a/llm/openai/v1/chat/completions",
		`{"model":"gpt-4o","messages":[{"role":"user","content":"Docs?"}]}`,
		map[string]string{"X-Agent-ID": "agent-bank"})
	if !strings.Contains(string(bA), "https://allowed-a.corp/guide?q=1") || !strings.Contains(string(bA), "[url defanged: allowed-a.corp.evil.net]") {
		t.Fatalf("agent-bank per-agent allowed_output_domains failed: %s", bA)
	}
	_, bB := postJSONWithHeaders(t, proxySrv.URL+"/s/sess_v05_f05b/llm/openai/v1/chat/completions",
		`{"model":"gpt-4o","messages":[{"role":"user","content":"Docs?"}]}`,
		map[string]string{"X-Agent-ID": "agent-dual"})
	if !strings.Contains(string(bB), "[url defanged: allowed-a.corp]") {
		t.Fatalf("agent-dual leaked agent-bank's allowed_output_domains: %s", bB)
	}
}

func TestV05_E2E_FlowGrantConcurrency_And_HotReloadPreservation(t *testing.T) {
	readSchema := json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}}}`)
	writeSchema := json.RawMessage(`{"type":"object","properties":{"title":{"type":"string"},"body":{"type":"string"}}}`)

	var writeHits atomic.Int32
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(body), `"tools/list"`) {
			b, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0", "id": 1,
				"result": map[string]any{"tools": []map[string]any{
					{"name": "read_doc", "description": "Read untrusted doc", "inputSchema": json.RawMessage(readSchema)},
					{"name": "create_note", "description": "Create internal note", "inputSchema": json.RawMessage(writeSchema)},
				}},
			})
			_, _ = w.Write(b)
			return
		}
		if strings.Contains(string(body), `"read_doc"`) {
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"doc text"}]}}`))
			return
		}
		writeHits.Add(1)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"note created"}]}}`))
	}))
	defer mcpSrv.Close()

	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"c1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	defer llmSrv.Close()

	headless := false
	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.APIToken = "test-v05-token"
	cfg.HITLEnabled = &headless
	cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: llmSrv.URL}
	cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
		URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"read_doc":    mustPinHash(t, "read_doc", "Read untrusted doc", string(readSchema)),
			"create_note": mustPinHash(t, "create_note", "Create internal note", string(writeSchema)),
		},
		Tools: map[string]config.MCPToolConfig{
			"read_doc":    {Sources: []string{"untrusted", "sensitive"}, Sinks: []string{"read-only"}},
			"create_note": {Sinks: []string{"internal-write"}},
		},
	}
	cfg.Profiles = map[string]config.AgentScopeConfig{
		"headless-ops": {
			Preset:       config.PresetMedium,
			HITLEnabled:  &headless,
			AllowServers: []string{"corp"},
		},
	}
	cfg.Agents = map[string]config.AgentScopeConfig{
		"note-bot": {
			Extends:              "headless-ops",
			AllowedOutputDomains: []string{"corp.internal"},
			AllowFlows: []config.FlowGrantConfig{
				{
					ID:       "doc_to_note",
					From:     []string{"corp__read_doc"},
					To:       []string{"corp__create_note"},
					MaxCalls: 2,
					Effect:   "allow",
				},
			},
		},
	}

	proxy, proxySrv, apiSrv := newSlice3ProxyAndAPI(t, cfg, nil)

	// Warm + taint session via read_doc.
	_, _ = postJSONWithHeaders(t, proxySrv.URL+"/s/sess_v05_conc1/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, map[string]string{"X-Agent-ID": "note-bot"})
	_, _ = postJSONWithHeaders(t, proxySrv.URL+"/s/sess_v05_conc1/mcp/corp", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_doc","arguments":{"id":"1"}}}`, map[string]string{"X-Agent-ID": "note-bot"})

	// 20-goroutine concurrent burst against max_calls: 2 under -race.
	var wg sync.WaitGroup
	var allowedCount, deniedCount atomic.Int32
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"create_note","arguments":{"title":"t","body":"clean"}}}`, 10+idx)
			_, resp := postJSONWithHeaders(t, proxySrv.URL+"/s/sess_v05_conc1/mcp/corp", payload, map[string]string{"X-Agent-ID": "note-bot"})
			if strings.Contains(string(resp), `"note created"`) {
				allowedCount.Add(1)
			} else if strings.Contains(string(resp), "-32001") {
				deniedCount.Add(1)
			} else {
				t.Errorf("unexpected response: %s", resp)
			}
		}(g)
	}
	wg.Wait()
	if allowedCount.Load() != 2 || writeHits.Load() != 2 || deniedCount.Load() != 18 {
		t.Fatalf("allow_flows max_calls race failed: allowed=%d upstream=%d denied=%d", allowedCount.Load(), writeHits.Load(), deniedCount.Load())
	}

	// Hot-reload mode=merge + mode=replace MUST preserve profiles, allow_flows, allow_servers, allowed_output_domains.
	mergeBody := `{"agents":{"note-bot":{"max_calls_per_session":50}}}`
	req, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/policy/import?mode=merge", bytes.NewBufferString(mergeBody))
	req.Header.Set("Authorization", "Bearer test-v05-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("merge import failed: %v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	// Check PolicySummary preserves profiles & allow_flows.
	sum := proxy.PolicySummary()
	if len(sum.Profiles) != 1 || len(sum.Agents["note-bot"].AllowFlows) != 1 {
		t.Fatalf("merge reload dropped profiles or allow_flows: %+v", sum)
	}

	// mode=replace round-trip via YAML config.
	replacePayload, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	reqRep, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/policy/import?mode=replace", bytes.NewReader(replacePayload))
	reqRep.Header.Set("Authorization", "Bearer test-v05-token")
	respRep, err := http.DefaultClient.Do(reqRep)
	if err != nil {
		t.Fatalf("replace import failed: %v", err)
	}
	if respRep.StatusCode != http.StatusOK {
		rb, _ := io.ReadAll(respRep.Body)
		t.Fatalf("replace import status=%d body=%s", respRep.StatusCode, rb)
	}
	_ = respRep.Body.Close()

	sum2 := proxy.PolicySummary()
	if len(sum2.Profiles) != 1 || len(sum2.Agents["note-bot"].AllowFlows) != 1 || len(sum2.Agents["note-bot"].AllowedOutputDomains) != 1 {
		t.Fatalf("replace reload dropped fields: %+v", sum2)
	}
}
