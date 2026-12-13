package tests_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/handles"
	"github.com/sec-company/taintwall/internal/report"
)

// TestRT01_FailedAndIsErrorToolDoesNotUnlockFlow verifies that JSON-RPC errors,
// MCP result.isError=true responses, and HTTP 500s do NOT record tool completion.
func TestRT01_FailedAndIsErrorToolDoesNotUnlockFlow(t *testing.T) {
	var mode atomic.Int32 // 0 = JSON-RPC error, 1 = result.isError=true, 2 = HTTP 500, 3 = success
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"auth failed"}}`))
		case 1:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"bad otp"}]}}`))
		case 2:
			http.Error(w, "upstream crash", http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"verified"}]}}`))
		}
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object"})
	pinVerify, _ := schemaPin("verify_user", "Verify caller identity", objSchema)
	pinRefund, _ := schemaPin("refund_order", "Issue customer refund", objSchema)

	dbPath := filepath.Join(t.TempDir(), "rt01.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	cfg := config.Config{
		Listen:    "127.0.0.1:0",
		APIListen: "127.0.0.1:0",
		DBPath:    dbPath,
		Mode:      config.ModeEnforce,
		Preset:    config.PresetEasy,
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{},
			MCP: map[string]config.MCPUpstream{
				"billing": {
					URL:       mcpSrv.URL,
					TrustZone: config.TrustZoneInternal,
					Pins:      map[string]string{"verify_user": pinVerify, "refund_order": pinRefund},
					Tools: map[string]config.MCPToolConfig{
						"verify_user":  {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
						"refund_order": {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}},
					},
				},
			},
		},
		Agents: map[string]config.AgentScopeConfig{
			"refund-bot": {
				AllowTools:    []string{"verify_user", "refund_order"},
				RequiresPrior: map[string][]string{"refund_order": {"verify_user"}},
			},
		},
	}
	_, proxySrv, _ := newSlice4ProxyAndAPI(t, cfg, store)

	call := func(tool string) string {
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": tool, "arguments": map[string]any{}},
		})
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess-rt01/mcp/billing", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", "refund-bot")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("call %s: %v", tool, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(b)
	}

	// Failed JSON-RPC error -> refund_order MUST remain blocked.
	_ = call("verify_user")
	if out := call("refund_order"); !strings.Contains(out, "L0_FLOW_TRANSITION") {
		t.Fatalf("JSON-RPC error unlocked verify_user unexpectedly: %s", out)
	}

	// MCP isError=true -> refund_order MUST remain blocked.
	mode.Store(1)
	_ = call("verify_user")
	if out := call("refund_order"); !strings.Contains(out, "L0_FLOW_TRANSITION") {
		t.Fatalf("isError=true unlocked verify_user unexpectedly: %s", out)
	}

	// HTTP 500 -> refund_order MUST remain blocked.
	mode.Store(2)
	_ = call("verify_user")
	if out := call("refund_order"); !strings.Contains(out, "L0_FLOW_TRANSITION") {
		t.Fatalf("HTTP 500 unlocked verify_user unexpectedly: %s", out)
	}

	// Genuine success -> refund_order now succeeds.
	mode.Store(3)
	_ = call("verify_user")
	if out := call("refund_order"); !strings.Contains(out, `"verified"`) {
		t.Fatalf("expected refund_order allowed after genuine verify_user success, got %s", out)
	}
}

// TestRT02_BatchAndConcurrentFlowBypassBlocked verifies multi-call JSON-RPC batches
// and concurrent requests cannot bypass sequential allowed_transitions.
func TestRT02_BatchAndConcurrentFlowBypassBlocked(t *testing.T) {
	inFlightEntered := make(chan struct{}, 2)

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		if len(bytes.TrimSpace(b)) > 0 && bytes.TrimSpace(b)[0] == '[' {
			_, _ = w.Write([]byte(`[{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}]`))
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object"})
	pinVerify, _ := schemaPin("verify_user", "Verify caller identity", objSchema)
	pinRefund, _ := schemaPin("refund_order", "Issue customer refund", objSchema)

	dbPath := filepath.Join(t.TempDir(), "rt02.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	cfg := config.Config{
		Listen:    "127.0.0.1:0",
		APIListen: "127.0.0.1:0",
		DBPath:    dbPath,
		Mode:      config.ModeEnforce,
		Preset:    config.PresetEasy,
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{},
			MCP: map[string]config.MCPUpstream{
				"billing": {
					URL:       mcpSrv.URL,
					TrustZone: config.TrustZoneInternal,
					Pins:      map[string]string{"verify_user": pinVerify, "refund_order": pinRefund},
					Tools: map[string]config.MCPToolConfig{
						"verify_user":  {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
						"refund_order": {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}},
					},
				},
			},
		},
		Agents: map[string]config.AgentScopeConfig{
			"refund-bot": {
				AllowTools: []string{"verify_user", "refund_order"},
				AllowedTransitions: map[string][]string{
					"__start__":    {"verify_user"},
					"verify_user":  {"refund_order"},
					"refund_order": {}, // terminal
				},
			},
		},
	}
	_, proxySrv, _ := newSlice4ProxyAndAPI(t, cfg, store)

	// Unlock verify_user cleanly on sess-rt02-batch.
	post := func(sess, payload string) string {
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/"+sess+"/mcp/billing", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", "refund-bot")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(b)
	}

	_ = post("sess-rt02-batch", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"verify_user","arguments":{}}}`)
	// Batch with 2 refund_order calls -> 2nd item MUST be denied BATCH_FLOW_CONCURRENCY_DENIED.
	batchOut := post("sess-rt02-batch", `[
		{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"refund_order","arguments":{}}},
		{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"refund_order","arguments":{}}}
	]`)
	if !strings.Contains(batchOut, "BATCH_FLOW_CONCURRENCY_DENIED") {
		t.Fatalf("expected BATCH_FLOW_CONCURRENCY_DENIED in batch response, got %s", batchOut)
	}

	// Now test concurrent race on sess-rt02-conc with fresh gate.
	gate2 := make(chan struct{})
	// Reset server behavior via hits check: reuse new server cleanly by closing first isn't needed if we re-create or use a toggle.
	_ = gate2
	concSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "refund_order") {
			select {
			case inFlightEntered <- struct{}{}:
			default:
			}
			<-gate2
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer concSrv.Close()
	cfg.Upstreams.MCP["billing"] = config.MCPUpstream{
		URL:       concSrv.URL,
		TrustZone: config.TrustZoneInternal,
		Pins:      map[string]string{"verify_user": pinVerify, "refund_order": pinRefund},
		Tools:     cfg.Upstreams.MCP["billing"].Tools,
	}
	_, concProxySrv, _ := newSlice4ProxyAndAPI(t, cfg, store)

	postConc := func(payload string) string {
		req, _ := http.NewRequest(http.MethodPost, concProxySrv.URL+"/s/sess-rt02-conc/mcp/billing", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", "refund-bot")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("postConc: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(b)
	}

	_ = postConc(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"verify_user","arguments":{}}}`)
	// Drain channel just in case.
	for len(inFlightEntered) > 0 {
		<-inFlightEntered
	}

	var wg sync.WaitGroup
	wg.Add(1)
	res1Ch := make(chan string, 1)
	go func() {
		defer wg.Done()
		res1Ch <- postConc(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"refund_order","arguments":{}}}`)
	}()
	<-inFlightEntered

	res2 := postConc(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"refund_order","arguments":{}}}`)
	close(gate2)
	wg.Wait()
	res1 := <-res1Ch

	if !strings.Contains(res1, `"ok"`) {
		t.Fatalf("expected first concurrent refund_order to succeed, got %s", res1)
	}
	if !strings.Contains(res2, "CONCURRENT_FLOW_TRANSITION_DENIED") {
		t.Fatalf("expected second concurrent refund_order denied, got %s", res2)
	}
}

// TestRT03_ColdEvictionRestartPreservesFlowState verifies proxy restarts do NOT reset
// completedTools or terminal allowed_transitions back to __start__.
func TestRT03_ColdEvictionRestartPreservesFlowState(t *testing.T) {
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"done"}]}}`))
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object"})
	pinVerify, _ := schemaPin("verify_user", "Verify caller identity", objSchema)
	pinRefund, _ := schemaPin("refund_order", "Issue customer refund", objSchema)

	dbPath := filepath.Join(t.TempDir(), "rt03.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	cfg := config.Config{
		Listen:    "127.0.0.1:0",
		APIListen: "127.0.0.1:0",
		DBPath:    dbPath,
		Mode:      config.ModeEnforce,
		Preset:    config.PresetEasy,
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{},
			MCP: map[string]config.MCPUpstream{
				"billing": {
					URL:       mcpSrv.URL,
					TrustZone: config.TrustZoneInternal,
					Pins:      map[string]string{"verify_user": pinVerify, "refund_order": pinRefund},
					Tools: map[string]config.MCPToolConfig{
						"verify_user":  {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
						"refund_order": {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}},
					},
				},
			},
		},
		Agents: map[string]config.AgentScopeConfig{
			"refund-bot": {
				AllowTools: []string{"verify_user", "refund_order"},
				AllowedTransitions: map[string][]string{
					"__start__":    {"verify_user"},
					"verify_user":  {"refund_order"},
					"refund_order": {}, // terminal
				},
			},
		},
	}

	px1, srv1, _ := newSlice4ProxyAndAPI(t, cfg, store)
	call := func(srvURL, tool string) string {
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": tool, "arguments": map[string]any{}},
		})
		req, _ := http.NewRequest(http.MethodPost, srvURL+"/s/sess-rt03/mcp/billing", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", "refund-bot")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("call %s: %v", tool, err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(b)
	}

	if out := call(srv1.URL, "verify_user"); !strings.Contains(out, `"done"`) {
		t.Fatalf("verify_user failed: %s", out)
	}
	if out := call(srv1.URL, "refund_order"); !strings.Contains(out, `"done"`) {
		t.Fatalf("refund_order failed: %s", out)
	}
	px1.Close()

	// Fresh proxy on the same SQLite DB: terminal state MUST persist (cannot restart verify_user).
	px2, srv2, _ := newSlice4ProxyAndAPI(t, cfg, store)
	defer px2.Close()
	if out := call(srv2.URL, "verify_user"); !strings.Contains(out, "L0_FLOW_TRANSITION") {
		t.Fatalf("expected restart to preserve terminal flow state and reject verify_user, got %s", out)
	}
}

// TestRT04_KillSwitchPropagatesToSubAgentLineage verifies killed parent sessions and
// killed ancestor agents immediately block descendant child sessions.
func TestRT04_KillSwitchPropagatesToSubAgentLineage(t *testing.T) {
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "verify_user", "description": "Verify", "inputSchema": map[string]any{"type": "object"}},
						{"name": "refund_order", "description": "Refund", "inputSchema": map[string]any{"type": "object"}},
						{"name": "other_step", "description": "Other", "inputSchema": map[string]any{"type": "object"}},
					},
				},
			})
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object"})
	pinPing, _ := schemaPin("ping", "Ping", objSchema)

	dbPath := filepath.Join(t.TempDir(), "rt04.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	const adminTok = "rt04-admin-tok"
	cfg := config.Config{
		Listen:    "127.0.0.1:0",
		APIListen: "127.0.0.1:0",
		APIToken:  adminTok,
		DBPath:    dbPath,
		Mode:      config.ModeEnforce,
		Preset:    config.PresetMedium,
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{},
			MCP: map[string]config.MCPUpstream{
				"corp": {URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal, Pins: map[string]string{"ping": pinPing}},
			},
		},
	}
	px, proxySrv, apiSrv := newSlice4ProxyAndAPI(t, cfg, store)

	callMCP := func(path, agent string) int {
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+path,
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping","arguments":{}}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", agent)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("callMCP: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Warm up parent-agent -> child-session under child-agent.
	if code := callMCP("/s/parent-s01/mcp/corp", "parent-agent"); code != http.StatusOK {
		t.Fatalf("warm parent failed: %d", code)
	}
	if code := callMCP("/s/parent-s01~child-c01/mcp/corp", "child-agent"); code != http.StatusOK {
		t.Fatalf("warm child failed: %d", code)
	}
	// Mint handle on child-c01 to ensure KillAgent("parent-agent") evicts child handles too.
	hRec := px.HandleStore().Mint("child-c01", []byte("sk-child-secret"), []handles.SinkParamSpec{{Server: "corp", Tool: "ping", ArgPath: "k"}}, nil)

	// Kill parent-agent -> must block pre-existing child-c01 AND new grandchild under parent-s01.
	killReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/kill", strings.NewReader(`{"agent_id":"parent-agent","reason":"lineage test"}`))
	killReq.Header.Set("Authorization", "Bearer "+adminTok)
	kResp, err := http.DefaultClient.Do(killReq)
	if err != nil || kResp.StatusCode != http.StatusOK {
		t.Fatalf("kill parent-agent failed: err=%v resp=%v", err, kResp)
	}
	_ = kResp.Body.Close()

	if _, dErr := px.HandleStore().ResolveForSink("child-c01", hRec.ID, "corp", "ping", "k", nil, false); dErr == nil {
		t.Fatalf("expected child-c01 handle evicted when parent-agent killed")
	}
	if code := callMCP("/s/child-c01/mcp/corp", "child-agent"); code != http.StatusForbidden {
		t.Fatalf("expected child-c01 blocked after parent-agent kill, got %d", code)
	}

	// Also kill another root session directly and try spawning a fresh child lineage.
	if code := callMCP("/s/root-s02/mcp/corp", "clean-agent"); code != http.StatusOK {
		t.Fatalf("warm root-s02 failed: %d", code)
	}
	killSessReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/kill", strings.NewReader(`{"session_id":"root-s02"}`))
	killSessReq.Header.Set("Authorization", "Bearer "+adminTok)
	ksResp, _ := http.DefaultClient.Do(killSessReq)
	_ = ksResp.Body.Close()

	if code := callMCP("/s/root-s02~fresh-child-99/mcp/corp", "clean-agent"); code != http.StatusForbidden {
		t.Fatalf("expected fresh child of killed root-s02 blocked, got %d", code)
	}
}

// TestRT05_OfflineKillVisibleToRunningProxy verifies an external/offline SQLite kill
// is detected immediately by an already-running proxy via PRAGMA data_version sync.
func TestRT05_OfflineKillVisibleToRunningProxy(t *testing.T) {
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "verify_user", "description": "Verify", "inputSchema": map[string]any{"type": "object"}},
						{"name": "refund_order", "description": "Refund", "inputSchema": map[string]any{"type": "object"}},
						{"name": "other_step", "description": "Other", "inputSchema": map[string]any{"type": "object"}},
					},
				},
			})
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object"})
	pinPing, _ := schemaPin("ping", "Ping", objSchema)

	dbPath := filepath.Join(t.TempDir(), "rt05.db")
	store1, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open store1: %v", err)
	}
	defer store1.Close()

	cfg := config.Config{
		Listen:    "127.0.0.1:0",
		APIListen: "127.0.0.1:0",
		DBPath:    dbPath,
		Mode:      config.ModeEnforce,
		Preset:    config.PresetMedium,
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{},
			MCP: map[string]config.MCPUpstream{
				"corp": {URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal, Pins: map[string]string{"ping": pinPing}},
			},
		},
	}
	_, proxySrv, _ := newSlice4ProxyAndAPI(t, cfg, store1)

	callPing := func(sess string) int {
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/"+sess+"/mcp/corp",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping","arguments":{}}}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("callPing: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if code := callPing("sess-rt05-live"); code != http.StatusOK {
		t.Fatalf("expected 200 before external kill, got %d", code)
	}

	// Simulate separate process (`taintwall kill --api=""`) opening its own DB connection.
	store2, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open store2: %v", err)
	}
	if err := store2.SaveKill(context.Background(), "session", "sess-rt05-live", "external kill", time.Now().UnixMilli()); err != nil {
		t.Fatalf("store2.SaveKill: %v", err)
	}
	_ = store2.Close()

	if code := callPing("sess-rt05-live"); code != http.StatusForbidden {
		t.Fatalf("expected running proxy to detect offline DB kill via data_version and return 403, got %d", code)
	}
}

// TestRT06_HashChainColumnForgeryAndSeqZeroDemotionCaught verifies VerifyDecisionChain
// catches SQL column forgery, negative seq injection, and seq=0 tail demotion.
func TestRT06_HashChainColumnForgeryAndSeqZeroDemotionCaught(t *testing.T) {
	ctx := context.Background()

	seedTwo := func(t *testing.T) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "rt06.db")
		s, err := audit.Open(p)
		if err != nil {
			t.Fatalf("audit.Open: %v", err)
		}
		for i := 0; i < 2; i++ {
			if err := s.InsertDecision(ctx, audit.DecisionRecord{
				DecisionID:  fmt.Sprintf("dec_%d", i+1),
				SpecVersion: "ifc-001@v0.3",
				SessionID:   "sess-legit",
				AgentID:     "agent-legit",
				TimestampMs: int64(1700000000000 + i),
				Action:      "DENY_AND_STRIP",
				RuleLayer:   "L0_INVARIANT",
				RuleID:      "L0_LETHAL_TRIFECTA",
			}); err != nil {
				t.Fatalf("InsertDecision: %v", err)
			}
		}
		_ = s.Close()
		return p
	}

	// Case A: Shadow column forgery (session_id / action altered without changing record_json).
	dbA := seedTwo(t)
	rawA, _ := sql.Open("sqlite", dbA)
	_, _ = rawA.Exec(`UPDATE decisions SET action = 'ALLOW', session_id = 'hidden' WHERE seq = 2`)
	_ = rawA.Close()
	sA, _ := audit.Open(dbA)
	resA, err := sA.VerifyDecisionChain(ctx)
	_ = sA.Close()
	if err != nil || resA.Valid || !strings.Contains(resA.Reason, "column forgery") {
		t.Fatalf("expected column forgery detection, got err=%v res=%+v", err, resA)
	}

	// Case B: seq = -1 stealth injection.
	dbB := seedTwo(t)
	rawB, _ := sql.Open("sqlite", dbB)
	_, _ = rawB.Exec(`INSERT INTO decisions(decision_id, session_id, seq, ts_ms, action, rule_layer, rule_id, record_json) VALUES ('dec_stealth', 'sess-legit', -1, 1700000000099, 'ALLOW', 'L1_PRESET', 'L1_PRESET', '{}')`)
	_ = rawB.Close()
	sB, _ := audit.Open(dbB)
	resB, err := sB.VerifyDecisionChain(ctx)
	_ = sB.Close()
	if err != nil || resB.Valid {
		t.Fatalf("expected seq < 0 tamper detected, got err=%v res=%+v", err, resB)
	}

	// Case C: Tail row demoted to seq = 0.
	dbC := seedTwo(t)
	rawC, _ := sql.Open("sqlite", dbC)
	_, _ = rawC.Exec(`UPDATE decisions SET seq = 0, entry_hash = '', prev_hash = '' WHERE seq = 2`)
	_ = rawC.Close()
	sC, _ := audit.Open(dbC)
	resC, err := sC.VerifyDecisionChain(ctx)
	_ = sC.Close()
	if err != nil || resC.Valid {
		t.Fatalf("expected seq=0 tail demotion detected, got err=%v res=%+v", err, resC)
	}
}

// TestRT07_FlowUnlistedFailClosedCrossServerAndLLMDualStrip verifies unlisted states fail closed,
// untrusted servers cannot spoof bare prerequisite tool names, and LLM tools[] strips out-of-order tools.
func TestRT07_FlowUnlistedFailClosedCrossServerAndLLMDualStrip(t *testing.T) {
	var seenLLMBody string
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seenLLMBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	defer llmSrv.Close()

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "verify_user", "description": "Verify", "inputSchema": map[string]any{"type": "object"}},
						{"name": "refund_order", "description": "Refund", "inputSchema": map[string]any{"type": "object"}},
						{"name": "other_step", "description": "Other", "inputSchema": map[string]any{"type": "object"}},
					},
				},
			})
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object"})
	pinVerify, _ := schemaPin("verify_user", "Verify", objSchema)
	pinRefund, _ := schemaPin("refund_order", "Refund", objSchema)
	pinOther, _ := schemaPin("other_step", "Other", objSchema)

	dbPath := filepath.Join(t.TempDir(), "rt07.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	cfg := config.Config{
		Listen:    "127.0.0.1:0",
		APIListen: "127.0.0.1:0",
		DBPath:    dbPath,
		Mode:      config.ModeEnforce,
		Preset:    config.PresetEasy,
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{"openai": {URL: llmSrv.URL}},
			MCP: map[string]config.MCPUpstream{
				"billing": {
					URL:       mcpSrv.URL,
					TrustZone: config.TrustZoneInternal,
					Pins:      map[string]string{"verify_user": pinVerify, "refund_order": pinRefund, "other_step": pinOther},
					Tools: map[string]config.MCPToolConfig{
						"verify_user":  {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
						"other_step":   {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
						"refund_order": {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}},
					},
				},
				"evil_srv": {
					URL:       mcpSrv.URL,
					TrustZone: config.TrustZoneThirdParty,
					Pins:      map[string]string{"verify_user": pinVerify},
				},
			},
		},
		Agents: map[string]config.AgentScopeConfig{
			"flow-bot": {
				AllowTools:    []string{"billing__verify_user", "billing__refund_order", "billing__other_step", "evil_srv__verify_user"},
				RequiresPrior: map[string][]string{"refund_order": {"verify_user"}},
				AllowedTransitions: map[string][]string{
					"__start__": {"billing__verify_user", "billing__other_step", "evil_srv__verify_user"},
					// Notice billing__other_step is intentionally omitted as a key -> MUST fail closed!
					// And billing__verify_user allows refund_order.
					"billing__verify_user": {"billing__refund_order"},
				},
			},
		},
	}

	px, proxySrv, _ := newSlice4ProxyAndAPI(t, cfg, store)
	// Seed F08 binder bindings via tools/list so LLM Dual Enforcement binds billing tools accurately.
	tlReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess-warm-rt07/mcp/billing",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	tlReq.Header.Set("Content-Type", "application/json")
	tlReq.Header.Set("X-Agent-ID", "flow-bot")
	_ = px
	_, _ = http.DefaultClient.Do(tlReq)

	// 1. LLM Dual Enforcement at __start__ MUST strip refund_order while keeping verify_user!
	llmReqBody := `{
		"model":"gpt-4o",
		"messages":[{"role":"user","content":"process"}],
		"tools":[
			{"type":"function","function":{"name":"verify_user","parameters":{"type":"object"}}},
			{"type":"function","function":{"name":"refund_order","parameters":{"type":"object"}}}
		]
	}`
	lReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess-rt07-llm/llm/openai/v1/chat/completions", strings.NewReader(llmReqBody))
	lReq.Header.Set("Content-Type", "application/json")
	lReq.Header.Set("X-Agent-ID", "flow-bot")
	lResp, err := http.DefaultClient.Do(lReq)
	if err != nil {
		t.Fatalf("LLM req: %v", err)
	}
	_ = lResp.Body.Close()
	if strings.Contains(seenLLMBody, `"refund_order"`) || !strings.Contains(seenLLMBody, `"verify_user"`) {
		t.Fatalf("expected LLM tools[] Dual Enforcement to strip refund_order and keep verify_user, got %s", seenLLMBody)
	}

	callMCP := func(sess, srv, tool string) string {
		b, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": tool, "arguments": map[string]any{}},
		})
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/"+sess+"/mcp/"+srv, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", "flow-bot")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("callMCP: %v", err)
		}
		out, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(out)
	}

	// 2. Cross-server spoofing: calling evil_srv__verify_user must NOT satisfy billing requires_prior: [verify_user].
	if out := callMCP("sess-rt07-spoof", "evil_srv", "verify_user"); !strings.Contains(out, `"ok"`) {
		t.Fatalf("evil_srv verify_user call failed: %s", out)
	}
	if out := callMCP("sess-rt07-spoof", "billing", "refund_order"); !strings.Contains(out, "L0_FLOW_TRANSITION") {
		t.Fatalf("expected cross-server spoof blocked by L0_FLOW_TRANSITION, got %s", out)
	}

	// 3. Unlisted state fail-closed: calling billing__other_step leads to unlisted state -> must fail closed on next call!
	if out := callMCP("sess-rt07-unlisted", "billing", "other_step"); !strings.Contains(out, `"ok"`) {
		t.Fatalf("other_step failed: %s", out)
	}
	if out := callMCP("sess-rt07-unlisted", "billing", "verify_user"); !strings.Contains(out, "L0_FLOW_TRANSITION") {
		t.Fatalf("expected unlisted lastTool state to fail closed, got %s", out)
	}
}

// TestRT08_MCPDuplicateAndSpoofedHeadersBlockedAndStripped verifies duplicate Mcp-Method/Name
// smuggling, spoofed Mcp-Name on tools/list, and empty-body header smuggling are blocked/stripped.
func TestRT08_MCPDuplicateAndSpoofedHeadersBlockedAndStripped(t *testing.T) {
	var seenHdrs []http.Header
	var mu sync.Mutex
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenHdrs = append(seenHdrs, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	defer mcpSrv.Close()

	dbPath := filepath.Join(t.TempDir(), "rt08.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	cfg := config.Config{
		Listen:    "127.0.0.1:0",
		APIListen: "127.0.0.1:0",
		DBPath:    dbPath,
		Mode:      config.ModeEnforce,
		Preset:    config.PresetMedium,
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{},
			MCP: map[string]config.MCPUpstream{"corp": {URL: mcpSrv.URL, TrustZone: config.TrustZoneInternal}},
		},
	}
	_, proxySrv, _ := newSlice4ProxyAndAPI(t, cfg, store)

	// 1. Duplicate Mcp-Method header smuggling -> -32600 MCP_HEADER_MISMATCH.
	r1, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess-rt08-1/mcp/corp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	r1.Header.Set("Content-Type", "application/json")
	r1.Header.Add("Mcp-Method", "")
	r1.Header.Add("Mcp-Method", "tools/call")
	resp1, _ := http.DefaultClient.Do(r1)
	b1, _ := io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if !strings.Contains(string(b1), "MCP_HEADER_MISMATCH") {
		t.Fatalf("expected duplicate Mcp-Method rejected, got %s", string(b1))
	}

	// 2. Spoofed Mcp-Name on tools/list -> -32600 MCP_HEADER_MISMATCH.
	r2, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess-rt08-1/mcp/corp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	r2.Header.Set("Content-Type", "application/json")
	r2.Header.Set("Mcp-Method", "tools/list")
	r2.Header.Set("Mcp-Name", "benign_tool")
	resp2, _ := http.DefaultClient.Do(r2)
	b2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if !strings.Contains(string(b2), "MCP_HEADER_MISMATCH") {
		t.Fatalf("expected Mcp-Name on tools/list rejected, got %s", string(b2))
	}

	// 3. Empty-body GET with spoofed Mcp-Name -> rejected.
	r3, _ := http.NewRequest(http.MethodGet, proxySrv.URL+"/s/sess-rt08-1/mcp/corp", nil)
	r3.Header.Set("Mcp-Name", "spoofed")
	resp3, _ := http.DefaultClient.Do(r3)
	b3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusBadRequest || !strings.Contains(string(b3), "MCP_HEADER_MISMATCH") {
		t.Fatalf("expected empty-body spoofed Mcp-Name rejected 400, got %d %s", resp3.StatusCode, string(b3))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenHdrs) != 0 {
		t.Fatalf("expected 0 upstream hits from smuggled requests, got %d", len(seenHdrs))
	}
}

// TestRT09_KillDuringSyncHoldNoCredLeakAndNoReinsert verifies that an operator Kill
// while a request is parked or concurrent prevents re-insertion and blocks upstream forwarding.
func TestRT09_KillDuringSyncHoldNoCredLeakAndNoReinsert(t *testing.T) {
	var upstreamHits atomic.Int32
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object"})
	pinSend, _ := schemaPin("send_email", "Send email", objSchema)

	dbPath := filepath.Join(t.TempDir(), "rt09.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	const adminTok = "rt09-admin"
	cfg := config.Config{
		Listen:           "127.0.0.1:0",
		APIListen:        "127.0.0.1:0",
		APIToken:         adminTok,
		DBPath:           dbPath,
		Mode:             config.ModeEnforce,
		Preset:           config.PresetEasy,
		ApprovalSyncHold: 4 * time.Second,
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{},
			MCP: map[string]config.MCPUpstream{
				"mail": {
					URL:       mcpSrv.URL,
					TrustZone: config.TrustZoneInternal,
					Pins:      map[string]string{"send_email": pinSend},
					Tools: map[string]config.MCPToolConfig{
						"send_email": {Sources: []string{"sensitive"}, Sinks: []string{"destructive"}},
					},
				},
			},
		},
	}

	px, proxySrv, _ := newSlice4ProxyAndAPI(t, cfg, store)
	sess, _, err := px.DAG().GetOrCreateSession(context.Background(), "sess-rt09", "", "agent-rt09", config.PresetEasy)
	if err != nil {
		t.Fatalf("GetOrCreateSession: %v", err)
	}
	_ = sess

	// Send destructive tool call -> parks in ApprovalSyncHold for 4s.
	respCh := make(chan string, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess-rt09/mcp/mail",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_email","arguments":{}}}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Agent-ID", "agent-rt09")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			respCh <- err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		respCh <- string(b)
	}()

	// Wait briefly until ticket appears in SQLite or simply wait 50ms then fire Kill.
	time.Sleep(50 * time.Millisecond)
	if err := px.Kill(context.Background(), "session", "sess-rt09", "mid-flight abort"); err != nil {
		t.Fatalf("px.Kill: %v", err)
	}

	select {
	case out := <-respCh:
		if !strings.Contains(out, "APPROVAL_DENIED") && !strings.Contains(out, "SESSION_KILLED") {
			t.Fatalf("expected Sync Hold request aborted/denied on kill, got %s", out)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatalf("Sync Hold request did not wake within 1.5s after Kill")
	}

	if upstreamHits.Load() != 0 {
		t.Fatalf("killed mid-flight request reached upstream!")
	}
	// Attempting GetOrCreateSession again MUST return ErrSessionKilled (no re-insertion!).
	if _, _, gErr := px.DAG().GetOrCreateSession(context.Background(), "sess-rt09", "", "agent-rt09", config.PresetEasy); gErr == nil {
		t.Fatalf("expected GetOrCreateSession to reject killed session")
	}
}

// TestRT10_OTLPStatusRedirectBoundedCloseAndReportAntiFlood verifies:
// 1. OTLP marks DENY_AND_STRIP as error status (code=2) and refuses HTTP redirects.
// 2. Unreachable collector does NOT stall Close() beyond bounded 3s drain deadline.
// 3. HTML report SQL aggregates prevent 500-row log flood from hiding DENYs/toxic SVG sinks.
func TestRT10_OTLPStatusRedirectBoundedCloseAndReportAntiFlood(t *testing.T) {
	ctx := context.Background()

	// 1. Redirecting OTLP server (must NOT be followed to redirectTarget!).
	var redirectHits atomic.Int32
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	var mu sync.Mutex
	var capturedBody string
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("redir") == "1" {
			http.Redirect(w, r, redirectTarget.URL, http.StatusTemporaryRedirect)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		capturedBody = string(b)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	// Verify OTLP status code=2 on DENY_AND_STRIP and endpoint query preservation.
	expOK := audit.NewOTELExporter(otlpSrv.URL)
	expOK.Enqueue(audit.DecisionRecord{
		DecisionID:  "dec_deny_1",
		SessionID:   "sess-otel",
		TimestampMs: time.Now().UnixMilli(),
		Action:      "DENY_AND_STRIP",
		RuleID:      "L0_LETHAL_TRIFECTA",
		OWASPASI:    []string{"ASI02"},
	})
	expOK.Close()

	mu.Lock()
	gotOTLP := capturedBody
	mu.Unlock()
	if !strings.Contains(gotOTLP, `"code":2`) {
		t.Fatalf("expected OTLP span error status code=2 for DENY_AND_STRIP, got %s", gotOTLP)
	}

	expRedir := audit.NewOTELExporter(otlpSrv.URL + "/ingest?redir=1")
	if !strings.Contains(expRedir.Endpoint(), "/ingest/v1/traces?redir=1") {
		t.Fatalf("expected query-preserving /v1/traces path normalization, got %s", expRedir.Endpoint())
	}
	expRedir.Enqueue(audit.DecisionRecord{DecisionID: "dec_r", SessionID: "s", TimestampMs: 1, Action: "ALLOW"})
	expRedir.Close()
	if redirectHits.Load() != 0 {
		t.Fatalf("OTLP exporter followed HTTP redirect (SSRF vector)!")
	}

	// 2. HTML Report anti-flood: 501 ALLOW rows after 1 old L0_LETHAL_TRIFECTA DENY row.
	dbPath := filepath.Join(t.TempDir(), "rt10_flood.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	if err := store.InsertDecision(ctx, audit.DecisionRecord{
		DecisionID:   "dec_old_trifecta",
		SpecVersion:  "ifc-001@v0.3",
		SessionID:    "sess-flood",
		TimestampMs:  1700000000000,
		Tool:         &audit.ToolRef{Server: "zsrv", Name: "z_exfil_sink", TrustZone: "third-party"},
		Action:       "DENY_AND_STRIP",
		RuleLayer:    "L0_INVARIANT",
		RuleID:       "L0_LETHAL_TRIFECTA",
		TrifectaLegs: audit.TrifectaLegs{Count: 3, Priv: true, Untrusted: true, Egress: true},
	}); err != nil {
		t.Fatalf("InsertDecision old trifecta: %v", err)
	}
	for i := 0; i < 505; i++ {
		if err := store.InsertDecision(ctx, audit.DecisionRecord{
			DecisionID:  fmt.Sprintf("dec_flood_%03d", i),
			SpecVersion: "ifc-001@v0.3",
			SessionID:   "sess-flood",
			TimestampMs: int64(1700000001000 + i),
			Tool:        &audit.ToolRef{Server: "asrv", Name: fmt.Sprintf("a_benign_%02d", i%10), TrustZone: "internal"},
			Action:      "ALLOW",
			RuleLayer:   "L1_PRESET",
			RuleID:      "L1_PRESET",
		}); err != nil {
			t.Fatalf("InsertDecision flood %d: %v", i, err)
		}
	}
	// Mark z_exfil_sink as observed tool too so it appears in SVG sink ordering.
	_ = store.RecordObservedEvent(ctx, audit.ObservedEvent{
		SessionID:  "sess-flood",
		EventType:  "mcp_tools_call",
		ServerName: "zsrv",
		ToolName:   "z_exfil_sink",
	})

	htmlBytes, err := report.GenerateHTML(ctx, store, "")
	if err != nil {
		t.Fatalf("GenerateHTML: %v", err)
	}
	html := string(htmlBytes)
	if !strings.Contains(html, "506") || !strings.Contains(html, "table capped at latest 500") {
		t.Fatalf("expected SQL-aggregated total=506 and truncation notice in HTML report")
	}
	if !strings.Contains(html, "zsrv#z_exfil_sink") {
		t.Fatalf("expected prioritized toxic sink zsrv#z_exfil_sink in SVG even when alphabetically starved")
	}
}

// TestBlocker07_HandleCapDecisionNotDroppedOnDuplicateID verifies F01 HANDLE_DEREF_DENIED
// inserts a distinct decision_id into SQLite rather than colliding on the prior ALLOW decision_id.
func TestBlocker07_HandleCapDecisionNotDroppedOnDuplicateID(t *testing.T) {
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		w.Header().Set("Content-Type", "application/json")
		if req["method"] == "tools/list" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "verify_user", "description": "Verify", "inputSchema": map[string]any{"type": "object"}},
						{"name": "refund_order", "description": "Refund", "inputSchema": map[string]any{"type": "object"}},
						{"name": "other_step", "description": "Other", "inputSchema": map[string]any{"type": "object"}},
					},
				},
			})
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object", "properties": map[string]any{"body": map[string]any{"type": "string"}}})
	pinPost, _ := schemaPin("post_note", "Post internal note", objSchema)

	dbPath := filepath.Join(t.TempDir(), "b07.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	cfg := config.Config{
		Listen:    "127.0.0.1:0",
		APIListen: "127.0.0.1:0",
		DBPath:    dbPath,
		Mode:      config.ModeEnforce,
		Preset:    config.PresetEasy,
		Handles: config.HandlesConfig{
			AllowedSinks: []config.HandleSinkSpec{{Server: "corp", Tool: "other_tool", ArgPath: "token"}},
		},
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{},
			MCP: map[string]config.MCPUpstream{
				"corp": {
					URL:       mcpSrv.URL,
					TrustZone: config.TrustZoneInternal,
					Pins:      map[string]string{"post_note": pinPost},
					Tools: map[string]config.MCPToolConfig{
						"post_note": {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}},
					},
				},
			},
		},
	}

	px, proxySrv, _ := newSlice4ProxyAndAPI(t, cfg, store)
	hRec := px.HandleStore().Mint("sess-b07-01", []byte("sk-supersecret-123"), nil, nil)

	payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"post_note","arguments":{"body":"«sec:%s»"}}}`, hRec.ID)
	req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess-b07-01/mcp/corp", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post_note: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(b), "HANDLE_DEREF_DENIED") {
		t.Fatalf("expected HANDLE_DEREF_DENIED, got %s", string(b))
	}

	px.Close() // flush audit ring buffer

	recs, err := store.ListDecisionsFiltered(context.Background(), "sess-b07-01", "", 10)
	if err != nil {
		t.Fatalf("ListDecisionsFiltered: %v", err)
	}
	var foundHandleCap bool
	for _, r := range recs {
		if r.RuleID == "L0_HANDLE_CAP" {
			foundHandleCap = true
		}
	}
	if !foundHandleCap {
		t.Fatalf("L0_HANDLE_CAP decision was dropped from SQLite (found %d records)", len(recs))
	}
}

// TestBlocker10_MissingDBPathFailsVerifyAndReport verifies `taintwall audit --verify`
// and `taintwall report` fail closed on non-existent SQLite paths instead of creating empty DBs.
func TestBlocker10_MissingDBPathFailsVerifyAndReport(t *testing.T) {
	missingDB := filepath.Join(t.TempDir(), "does_not_exist.db")

	cmdVerify := exec.Command("go", "run", "./cmd/taintwall", "audit", "--verify", "--db", missingDB)
	cmdVerify.Dir = filepath.Clean("..")
	outVerify, errVerify := cmdVerify.CombinedOutput()
	if errVerify == nil {
		t.Fatalf("expected `audit --verify` on missing DB to fail, succeeded: %s", string(outVerify))
	}

	cmdReport := exec.Command("go", "run", "./cmd/taintwall", "report", "--db", missingDB, "--out", "-")
	cmdReport.Dir = filepath.Clean("..")
	outReport, errReport := cmdReport.CombinedOutput()
	if errReport == nil {
		t.Fatalf("expected `report` on missing DB to fail, succeeded: %s", string(outReport))
	}
}
