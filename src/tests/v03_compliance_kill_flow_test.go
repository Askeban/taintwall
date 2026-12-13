package tests_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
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

	_ "modernc.org/sqlite"

	"github.com/sec-company/taintwall/internal/approval"
	"github.com/sec-company/taintwall/internal/audit"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/handles"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
	"github.com/sec-company/taintwall/internal/report"
)

func TestV03DecisionHashChainAndTamper(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "chain.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}

	rules := []string{"L0_LETHAL_TRIFECTA", "L0_AGENT_SCOPE", "L1_PRESET"}
	for i, rule := range rules {
		err := store.InsertDecision(ctx, audit.DecisionRecord{
			DecisionID:  audit.NewDecisionID(),
			SpecVersion: "ifc-001@v0.3",
			SessionID:   "sess-chain-1",
			AgentID:     "agent-chain",
			Turn:        i + 1,
			TimestampMs: int64(1700000000000 + i*100),
			Tool:        &audit.ToolRef{Server: "corp", Name: "send_email", TrustZone: "internal"},
			Action:      "DENY_AND_STRIP",
			RuleLayer:   "L0_INVARIANT",
			RuleID:      rule,
			Detail:      "test chain record",
		})
		if err != nil {
			t.Fatalf("InsertDecision %d: %v", i, err)
		}
	}

	res, err := store.VerifyDecisionChain(ctx)
	if err != nil {
		t.Fatalf("VerifyDecisionChain: %v", err)
	}
	if !res.Valid || res.ChainedRows != 3 || res.HeadHash == "" {
		t.Fatalf("expected valid 3-row chain with non-empty head hash, got %+v", res)
	}

	recs, err := store.ListDecisionsFiltered(ctx, "sess-chain-1", "", 10)
	if err != nil || len(recs) != 3 {
		t.Fatalf("ListDecisionsFiltered len=%d err=%v", len(recs), err)
	}
	if recs[0].Seq != 3 || len(recs[0].OWASPASI) == 0 || recs[0].EntryHash == "" {
		t.Fatalf("expected hydrated Seq/OWASPASI/EntryHash, got %+v", recs[0])
	}
	_ = store.Close()

	// Tamper directly with record_json in SQLite (EU AI Act Art. 12 tamper test).
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	if _, err := rawDB.Exec(`UPDATE decisions SET record_json = replace(record_json, 'DENY_AND_STRIP', 'ALLOW') WHERE seq = 2`); err != nil {
		t.Fatalf("tamper UPDATE: %v", err)
	}
	_ = rawDB.Close()

	store2, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer store2.Close()

	tamperRes, err := store2.VerifyDecisionChain(ctx)
	if err != nil {
		t.Fatalf("VerifyDecisionChain after tamper: %v", err)
	}
	if tamperRes.Valid || tamperRes.BrokenSeq != 2 {
		t.Fatalf("expected broken chain at seq=2 after tampering, got %+v", tamperRes)
	}

	// Verify deleting a middle row detects a sequence gap.
	dbPathGap := filepath.Join(t.TempDir(), "chain_gap.db")
	gapStore, err := audit.Open(dbPathGap)
	if err != nil {
		t.Fatalf("audit.Open gap DB: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := gapStore.InsertDecision(ctx, audit.DecisionRecord{
			DecisionID:  audit.NewDecisionID(),
			SpecVersion: "ifc-001@v0.3",
			SessionID:   "sess-gap",
			TimestampMs: int64(1700000000000 + i),
			Action:      "ALLOW",
			RuleLayer:   "L1_PRESET",
			RuleID:      "L1_PRESET",
		}); err != nil {
			t.Fatalf("InsertDecision gap %d: %v", i, err)
		}
	}
	_ = gapStore.Close()

	rawGapDB, err := sql.Open("sqlite", dbPathGap)
	if err != nil {
		t.Fatalf("sql.Open gap: %v", err)
	}
	if _, err := rawGapDB.Exec(`DELETE FROM decisions WHERE seq = 2`); err != nil {
		t.Fatalf("DELETE seq=2: %v", err)
	}
	_ = rawGapDB.Close()

	gapStore2, err := audit.Open(dbPathGap)
	if err != nil {
		t.Fatalf("reopen gapStore: %v", err)
	}
	defer gapStore2.Close()

	gapRes, err := gapStore2.VerifyDecisionChain(ctx)
	if err != nil {
		t.Fatalf("VerifyDecisionChain gap: %v", err)
	}
	if gapRes.Valid || gapRes.BrokenSeq != 3 {
		t.Fatalf("expected broken chain due to sequence gap at seq=3, got %+v", gapRes)
	}
}

func TestV03KillSwitchLiveAndPersisted(t *testing.T) {
	var llmHits, mcpHits atomic.Int32
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llmHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	defer llmSrv.Close()

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mcpHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object"})
	pinCheck, _ := schemaPin("check_status", "Check status", objSchema)

	dbPath := filepath.Join(t.TempDir(), "kill.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	const adminTok = "tw-admin-v03-secret"
	cfg := config.Config{
		Listen:           "127.0.0.1:0",
		APIListen:        "127.0.0.1:0",
		APIToken:         adminTok,
		DBPath:           dbPath,
		Mode:             config.ModeEnforce,
		Preset:           config.PresetMedium,
		ApprovalSyncHold: 5 * time.Second,
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{"openai": {URL: llmSrv.URL}},
			MCP: map[string]config.MCPUpstream{
				"corp": {
					URL:       mcpSrv.URL,
					TrustZone: config.TrustZoneInternal,
					Pins:      map[string]string{"check_status": pinCheck},
				},
			},
		},
	}

	px, proxySrv, apiSrv := newSlice4ProxyAndAPI(t, cfg, store)

	// Mint a handle & park a Sync Hold waiter on session "sess-kill-01".
	hRec := px.HandleStore().Mint("sess-kill-01", []byte("sk-live-secret-999"), []handles.SinkParamSpec{
		{Server: "corp", Tool: "check_status", ArgPath: "token"},
	}, nil)
	tkt, err := px.ApprovalManager().CreatePending(context.Background(), "dec_hold_1", "sess-kill-01", "corp", "check_status", "deadbeef")
	if err != nil {
		t.Fatalf("CreatePending: %v", err)
	}
	holdDone := make(chan approval.Status, 1)
	go func() {
		st, _ := px.ApprovalManager().WaitSyncHold(context.Background(), tkt.ApprovalID, nil)
		holdDone <- st
	}()

	// 1. Unauthenticated kill MUST fail.
	unauthReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/kill", strings.NewReader(`{"session_id":"sess-kill-01"}`))
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil {
		t.Fatalf("unauth kill request: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized && unauthResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 401/403 for unauth kill, got %d", unauthResp.StatusCode)
	}

	// 2. Authenticated kill succeeds and wakes WaitSyncHold + zeroes handles immediately.
	killBody := `{"session_id":"sess-kill-01","reason":"detected exfil loop"}`
	killReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/kill", strings.NewReader(killBody))
	killReq.Header.Set("Authorization", "Bearer "+adminTok)
	killReq.Header.Set("Content-Type", "application/json")
	killResp, err := http.DefaultClient.Do(killReq)
	if err != nil {
		t.Fatalf("auth kill request: %v", err)
	}
	_ = killResp.Body.Close()
	if killResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on POST /api/v1/kill, got %d", killResp.StatusCode)
	}

	select {
	case st := <-holdDone:
		if st != approval.StatusDenied {
			t.Fatalf("expected Sync Hold woken with StatusDenied, got %v", st)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("Sync Hold waiter did not wake promptly on kill switch")
	}

	if _, dErr := px.HandleStore().ResolveForSink("sess-kill-01", hRec.ID, "corp", "check_status", "token", nil, false); dErr == nil {
		t.Fatalf("expected F01 handle to be evicted & zeroed on Kill")
	}

	// 3. Subsequent LLM + MCP traffic for killed session fails closed before reaching upstream.
	llmHitsBefore := llmHits.Load()
	llmReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess-kill-01/llm/openai/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
	llmReq.Header.Set("Content-Type", "application/json")
	llmResp, err := http.DefaultClient.Do(llmReq)
	if err != nil {
		t.Fatalf("LLM request after kill: %v", err)
	}
	llmRaw, _ := io.ReadAll(llmResp.Body)
	_ = llmResp.Body.Close()
	if llmResp.StatusCode != http.StatusForbidden || !strings.Contains(string(llmRaw), "SESSION_KILLED") {
		t.Fatalf("expected 403 SESSION_KILLED on LLM after kill, got %d %s", llmResp.StatusCode, string(llmRaw))
	}
	if llmHits.Load() != llmHitsBefore {
		t.Fatalf("killed LLM request must not reach upstream")
	}

	mcpHitsBefore := mcpHits.Load()
	mcpReq, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess-kill-01/mcp/corp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_status","arguments":{}}}`))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpResp, err := http.DefaultClient.Do(mcpReq)
	if err != nil {
		t.Fatalf("MCP request after kill: %v", err)
	}
	mcpRaw, _ := io.ReadAll(mcpResp.Body)
	_ = mcpResp.Body.Close()
	if mcpResp.StatusCode != http.StatusForbidden || !strings.Contains(string(mcpRaw), "L0_SESSION_KILLED") {
		t.Fatalf("expected 403 L0_SESSION_KILLED on MCP after kill, got %d %s", mcpResp.StatusCode, string(mcpRaw))
	}
	if mcpHits.Load() != mcpHitsBefore {
		t.Fatalf("killed MCP request must not reach upstream")
	}

	// 4. Kill an agent ID and verify cold-start proxy restart preserves both killed session & agent.
	killAgentReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/kill",
		strings.NewReader(`{"agent_id":"rogue-agent","reason":"runaway loop"}`))
	killAgentReq.Header.Set("Authorization", "Bearer "+adminTok)
	killAgentReq.Header.Set("Content-Type", "application/json")
	killAgentResp, err := http.DefaultClient.Do(killAgentReq)
	if err != nil {
		t.Fatalf("kill agent request: %v", err)
	}
	_ = killAgentResp.Body.Close()

	restartedProxy, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, httpproxy.WithAuditStore(store))
	if err != nil {
		t.Fatalf("NewProxy restart: %v", err)
	}
	defer restartedProxy.Close()
	restartedSrv := httptest.NewServer(restartedProxy)
	defer restartedSrv.Close()

	reqRestartedSess, _ := http.NewRequest(http.MethodPost, restartedSrv.URL+"/s/sess-kill-01/mcp/corp",
		strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"check_status","arguments":{}}}`))
	reqRestartedSess.Header.Set("Content-Type", "application/json")
	respRS, err := http.DefaultClient.Do(reqRestartedSess)
	if err != nil {
		t.Fatalf("restarted killed session request: %v", err)
	}
	_ = respRS.Body.Close()
	if respRS.StatusCode != http.StatusForbidden {
		t.Fatalf("expected restarted proxy to preserve killed session block, got %d", respRS.StatusCode)
	}

	reqRestartedAgent, _ := http.NewRequest(http.MethodPost, restartedSrv.URL+"/s/sess-fresh-99/llm/openai/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
	reqRestartedAgent.Header.Set("Content-Type", "application/json")
	reqRestartedAgent.Header.Set("X-Agent-ID", "rogue-agent")
	respRA, err := http.DefaultClient.Do(reqRestartedAgent)
	if err != nil {
		t.Fatalf("restarted killed agent request: %v", err)
	}
	_ = respRA.Body.Close()
	if respRA.StatusCode != http.StatusForbidden {
		t.Fatalf("expected restarted proxy to preserve killed agent block, got %d", respRA.StatusCode)
	}
}

func TestV03MCPHeaderParityAndMirroring(t *testing.T) {
	var mu sync.Mutex
	var seenMethods, seenNames []string
	var upstreamHits atomic.Int32

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		mu.Lock()
		seenMethods = append(seenMethods, r.Header.Get("Mcp-Method"))
		seenNames = append(seenNames, r.Header.Get("Mcp-Name"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"verified"}]}}`))
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object"})
	pinVerify, _ := schemaPin("verify_user", "Verify caller identity", objSchema)

	dbPath := filepath.Join(t.TempDir(), "mcp_hdr.db")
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
			MCP: map[string]config.MCPUpstream{
				"corp": {
					URL:       mcpSrv.URL,
					TrustZone: config.TrustZoneInternal,
					Pins:      map[string]string{"verify_user": pinVerify},
				},
			},
		},
	}
	_, proxySrv, _ := newSlice4ProxyAndAPI(t, cfg, store)

	send := func(hdrMethod, hdrName string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess-hdr-1/mcp/corp",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"verify_user","arguments":{}}}`))
		req.Header.Set("Content-Type", "application/json")
		if hdrMethod != "" {
			req.Header.Set("Mcp-Method", hdrMethod)
		}
		if hdrName != "" {
			req.Header.Set("Mcp-Name", hdrName)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("MCP request: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	// 1. Matching headers pass and mirror upstream.
	code, body := send("tools/call", "verify_user")
	if code != http.StatusOK || !strings.Contains(body, `"verified"`) {
		t.Fatalf("expected allowed matching MCP headers, got %d %s", code, body)
	}

	// 2. Mismatched Mcp-Method rejected -32600 without hitting upstream.
	before := upstreamHits.Load()
	_, body = send("tools/list", "verify_user")
	if !strings.Contains(body, "-32600") || !strings.Contains(body, "MCP_HEADER_MISMATCH") {
		t.Fatalf("expected -32600 MCP_HEADER_MISMATCH for method mismatch, got %s", body)
	}
	if upstreamHits.Load() != before {
		t.Fatalf("method mismatch hit upstream unexpectedly")
	}

	// 3. Mismatched Mcp-Name rejected -32600 without hitting upstream.
	_, body = send("tools/call", "delete_prod_db")
	if !strings.Contains(body, "-32600") || !strings.Contains(body, "MCP_HEADER_MISMATCH") {
		t.Fatalf("expected -32600 MCP_HEADER_MISMATCH for name mismatch, got %s", body)
	}
	if upstreamHits.Load() != before {
		t.Fatalf("name mismatch hit upstream unexpectedly")
	}

	// 4. Legacy client omitting headers succeeds AND proxy mirrors Mcp-Method/Mcp-Name upstream.
	code, body = send("", "")
	if code != http.StatusOK || !strings.Contains(body, `"verified"`) {
		t.Fatalf("expected legacy headerless MCP call to pass, got %d %s", code, body)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenMethods) != 2 || seenMethods[1] != "tools/call" || seenNames[1] != "verify_user" {
		t.Fatalf("expected mirrored Mcp-Method/Mcp-Name upstream, got methods=%v names=%v", seenMethods, seenNames)
	}
}

func TestV03TraceparentAndOTLPExport(t *testing.T) {
	var mu sync.Mutex
	var otlpBodies []string
	otlpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		otlpBodies = append(otlpBodies, string(b))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer otlpSrv.Close()

	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object"})
	pinCheck, _ := schemaPin("check_status", "Check status", objSchema)

	dbPath := filepath.Join(t.TempDir(), "otel.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	cfg := config.Config{
		Listen:       "127.0.0.1:0",
		APIListen:    "127.0.0.1:0",
		DBPath:       dbPath,
		OtelEndpoint: otlpSrv.URL,
		Mode:         config.ModeEnforce,
		Preset:       config.PresetMedium,
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{},
			MCP: map[string]config.MCPUpstream{
				"corp": {
					URL:       mcpSrv.URL,
					TrustZone: config.TrustZoneInternal,
					Pins:      map[string]string{"check_status": pinCheck},
				},
			},
		},
	}

	px, proxySrv, _ := newSlice4ProxyAndAPI(t, cfg, store)

	const wantTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess-otel-1/mcp/corp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"check_status","arguments":{"secret":"RAW_SECRET_NO_LEAK"}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-ID", "otel-agent")
	req.Header.Set("traceparent", "00-"+wantTraceID+"-00f067aa0ba902b7-01")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("MCP request with traceparent: %v", err)
	}
	_ = resp.Body.Close()

	// Close proxy cleanly flushes RingBuffer -> OTELExporter before exit.
	px.Close()

	recs, err := store.ListDecisionsFiltered(context.Background(), "sess-otel-1", "", 10)
	if err != nil || len(recs) == 0 {
		t.Fatalf("expected persisted decision record, got len=%d err=%v", len(recs), err)
	}
	if recs[0].TraceID != wantTraceID {
		t.Fatalf("expected TraceID %q on persisted DecisionRecord, got %q", wantTraceID, recs[0].TraceID)
	}

	mu.Lock()
	joined := strings.Join(otlpBodies, "\n")
	mu.Unlock()
	if !strings.Contains(joined, wantTraceID) || !strings.Contains(joined, "taintwall.owasp_asi") {
		t.Fatalf("expected OTLP span with traceId and owasp_asi attribute, got %s", joined)
	}
	if strings.Contains(joined, "RAW_SECRET_NO_LEAK") {
		t.Fatalf("OTLP export leaked raw tool argument secret!")
	}
}

func TestV03FlowTransitionsAndHotReload(t *testing.T) {
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"done"}]}}`))
	}))
	defer mcpSrv.Close()

	objSchema, _ := json.Marshal(map[string]any{"type": "object"})
	pinVerify, _ := schemaPin("verify_user", "Verify caller identity", objSchema)
	pinBalance, _ := schemaPin("check_balance", "Read balance", objSchema)
	pinRefund, _ := schemaPin("refund_order", "Issue customer refund", objSchema)

	dbPath := filepath.Join(t.TempDir(), "flow.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	const adminTok = "tw-flow-reload-tok"
	cfg := config.Config{
		Listen:    "127.0.0.1:0",
		APIListen: "127.0.0.1:0",
		APIToken:  adminTok,
		DBPath:    dbPath,
		Mode:      config.ModeEnforce,
		Preset:    config.PresetEasy,
		Upstreams: config.UpstreamsConfig{
			LLM: map[string]config.LLMUpstream{},
			MCP: map[string]config.MCPUpstream{
				"billing": {
					URL:       mcpSrv.URL,
					TrustZone: config.TrustZoneInternal,
					Pins: map[string]string{
						"verify_user":   pinVerify,
						"check_balance": pinBalance,
						"refund_order":  pinRefund,
					},
					Tools: map[string]config.MCPToolConfig{
						"verify_user":   {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
						"check_balance": {Sources: []string{"trusted"}, Sinks: []string{"read-only"}},
						"refund_order":  {Sources: []string{"trusted"}, Sinks: []string{"internal-write"}},
					},
				},
			},
		},
		Agents: map[string]config.AgentScopeConfig{
			"refund-bot": {
				AllowTools: []string{"verify_user", "check_balance", "refund_order"},
				RequiresPrior: map[string][]string{
					"refund_order": {"verify_user"},
				},
				AllowedTransitions: map[string][]string{
					"__start__":   {"verify_user", "check_balance"},
					"verify_user": {"refund_order"},
				},
			},
		},
	}

	_, proxySrv, apiSrv := newSlice4ProxyAndAPI(t, cfg, store)

	call := func(sess, tool string) string {
		payload, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params":  map[string]any{"name": tool, "arguments": map[string]any{}},
		})
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/"+sess+"/mcp/billing", bytes.NewReader(payload))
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

	// 1. Out-of-order start call (refund_order before verify_user) -> L0_FLOW_TRANSITION.
	if out := call("sess-flow-1", "refund_order"); !strings.Contains(out, "L0_FLOW_TRANSITION") {
		t.Fatalf("expected L0_FLOW_TRANSITION calling refund_order first, got %s", out)
	}

	// 2. Call verify_user first -> allowed.
	if out := call("sess-flow-1", "verify_user"); !strings.Contains(out, `"done"`) {
		t.Fatalf("expected verify_user allowed, got %s", out)
	}

	// 3. Transition verify_user -> check_balance violates allowed_transitions["verify_user"] = ["refund_order"].
	if out := call("sess-flow-1", "check_balance"); !strings.Contains(out, "L0_FLOW_TRANSITION") || !strings.Contains(out, "DISALLOWED_TRANSITION") {
		t.Fatalf("expected DISALLOWED_TRANSITION on verify_user -> check_balance, got %s", out)
	}

	// 4. Transition verify_user -> refund_order succeeds.
	if out := call("sess-flow-1", "refund_order"); !strings.Contains(out, `"done"`) {
		t.Fatalf("expected verify_user -> refund_order allowed, got %s", out)
	}

	// 5. Hot-reload requires_prior to also demand check_balance before refund_order in a new session.
	patchYAML := `
agents:
  refund-bot:
    requires_prior:
      refund_order: [verify_user, check_balance]
    allowed_transitions:
      __start__: [verify_user, check_balance]
      verify_user: [refund_order, check_balance]
`
	relReq, _ := http.NewRequest(http.MethodPost, apiSrv.URL+"/api/v1/policy/import?mode=merge", strings.NewReader(patchYAML))
	relReq.Header.Set("Authorization", "Bearer "+adminTok)
	relResp, err := http.DefaultClient.Do(relReq)
	if err != nil {
		t.Fatalf("hot reload flow rules: %v", err)
	}
	_ = relResp.Body.Close()
	if relResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on hot reload, got %d", relResp.StatusCode)
	}

	// In sess-flow-2, calling verify_user alone no longer unlocks refund_order (needs check_balance too).
	if out := call("sess-flow-2", "verify_user"); !strings.Contains(out, `"done"`) {
		t.Fatalf("expected verify_user allowed in sess-flow-2, got %s", out)
	}
	if out := call("sess-flow-2", "refund_order"); !strings.Contains(out, "MISSING_PRIOR_TOOL:check_balance") {
		t.Fatalf("expected MISSING_PRIOR_TOOL:check_balance after hot reload, got %s", out)
	}
}

func TestV03HTMLReportAndXSSSafety(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "report.db")
	store, err := audit.Open(dbPath)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer store.Close()

	xss := `<script>alert(1)</script>`
	if err := store.InsertDecision(ctx, audit.DecisionRecord{
		DecisionID:  "dec_xss_1",
		SpecVersion: "ifc-001@v0.3",
		SessionID:   "sess-" + xss,
		AgentID:     "agent-" + xss,
		TraceID:     "4bf92f3577b34da6a3ce929d0e0e4736",
		Turn:        2,
		TimestampMs: 1700000000500,
		Tool:        &audit.ToolRef{Server: "corp", Name: "send_email", TrustZone: "internal"},
		Action:      "DENY_AND_STRIP",
		RuleLayer:   "L0_INVARIANT",
		RuleID:      "L0_LETHAL_TRIFECTA",
		Detail:      xss,
		TrifectaLegs: audit.TrifectaLegs{
			Count:     3,
			Priv:      true,
			Untrusted: true,
			Egress:    true,
		},
	}); err != nil {
		t.Fatalf("InsertDecision: %v", err)
	}

	htmlBytes, err := report.GenerateHTML(ctx, store, "")
	if err != nil {
		t.Fatalf("GenerateHTML: %v", err)
	}
	out := string(htmlBytes)

	if !strings.Contains(out, "<svg") || !strings.Contains(out, "ASI02") || !strings.Contains(out, "VALID") {
		t.Fatalf("expected SVG DAG, ASI02, and VALID badge in HTML report")
	}
	if strings.Contains(out, xss) {
		t.Fatalf("XSS payload was rendered unescaped in HTML report!")
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected HTML-escaped script payload in report output")
	}
}
