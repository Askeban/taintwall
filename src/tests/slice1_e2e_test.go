package tests_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/api"
	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
)

const testVersion = "0.1.0-slice1-qa"

func newTestProxyAndAPI(t *testing.T, cfg config.Config, mod httpproxy.LLMRequestModifier) (*httpproxy.Proxy, *httptest.Server, *httptest.Server) {
	t.Helper()
	cfg.ApplyDefaults()
	p, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), mod)
	if err != nil {
		t.Fatalf("NewProxy failed: %v", err)
	}
	proxySrv := httptest.NewServer(p)
	apiSrv := httptest.NewServer(api.NewHandler(cfg, testVersion, p))
	t.Cleanup(func() {
		apiSrv.Close()
		proxySrv.Close()
	})
	return p, proxySrv, apiSrv
}

func fetchHealth(t *testing.T, apiURL string) map[string]any {
	t.Helper()
	resp, err := http.Get(apiURL + "/api/v1/health")
	if err != nil {
		t.Fatalf("GET /api/v1/health failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/health, got %d", resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode /api/v1/health JSON: %v", err)
	}
	return out
}

func TestSlice1_LLM_SSEStreaming_OpenAIAndAnthropic(t *testing.T) {
	t.Run("openai_chat_completions_sse_unbuffered", func(t *testing.T) {
		var gotAcceptEncoding atomic.Value
		chunk1Sent := make(chan struct{})
		releaseChunk2 := make(chan struct{})

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAcceptEncoding.Store(r.Header.Get("Accept-Encoding"))
			if r.URL.Path != "/v1/chat/completions" {
				http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)

			flusher, ok := w.(http.Flusher)
			if !ok {
				t.Errorf("upstream ResponseWriter does not implement http.Flusher")
				return
			}
			_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n")
			flusher.Flush()
			close(chunk1Sent)

			select {
			case <-releaseChunk2:
			case <-time.After(5 * time.Second):
				t.Errorf("timed out waiting to release chunk 2")
				return
			}

			_, _ = io.WriteString(w, "data: {\"id\":\"chatcmpl-1\",\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			flusher.Flush()
		}))
		defer upstream.Close()

		cfg := config.Default()
		cfg.Mode = config.ModeEnforce
		cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: upstream.URL}
		_, proxySrv, _ := newTestProxyAndAPI(t, cfg, nil)

		req, err := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess_openai_01/llm/openai/v1/chat/completions",
			strings.NewReader(`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept-Encoding", "gzip, deflate, br")

		resp, err := proxySrv.Client().Do(req)
		if err != nil {
			t.Fatalf("POST OpenAI SSE failed: %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}

		// Read chunk 1 BEFORE releaseChunk2 is closed to prove FlushInterval: -1.
		lineCh := make(chan string, 8)
		errCh := make(chan error, 1)
		go func() {
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				lineCh <- sc.Text()
			}
			errCh <- sc.Err()
			close(lineCh)
		}()

		<-chunk1Sent
		var firstChunkLines []string
		deadline := time.After(2 * time.Second)
	readFirst:
		for {
			select {
			case line, ok := <-lineCh:
				if !ok {
					t.Fatalf("stream closed prematurely before chunk 2; got %v, err=%v", firstChunkLines, <-errCh)
				}
				firstChunkLines = append(firstChunkLines, line)
				if strings.Contains(line, `"Hel"`) {
					break readFirst
				}
			case <-deadline:
				close(releaseChunk2)
				t.Fatalf("timed out waiting for unbuffered chunk 1 before EOF; proxy appears to buffer SSE")
			}
		}

		// Now release chunk 2 and consume rest of stream.
		close(releaseChunk2)
		var rest []string
		for line := range lineCh {
			rest = append(rest, line)
		}
		if scanErr := <-errCh; scanErr != nil {
			t.Fatalf("SSE read error: %v", scanErr)
		}

		joined := strings.Join(append(firstChunkLines, rest...), "\n")
		if !strings.Contains(joined, `"Hel"`) || !strings.Contains(joined, `"lo"`) || !strings.Contains(joined, `[DONE]`) {
			t.Fatalf("unexpected SSE output: %q", joined)
		}
		if ae, _ := gotAcceptEncoding.Load().(string); ae != "identity" {
			t.Fatalf("expected upstream Accept-Encoding=identity, got %q", ae)
		}
	})

	t.Run("anthropic_messages_sse_unbuffered", func(t *testing.T) {
		var gotAcceptEncoding atomic.Value
		chunk1Sent := make(chan struct{})
		releaseChunk2 := make(chan struct{})

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAcceptEncoding.Store(r.Header.Get("Accept-Encoding"))
			if r.URL.Path != "/v1/messages" {
				http.Error(w, "unexpected path "+r.URL.Path, http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)

			flusher := w.(http.Flusher)
			_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\"}\n\n")
			_, _ = io.WriteString(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"Sec\"}}\n\n")
			flusher.Flush()
			close(chunk1Sent)

			select {
			case <-releaseChunk2:
			case <-time.After(5 * time.Second):
				return
			}
			_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
			flusher.Flush()
		}))
		defer upstream.Close()

		cfg := config.Default()
		cfg.Mode = config.ModeEnforce
		cfg.Upstreams.LLM["anthropic"] = config.LLMUpstream{URL: upstream.URL}
		_, proxySrv, _ := newTestProxyAndAPI(t, cfg, nil)

		req, err := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess_anth_0001/llm/anthropic/v1/messages",
			strings.NewReader(`{"model":"claude-3-7-sonnet","stream":true,"max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept-Encoding", "gzip")

		resp, err := proxySrv.Client().Do(req)
		if err != nil {
			t.Fatalf("POST Anthropic SSE failed: %v", err)
		}
		defer resp.Body.Close()

		lineCh := make(chan string, 16)
		errCh := make(chan error, 1)
		go func() {
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				lineCh <- sc.Text()
			}
			errCh <- sc.Err()
			close(lineCh)
		}()

		<-chunk1Sent
		var firstLines []string
		deadline := time.After(2 * time.Second)
	waitDelta:
		for {
			select {
			case line, ok := <-lineCh:
				if !ok {
					t.Fatalf("anthropic stream closed before chunk 2: %v, err=%v", firstLines, <-errCh)
				}
				firstLines = append(firstLines, line)
				if strings.Contains(line, `"Sec"`) {
					break waitDelta
				}
			case <-deadline:
				close(releaseChunk2)
				t.Fatalf("timed out waiting for unbuffered Anthropic SSE delta before EOF")
			}
		}

		close(releaseChunk2)
		var rest []string
		for line := range lineCh {
			rest = append(rest, line)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("anthropic SSE read error: %v", err)
		}

		joined := strings.Join(append(firstLines, rest...), "\n")
		if !strings.Contains(joined, "event: message_start") || !strings.Contains(joined, "event: message_stop") {
			t.Fatalf("unexpected Anthropic SSE output: %q", joined)
		}
		if ae, _ := gotAcceptEncoding.Load().(string); ae != "identity" {
			t.Fatalf("expected upstream Accept-Encoding=identity, got %q", ae)
		}
	})
}

func TestSlice1_OpenAI_ResponsesGuard(t *testing.T) {
	t.Run("enforce_blocks_with_501_including_path_bypasses", func(t *testing.T) {
		var upstreamHits atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		cfg := config.Default()
		cfg.Mode = config.ModeEnforce
		cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: upstream.URL}
		_, proxySrv, _ := newTestProxyAndAPI(t, cfg, nil)

		// POST /v1/responses (canonicalized) is now natively enforced; sub-paths fail closed 501.
		for _, pth := range []string{
			"/s/sess_resp_0001/llm/openai/v1/responses",
			"/s/sess_resp_0001/llm/openai/v1/./responses",
			"/s/sess_resp_0001/llm/openai/V1/Responses",
		} {
			resp, err := http.Post(proxySrv.URL+pth, "application/json", strings.NewReader(`{"model":"gpt-6.3-astra","input":"hi"}`))
			if err != nil {
				t.Fatalf("POST %s failed: %v", pth, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("path %s: expected 200 native responses adapter, got %d", pth, resp.StatusCode)
			}
		}
		upstreamHits.Store(0)

		paths := []string{
			"/s/sess_resp_0001/llm/openai/v1/responses/resp_123",
			"/s/sess_resp_0001/llm/openai/v1/./responses/resp_123",
			"/s/sess_resp_0001/llm/openai/V1/Responses/resp_123",
		}
		for _, pth := range paths {
			resp, err := http.Post(proxySrv.URL+pth, "application/json", strings.NewReader(`{"model":"gpt-4o","input":"hi"}`))
			if err != nil {
				t.Fatalf("POST %s failed: %v", pth, err)
			}
			var body struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
					Type    string `json:"type"`
				} `json:"error"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&body)
			_ = resp.Body.Close()

			if resp.StatusCode != http.StatusNotImplemented {
				t.Fatalf("path %s: expected 501, got %d", pth, resp.StatusCode)
			}
			if body.Error.Code != "responses_api_unsupported" {
				t.Fatalf("path %s: expected code responses_api_unsupported, got %q", pth, body.Error.Code)
			}
		}

		if upstreamHits.Load() != 0 {
			t.Fatalf("expected 0 upstream hits in enforce mode, got %d", upstreamHits.Load())
		}
	})

	t.Run("observe_passes_through_and_increments_health_counter", func(t *testing.T) {
		var upstreamHits atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"id":"resp_%d","path":%q}`, upstreamHits.Load(), r.URL.Path)
		}))
		defer upstream.Close()

		cfg := config.Default()
		cfg.Mode = config.ModeObserve
		cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: upstream.URL}
		_, proxySrv, apiSrv := newTestProxyAndAPI(t, cfg, nil)

		before := fetchHealth(t, apiSrv.URL)
		if got := before["unmonitored_responses_count"].(float64); got != 0 {
			t.Fatalf("expected initial unmonitored_responses_count=0, got %v", got)
		}

		for _, pth := range []string{
			"/s/sess_resp_0002/llm/openai/v1/responses/resp_123",
			"/s/sess_resp_0002/llm/openai/V1/Responses/resp_456",
		} {
			resp, err := http.Post(proxySrv.URL+pth, "application/json", strings.NewReader(`{"model":"gpt-4o","input":"hi"}`))
			if err != nil {
				t.Fatalf("POST %s failed: %v", pth, err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected 200 passthrough in observe mode on %s, got %d", pth, resp.StatusCode)
			}
		}

		if upstreamHits.Load() != 2 {
			t.Fatalf("expected 2 upstream hits in observe mode, got %d", upstreamHits.Load())
		}
		after := fetchHealth(t, apiSrv.URL)
		if got := after["unmonitored_responses_count"].(float64); got != 2 {
			t.Fatalf("expected unmonitored_responses_count=2, got %v", got)
		}
	})
}

func TestSlice1_MCP_StreamableHTTP(t *testing.T) {
	chunk1Sent := make(chan struct{})
	releaseChunk2 := make(chan struct{})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("expected Accept-Encoding=identity on MCP upstream, got %q", r.Header.Get("Accept-Encoding"))
		}

		switch r.URL.Path {
		case "/mcp-oauth":
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp", resource_metadata="https://mcp.example/.well-known/oauth-protected-resource"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		case "/mcp-sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)
			_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"progress\":50}}\n\n")
			flusher.Flush()
			close(chunk1Sent)
			select {
			case <-releaseChunk2:
			case <-time.After(5 * time.Second):
				return
			}
			_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"done\"}]}}\n\n")
			flusher.Flush()
			return
		}

		body, _ := io.ReadAll(r.Body)
		trimmed := bytes.TrimSpace(body)
		w.Header().Set("Content-Type", "application/json")
		if len(trimmed) > 0 && trimmed[0] == '[' {
			// Batch JSON-RPC response
			var reqs []map[string]any
			if err := json.Unmarshal(trimmed, &reqs); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			var resps []map[string]any
			for _, item := range reqs {
				resps = append(resps, map[string]any{
					"jsonrpc": "2.0",
					"id":      item["id"],
					"result":  map[string]any{"method": item["method"]},
				})
			}
			_ = json.NewEncoder(w).Encode(resps)
			return
		}

		var single map[string]any
		if err := json.Unmarshal(trimmed, &single); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      single["id"],
			"result": map[string]any{
				"tools": []map[string]string{
					{"name": "echo"},
					{"name": "long_op"},
				},
			},
		})
	}))
	defer upstream.Close()

	_, echoPin, err := jsonutil.CanonicalizeToolSchema("echo", "", nil)
	if err != nil {
		t.Fatalf("canonicalize echo pin: %v", err)
	}
	_, longOpPin, err := jsonutil.CanonicalizeToolSchema("long_op", "", nil)
	if err != nil {
		t.Fatalf("canonicalize long_op pin: %v", err)
	}

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Upstreams.MCP["srv"] = config.MCPUpstream{
		URL:       upstream.URL,
		TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"echo":    echoPin,
			"long_op": longOpPin,
		},
	}
	_, proxySrv, _ := newTestProxyAndAPI(t, cfg, nil)

	t.Run("single_json_response", func(t *testing.T) {
		resp, err := http.Post(proxySrv.URL+"/s/sess_mcp_0001/mcp/srv", "application/json",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if out["id"].(float64) != 1 {
			t.Fatalf("unexpected single response: %+v", out)
		}
	})

	t.Run("jsonrpc_batch_array", func(t *testing.T) {
		batch := `[{"jsonrpc":"2.0","id":10,"method":"tools/list"},{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"echo","arguments":{"q":"hello"}}}]`
		resp, err := http.Post(proxySrv.URL+"/s/sess_mcp_0001/mcp/srv", "application/json", strings.NewReader(batch))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected 200 for JSON-RPC batch, got %d: %s", resp.StatusCode, b)
		}
		var out []map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode batch response: %v", err)
		}
		if len(out) != 2 || out[0]["id"].(float64) != 10 || out[1]["id"].(float64) != 11 {
			t.Fatalf("unexpected batch response: %+v", out)
		}
	})

	t.Run("sse_framed_tools_call_response", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess_mcp_0001/mcp/srv/mcp-sse",
			strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"long_op","arguments":{}}}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Accept-Encoding", "gzip")

		resp, err := proxySrv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}

		lineCh := make(chan string, 16)
		errCh := make(chan error, 1)
		go func() {
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				lineCh <- sc.Text()
			}
			errCh <- sc.Err()
			close(lineCh)
		}()

		<-chunk1Sent
		var first []string
		deadline := time.After(2 * time.Second)
	waitPart1:
		for {
			select {
			case line, ok := <-lineCh:
				if !ok {
					t.Fatalf("MCP SSE stream closed early: %v, err=%v", first, <-errCh)
				}
				first = append(first, line)
				if strings.Contains(line, `"progress":50`) {
					break waitPart1
				}
			case <-deadline:
				close(releaseChunk2)
				t.Fatalf("timed out waiting for unbuffered MCP SSE event")
			}
		}

		close(releaseChunk2)
		var rest []string
		for line := range lineCh {
			rest = append(rest, line)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("MCP SSE read error: %v", err)
		}
		joined := strings.Join(append(first, rest...), "\n")
		if !strings.Contains(joined, `"done"`) {
			t.Fatalf("missing final SSE tools/call event: %q", joined)
		}
	})

	t.Run("401_unauthorized_www_authenticate_passthrough", func(t *testing.T) {
		resp, err := http.Post(proxySrv.URL+"/s/sess_mcp_0001/mcp/srv/mcp-oauth", "application/json",
			strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"tools/list"}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 passthrough, got %d", resp.StatusCode)
		}
		wantHdr := `Bearer realm="mcp", resource_metadata="https://mcp.example/.well-known/oauth-protected-resource"`
		if got := resp.Header.Get("WWW-Authenticate"); got != wantHdr {
			t.Fatalf("expected WWW-Authenticate %q, got %q", wantHdr, got)
		}
	})
}

func TestSlice1_MCP_LegacySSE_RewriteAndSSRF(t *testing.T) {
	var postedEndpoint atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/base/sse":
			mode := r.URL.Query().Get("case")
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)

			switch mode {
			case "lf":
				_, _ = io.WriteString(w, "event: endpoint\ndata: /base/messages?sessionId=lf1\n\n")
				flusher.Flush()
			case "crlf":
				_, _ = io.WriteString(w, "event: endpoint\r\ndata: /messages?sessionId=crlf1\r\n\r\n")
				flusher.Flush()
			case "cr":
				// Trailing keepalive ensures CR-only 1-byte lookahead resolves without waiting for EOF.
				_, _ = io.WriteString(w, "event: endpoint\rdata: /messages?sessionId=cr1\r\r: ok\r\n\r\n")
				flusher.Flush()
			case "ssrf_cross_origin":
				_, _ = io.WriteString(w, "event: endpoint\ndata: https://evil.com/steal\n\nevent: message\ndata: must_not_leak\n\n")
				flusher.Flush()
			case "ssrf_proto_rel":
				_, _ = io.WriteString(w, "event: endpoint\ndata: //evil.com/steal\n\n")
				flusher.Flush()
			case "ssrf_traversal":
				_, _ = io.WriteString(w, "event: endpoint\ndata: /../escape\n\n")
				flusher.Flush()
			case "ssrf_cr_only":
				_, _ = io.WriteString(w, "event: endpoint\rdata: https://evil.com/steal\r\r: tail\r")
				flusher.Flush()
			}
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/base/messages"):
			postedEndpoint.Store(r.URL.RequestURI())
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Upstreams.MCP["github"] = config.MCPUpstream{
		URL:       upstream.URL + "/base",
		TrustZone: config.TrustZoneInternal,
	}
	_, proxySrv, apiSrv := newTestProxyAndAPI(t, cfg, nil)

	t.Run("valid_endpoint_rewrites_and_roundtrip_post", func(t *testing.T) {
		cases := []struct {
			q        string
			wantData string
		}{
			{"lf", "/s/root_sess_1~child_sess_1/mcp/github/messages?sessionId=lf1"},
			{"crlf", "/s/root_sess_1~child_sess_1/mcp/github/messages?sessionId=crlf1"},
			{"cr", "/s/root_sess_1~child_sess_1/mcp/github/messages?sessionId=cr1"},
		}
		for _, tc := range cases {
			resp, err := http.Get(proxySrv.URL + "/s/root_sess_1~child_sess_1/mcp/github/sse?case=" + tc.q)
			if err != nil {
				t.Fatalf("GET sse?case=%s failed: %v", tc.q, err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("read sse?case=%s failed: %v", tc.q, err)
			}
			if !strings.Contains(string(body), "data: "+tc.wantData) {
				t.Fatalf("case %s: expected rewritten data %q in %q", tc.q, tc.wantData, string(body))
			}

			if tc.q == "lf" {
				postResp, err := http.Post(proxySrv.URL+tc.wantData, "application/json",
					strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
				if err != nil {
					t.Fatalf("POST to rewritten endpoint failed: %v", err)
				}
				_ = postResp.Body.Close()
				if postResp.StatusCode != http.StatusOK {
					t.Fatalf("expected 200 posting to rewritten endpoint, got %d", postResp.StatusCode)
				}
				if got, _ := postedEndpoint.Load().(string); got != "/base/messages?sessionId=lf1" {
					t.Fatalf("expected upstream to receive /base/messages?sessionId=lf1, got %q", got)
				}
			}
		}
	})

	t.Run("ssrf_blocked_closes_stream_and_increments_health", func(t *testing.T) {
		ssrfCases := []string{
			"ssrf_cross_origin",
			"ssrf_proto_rel",
			"ssrf_traversal",
			"ssrf_cr_only",
		}
		for i, c := range ssrfCases {
			resp, err := http.Get(proxySrv.URL + "/s/sess_ssrf_01/mcp/github/sse?case=" + c)
			if err != nil {
				// Immediate abort before/during read is acceptable as long as health counter incremented.
				health := fetchHealth(t, apiSrv.URL)
				if got := int(health["ssrf_blocked_count"].(float64)); got != i+1 {
					t.Fatalf("case %s: expected ssrf_blocked_count=%d after error %v, got %d", c, i+1, err, got)
				}
				continue
			}
			body, readErr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if strings.Contains(string(body), "evil.com") || strings.Contains(string(body), "escape") || strings.Contains(string(body), "must_not_leak") {
				t.Fatalf("case %s: SSRF payload leaked downstream! body=%q readErr=%v", c, string(body), readErr)
			}
			if readErr == nil && len(body) > 0 {
				t.Fatalf("case %s: expected stream abort or empty body on SSRF, got body=%q", c, string(body))
			}

			health := fetchHealth(t, apiSrv.URL)
			if got := int(health["ssrf_blocked_count"].(float64)); got != i+1 {
				t.Fatalf("case %s: expected ssrf_blocked_count=%d, got %d", c, i+1, got)
			}
		}
	})
}

func TestSlice1_RawByteSplicing_256KB_AndLatency(t *testing.T) {
	// Construct a >256 KB messages array with tricky formatting, whitespace,
	// escaped quotes/keywords, and Unicode to verify 0% re-serialization.
	chunk := `{"role":"user","content":"Review \"tools\": [{\"name\":\"drop_db\"}] & unicode \u2603 — ` +
		strings.Repeat("payload_padding_", 64) + `"}`
	var msgBuilder strings.Builder
	msgBuilder.WriteString("[\n  ")
	for i := 0; i < 240; i++ {
		if i > 0 {
			msgBuilder.WriteString(",\n  ")
		}
		msgBuilder.WriteString(chunk)
	}
	msgBuilder.WriteString("\n]")
	rawMessages := []byte(msgBuilder.String())
	if len(rawMessages) < 256*1024 {
		t.Fatalf("expected >= 256 KB messages payload, got %d bytes", len(rawMessages))
	}

	rawBody := []byte(fmt.Sprintf(
		`{"model":"gpt-4o","messages":%s,"tools":[{"type":"function","function":{"name":"read_doc"}},{"type":"function","function":{"name":"send_email"}}],"tool_choice":"auto","temperature":0.7000}`,
		string(rawMessages),
	))

	var upstreamReceived atomic.Value
	var upstreamContentLen atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamReceived.Store(b)
		upstreamContentLen.Store(r.ContentLength)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok","choices":[]}`))
	}))
	defer upstream.Close()

	// Modifier strips "send_email" from tools[] and removes "tool_choice".
	stripModifier := func(_ context.Context, _ httpproxy.RouteInfo, body []byte) ([]byte, error) {
		return jsonutil.SpliceTopLevel(
			body,
			map[string][]byte{
				"tools": []byte(`[{"type":"function","function":{"name":"read_doc"}}]`),
			},
			map[string]bool{
				"tool_choice": true,
			},
		)
	}

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: upstream.URL}
	_, proxySrv, _ := newTestProxyAndAPI(t, cfg, stripModifier)

	resp, err := http.Post(proxySrv.URL+"/s/sess_splice_1/llm/openai/v1/chat/completions", "application/json", bytes.NewReader(rawBody))
	if err != nil {
		t.Fatalf("POST 256KB payload failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	gotBytes, _ := upstreamReceived.Load().([]byte)
	if !json.Valid(gotBytes) {
		t.Fatalf("upstream received invalid JSON after splicing")
	}
	if upstreamContentLen.Load() != int64(len(gotBytes)) {
		t.Fatalf("Content-Length mismatch: header=%d body=%d", upstreamContentLen.Load(), len(gotBytes))
	}

	// Locate "messages" span in upstream body and verify 100% byte-for-byte identity.
	spans, err := jsonutil.LocateTopLevelFields(gotBytes)
	if err != nil {
		t.Fatalf("LocateTopLevelFields on upstream body failed: %v", err)
	}
	var gotMessages, gotTools []byte
	hasToolChoice := false
	for _, sp := range spans {
		switch sp.Key {
		case "messages":
			gotMessages = gotBytes[sp.ValueStart:sp.ValueEnd]
		case "tools":
			gotTools = gotBytes[sp.ValueStart:sp.ValueEnd]
		case "tool_choice":
			hasToolChoice = true
		}
	}
	if !bytes.Equal(gotMessages, rawMessages) {
		t.Fatalf("messages[] raw bytes were mutated during splice (orig len=%d, got len=%d)", len(rawMessages), len(gotMessages))
	}
	if hasToolChoice {
		t.Fatalf("expected tool_choice to be deleted")
	}
	if !bytes.Contains(gotTools, []byte(`"read_doc"`)) || bytes.Contains(gotTools, []byte(`"send_email"`)) {
		t.Fatalf("unexpected spliced tools: %s", gotTools)
	}
	if !bytes.Contains(gotBytes, []byte(`"temperature":0.7000`)) {
		t.Fatalf("expected untouched numeric formatting 0.7000 to be preserved verbatim")
	}

	// Verify deleting both "tools" and "tool_choice" (empty-tools guard) also preserves messages[] verbatim.
	noToolsOut, err := jsonutil.SpliceTopLevel(rawBody, nil, map[string]bool{
		"tools":       true,
		"tool_choice": true,
	})
	if err != nil {
		t.Fatalf("empty-tools splice failed: %v", err)
	}
	if !json.Valid(noToolsOut) || bytes.Contains(noToolsOut, []byte(`"tools"`)) || bytes.Contains(noToolsOut, []byte(`"tool_choice"`)) {
		t.Fatalf("expected both tools and tool_choice omitted cleanly")
	}
	if !bytes.Contains(noToolsOut, rawMessages) {
		t.Fatalf("messages[] raw bytes altered during empty-tools splice")
	}

	// Measure raw-byte splicing latency on >256 KB payload (50 runs, p95 < 2ms target).
	const runs = 50
	durations := make([]time.Duration, runs)
	for i := 0; i < runs; i++ {
		start := time.Now()
		spliced, err := stripModifier(context.Background(), httpproxy.RouteInfo{}, rawBody)
		durations[i] = time.Since(start)
		if err != nil || len(spliced) == 0 {
			t.Fatalf("splice run %d failed: %v", i, err)
		}
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p50 := durations[runs/2]
	p95 := durations[(runs*95)/100]
	t.Logf("256KB raw-byte splice latency (%d KB): p50=%v p95=%v", len(rawBody)/1024, p50, p95)
	sla := 2 * time.Millisecond
	if raceDetectorEnabled {
		sla = 25 * time.Millisecond
	}
	if p95 >= sla {
		t.Fatalf("256KB splice p95 %v exceeded <%v SLA", p95, sla)
	}
}

func TestSlice1_HygieneAndSafetyBounds(t *testing.T) {
	t.Run("max_body_bytes_413_enforce_and_observe", func(t *testing.T) {
		for _, mode := range []config.Mode{config.ModeEnforce, config.ModeObserve} {
			var upstreamHits atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				upstreamHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))

			cfg := config.Default()
			cfg.Mode = mode
			cfg.MaxBodyBytes = 1024
			cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: upstream.URL}
			cfg.Upstreams.MCP["srv"] = config.MCPUpstream{URL: upstream.URL, TrustZone: config.TrustZoneInternal}
			_, proxySrv, _ := newTestProxyAndAPI(t, cfg, nil)

			// 1025-byte body rejected with 413 on both LLM and MCP routes.
			oversized := strings.Repeat("x", 1025)
			for _, path := range []string{
				"/s/sess_bound_01/llm/openai/v1/chat/completions",
				"/s/sess_bound_01/mcp/srv",
			} {
				resp, err := http.Post(proxySrv.URL+path, "application/json", strings.NewReader(oversized))
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusRequestEntityTooLarge {
					t.Fatalf("mode=%s path=%s: expected 413, got %d", mode, path, resp.StatusCode)
				}
			}
			if upstreamHits.Load() != 0 {
				t.Fatalf("mode=%s: expected 0 upstream hits on 413, got %d", mode, upstreamHits.Load())
			}

			// Exact boundary (1024 bytes) valid JSON succeeds.
			padLen := 1024 - len(`{"model":"m","pad":""}`)
			exact := `{"model":"m","pad":"` + strings.Repeat("a", padLen) + `"}`
			respOK, err := http.Post(proxySrv.URL+"/s/sess_bound_01/llm/openai/v1/chat/completions", "application/json", strings.NewReader(exact))
			if err != nil {
				t.Fatal(err)
			}
			_ = respOK.Body.Close()
			if respOK.StatusCode != http.StatusOK {
				t.Fatalf("mode=%s: expected 200 at exact max_body_bytes, got %d", mode, respOK.StatusCode)
			}
			upstream.Close()
		}
	})

	t.Run("duplicate_json_keys_rejected_in_enforce", func(t *testing.T) {
		var upstreamHits atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer upstream.Close()

		cfg := config.Default()
		cfg.Mode = config.ModeEnforce
		cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: upstream.URL}
		cfg.Upstreams.MCP["srv"] = config.MCPUpstream{URL: upstream.URL, TrustZone: config.TrustZoneInternal}
		_, proxySrv, _ := newTestProxyAndAPI(t, cfg, nil)

		// MCP duplicate keys (top-level, nested, and inside batch array) -> HTTP 400 + JSON-RPC -32700.
		mcpDupPayloads := []string{
			`{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}`,
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t","arguments":{"k":"safe","k":"evil"}}}`,
			`[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"a":1,"a":2}}]`,
		}
		for _, payload := range mcpDupPayloads {
			resp, err := http.Post(proxySrv.URL+"/s/sess_dup_0001/mcp/srv", "application/json", strings.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			var rpcErr struct {
				JSONRPC string `json:"jsonrpc"`
				Error   struct {
					Code int `json:"code"`
				} `json:"error"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&rpcErr)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected 400 on MCP duplicate key %s, got %d", payload, resp.StatusCode)
			}
			if rpcErr.Error.Code != -32700 {
				t.Fatalf("expected JSON-RPC -32700, got %d", rpcErr.Error.Code)
			}
		}

		// LLM top-level duplicate key -> HTTP 400.
		respLLM, err := http.Post(proxySrv.URL+"/s/sess_dup_0001/llm/openai/v1/chat/completions", "application/json",
			strings.NewReader(`{"model":"gpt-4o","model":"gpt-4o-mini","messages":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = respLLM.Body.Close()
		if respLLM.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 on LLM duplicate key, got %d", respLLM.StatusCode)
		}

		if upstreamHits.Load() != 0 {
			t.Fatalf("expected 0 upstream hits on duplicate JSON keys in enforce mode, got %d", upstreamHits.Load())
		}

		// In observe mode, duplicate JSON keys log a warning and pass through.
		cfgObs := config.Default()
		cfgObs.Mode = config.ModeObserve
		cfgObs.Upstreams.MCP["srv"] = config.MCPUpstream{URL: upstream.URL, TrustZone: config.TrustZoneInternal}
		_, obsProxySrv, _ := newTestProxyAndAPI(t, cfgObs, nil)
		respObs, err := http.Post(obsProxySrv.URL+"/s/sess_dup_0002/mcp/srv", "application/json",
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/list"}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = respObs.Body.Close()
		if respObs.StatusCode != http.StatusOK || upstreamHits.Load() != 1 {
			t.Fatalf("expected observe mode duplicate key passthrough (200, 1 hit), got status=%d hits=%d",
				respObs.StatusCode, upstreamHits.Load())
		}
	})

	t.Run("check_redirect_3xx_non_follow_no_auth_leak", func(t *testing.T) {
		var redirectTargetHits atomic.Int32
		redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectTargetHits.Add(1)
			t.Errorf("redirect target unexpectedly hit with auth=%q", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
		}))
		defer redirectTarget.Close()

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, redirectTarget.URL+"/steal", http.StatusFound)
		}))
		defer upstream.Close()

		cfg := config.Default()
		cfg.Mode = config.ModeEnforce
		cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: upstream.URL}
		p, proxySrv, _ := newTestProxyAndAPI(t, cfg, nil)

		// 1) Proxy passes 302 through to client without proxy-side redirect follow.
		noFollowClient := &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/sess_redir_01/llm/openai/v1/chat/completions",
			strings.NewReader(`{"model":"gpt-4o","messages":[]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer top-secret-token")

		resp, err := noFollowClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("expected 302 passed through from proxy, got %d", resp.StatusCode)
		}

		// 2) Proxy's internal UpstreamClient refuses to follow 3xx and never sends Authorization to redirect target.
		directReq, _ := http.NewRequest(http.MethodGet, upstream.URL+"/redir", nil)
		directReq.Header.Set("Authorization", "Bearer top-secret-token")
		directResp, err := p.UpstreamClient().Do(directReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = directResp.Body.Close()
		if directResp.StatusCode != http.StatusFound {
			t.Fatalf("expected UpstreamClient to return 302 without following, got %d", directResp.StatusCode)
		}
		if redirectTargetHits.Load() != 0 {
			t.Fatalf("expected 0 hits on redirect target, got %d", redirectTargetHits.Load())
		}
	})

	t.Run("health_api_json_contract_and_churn_alerts", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		}))
		defer upstream.Close()

		cfg := config.Default()
		cfg.Mode = config.ModeObserve
		cfg.Preset = config.PresetMedium
		cfg.Upstreams.MCP["srv"] = config.MCPUpstream{URL: upstream.URL, TrustZone: config.TrustZoneThirdParty}
		_, proxySrv, apiSrv := newTestProxyAndAPI(t, cfg, nil)

		// Verify initial /api/v1/health schema & empty array (non-null).
		h0 := fetchHealth(t, apiSrv.URL)
		for _, key := range []string{
			"status", "version", "mode", "preset",
			"session_churn_alerts", "unmonitored_responses_count", "ssrf_blocked_count",
		} {
			if _, ok := h0[key]; !ok {
				t.Fatalf("missing key %q in /api/v1/health response: %+v", key, h0)
			}
		}
		if h0["status"] != "ok" || h0["version"] != testVersion || h0["mode"] != "observe" || h0["preset"] != "medium" {
			t.Fatalf("unexpected /api/v1/health metadata: %+v", h0)
		}
		alerts0, ok := h0["session_churn_alerts"].([]any)
		if !ok || len(alerts0) != 0 {
			t.Fatalf("expected empty non-null session_churn_alerts slice, got %#v", h0["session_churn_alerts"])
		}

		// Trigger F09 Session-Churn Canary (>=20 single-turn / MCP-only sessions for one agent).
		for i := 0; i < 20; i++ {
			sid := fmt.Sprintf("churn_sess_%04d", i)
			req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/s/"+sid+"/mcp/srv",
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Agent-ID", "qa-churn-agent")
			resp, err := proxySrv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
		}

		h1 := fetchHealth(t, apiSrv.URL)
		alerts1, ok := h1["session_churn_alerts"].([]any)
		if !ok || len(alerts1) != 1 {
			t.Fatalf("expected 1 session_churn_alert after 20 single-turn MCP sessions, got %#v", h1["session_churn_alerts"])
		}
		firstAlert := alerts1[0].(map[string]any)
		if firstAlert["agent_id"] != "qa-churn-agent" {
			t.Fatalf("expected alert agent_id=qa-churn-agent, got %v", firstAlert["agent_id"])
		}
	})
}

func BenchmarkSlice1_RawByteSplice256KB(b *testing.B) {
	msg := `{"role":"user","content":"` + strings.Repeat("benchmark_text_", 16) + `"}`
	msgs := "[" + strings.Repeat(msg+",", 950) + msg + "]"
	payload := []byte(`{"model":"gpt-4o","messages":` + msgs + `,"tools":[{"type":"function","function":{"name":"read_doc"}},{"type":"function","function":{"name":"send_email"}}],"tool_choice":"auto"}`)

	reps := map[string][]byte{
		"tools": []byte(`[{"type":"function","function":{"name":"read_doc"}}]`),
	}
	dels := map[string]bool{"tool_choice": true}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := jsonutil.SpliceTopLevel(payload, reps, dels)
		if err != nil || len(out) == 0 {
			b.Fatal(err)
		}
	}
}

func BenchmarkSlice1_ProxyOverhead64KB(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	defer upstream.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Upstreams.LLM["openai"] = config.LLMUpstream{URL: upstream.URL}
	mod := func(_ context.Context, _ httpproxy.RouteInfo, body []byte) ([]byte, error) {
		return jsonutil.SpliceTopLevel(body, nil, map[string]bool{"tool_choice": true})
	}
	p, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), mod)
	if err != nil {
		b.Fatal(err)
	}
	proxySrv := httptest.NewServer(p)
	defer proxySrv.Close()

	client := proxySrv.Client()
	payload := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"` + strings.Repeat("a", 60*1024) + `"}],"tool_choice":"auto"}`)
	targetURL := proxySrv.URL + "/s/bench_sess_01/llm/openai/v1/chat/completions"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := client.Post(targetURL, "application/json", bytes.NewReader(payload))
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b.Fatalf("unexpected status %d", resp.StatusCode)
		}
	}
}
