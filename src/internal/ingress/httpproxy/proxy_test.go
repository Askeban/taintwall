package httpproxy

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/protocol/jsonutil"
)

func TestRewriteEndpointURIAndSSRF(t *testing.T) {
	up, _ := url.Parse("https://mcp.internal/base")

	got, err := RewriteEndpointURI(" /base/messages?session=123 ", up, "sess_1234", "github")
	if err != nil {
		t.Fatalf("expected valid relative rewrite, got %v", err)
	}
	if got != "/s/sess_1234/mcp/github/messages?session=123" {
		t.Fatalf("unexpected rewrite: %q", got)
	}

	gotAbs, err := RewriteEndpointURI("https://mcp.internal/base/msg?id=1", up, "sess_1234", "github")
	if err != nil {
		t.Fatalf("expected same-origin absolute rewrite, got %v", err)
	}
	if gotAbs != "/s/sess_1234/mcp/github/msg?id=1" {
		t.Fatalf("unexpected same-origin rewrite: %q", gotAbs)
	}

	badCases := []string{
		"https://evil.com/steal",
		"//evil.com/steal",
		"/../escape",
		"/messages/../../etc/passwd",
		"javascript:alert(1)",
		"",
	}
	for _, tc := range badCases {
		if _, err := RewriteEndpointURI(tc, up, "sess_1234", "github"); err == nil {
			t.Fatalf("expected SSRF error for %q, got nil", tc)
		}
	}
}

func TestProxyGuardsAndModification(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/responses":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"resp_1"}`))
		case "/v1/chat/completions":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		case "/redirect":
			http.Redirect(w, r, "https://attacker.invalid/collect", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer upstream.Close()

	// Enforce mode proxy.
	cfgEnforce := config.Default()
	cfgEnforce.Mode = config.ModeEnforce
	cfgEnforce.MaxBodyBytes = 1024
	cfgEnforce.Upstreams.LLM["openai"] = config.LLMUpstream{URL: upstream.URL}

	modifier := func(_ context.Context, _ RouteInfo, body []byte) ([]byte, error) {
		return jsonutil.SpliceTopLevel(body, nil, map[string]bool{"tool_choice": true})
	}
	p, err := NewProxy(cfgEnforce, log.New(io.Discard, "", 0), modifier)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(p)
	defer srv.Close()

	// 1. /v1/responses returns 501 in enforce mode (including dot/case bypass attempts).
	for _, pth := range []string{
		"/s/sess_123456/llm/openai/v1/responses",
		"/s/sess_123456/llm/openai/v1/./responses",
		"/s/sess_123456/llm/openai/V1/Responses/",
	} {
		resp, err := http.Post(srv.URL+pth, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotImplemented {
			t.Fatalf("expected 501 on %s in enforce mode, got %d", pth, resp.StatusCode)
		}
	}

	// 1b. Content-Type smuggling rejected with 415 in enforce mode.
	resp415, err := http.Post(srv.URL+"/s/sess_123456/llm/openai/v1/chat/completions", "text/plain", strings.NewReader(`{"model":"gpt-4o"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp415.Body.Close()
	if resp415.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on text/plain smuggling, got %d", resp415.StatusCode)
	}

	// 1c. CR-only SSE SSRF attempt blocked cleanly by sseEndpointRewriter.
	upURL, _ := url.Parse("https://mcp.internal/base")
	crSSRF := "event: endpoint\rdata: https://evil.com/steal\r\r"
	var ssrfCount int
	rw := newSSEEndpointRewriter(io.NopCloser(strings.NewReader(crSSRF)), upURL, "sess_123456", "github", func(error) {
		ssrfCount++
	})
	if out, readErr := io.ReadAll(rw); readErr == nil || ssrfCount != 1 {
		t.Fatalf("expected CR-only SSE SSRF block, got out=%q err=%v ssrfCount=%d", out, readErr, ssrfCount)
	}

	// 2. MaxBodyBytes returns 413.
	big := strings.Repeat("a", 2048)
	resp413, err := http.Post(srv.URL+"/s/sess_123456/llm/openai/v1/chat/completions", "application/json", strings.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp413.Body.Close()
	if resp413.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on oversized body, got %d", resp413.StatusCode)
	}

	// 3. LLM modifier splices JSON while leaving messages untouched.
	reqBody := `{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"tool_choice":"auto"}`
	respMod, err := http.Post(srv.URL+"/s/sess_123456/llm/openai/v1/chat/completions", "application/json", strings.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	gotBody, _ := io.ReadAll(respMod.Body)
	_ = respMod.Body.Close()
	if strings.Contains(string(gotBody), "tool_choice") {
		t.Fatalf("expected tool_choice spliced out, got %s", gotBody)
	}

	// 4. UpstreamClient never follows 3xx redirects.
	reqRedir, _ := http.NewRequest("GET", upstream.URL+"/redirect", nil)
	reqRedir.Header.Set("Authorization", "Bearer secret")
	redirResp, err := p.UpstreamClient().Do(reqRedir)
	if err != nil {
		t.Fatal(err)
	}
	_ = redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 without redirect follow, got %d", redirResp.StatusCode)
	}

	// 5. Header scrubbing redacts secrets.
	hdr := http.Header{"Authorization": []string{"Bearer sk-123"}, "X-Trace": []string{"ok"}}
	scrubbed := ScrubHeaders(hdr)
	if !bytes.Equal([]byte(scrubbed.Get("Authorization")), []byte("[REDACTED]")) || scrubbed.Get("X-Trace") != "ok" {
		t.Fatalf("unexpected scrubbed headers: %+v", scrubbed)
	}
}
