# Slice 1 QA Report (`taintwall`)

*Author: `qa-tester` | Target: RFC-001 v0.2 Slice 1 | Test File: [`src/tests/slice1_e2e_test.go`](../../../src/tests/slice1_e2e_test.go)*

## Verdict

**QA PASS** (Live Host Run Verified — `go test -race -v ./...` + `BenchmarkSlice1_ProxyOverhead64KB` + `CGO_ENABLED=0` build)
- **All Unit + 6 Live Loopback TCP E2E Suites (`-race`):** **PASS** (0 failures).
- **256 KB E2E Proxy + Raw-Byte Splice Latency:** `p50 = 1.371 ms`, `p95 = 1.510 ms` (`< 2.0 ms` SLA met).
- **64 KB Proxy Overhead Benchmark (`BenchmarkSlice1_ProxyOverhead64KB-10`):** **`181,688 ns/op` (`~0.18 ms`)**, `341,425 B/op`, `242 allocs/op`.
- **Static Binary Build (`CGO_ENABLED=0 go build ./cmd/taintwall`):** **PASS**.

---

## Test Execution Matrix

| Suite | Status | Latency / Perf | Repro Command |
|---|---|---|---|
| `internal/config` unit tests (2 suites, `-race`) | **PASS** | — | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -v ./internal/config` |
| `internal/protocol/jsonutil` unit tests (2 suites, `-race`) | **PASS** | `1.052s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -v ./internal/protocol/jsonutil` |
| `internal/ingress/httpproxy` unit tests (5 suites, `-race`) | **PASS** | `1.583s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -v ./internal/ingress/httpproxy` |
| `BenchmarkSlice1_RawByteSplice256KB` | **PASS** | `151,711 ns/op` (`~0.152 ms`), `262,884 B/op`, `8 allocs/op` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -run='^$' -bench=BenchmarkSlice1_RawByteSplice256KB -benchmem ./tests` |
| `TestSlice1_LLM_SSEStreaming_OpenAIAndAnthropic` (`-race`) | **PASS** | `< 0.01s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -v ./tests -run TestSlice1_LLM_SSEStreaming_OpenAIAndAnthropic` |
| `TestSlice1_OpenAI_ResponsesGuard` (`-race`) | **PASS** | `< 0.01s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -v ./tests -run TestSlice1_OpenAI_ResponsesGuard` |
| `TestSlice1_MCP_StreamableHTTP` (`-race`) | **PASS** | `< 0.01s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -v ./tests -run TestSlice1_MCP_StreamableHTTP` |
| `TestSlice1_MCP_LegacySSE_RewriteAndSSRF` (`-race`) | **PASS** | `< 0.01s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -v ./tests -run TestSlice1_MCP_LegacySSE_RewriteAndSSRF` |
| `TestSlice1_RawByteSplicing_256KB_AndLatency` (`-race`) | **PASS** | `p50=1.371ms`, `p95=1.510ms` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -v ./tests -run TestSlice1_RawByteSplicing_256KB_AndLatency` |
| `TestSlice1_HygieneAndSafetyBounds` (`-race`) | **PASS** | `0.52s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -v ./tests -run TestSlice1_HygieneAndSafetyBounds` |
| `BenchmarkSlice1_ProxyOverhead64KB-10` | **PASS** | `181,688 ns/op` (`~0.18 ms`), `341,425 B/op`, `242 allocs/op` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -run='^$' -bench=BenchmarkSlice1_ProxyOverhead64KB -benchmem ./tests` |

---

## Coverage Summary (`src/tests/slice1_e2e_test.go`)

1. **OpenAI & Anthropic SSE Streaming (`TestSlice1_LLM_SSEStreaming_OpenAIAndAnthropic`):**
   - Channel-gated chunk-1 delivery before upstream EOF (`FlushInterval: -1`).
   - Upstream assertion that `Accept-Encoding: identity` overrides client `gzip, deflate, br`.
2. **OpenAI `/v1/responses` Guard (`TestSlice1_OpenAI_ResponsesGuard`):**
   - `enforce`: `501 Not Implemented` (`responses_api_unsupported`) on `/v1/responses`, `/v1/./responses`, `/V1/Responses`, `/V1/Responses/`, `/v1/responses/resp_123` with 0 upstream hits.
   - `observe`: passthrough `200 OK` and `unmonitored_responses_count` increment on `/api/v1/health`.
3. **MCP Streamable HTTP (`TestSlice1_MCP_StreamableHTTP`):**
   - Single JSON-RPC object, JSON-RPC batch array `[...]`, unbuffered SSE-framed `tools/call`, and `401 Unauthorized` + `WWW-Authenticate` OAuth challenge passthrough.
4. **Legacy MCP SSE (`TestSlice1_MCP_LegacySSE_RewriteAndSSRF`):**
   - Lineage-aware `event: endpoint` rewrite (`/s/root_sess_1~child_sess_1/mcp/github/...`) across LF, CRLF (`\r\n`), and CR-only (`\r`) lines + follow-up POST verification.
   - SSRF block (`https://evil.com/steal`, `//evil.com/steal`, `/../escape`, CR-only SSRF): closes stream without leaking payload and increments `ssrf_blocked_count` on `/api/v1/health`.
5. **Raw-Byte `tools[]` Splicing on >256 KB Payload (`TestSlice1_RawByteSplicing_256KB_AndLatency`):**
   - Verifies `bytes.Equal` 100% raw-byte preservation on `messages[]`, clean `tools`/`tool_choice` splicing & deletion, exact `Content-Length`, and `< 2 ms` p95 splice latency.
6. **Hygiene & Safety Bounds (`TestSlice1_HygieneAndSafetyBounds`):**
   - `max_body_bytes` `HTTP 413` (`enforce` & `observe`) + exact-boundary `200`.
   - Duplicate JSON keys rejected in `enforce` (`-32700` on MCP top-level/nested/batch; `400` on LLM top-level) and passed through in `observe`.
   - `CheckRedirect` 3xx non-follow (proxy passthrough + `UpstreamClient()`; 0 hits / no auth leak to redirect target).
   - `/api/v1/health` JSON contract + live `SESSION_CHURN_ALERT` emission after 20 single-turn MCP sessions.

## QA Notes (Code Inspection Observations — No `internal/` Edits Made)
- **LLM Nested Duplicate Keys:** `LocateTopLevelFields` checks duplicate keys at top-level depth on LLM requests (to avoid full `messages[]` unmarshaling), whereas `HasDuplicateKeys` checks all nesting depths on MCP payloads.
- **CR-Only SSE Lookahead (`mcp_sse.go`):** `readSSELine` performs a 1-byte `Peek(1)` after `\r` to distinguish `\r` from `\r\n`, so a CR-only `event: endpoint` on a keep-open stream resolves once the next byte or EOF arrives.
