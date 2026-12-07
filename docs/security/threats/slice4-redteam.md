# Slice 4 Red-Team Threat Model & Verification Report (`taintwall`)

*Author: `red-team-adversary` | Target: RFC-001 v0.3 Slice 4 (F01, F07, F11) | Verdict: **RED-TEAM PASS (All 3 Critical, 2 High Fixed & Verified)***

## 1. Attack PoC Suite (`src/tests/slice4_redteam_test.go`)

Verified with `GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v -run TestSlice4RedTeam ./tests/...` (**PASS**, 7/7 suites, 0 data races):

| # | Attack Surface | PoC Test | Round 1 | Round 2 (Final) |
|---|---|---|---|---|
| 1 | F01 Confused-Deputy (`jira.description`, `sql_select`) & Cross-Session Theft | `TestSlice4RedTeam_F01ConfusedDeputyAndCrossSession` | PASS | **PASS** |
| 2 | F01 Untrusted `«sec:` Delimiter Escape & JSON-Quote Breakout | `TestSlice4RedTeam_F01DelimiterAndJSONBreakout` | PASS | **PASS** |
| 3 | F01 Untrusted Host Pinning (top-level, nested `request.url`, multi-URL smuggling) | `TestSlice4RedTeam_F01UntrustedHostPinning` | FAIL (2 Critical) | **PASS** |
| 4 | F01 Reverse Secret Trie Echo Guard (200 result, JSON-RPC `.error`, HTTP 401, Streamable SSE) | `TestSlice4RedTeam_F01ReverseTrieEchoGuard` | FAIL (1 Critical, 1 High) | **PASS** |
| 5 | F07 Scanner Evasion (mixed plaintext + `\uXXXX` JSON escape) & Precision Corpus (`<0.1%`) | `TestSlice4RedTeam_F07ScannerEvasionAndPrecision` | FAIL (1 High) | **PASS** |
| 6 | F11 Mode B `gw_tok` JWT Downgrade (`none`/`HS256`/`RS256`), Expiry & `jti` Replay | `TestSlice4RedTeam_F11ModeBJWTAttacks` | PASS | **PASS** |
| 7 | F11 Mode B `CredentialBroker` Strictly Post-`ALLOW`, `gw_tok` Strip, `[]byte` Zeroing & 3xx Redirect Guard | `TestSlice4RedTeam_F11BrokerAndRedirectLeak` | PASS | **PASS** |

## 2. Findings & Remediation Verification

| Severity | Attack | Repro (test name) | Fix | Status |
|---|---|---|---|---|
| **Critical** | F01 nested URL host-pinning bypass (`{"request":{"url":"https://evil.com/steal"}}`) | `TestSlice4RedTeam_F01UntrustedHostPinning/NestedURLHostPinningBypass` | Recursive `extractAllDestHosts(args)` enforces `PinnedHosts` across all nested URL/host fields. | **FIXED & VERIFIED** |
| **Critical** | F01 multi-URL host-pinning smuggling (`url` pinned + `webhook_url` evil) | `TestSlice4RedTeam_F01UntrustedHostPinning/MultiURLSmugglingHostPinningBypass` | `ResolveForSink` checks 100% of extracted hosts; any unpinned host returns `HANDLE_DEREF_DENIED`. | **FIXED & VERIFIED** |
| **Critical** | F01 HTTP 401 error reflection bypass (`resp.StatusCode != http.StatusUnauthorized`) | `TestSlice4RedTeam_F01ReverseTrieEchoGuard/HTTP401ErrorReflection` | Removed 401 exclusion in `proxy.go` so all `>= 400` MCP errors run `RevirtualizeEchoes`. | **FIXED & VERIFIED** |
| **High** | F01 Streamable HTTP SSE `tools/call` echo bypass | `TestSlice4RedTeam_F01ReverseTrieEchoGuard/SSEToolCallResponse` | Added `VirtualizeSSECallData` in `withSSEPayloadInspector` for SSE `tools/call` streams. | **FIXED & VERIFIED** |
| **High** | F07 Stage-2 JSON-unescape skipped when Stage-1 matched another secret | `TestSlice4RedTeam_F07ScannerEvasionAndPrecision/MixedPlaintextAndJSONEscapedSecret` | Stage-2 `\uXXXX` pass in `VirtualizePayload` now always runs when `\u` is present. | **FIXED & VERIFIED** |
