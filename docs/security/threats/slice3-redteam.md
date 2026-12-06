# Slice 3 Red-Team Threat Model & Verification Report (`taintwall`)

*Author: `red-team-adversary` | Target: RFC-001 v0.3 Slice 3 / IFC-001 v0.2 | Verdict: **RED-TEAM PASS (All 3 Critical, 2 High, 1 Medium Fixed & Verified)***

## 1. Attack PoC Suite (`src/tests/slice3_redteam_test.go`)

Verified with `GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v -run TestSlice3RedTeam ./tests/...` (**PASS**, 9/9 suites, 15/15 subtests, 0 data races):

| # | Attack Surface | PoC Test | Round 1 | Round 2 (Final) |
|---|---|---|---|---|
| 1 | Dual-Enforcement Desync (Lethal Trifecta, forced `tool_choice`, empty `tools[]`, Anthropic stub, Rug-Pull LLM leak, CEL partial-eval isolation) | `TestSlice3RedTeam_DualEnforcementDesync` | FAIL (1 Critical) | **PASS** |
| 2 | F08 Name-Binder Evasion (alias, `mcp__` prefix, hyphenated, mutated schema, unbound Hard strip) | `TestSlice3RedTeam_F08NameBinderEvasion` | PASS | **PASS** |
| 3 | F06 Parallel Tool-Call TOCTOU Race & Barrier Timeout Fail-Closed | `TestSlice3RedTeam_F06ParallelTOCTOURace` | PASS | **PASS** |
| 4 | F04 Non-MCP `messages[]` Laundering (Medium auto-taint, Hard 403, JSON `\uXXXX` array escape) | `TestSlice3RedTeam_F04MessagesLaundering` | FAIL (1 Medium) | **PASS** |
| 5 | F05 Covert Output Exfil (Markdown/ref/autolink/provenance, `<svg><image>`, Mermaid SSE split, 1-byte URL SSE split, `>2048 B` overflow) | `TestSlice3RedTeam_F05OutputExfil` | FAIL (2 Critical, 1 High) | **PASS** |
| 6 | F10 Duplicate-Key `-32700`, JCS Args Mismatch, Approval Replay, Taint Non-Downgrade & API Token Gate | `TestSlice3RedTeam_F10ApprovalSmugglingAndReplay` | PASS | **PASS** |
| 7 | Sub-Agent Lineage Spoof (SQLite cold fallback, unknown parent Medium/Hard, depth > 8, pre-warmed child bypass) | `TestSlice3RedTeam_SubAgentLineageSpoof` | FAIL (1 High) | **PASS** |
| 8 | `cel-go` Layer-0 Non-Overridability, `CostLimit(1000)` Exhaustion & Runtime Error Fail-Closed | `TestSlice3RedTeam_CelGoCostAndFailClosed` | PASS | **PASS** |
| 9 | F12 Audit Ring-Buffer Overflow (`AUDIT_GAP_DETECTED` tombstone & `block` 503 backpressure) | `TestSlice3RedTeam_F12AuditRingBufferOverflow` | PASS | **PASS** |

## 2. Findings & Remediation Verification

| Severity | Attack | Repro (test name) | Fix | Status |
|---|---|---|---|---|
| **Critical** | Dual-enforcement desync: rug-pulled / Day-0 tool blocked on MCP (`-32001`) still passed through in LLM `tools[]`. | `TestSlice3RedTeam_DualEnforcementDesync/RugPulledToolStrippedFromLLM` | Added read-only `reg.ToolLayer0Status` and wired `UnpinnedOrDrift`/`Day0Poisoned` into `EnforceToolsSplice`. | **FIXED & VERIFIED** |
| **Critical** | F05 1-byte SSE URL split bypass (`"h"`/`"u"` omitted from holdback prefixes). | `TestSlice3RedTeam_F05OutputExfil/SSESplitURLAndBufferOverflow` | Added 1-byte prefix holdbacks (`"h"`, `"u"`, `"ur"`, backticks) in `output_fsm.go`. | **FIXED & VERIFIED** |
| **Critical** | F05 nested `<svg><image href=.../></svg>` leaked `<image>` URL under `Sensitive`. | `TestSlice3RedTeam_F05OutputExfil/NestedSVGImageExfilUnderSensitive` | Stripped full `<svg>...</svg>` / `<iframe>` / `<object>` blocks and `<image>` tags in `output_fsm.go`. | **FIXED & VERIFIED** |
| **High** | F05 chunk-split Mermaid fence (`"```mer"` + `"maid\n"`) and `click`/`themeCSS` directive bypass. | `TestSlice3RedTeam_F05OutputExfil/ChunkSplitMermaidBypass` | Buffered trailing fence prefixes and incomplete lines inside `inMermaid` up to `MaxOutputBuf`. | **FIXED & VERIFIED** |
| **High** | Sub-agent pre-warmed `Clean` child ignored tainted parent when later addressed as `/s/<parent>~<child>/`. | `TestSlice3RedTeam_SubAgentLineageSpoof/PreWarmedChildMustNotBypassParentTaint` | `DAG.GetOrCreateSession` monotonically joins `parentSID` state into existing cached sessions (and fails closed on DB/unknown-parent errors). | **FIXED & VERIFIED** |
| **Medium** | F04 `messages[]` secret-scan evasion via JSON `\uXXXX` escapes inside array content blocks. | `TestSlice3RedTeam_F04MessagesLaundering` | Unmarshals array content blocks in `tailscan.go` (`extractTextContent`) before Stage-1 secret scan. | **FIXED & VERIFIED** |
