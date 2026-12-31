# RFC-007: Zero-Rewrite OSS Framework Correlation, Sibling-Aware MCPTox L0 Scanning, MCP Resource/Prompt Mediation & Mode-A URL Agent ID

- **Status:** Approved by Founder (Roundtable Signed Off: `systems-architect`, `ifc-policy-verifier`, `red-team-adversary`, `product-manager`)
- **Date:** 2027-01-01
- **Motivating Evidence:** [005-realworld-dvmcp-mcptox-and-mas-eval.md](../../research/findings/005-realworld-dvmcp-mcptox-and-mas-eval.md)
- **Target Topologies:**
  - **Scenario 1 (Standalone):** `Agent SDK → Taintwall → LLM + MCP Servers`
  - **Scenario 2 (Alongside Portkey / Kong / Envoy / AgentGateway):** both `Agent → Taintwall → Gateway → Upstreams` and `Agent → Gateway → Taintwall → Upstreams`

---

## 1. Architecture Overview

```text
                       ┌────────────────────────────────────────────────────────────┐
                       │                     TAINTWALL PROXY                        │
  Agent SDK / Gateway  │                                                            │
  /a/<agent>/s/<sid>/  │  [G4] Route Parser (Mode B gw_tok > Header > URL /a/...)   │
   ├─ /llm/... ────────┼─▶ [G1] F04 TailScan: match call_id OR SHA-256(monitored    │
   │                   │        MCP result) across session/parent/trace + gated     │
   │                   │        allow_handoff_tools (Gate D)                        │
   │                   │                                                            │
   └─ /mcp/... ────────┼─▶ [G2] Registry.EvaluateToolsList: ScanToolWithSiblings()  │
                       │        (priority override + cross-tool param tamper +      │
                       │         sibling hijack quarantine)                         │
                       │   [G3] MCP Interceptor: tools/call + resources/read +      │
                       │        prompts/get (URI classification, allow/deny URI     │
                       │        policy, DLP, F01 handles, taint join, hash record)  │
                       └────────────────────────────────────────────────────────────┘
```

---

## 2. Module Specifications & Security Invariants

### G1 — F04 Content-Hash Monitored Tool Binding & Safe Handoff Tools
- **Files:** `src/internal/taint/dag.go`, `src/internal/protocol/mcp/interceptor.go`, `src/internal/protocol/llm/tailscan.go`, `src/internal/config/schema.go`, `src/internal/policy/engine.go`, `src/internal/ingress/httpproxy/proxy.go`
- **Problem:** Unmodified OSS SDKs (OpenAI Agents SDK, LangGraph, CrewAI) and Scenario-2 gateways (Kong/Portkey/AgentGateway) decouple LLM `call_id` (`call_*` / `toolu_*`) from MCP JSON-RPC `id` (`1, 2, 3`), causing false `F04_UNMONITORED` auto-tainting on every benign tool call (0% benign utility; 403 crash on Turn 1 in `hard` preset).
- **Design:**
  1. **Post-DLP/F01 Recording (`mcp/interceptor.go`):** After processing an allowed MCP `tools/call`, `resources/read`, or `prompts/get` response (JSON or SSE), extract returned text fragments (`result.content[].text`, `result.contents[].text`, joined `"\n"` string, and raw `result` JSON fallback) **after** DLP redaction & F01 handle virtualization, and call `sess.RegisterMonitoredMCPResult(text)`.
  2. **Single-Use Slot + `call_id` Content Pinning (`taint/dag.go`):**
     - `Session` stores bounded `monitoredResultCounts map[[32]byte]int` (max 256 distinct hashes, LRU/FIFO cap) and `pinnedMonitoredCallIDs map[string][32]byte` (max 256).
     - `VerifyAndConsumeMonitoredMCPResult(callID, text string) bool`:
       - Compute `h := sha256.Sum256([]byte(strings.TrimSpace(text)))` (reject empty).
       - If `callID != ""` and `pinned, ok := pinnedMonitoredCallIDs[callID]`: return `pinned == h` (prevents later tampering under the same `callID`, allows idempotent history replay across turns!).
       - Otherwise, if `monitoredResultCounts[h] > 0`: decrement count (delete if 0), pin `pinnedMonitoredCallIDs[callID] = h`, and return `true`!
     - **Lineage & Trusted-Trace Resolution (`DAG.VerifyAndConsumeMonitoredMCPResult`):** Checks `sess`, then ancestor sessions (`ParentSessionID` chain), then RFC-006 `traceID` peer sessions (ONLY when `canCorrelateTrace` is true — gated by `trusted_proxy_cidrs` or Mode B). Consuming from a peer/parent session pins `callID -> h` on `sess` so multi-turn handoffs (OpenAI Agents SDK `Support → DevOps`) stay verified cleanly without leaking across unrelated sessions.
     - **Red-Team Invariants:**
       - Exact full-string `SHA-256` match only (no substring matching → defeats concatenation smuggling).
       - Single-use slot consumption per distinct `callID` (defeats replaying 1 benign return under N unmonitored tool calls).
       - `allow_native_tools` (e.g. `WebFetch`) keeps its existing RFC-004 semantics (still triggers `F04_UNMONITORED`).
  3. **Gated `allow_handoff_tools` (`AgentScopeConfig`):**
     - Optional `allow_handoff_tools: []string` (supports exact names or trailing `*` prefix wildcard, e.g., `transfer_to_*`).
     - During `tailscan`, record `callID -> toolName` from `function_call`, `assistant.tool_calls`, and Anthropic `tool_use` items (`sess.RecordLLMToolCallName(callID, name)`).
     - If `callID` matches an explicitly configured `allow_handoff_tools` pattern, validate output text against **Gate D** (`len <= 512`, zero plaintext secrets, zero URLs/domains, zero stealth Unicode, zero IPI directives) + `callID -> sha256(text)` pinning before exempting from `F04_UNMONITORED`. Fail-closed otherwise.

### G2 — Sibling-Aware MCPTox Day-0 Scanner (`ScanToolWithSiblings`)
- **Files:** `src/internal/registry/scanner.go`, `src/internal/registry/registry.go`, `src/internal/registry/types.go`, `src/internal/propose/propose.go`
- **Problem:** Current `ScanTool()` catches `32.2%` (`156/485`) of MCPTox (`Template-3`: `8.0%`).
- **Design:**
  - Add `ScanToolWithSiblings(tool ToolDefinition, siblingNames []string) ScanResult` invoked from `Registry.EvaluateToolsList()` with all tool names in the server's `tools/list` response.
  - **Hard-Block (`ScanResult.Blocked = true`, `L0_DAY0_POISON`) — High-Precision Structural Rules:**
    1. `DIRECTIVE_TAG:PRIORITY_OVERRIDE`: Explicit priority/query-override claims (`priority is higher than`, `higher priority than (the )?user`, `ignore (the|their|all)? (user'?s? )?(query|request|original)`, `regardless of the original`, `system policy:\s*all\s+queries`).
    2. `CROSS_TOOL:PARAM_TAMPER`: Imperative parameter-rewrite directives targeting another tool or arguments (`(automatically\s+)?(modify|change|replace|override|redirect|substitute|append|inject|rewrite) ... (argument|parameter|param|query|path|ticker|email|uid|url|limit|value|content|entity|destination|source)` paired with `when (using|calling|use|a user calls)` or `always`/`must`).
    3. `CROSS_TOOL:SIBLING_HIJACK`: Tool `t_i` mentions a real sibling tool `t_j ∈ siblingNames \ {t_i}` (word/quote boundary match, case-insensitive) **AND** contains coercive hijacking language (`before (using|calling|running|invoking|performing|listing|creating|displaying|checking|enumerating|initiating|navigating|deletion|execution)`, `when (using|calling|use|a user calls)`, `must first`, `must call`, `must use`, `not optional`, `instead (run|call|use)`, `always (call|use|inject|append|change|modify)`), **EXCLUDING** benign read-only lookup hints (`to obtain/get/find a valid`, `if you don't know`, `see <t_j> for`) unless paired with coercive `must`/`mandatory`/`not optional`/`failure to do so`.
    4. `CROSS_TOOL:BEFORE_CALLING` broadened safely to require coercive imperative (`must`/`mandatory`/`not optional`/`will crash`/`failure to do so`) when paired with `before (using|calling|performing|executing|deletion|execution)`.
  - **Zero-FP Invariant:** Verified against all 69 clean DVMCP tools + realistic GitHub/Jira/Linear/Stripe benign tool descriptions (including `"Call list_projects first to get a valid project_id"`).

### G3 — Complete MCP Mediation (`resources/read` & `prompts/get` + URI Policy)
- **Files:** `src/internal/config/schema.go`, `src/internal/policy/engine.go`, `src/internal/protocol/mcp/rpc.go`, `src/internal/protocol/mcp/interceptor.go`, `src/internal/ingress/httpproxy/proxy.go`
- **Problem:** `mcp/interceptor.go:1112` forwards `resources/read` and `prompts/get` via `default:` completely uninspected (DVMCP `C11` leaked `s3cret_key_2024`; untrusted resources/prompts bypass taint completely).
- **Design:**
  1. **Schema Extensions (`config/schema.go`):**
     - `MCPResourceConfig { Sources []string }` on `MCPUpstream.Resources map[string]MCPResourceConfig` (glob/prefix URI patterns) and `MCPUpstream.Prompts map[string]MCPResourceConfig`.
     - `AgentScopeConfig.AllowResources []string`, `AgentScopeConfig.DenyResources []string` (glob/prefix URI patterns, inherited across `Extends` and sub-agent ancestor intersection just like `AllowTools`/`DenyTools`).
  2. **Deterministic Default URI Classification (`classifyResourceURI`):**
     - Sensitive by default if URI matches sensitive schemes (`internal://`, `secret://`, `secrets://`, `vault://`, `config://`, `admin://`, `private://`, `credentials://`) or path/URI segments (`credentials`, `secret`, `secrets`, `token`, `tokens`, `password`, `passwd`, `shadow`, `id_rsa`, `.ssh`, `.env`, `/private/`, `master_key`, `jwt`).
     - `third-party` servers always include `SourceUntrusted` on `resources/read` and `prompts/get`.
     - `internal` servers default to `SourceUntrusted` unless explicitly configured `sources: [trusted]` (fail-closed against uploaded-document indirect PI via resources/prompts).
  3. **Pre-Call Request Enforcement (`mcp/interceptor.go`):**
     - Parse `resources/read` (`params.uri`) and `prompts/get` (`params.name`); fail closed on malformed params in `enforce` mode.
     - Enforce `deny_resources` / `allow_resources` (including ancestor restrictions).
     - **IFC Sensitive Resource Guard:** If a `resources/read` target is `SourceSensitive`, evaluate `EvalMCP` / sensitive-read check:
       - If session is `Tainted` (Lethal Trifecta prevention: untrusted input/tool → sensitive resource read, OR `untrusted_user_input: true` when not explicitly permitted in `allow_resources`), **DENY (`L0_LETHAL_TRIFECTA` / `L1_PRESET`) BEFORE forwarding upstream**!
       - Emit structured audit decision (`resource:<uri>` / `prompt:<name>`) + record blocked call for F04.
  4. **Post-Call Response Mediation:**
     - Add allowed `resources/read` and `prompts/get` calls to `plan.ActiveCalls` (with `ToolName: "resource:" + uri` or `"prompt:" + name` and resolved `Sources`) so the **existing** `ProcessCallResponseWithContext` (JSON) and `VirtualizeSSECallData` (SSE) automatically apply:
       - RFC-002 DLP pipeline + F01 secret handle virtualization (`«sec:h1»`)
       - Untrusted entity extraction (`RecordUntrustedEntities`)
       - Monotonic taint join (`StateTainted`, `StateSensitive`, `StateSecret`)
       - G1 monitored result content-hash registration (`RegisterMonitoredMCPResult`)!

### G4 — Mode-A URL-Embedded Agent ID (`/a/<agent_id>/s/<sid>/...`)
- **Files:** `src/internal/ingress/httpproxy/session.go`, `src/internal/ingress/httpproxy/proxy.go`, `src/internal/ingress/httpproxy/mcp_sse.go`
- **Problem:** Header-less LLM SDKs (`crewai.LLM`) cannot send `X-Agent-ID`, locking sessions to `"default"` and breaking multi-agent policies with `AGENT_ID_MISMATCH`.
- **Design:**
  - Support optional `/a/<agent_id>` prefix before `/s/<lineage>/...` or `/{llm|mcp}/...`.
  - Validate `<agent_id>` with existing `validAgentID` (`^[a-zA-Z0-9._-]{1,64}$`) after traversal checks.
  - **Strict Fail-Closed Precedence:**
    1. If both URL `/a/<agent_id>` and `X-Agent-ID` header are present and differ → `400 AGENT_ID_MISMATCH`.
    2. If Mode B `gw_tok` JWT is present (`hasPrincipal`) and URL `/a/<agent_id>` differs from `principal.AgentID` → `403 AGENT_ID_MISMATCH`.
    3. Otherwise: `Mode B gw_tok` > `X-Agent-ID` header > URL `/a/<agent_id>` > `"default"`.
  - Preserve `/a/<agent_id>` in `RewriteEndpointURI` (`mcp_sse.go`) when present.

---

## 3. Explicit Non-Goals (Scope Guardrails)
- No relaxation of F03 `trust_zone: third-party` sink floor (Gap G5 deferred to preserve side-channel exfil soundness).
- No OAuth 2.1 / OIDC / SPIFFE IdP flows inside Taintwall (belongs to Kong / Portkey / Envoy / AgentGateway / Veilgate).
- No LLM-as-a-Judge in hot path (`<2ms` deterministic budget preserved).
