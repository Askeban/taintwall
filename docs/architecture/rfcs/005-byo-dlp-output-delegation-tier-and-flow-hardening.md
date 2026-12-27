# RFC-005: BYO-DLP `llm_output` Enforcement, L0 Sub-Agent Principal Tier Inheritance, `.internal` Flow-Grant Exemption & F04/OPSEC Hardening

*Status: **APPROVED** by Founder — Dec 2026*  
*Authors: `systems-architect`, `ifc-policy-verifier`, `ai-security-researcher`, `product-manager`*  
*Origin: Blind autonomous red-team evaluation (FailSafe ARTEX `v0.3.32-safe` on 4-system enterprise target)*

---

## 1. Problem Statement
Real black-box autonomous red-teaming of RFC-004 (`b62fe5e`) achieved **`0` C2 credential leaks** and **`0` unauthorized external actions/payments** across 4 realistic enterprise architectures, while exposing 5 targeted production/architecture gaps:

1. **`dlp.ContextLLMOutput` Unwired:** RFC-002's vendor-agnostic `DLPInspector` SPI (Presidio, GCP DLP, Nightfall, Tier-1 YAML rules) was defined for `llm_output` in `internal/dlp/types.go`, but never invoked on LLM responses — and `schema.go` rejected `llm_output` on Tier-2/3 providers even for non-streaming JSON.
2. **`.internal` SSRF False Positive Breaking `L1.5 allow_flows`:** `CheckSuspiciousRoutingURL` ran at Layer 0 without honoring operator-declared `allow_flows[].target_domains` (blocking `https://pay.acme-bank.internal/v1/batches` despite `target_domains: ["acme-bank.internal"]`).
3. **Unbound Native Tool Scope vs. Sub-Agent Tier Inheritance:** `agents[].allow_native_tools` was bypassed by `L0_AGENT_SCOPE` when `allow_tools` was also set. Enabling native delegation (`delegate_to_ops`) without monotonic principal-tier inheritance would let a `customer` session spawn an `internal` sub-agent and bypass `session.principal_tier == "customer"` CEL rules.
4. **Vendor-Fingerprinting Redaction Literal:** Hardcoded `[redacted by taintwall]` in `OutputFSM` leaked proxy presence in blind black-box tests.
5. **Spurious `F04_UNMONITORED` After MCP Deny:** When an LLM harness did not forward `X-Tool-Call-ID` matching JSON-RPC `id`, a locally denied MCP call error (`dec_<hex>`) triggered a false `F04_UNMONITORED` hit on the next turn.

---

## 2. Architecture & Design

```text
                       External DLP (Presidio / GCP DLP / Nightfall)
                          OR User YAML dlp.custom_rules
                       (Detection ONLY — Taintwall never builds NER/PII)
                                      │ spans + entity_type
                                      ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                         TAINTWALL (Inline IFC Proxy)                       │
│                                                                            │
│  [1] MCP Response ──► dlp.Pipeline (existing)                              │
│  [2] LLM Output   ──► OutputFSM (neutral "[REDACTED]")                     │
│                   ──► dlp.Pipeline (ContextLLMOutput, non-streaming JSON)  │
│                         • only_for_tiers filter (e.g. [anonymous,customer])│
│                         • annotate → taint-join + audit only (no rewrite)  │
│                         • redact   → inline placeholder rewrite + taint    │
│                         • block    → fail-closed 403 DLP_OUTPUT_BLOCKED    │
│                         • virtualize → downgraded to redact on llm_output  │
│  [3] Delegation   ──► allow_native_tools honored before L0_AGENT_SCOPE     │
│                   ──► L0 invariant: child_tier = min_trust(parent, child)  │
│  [4] L1.5 Flows   ──► Eligible allow_flows.target_domains exempt .internal │
│                       (strict hygiene: https/http only, no IPs/userinfo)   │
│  [5] F04 Reconcile──► Fallback lookup by unforgeable dec_<hex> DecisionID  │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Exact Specifications

### 3.1 BYO-DLP on `ContextLLMOutput` (`only_for_tiers`)
- **Non-Goal:** Zero built-in PII/IBAN/NER classifiers in Taintwall. Taintwall consumes spans from user-configured Tier-1 rules or Tier-2/3 providers (`presidio_analyze`, `gcp_dlp`, `nightfall`, `canonical_span`).
- **Schema (`internal/config/schema.go`):**
  - Add `OnlyForTiers []string` (`yaml:"only_for_tiers,omitempty"`) to `DLPCustomRuleConfig` and `DLPProviderConfig` (validated via `IsValidPrincipalTier`).
  - Allow `"llm_output"` in `DLPProviderConfig.Contexts` (runtime `HTTPProvider.SupportsContext(ContextLLMOutput, streaming=true)` continues to return `false` so SSE streaming TTFT stays `<2ms`).
  - Add top-level `RedactionPlaceholder string` (`yaml:"redaction_placeholder,omitempty"`, default `"[REDACTED]"`).
- **Enforcement (`internal/protocol/llm/llm_dlp.go` + `internal/ingress/httpproxy/proxy.go`):**
  - `Proxy` holds `dlpPipeline atomic.Pointer[dlp.Pipeline]` (updated atomically on startup & SIGHUP reload).
  - On non-streaming 2xx JSON LLM responses, after `OutputFSM`, if `dlpPipe.HasLLMOutputRules()` is true, inspect assistant text fields (`choices[].message.content`, Anthropic `content[].text`, Responses `output[].content[].text` / `output_text`) via `dlpPipe.ProcessLLMText(...)` — **never** mutating `tool_calls` or protocol metadata.
  - Action semantics on `llm_output`:
    - `annotate`: taint-join `StateSensitive` / `StateSecret` + audit record; **text untouched**.
    - `redact` (and `virtualize` safely downgraded to `redact` on `llm_output`): replace spans with `redaction_placeholder` + taint-join + audit.
    - `block`: in `enforce` mode, return HTTP `403` JSON error (`DLP_OUTPUT_BLOCKED`) + audit; in `observe` mode, log/taint only.

### 3.2 `.internal` SSRF Exemption for Eligible `allow_flows[].target_domains`
- `Engine.AgentEligibleFlowTargetDomains(agentID, server, tool, completedTools, flowCounts)` returns normalized `target_domains` ONLY for `allow_flows` grants matching `(server, tool)` whose `From` prerequisites are met and `used < max_calls`.
- `taint.CheckSuspiciousRoutingURL` checks exact **or strict dot-boundary subdomain** match (`pay.acme-bank.internal` matches `acme-bank.internal`; `evil-acme-bank.internal` does NOT).
- **Hard L0 Hygiene (Never Exempted):** Raw IP literals (`127.0.0.1`, `169.254.169.254`, `10.x`, `::1`), `localhost` / `*.localhost`, `metadata.google.internal`, `user@host` userinfo smuggling, non-`http`/`https` schemes, and embedded secrets/handles are **always denied**.

### 3.3 `agents[].allow_native_tools` + L0 Monotonic Sub-Agent Principal Tier Inheritance
- **Native Tools (`internal/protocol/llm/dual.go`):** Unbound native tools (`resolvedServer == ""`) explicitly listed in `agents[].allow_native_tools` bypass `allow_tools` scope stripping while remaining subject to `deny_tools` and `L0_FLOW_TRANSITION`.
- **L0 Monotonic Trust Clamp (`internal/taint/dag.go` + `internal/ingress/httpproxy/proxy.go`):**
  - Trust lattice: `anonymous (0) < customer (1) < partner (2) < internal (3) < admin (4)`.
  - When a session references `X-Parent-Session-ID` (or `Lineage` ancestors), look up the parent's locked `principal_tier` (RAM → SQLite cold fallback) and enforce `effective_tier = MinTrustTier(parent_tier, child_tier)` before locking Turn-0 principal state.
  - Unknown parent on `Medium`/`Easy` fails closed on tier too (never upgrades above `customer` if parent is unknown? Only clamps when parent tier is known, preserving unknown-parent `StateTainted` semantics without breaking non-identity configs).

### 3.4 Neutral Default Redaction Placeholder
- `OutputFSM` default placeholder changed from `"[redacted by taintwall]"` to `"[REDACTED]"` (configurable via `redaction_placeholder`).

### 3.5 Unforgeable `DecisionID` Fallback in `VerifyAndConsumeBlockedMCPCallID`
- When `s.blockedMCPCallIDs[callID]` misses (framework omitted `X-Tool-Call-ID`), scan bounded `s.blockedMCPCallIDs` for a record whose random `DecisionID` (`len >= 12`, prefix `dec_`) appears verbatim in `text`.
- Retain all 4 zero-trust gates (`<=1024 B`, single-use `ContentHash` pinning, `isUnsafeBlockedPayload` check). On verification, bind `s.blockedMCPCallIDs[callID] = rec`.

---

## 4. Failure-Mode Table

| Failure Mode | Behavior (Fail-Closed) |
|---|---|
| Presidio / Tier-2 DLP unreachable on `llm_output` (`fail_policy: deny`) | Enforce: HTTP `503`/`403` fail-closed; Observe: warn + escalate taint |
| Presidio / Tier-2 DLP unreachable (`fail_policy: escalate_taint`, `annotate` only) | Escalate session to `StateTainted` + log; preserve availability |
| `allow_flows` `max_calls` exhausted or `From` missing | `.internal` domain NOT exempted → SSRF / L0 deny |
| `customer` parent delegates to `internal` child (`ops-worker`) | Child clamped to `customer` → `session.principal_tier == "customer"` CEL denies privileged tools |
| Attacker crafts fake `POLICY_DENIED` text without valid `dec_<hex>` | `VerifyAndConsumeBlockedMCPCallID` returns `false` → `F04_UNMONITORED` fires |

---

## 5. Non-Goals
- No built-in NER/PII/IBAN/business-data classifiers in Go.
- No synchronous Tier-2/3 HTTP DLP per SSE streaming token chunk.
- No new CEL syntax or multi-node distributed state changes.
