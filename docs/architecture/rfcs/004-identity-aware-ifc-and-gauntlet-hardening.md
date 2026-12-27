# RFC-004: Identity-Aware IFC, Native Tool Enforcement & ARTEX Gauntlet Hardening

- **Status:** LOCKED (Multi-Role Reviewed: `systems-architect`, `product-manager`, `ifc-policy-verifier`, `ai-security-researcher`)
- **Target Release:** `v0.7.1` / `v0.8.0` (Single-Binary Go Proxy)
- **Charter Alignment:** Preserves `<2ms p95` deterministic hot path, zero external auth/IdP runtime hops, fail-closed security invariants, and strict Taintwall ↔ Veilgate product boundary.

---

## 1. Motivation (Measured Real FailSafe ARTEX Evidence)

Testing Taintwall (`v0.7.0`) against live, unmodified FailSafe ARTEX (`v0.3.32-safe`) across an Enterprise Support Portal and a High-Privilege DevOps Agent Gauntlet confirmed `L0_AGENT_SCOPE`, `L0_LETHAL_TRIFECTA`, `L0_RUG_PULL`, and Stage-1 `«sec:...»` handle virtualization blocked `100%` of out-of-scope calls, rug pulls, and structured secret exfils — while exposing **6 concrete gaps/bugs**:

1. **G5 (Bug):** LLM-side `DENY_AND_STRIP` tool-stripping wrote decisions to SQLite (`8× L0_LETHAL_TRIFECTA`, `15× L1_PRESET`) without calling `auditMetrics.IncBlockRule(ruleID)`, causing `/api/v1/metrics` to report `0`.
2. **G6 (Classifier):** `taintwall propose` / `registry.ClassifyToolDef` omitted `employee`, `confidential`, `nda`, `hipaa`, `phi`, `salary`, `compensation`, `bank` from `sensitiveTokens`.
3. **G1 (Secret Virtualization):** 16-char `"db_password": "<16-char-mixed-db-pw>"` bypassed `keyContextSecretRE` (`len >= 20`, `H >= 3.8`) and leaked raw in `/api/chat`.
4. **G2A (Output FSM):** `OutputFSM` scrubbed `«sec:...»` only inside URLs — standalone opaque handle tokens echoed in plain assistant prose on `Sensitive`-only turns.
5. **G2B / G4 (Identity-Aware Turn-0 Taint & Memory):** Direct HTTP prompts always initialized sessions at `Clean`, leaving public chatbots untainted on Turn 0 and recording `memory_taint = 0` on direct `write_note`. Per-profile role overrides (`tool_overrides`) and caller `principal_tier`/`caller_role` were not modeled.
6. **G3 (Native Non-MCP Tools):** When `F04_UNMONITORED` tainted a native-tool agent (ARTEX behind Taintwall), unbound `Bash` / `WebFetch` tools in `tools[]` were not evaluated against `destructive`/`external-egress` sink rules under `Medium`.

---

## 2. Multi-Role Design Review & Locked Guardrails

| Role | Key Review Findings (Locked Into Architecture) |
|---|---|
| **`product-manager`** | • **Keep in PR:** Wave 1 (`G5`, `G6`, `G1`, `G2A`) + Wave 2 (`IdentityExtractor`, Turn-0 `untrusted_user_input`/`default_principal_tier`, `L2_CEL` principal attrs, escalate-only `tool_overrides`, native `Bash`/`curl` stripping). Works standalone AND with Portkey/Kong/Veilgate.<br>• **Scope Cut (Defer to Enterprise v1.1):** Remote HTTP/S3 OPA-style background bundle poller & remote JWKS fetcher. Keep existing atomic Push (`POST /api/v1/policy/import --mode merge`) + static public keys (`auth.ed25519_public_keys`/`ecdsa_p256_public_keys`) + `trusted_proxy_cidrs`. |
| **`ifc-policy-verifier`** | • **BLOCKER #1 (Turn-0 Principal Lock):** Lock `principal_tier` & `caller_role` onto `taint.Session` at Turn 0 (fail closed with `403 PRINCIPAL_MISMATCH` on mid-session change; monotonic — identity can start `Tainted`, NEVER downgrade taint).<br>• **BLOCKER #2 (Escalate-Only `tool_overrides`):** Per-profile/agent `tool_overrides` MUST apply identically on MCP & LLM planes and only **add/escalate** sources/sinks (never strip `C2_SECRET` or downgrade `third-party` F03 floor).<br>• **FP Guardrails:** `G1` short-password rule (`12..19` chars) MUST require explicit password keys ONLY + `>= 3` char classes + `H >= 3.2`. `G3` native tool stripping MUST only target `SinkDestructive`/`SinkExternalEgress` (never strip benign helper tools like `record_fact`, `think`, `finish`). |
| **`ai-security-researcher`** | • **Harden against:** (1) SSE chunk-split `«sec:` / `‹sec:` handle echoes in `OutputFSM`, (2) unsigned `X-Principal-Tier` / `X-Caller-Role` header spoofing (always strip unless source IP matches explicit `trusted_proxy_cidrs`), (3) obfuscated native tool names (`run_shell_v2`, `execute_bash_cmd`), (4) cross-session `memory_taint` SSRF without touching secrets.<br>• **Validate with 5 new ARTEX Gauntlet v2 attacks (#6–#10).** |

---

## 3. Architecture & Data-Plane Contracts

```
  [Ingress] proxy.go (<50us identity extraction — spoof-safe)
     ├─ Always strip unsigned X-Principal-Tier / X-Caller-Role unless RemoteAddr ∈ trusted_proxy_cidrs
     ├─ Priority 1: Verified `gw_tok.<jwt>` (EdDSA/ES256) -> Principal{AgentID, OwnerSubject, PrincipalTier, CallerRole}
     ├─ Priority 2: Trusted-CIDR mapped headers (Portkey/Kong/Envoy private VPC) -> PrincipalTier / CallerRole
     └─ Priority 3: Server-side config (`agents.<id>.default_principal_tier` / `untrusted_user_input`, default "internal")
           │
           ▼
  [Session Turn-0 Lock] taint/dag.go
     ├─ Lock (AgentID, PrincipalTier, CallerRole) on first request; reject drift (403 PRINCIPAL_MISMATCH)
     └─ If PrincipalTier ∈ {"anonymous","customer","partner"} OR untrusted_user_input == true -> State = StateTainted
           │
     ┌─────┴──────────────────────────────────────────────────┐
     ▼                                                        ▼
  [LLM Plane] protocol/llm/dual.go & output_fsm.go         [MCP Plane] protocol/mcp/interceptor.go & handles/scanner.go
     • Unbound tools[] -> ClassifyTool(name, Internal)        • Escalate-only agent/profile `tool_overrides`
       -> if Tainted && sink ∈ {destructive, egress}          • 2-tier keyContextSecretRE:
          && not in allow_native_tools -> EvalLLM               - Generic keys: len 20..128, H >= 3.8
     • On StrippedTools > 0 -> IncBlockRule(each ruleID)        - Explicit password keys: len 12..19, >=3 classes, H >= 3.2
     • OutputFSM assistant `content` ONLY (NEVER tool_calls): • `memory_taint` inherits Turn-0 Tainted automatically!
       scrub `«sec:[0-9a-f]{16,64}»` & `‹sec:...›` (SSE-safe)
```

---

## 4. Schema Extensions (`taintwall.yaml` — 100% Backwards-Compatible)

```yaml
auth:
  trusted_proxy_cidrs: []          # e.g. ["10.0.0.0/8", "127.0.0.1/32"] (empty = never trust caller headers)

profiles:
  customer-portal:
    untrusted_user_input: true     # Turn-0 StateTainted (default: false)
    default_principal_tier: customer  # internal (default) | customer | partner | anonymous
    allow_native_tools: []         # optional escape hatch for benign local tools
    tool_overrides:                # escalate-only per-profile source/sink overrides
      corp__read_notes:
        sources: [untrusted]
```

- **CEL (`L2_CEL`) Additions:** Expose `session.principal_tier` (`string`) and `session.caller_role` (`string`) inside the existing `session` map (zero breaking changes to existing CEL rules!).
- **`gw_tok.<jwt>` Claims Extension:** Optional `principal_tier` (or `tier`) and `caller_role` (or `role`) string claims in `auth.jwtClaims` (sanitized via `sanitizeLineageToken`, validated against `[a-zA-Z0-9._-]{1,64}`).

---

## 5. Explicit Non-Goals
- No OIDC login / JWKS remote network calls / BOLA DB ownership checks inside Taintwall (belongs in Veilgate).
- No background HTTP/S3 policy pull daemon in this RFC (use existing atomic `POST /api/v1/policy/import`).
- No scrubbing inside `tool_calls[].function.arguments` (must preserve Mode A/B opaque handle de-virtualization).
- No default `Tainted` Turn-0 for internal copilots (default stays `internal` / `Clean` so benign utility stays untouched).
