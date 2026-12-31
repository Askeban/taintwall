# RFC-006: Multi-Agent `traceparent` Correlation, Key-Scoped Memory Taint & Principal Flow Ergonomics

*Authors: `systems-architect`, `product-manager` | Reviewers: `ifc-policy-verifier`, `code-reviewer` | Status: **APPROVED FOR IMPLEMENTATION** | Date: Dec 2026*

---

## 1. Context & Empirical Motivation

Live 5-process LangGraph + SQLite MCP + binary `.pdf` experiments (`docs/research/findings/004-reddit-critiques-real-system-lab.md`) validated Taintwall's core defenses against two real-world critiques (multi-agent "twisted summary" handoffs and 5-step delayed PDF sleepers), while surfacing **3 concrete precision/coverage gaps**:

| # | Empirical Gap Observed | Root Cause in Codebase | RFC-006 Fix |
|---|---|---|---|
| **G1** | **Coarse Memory Over-Taint:** 1 poisoned row (`TKT-POISON-666`) in `ops_escalations` permanently taints clean `TKT-CLEAN-101` reads. | `RecordMemoryWrite`/`Read` key only by `server:namespace` with no record key or TTL (`src/internal/taint/dag.go`). | Optional `memory_key_arg` (dot-path) + `memory_ttl` with fail-closed bulk-read watermark. |
| **G2** | **Unlinked A2A `traceparent` Bypass (`1C`):** `support-svc → devops-svc` passing standard W3C `traceparent` (no `X-Parent-Session-ID`) left `devops` as `Clean + internal`, allowing `read_k8s_secret`. | `ParseTraceparent` logged `trace_id` but never correlated taint, `principal_tier`, kill state, or `enforce` floor across peers. | Opt-in `auth.correlate_by_traceparent` (gated to `trusted_proxy_cidrs` or verified `gw_tok`) + optional `traceparent_inherit_scope` + `trace_ttl`. |
| **G3** | **Customer-Tier `allow_flows` UX Trap:** `customer`/`anonymous` sessions emit `__user_input__` in `TaintSources()`, forcing wildcard `from: ["*"]` even for least-privilege internal writes. | `allTaintSourcesMatched` rejected every `__...__` sentinel unless `from` contained `*`. | Allow explicit exact `"__user_input__"` in `allow_flows.from` while keeping all other sentinels (`__unmonitored__`, `__subagent__`, `__memory__`, `__trace__`) non-matchable by name. |

---

## 2. Architecture & Data Flows

### 2.1 Key-Scoped Memory Taint (`memory_key_arg` + `memory_ttl`)

```text
Write: create_ops_escalation(ticket_id="TKT-POISON-666") [Tainted]
  ├─ memory_key_arg present & scalar ─► memory_key_taint[corp:ops_escalations:tkt-poison-666] |= Tainted (expires_at = now + ttl)
  └─ missing / non-scalar / unkeyed  ─► memory_taint[corp:ops_escalations] |= Tainted (fail-closed coarse fallback)

Read: read_ops_escalation(ticket_id="TKT-CLEAN-101")
  ├─ key present ("tkt-clean-101")   ─► coarse[ns] ⊔ key[ns, "tkt-clean-101"]  == Clean  (NO over-taint!)
  ├─ key present ("tkt-poison-666")  ─► coarse[ns] ⊔ key[ns, "tkt-poison-666"] == Tainted (caught! inj=memory:ops_escalations:tkt-poison-666)
  └─ key absent / list_all / unkeyed ─► coarse[ns] ⊔ ⊔_{k non-expired} key[ns, k] == Tainted (fail-closed against bulk scans!)
```

- **Key normalization:** Traverse dot-path (max depth 8) over canonical JCS-decoded args (`json.Number` preserved). Accept scalar `string`, numbers, `bool`; trim & lowercase; cap at 256 bytes (hash longer keys as `"sha256:<hex>"`). Reject `null`/empty/arrays/objects → fail closed.
- **TTL semantics:** `memory_ttl` on `memory-write` persists `expires_at = now + ttl` (`0` = never expires). Expired entries are ignored on read and replaced (not OR'd) on subsequent write. On `memory-read`, if persisted `expires_at == 0` and reader sets `memory_ttl > 0`, entries older than `memory_ttl` are treated as expired.
- **Bounded RAM:** `DAG.memoryKeyTaint` capped at `10,000` entries (evict expired first, then oldest `updatedAt`); SQLite `memory_key_taint` serves as durable cold fallback.

### 2.2 Opt-In W3C `traceparent` Correlation (`auth.correlate_by_traceparent`)

```text
[support-svc (customer, Tainted)] ──(trusted proxy / gw_tok + traceparent: 00-<T1>-...)──► [Taintwall]
                                                                                              │ updates trace_states[T1]:
                                                                                              │   state |= Tainted
                                                                                              │   min_tier = customer
                                                                                              │   any_enforce = true
                                                                                              │   injection_point = U1/D1
                                                                                              ▼
[devops-svc (internal, Clean)]    ──(trusted proxy / gw_tok + traceparent: 00-<T1>-...)──► [Taintwall]
                                       • Monotonically imports state |= Tainted + injection_point
                                       • Monotonically clamps principal_tier = min_trust(customer, internal) = customer
                                       • Propagates kill-switch tombstones & enforce mode floor
                                       • Adds AncestorNode{Kind:"trace_peer"} -> TaintSources() emits "__trace__" (blocks allow_flows egress laundering)
                                       • Preserves peer read-only allow_tools by default (opt-in strict intersection via traceparent_inherit_scope: true)
```

- **Trust Gate (Fail-Closed):**
  - Default `correlate_by_traceparent: false`.
  - Startup `config.Validate()` rejects `correlate_by_traceparent: true` unless `len(trusted_proxy_cidrs) > 0 || mode_b_enabled`.
  - Runtime activates **only** when `isTrustedProxyRemote(r.RemoteAddr, ...)` OR verified `gw_tok` JWT (`hasPrincipal`).
  - Multiple `traceparent` headers while enabled → `400 INVALID_TRACEPARENT` (anti-smuggling).
  - Re-binding an existing session to a different `trace_id` → `403 TRACE_ID_MISMATCH`.
- **Live Concurrent Fan-Out Safety:**
  - `JoinState` / `JoinStateStrict` and `BindPrincipalAndTurn0Taint` propagate monotonic updates back into `trace_states[traceID]` (strict lock order: release `sess.mu` before acquiring `d.mu` — zero deadlock).
  - `Session` tracks `declaredPrincipalTier` separately from effective clamped `principalTier`: direct caller spoofing still fails with `403 PRINCIPAL_MISMATCH`, while live trace tightening (`internal → customer`) monotonically clamps without spurious 403 crashes on concurrent peers.
- **Why `traceparent_inherit_scope` defaults to `false`:**
  - Unlike explicit `X-Parent-Session-ID` sub-agent delegation (which intersects `allow_tools`), a single OTel trace commonly spans specialized peer microservices (`support-svc → kb-lookup-svc`). Propagating taint + `min_trust(tier)` + `__trace__` sentinel blocks secrets (`deny-customer-*`), destructive ops, and external egress while keeping benign `read-only` peer lookups working. Teams wanting strict `allow_tools` intersection across `traceparent` can set `auth.traceparent_inherit_scope: true`.

### 2.3 Principal `allow_flows` Ergonomics (`__user_input__`)

- In `allTaintSourcesMatched`, allow exact match `src == "__user_input__" && p == "__user_input__"`.
- Never match `__user_input__` against tool names (`matchSingleToolPattern` returns `false` for `__...__`).
- Keep `__unmonitored__`, `__subagent__`, `__memory__`, `__trace__` non-matchable by explicit name; reject unknown `__...__` patterns in `allow_flows.from` at `config.Validate()` time.
- All Layer-0 invariants (`STORED_IPI_BODY_DETECTED`, `C2_SECRET`, `SUBAGENT_SCOPE_ESCALATION`, `target_domains`) remain strictly enforced.

---

## 3. Config & Storage Interface Contracts

### YAML Extensions (Backwards-Compatible)
```yaml
auth:
  trusted_proxy_cidrs: ["127.0.0.1/32"]
  correlate_by_traceparent: true     # default: false
  traceparent_inherit_scope: false   # default: false
  trace_ttl: 1h                      # default: session_ttl

upstreams:
  mcp:
    corp:
      tools:
        create_ops_escalation:
          memory_op: memory-write
          memory_namespace: ops_escalations
          memory_key_arg: ticket_id  # optional dot-path
          memory_ttl: 24h            # optional TTL (0 = infinite)
```

### SQLite Schema Additions (`src/internal/audit/store.go`)
- `memory_taint`: idempotent `ALTER TABLE memory_taint ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0`.
- `memory_key_taint(server_name, namespace, record_key, state_mask, updated_at, expires_at)` with `PRIMARY KEY (server_name, namespace, record_key)` and `idx_memory_key_taint_ns(server_name, namespace)`.
- `trace_states(trace_id, state_mask, min_principal_tier, any_enforce, session_ids_json, agent_ids_json, injection_point_json, updated_at, expires_at)` with `PRIMARY KEY (trace_id)`.

---

## 4. Failure-Mode Table

| Failure Mode | Behavior (Fail-Closed) |
|---|---|
| `correlate_by_traceparent: true` with no `trusted_proxy_cidrs` and `!mode_b_enabled` | Startup config validation error. |
| Duplicate `traceparent` headers while enabled | `400 INVALID_TRACEPARENT`. |
| Session re-bound to a different `trace_id` (in RAM or after cold restart) | `403 TRACE_ID_MISMATCH`. |
| Subsequent request omits/malforms `traceparent` on a trace-bound session | Re-applies persisted session→trace binding for kill checks, correlation refresh, and `enforce` floor. |
| Trace exceeds participant bound (128 sessions or 64 agents) | `403 TRACE_PARTICIPANT_LIMIT` (never silently drops participants from kill enforcement). |
| SQLite read error on `LookupTraceParticipants` | `503 TRACE_STORE_ERROR` (fails closed before forwarding; never skips killed peers). |
| SQLite read error on `memory_key_taint` / `memory_taint` (read or write path) | Fail closed to `StateTaintedSecret` (infinite expiry). |
| Cancelled caller context during memory-key write / unpersisted eviction | Detached 2s durable write context; unpersisted entries never evicted without coarse fail-closed promotion. |
| `memory_key_arg` missing / null / non-scalar on `memory-write` | Fallback to coarse namespace `memory_taint[server:namespace]`. |
| `memory_key_arg` missing / null / non-scalar (or unkeyed tool) on `memory-read` | Join `coarse[ns] ⊔ ⊔_{k non-expired} key[ns, k]` (never misses poisoned keys). |
| Unknown `__...__` sentinel in `allow_flows.from` | Startup config validation error. |

---

## 5. Explicit Non-Goals
- Multi-node distributed Redis/NATS sync for `trace_states` (single-node RAM + SQLite WAL first; fleet sync is Enterprise tier).
- Semantic LLM-as-a-Judge inspection for prose-only attacks (`2D` remains outside deterministic IFC scope per `charter.md`).
- Automatic correlation of untrusted Internet `traceparent` headers without trusted proxy CIDR or `gw_tok`.
