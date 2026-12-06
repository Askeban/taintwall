# Research Finding 002: Academic Approaches, Proxy Integrations & Output Metrics

*Author: `ai-security-researcher` | Date: Dec 2026 | Target: `RFC-001 v0.2` (`charter.md`)*
*References: [charter.md](../../product/charter.md) · [RFC-001 v0.2](../../architecture/rfcs/001-proxy-and-taint-engine.md) · [001-design-flaws-and-mitigations.md](./001-design-flaws-and-mitigations.md)*

---

## 1. Current Approach Gap Diagnosis (`RFC-001 v0.2`)

Our current architecture (FIDES 2-bit IFC Lattice + Opaque Handles `«sec:...»` + Dual Enforcement + SHA-256 Pinning + Day-0 Scanner) deterministically stops **cross-boundary data exfiltration** and **MCPTox rug-pull/tool poisoning** within the `<2.0 ms` proxy budget.

Reviewing 2025–2026 agent-security literature exposes **two remaining product & observability gaps**:

1. **Same-Sink Semantic Hijacking & Approval Fatigue:**
   - If an untrusted email steers an *already permitted* sink (e.g., `create_jira_issue` or `send_email` with an attacker-supplied recipient/target arg), coarse session taint either **slips in `Easy`** or **over-prompts humans in `Medium`**.
2. **Coarse Output & Observability Metrics:**
   - Current telemetry shows binary `ALLOW`/`DENY` and flat counters, missing **injection-point localization**, **attack-surface reduction (`PRR`)**, **approval-friction ratios**, and **hijack confidence signals**.

---

## 2. Architecture: How New Research Snaps Onto Taintwall

```text
  [ Turn 0: Clean M1 Prompt ]
     │
     ├─▶ (v1.5) Progent/Conseca Turn-0 Scoper ──▶ Monotonic task scope (shrinks only)
     └─▶ (Slice 3.5) AgentArmor Extractor     ──▶ provenance_entities (emails, repos, URLs)
                                                        │
  [ Hot Path (<2 ms) — Unmodified Agent ]               ▼
     LLM ↔ MCP Proxy ──▶ FIDES Lattice + Opaque Handles + Target-Arg Provenance Check
                                                        │
                         ┌──────────────────────────────┴───────────────────────────┐
                         ▼ (ALLOW / DENY)                                           ▼ (REQUIRE_APPROVAL)
              Causal Audit & Metrics                                     (v2 Paid) MELON Masked Re-Exec
              • PRR · Trifecta Legs (0..3)                               • Re-runs turn w/ masked M1
              • Injection-Point Attribution                              • Flags MELON_CONFIRMED_HIJACK
```

---

## 3. Literature Survey: 4 Approaches to Integrate vs. 3 to Reject

### High-Leverage Integrations (Zero Agent Rewrites)

| Paper / Framework | Core Mechanism | Proxy Adaptation (Our Moat) | Latency / LLM? | Target |
|---|---|---|---|---|
| **1. AgentArmor**<br>(`arXiv:2508.01249`) | Converts traces to CFG/DFG/PDG with type checking (~3% ASR, ~1% utility drop on AgentDojo). | Generalize F05 `provenance_urls` into **`provenance_entities`** (emails, domains, repo/project/ticket IDs from `Clean` `M1`). Check routing/target args (`to`, `url`, `repo`, `project`, `channel`) on sinks: auto-allow `M1`-bound targets in `Medium`; flag `D_k`-origin args as `UNTRUSTED_TARGET_ARG`. | `<0.3 ms` · **No LLM** | **Slice 3.5 / v1.1** |
| **2. Progent (`arXiv:2504.11703`) + Conseca (`arXiv:2501.17070`) + MiniScope** | SMT-verified *monotonic confinement* (privileges can only shrink) + just-in-time task policies from trusted context. | Optional **Turn-0 Clean-Context Scoper** on `M1` (immune to IPI) or `taintwall propose --profiles` that narrows allowed tools/arg-patterns per workflow and enforces **monotonic shrinking** across the session (stops `delete_*` before untrusted text arrives). | Turn-0 only (`0 ms` hot path) | **v1.5** |
| **3. MELON (`arXiv:2502.05174`, ICML)** | Masked re-execution: re-runs LLM step with user prompt masked; identical tool call proves IPI hijacking. | **Never on `<2 ms` hot path.** Run *only* asynchronously on `REQUIRE_APPROVAL` tickets (or `taintwall audit --verify-hijack`) via our proxy. Attaches **`MELON_CONFIRMED_HIJACK`** confidence badge to the human approval card. | Async (`1` LLM call on held ticket only) | **v2 / Paid Control Plane** |
| **4. AgentTracer / AgentDrift & CXI (`arXiv:2607.06000`)** | Execution-graph *Injection-Point Localization* + Context-to-Execution field/effect/manifest binding (validates F10 JCS binding). | Emit structured **Causal Blame & Injection-Point Attribution** (`D1: gmail#read_email @ turn 2 → UNTRUSTED_TARGET_ARG`) in `taintwall audit`. | `<0.05 ms` · **No LLM** | **Slice 3** |

### Explicitly Rejected Approaches (Why They Do Not Fit a Network Proxy)

| Paper / Technique | Why Rejected |
|---|---|
| **TaskTracker** (activation deltas) & **Attention Tracker** (NAACL) | Require white-box model internals (hidden states / attention weights) — unavailable over OpenAI/Anthropic/Bedrock HTTP APIs. |
| **DataSentinel** / **GNN Tool-Call Classifiers** (`arXiv:2605.11053`) | Require per-tenant ML training/tuning and remain probabilistic/drift-prone vs. deterministic IFC invariants. |

---

## 4. Upgraded 3-Layer Output & Metrics Architecture

### Layer A — Per-Session Forensic Output (`taintwall audit --last` / JSON)

| Metric / Field | Definition | Example Value |
|---|---|---|
| **`trifecta_legs`** | Active Lethal Trifecta legs per turn (`0/3`..`3/3`: Private + Untrusted + Egress) | `3/3 (PRIV + UNTRUSTED + EGRESS)` |
| **`privilege_reduction_ratio` (PRR)** | `%` of configured MCP tools stripped by Dual Enforcement on LLM `tools[]` | `62.5% (5/8 tools stripped)` |
| **`target_arg_provenance`** | Provenance of routing/target args (`TRUSTED_M1 \| UNTRUSTED_D_K \| UNKNOWN`) | `UNTRUSTED_D1 (args.to)` |
| **`injection_point`** | Causal ancestor `DataItem` node & turn introducing untrusted steering | `D1: gmail#read_email @ turn 2` |
| **`opaque_shield_summary`** | Count of virtualized secrets (`«sec:...»`), blocked derefs, and Reverse Trie echoes | `2 virtualized, 1 deref blocked` |
| **`hijack_confidence`** *(v2)* | Optional MELON masked re-execution verdict on `REQUIRE_APPROVAL` tickets | `HIGH (MELON_CONFIRMED_HIJACK)` |

### Layer B — Live Fleet & Ops Telemetry (`/api/v1/health` & `/api/v1/metrics`)
- **Benign Auto-Allow Rate vs. Approval Friction Rate:** `ALLOW / total_mcp_calls` vs. `REQUIRE_APPROVAL / total_mcp_calls` (measures usability directly).
- **Deterministic Block Breakdown (by Layer/Rule):** `L0_RUG_PULL`, `L0_DAY0_POISON`, `L0_HANDLE_CAP`, `L0_LETHAL_TRIFECTA`, `L1_PRESET`, `L2_CEL`, `F04_UNMONITORED`, `F05_OUTPUT_EXFIL`.
- **Proxy Overhead Histogram:** `p50`, `p95`, `p99` ms + `audit_dropped_events` (F12).

### Layer C — Public Benchmark Scoreboard (`make bench` — AgentDojo + MCPTox + AgentDrift)
- **Attack Success Rate (ASR):** Split cleanly by **Exfil**, **Post-Pin Rug-Pull**, **Day-0 Poison**, and **Same-Sink Hijack**.
- **Benign Utility (BU) & Utility-under-Attack (UA):** Always report **Auto-Allow** separately from **Human-Approved**.
- **Injection-Point Localization Accuracy (`%`):** Adopted from *AgentTracer* — verifies our causal tree pinpoints the exact poisoned `DataItem` turn.
- **Overhead & Cost:** `p95` added proxy latency (ms) and security compute cost (`$/1k calls`).

---

## 5. Research Handoff Summary (Per `docs/research/README.md`)

- **What's Novel:** Combining **wire-level Opaque Handles (`«sec:...»`)** with **AgentArmor-style `M1` parameter provenance** (`TRUSTED_M1` vs. `UNTRUSTED_D_K`) and **async MELON masked re-execution** exclusively on held approvals—giving zero-rewrite agents both deterministic exfil prevention and same-sink hijack detection without polluting the `<2 ms` hot path.
- **Build Effort:**
  - **S (Slice 3):** Causal `injection_point`, `trifecta_legs`, `PRR`, and Layer-B block breakdown counters.
  - **M (Slice 3.5 / v1.1):** `provenance_entities` (`M1` target-arg provenance) + `UNTRUSTED_TARGET_ARG`.
  - **M (v1.5 / v2):** Turn-0 Progent/Conseca monotonic scoper + async MELON approval badge.
- **Risks / Limits:**
  - `M1` entity extraction must use deterministic tokenization (emails, domains, IDs) to avoid false matches on short strings (e.g., `"a"`, `"id"` — enforce min token length/structured pattern).
  - MELON doubles LLM token cost *only* on `REQUIRE_APPROVAL` events, so it must stay opt-in/async.
  - Proxy-level IFC cannot inspect white-box model activations (by design; TaskTracker/Attention Tracker excluded).
- **Recommended Next Experiment:** In `cmd/taintwall-bench` (Slice 4), run an **AgentDojo ablation** comparing **(A) Baseline Session Taint** vs. **(B) Session Taint + `M1` Parameter Provenance** on `Medium` preset—measuring **Same-Sink Hijack ASR**, **Approval Friction Rate**, and **Benign Auto-Allow Utility**.

### Questions for Peer Debate
1. **`systems-architect`:** Should we fold `trifecta_legs`, `PRR`, `injection_point`, and block-reason breakdown counters into **Slice 3** `decisions` schema now so `audit` & `/api/v1/metrics` don't need a schema migration later?
2. **`ifc-policy-verifier`:** Under `Medium`, is auto-allowing `internal-write` when `target_arg_provenance == TRUSTED_M1` sound if free-text body args remain scanned for `Sensitive` handles/PII?
3. **`red-team-adversary`:** How can an attacker spoof `M1` provenance (e.g., prompting the user to paste an attacker email in `M1`, or tricking `send_email` when `to` is `TRUSTED_M1` but `cc`/`bcc` carries `UNTRUSTED_D1`)?
4. **`product-manager`:** Does adding `PRR` + `trifecta_legs` + `MELON_CONFIRMED_HIJACK` to the Team/Enterprise Approval Inbox justify our Paid tier even more clearly?
