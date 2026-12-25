# RFC-003: Canonical Execution-Flow Graph (`taintwall.graph.v1`) & Multi-Format Report Renderer

*Owner: `systems-architect` | Scope Sponsor: `product-manager` | Reviewers: `code-reviewer`, `qa-tester`, `red-team-adversary`, `gtm-marketer`*  
*Status: **APPROVED FOR IMPLEMENTATION** | Date: Dec 2026*

---

## 1. Problem Statement

The v0.3 HTML report (`src/internal/report/html.go`) had three structural limitations:
1. **8-Row Cap & Dropped `ALLOW` Calls:** `buildFlowSVG` rendered at most 8 flat 3-node rows (`Source → Gate → Sink`), discarding normal `ALLOW` calls whenever any `DENY`/`HITL` existed.
2. **No Per-Session History or Sub-Agent Map:** Multi-turn call timelines (`Turn 1 → Turn 2 → ... → Turn N`) and parent → child sub-agent lineage (`parent_session_id`) were not mapped as a graph.
3. **Hidden Cryptographic Proof:** SQLite already persists SHA-256 hash chains (`prev_hash` → `entry_hash`), tool schema pins (`schema_sha256`), canonical argument hashes (`args_sha256`), and inline **Ed25519** signatures (`sig_key_id`, `signed_at_ms`, `signature_b64`), but neither nodes nor edges exposed them for forensic inspection or external tool import.

---

## 2. Design Goals & Non-Goals

### Goals
- **Data-First Separation:** Produce one canonical, cryptographically verifiable JSON graph (`taintwall.graph.v1`) from SQLite (`0 µs` overhead on the `<2ms` proxy hot path).
- **Complete Per-Session Call History:** Map every session (`session_id`), link parent→child sub-agents (`parent_session_id`), and show **all** calls (`ALLOW`, `HITL`, `DENY_AND_STRIP`, `LLM_STRIP`, `KILL`) in deterministic chronological order.
- **Cryptographic Proof on Every Node & Edge:** Surface `schema_sha256`, `args_sha256`, `prev_hash`, `entry_hash`, `chain_verified`, `sig_alg` (`Ed25519`, schema-ready for future `ES256`), `sig_key_id`, `signature_b64`, and `sig_status` on nodes, plus `from_entry_hash`/`to_prev_hash`/`hash_link_verified` on edges.
- **Zero-Dependency, Air-Gapped Multi-Format Exporters:**
  - `--format html` (interactive self-contained single-file HTML/SVG with pan/zoom, session tree switcher, click-to-inspect node/edge crypto drawer, and 1-click downloads — **zero external CDN, zero opaque minified JS blobs**).
  - `--format html --no-js` (strict `CSP: default-src 'none'; style-src 'unsafe-inline';` zero-JS CISO mode with collapsible `<details>` per-session SVGs).
  - `--format json` (`taintwall.graph.v1`), `--format cytoscape` (Cytoscape.js / Cytoscape Desktop), `--format mermaid` (GitHub PRs / Notion), `--format dot` (Graphviz), `--format csv` (SIEM / Excel / BI).
- **Hard Privacy Invariant Preserved (RFC-001 §6):** Metadata + cryptographic hashes only — **zero** raw prompts, raw arguments, or raw secrets.

### Non-Goals (v1)
- No hosted React/Next.js multi-node fleet web console (deferred to Paid Team/Enterprise).
- No ECDSA/KMS hardware signing yet (`sig_alg` field reserves `"ES256"` for Enterprise KMS).
- No CGO or heavy Go layout libraries (`D2` / `go-graphviz` rejected to preserve our small static `CGO_ENABLED=0` binary).

---

## 3. Architecture & Data Flow

```text
SQLite WAL Store (Zero Hot-Path Cost, Read-Only Snapshot)
  ├── decisions        (seq, prev_hash, entry_hash, sig_key_id, signed_at_ms, signature_b64, record_json)
  ├── observed_events  (session_id, parent_session_id, schema_sha256, args_sha256, arg_keys, egress_hosts)
  ├── observed_tools   (server_name, tool_name, schema_sha256, trust_zone)
  ├── session_states   (session_id, parent_session_id, agent_id, ancestor_agent_ids, state_mask)
  ├── approvals        (approval_id, session_id, server_name, tool_name, canonical_args_hash, status)
  └── killed_entities  (entity_type, entity_id, reason, killed_at_ms)
          │
          ▼  internal/graph.Build(ctx, store, BuildOptions)
  ┌─────────────────────────────────────────────────────────────────────────┐
  │ Canonical GraphDocument (schema_version: "taintwall.graph.v1")          │
  │  • Verified global SHA-256 chain + optional Ed25519 pubkey verification │
  │  • Session index + parent→child sub-agent tree                          │
  │  • All calls per session (deterministic chronological layered layout)   │
  │  • Typed nodes + typed edges with full SHA-256 & Ed25519 proof          │
  └───────────────────────────┬─────────────────────────────────────────────┘
                              │
        ┌─────────────────────┼─────────────────────┬────────────────────┐
        ▼                     ▼                     ▼                    ▼
  --format html        --format json /        --format mermaid     --format csv
  (Interactive SVG +   --format cytoscape     --format dot         (Flat audit table
   Session Tree +      (Import into external  (GitHub PRs, Notion,  w/ SHA & sigs)
   Crypto Drawer +      UIs / Cytoscape /      Graphviz SVG/PDF)
   1-Click Downloads)   Offline Verifiers)
```

---

## 4. Canonical Schema (`taintwall.graph.v1`)

### 4.1 Top-Level `GraphDocument`
```json
{
  "schema_version": "taintwall.graph.v1",
  "generated_at": "2026-12-25T00:00:00Z",
  "filters": { "session_id": "", "agent_id": "" },
  "chain_integrity": {
    "valid": true,
    "total_rows": 120,
    "chained_rows": 120,
    "legacy_rows": 0,
    "head_hash": "a1b2...",
    "sig_alg": "Ed25519",
    "pubkey_fingerprint": "f0e1...",
    "signed_nodes": 120,
    "verified_sigs": 120,
    "failed_sigs": 0
  },
  "summary": {
    "total_sessions": 12,
    "total_nodes": 132,
    "total_edges": 156,
    "allow_count": 90,
    "deny_count": 24,
    "approval_count": 6,
    "trifecta_count": 18,
    "kill_count": 1,
    "observed_tools": 14
  },
  "sessions": [ /* SessionGraphSummary[] */ ],
  "nodes": [ /* GraphNode[] */ ],
  "edges": [ /* GraphEdge[] */ ]
}
```

### 4.2 Node Types & Cryptographic Proof
Every node has a unique deterministic ID (`dec:<decision_id>`, `obs:<id>`, `hitl:<approval_id>`, `kill:<entity_type>:<entity_id>`):

| Field Group | Fields |
|---|---|
| **Identity** | `id`, `node_type` (`mcp_call` \| `llm_call` \| `hitl_approval` \| `kill_switch` \| `observed_call`), `session_id`, `parent_session_id`, `agent_id`, `trace_id`, `decision_id`, `seq`, `turn`, `ts_ms`, `latency_us` |
| **Execution** | `label`, `server`, `tool`, `trust_zone`, `action`, `rule_layer`, `rule_id`, `detail`, `state_before`, `state_after`, `effective_state`, `conf_tier`, `trifecta_legs`, `owasp_asi[]`, `stripped_tools`, `prr`, `hijack_confidence`, `target_arg_provenance`, `opaque_shield`, `arg_keys[]`, `egress_hosts[]`, `matched_secret_rules[]`, `injection_point` |
| **Crypto Proof (`crypto`)** | `schema_sha256`, `args_sha256`, `prev_hash`, `entry_hash`, `chain_verified`, `chain_error`, `sig_alg`, `sig_key_id`, `signed_at_ms`, `signature_b64`, `sig_status` (`verified` \| `signed_unverified` \| `invalid` \| `unsigned`), `sig_error` |
| **Layout** | `lane` (int), `col` (int), `x` (int), `y` (int) — deterministic pure-Go chronological coordinates |

### 4.3 Typed Edges & Edge Verification

| Edge `type` | Direction | Metadata & Crypto Fields |
|---|---|---|
| `SEQUENCE` | `call[i]` → `call[i+1]` (same session) | `delta_ms`, `from_entry_hash`, `to_prev_hash`, `hash_link_verified` (true iff consecutive global `seq` hashes match OR both endpoints are independently chain-verified within an interleaved multi-session chain), `tamper_reason` |
| `TAINT_CAUSAL` | `injection_source_node` → `flagged_sink_node` | `state_before`, `state_after`, `rule_id`, `trifecta_legs` |
| `DUAL_STRIP` | `DENY_AND_STRIP` node → subsequent `llm_call` node | `stripped_count`, `total_tools`, `rule_id` |
| `SUBAGENT_SPAWN` | `parent_session` last prior node → `child_session` first node | `parent_session_id`, `child_session_id`, `inherited_state` |
| `APPROVAL_BIND` | `hitl_approval` node → bound `mcp_call` node | `approval_id`, `canonical_args_hash`, `approval_status` |

---

## 5. Renderer & Export Specifications

### 5.1 Interactive HTML Report (`--format html`)
- **Why Zero-Dep Vanilla JS + Pure-Go Layout instead of vendoring minified blobs:**
  - Zero opaque third-party minified JS blobs in our security binary (clean auditability, zero CDN, <25 KB overhead).
  - Pure Go computes deterministic turn-by-turn coordinates, AND standard `--format cytoscape` exports natively for users who want Cytoscape Desktop / Cytoscape.js.
- **Interactive Capabilities:**
  - **Session Map Sidebar:** Full list of all sessions (grouped by parent→child hierarchy), live text search, filter pills (`ALL`, `DENY`, `HITL`, `CLEAN`, `KILLED`, `SUB-AGENTS`), per-session call counts + chain badge.
  - **Pan/Zoom Vector SVG Canvas:** Drag to pan, wheel / buttons to zoom (`+`, `-`, `Fit`, `100%`), toggle edge/action layers, click parent/child portal badges to jump sessions. Renders **100% of calls** in the selected session (no 8-row cap).
  - **Forensic Inspector Drawer:** Click any **Node** or **Edge** to view complete execution metadata + full SHA-256 & Ed25519 cryptographic proof with 1-click Copy buttons.
  - **Browser-Side Downloads:** Export current view or full DB as `graph.json`, `cytoscape.json`, `calls.csv`, `session.mmd`, `session.dot`, or `.svg`.
- **XSS & CSP Hardening:**
  - Embedded `graph.json` is serialized via `encoding/json` (which escapes `<`, `>`, `&` to `\u003c`, `\u003e`, `\u0026`) plus explicit `</` and U+2028/U+2029 escaping inside `<script type="application/json">`.
  - DOM rendering uses strictly `document.createElementNS` / `textContent` (zero `innerHTML` with untrusted data).
  - `--no-js` mode omits all `<script>` tags and enforces `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline';`.

### 5.2 CLI & API Interfaces
```text
taintwall report [--db taintwall.db] [--out report.html|-]
                 [--session <id>] [--agent <id>]
                 [--format html|json|cytoscape|mermaid|dot|csv]
                 [--pubkey <public.pem>] [--no-js] [--max-nodes <N>]

GET /api/v1/graph?session=<id>&agent_id=<id>&format=json|cytoscape|mermaid|dot|csv
```

---

## 6. Failure Modes, Scale & Security Controls

| Failure / Edge Case | Required Behavior |
|---|---|
| **Tampered SQLite row (`entry_hash` or `prev_hash` mismatch)** | Fail-visible: `chain_integrity.valid = false`, offending node marked `chain_verified: false` (red double-border), broken `SEQUENCE` edge marked `CHAIN_BROKEN`. Never silently drops tampered rows. |
| **Forged / corrupted Ed25519 signature (with `--pubkey`)** | Node marked `sig_status: "invalid"` + `sig_error`, top banner shows `SIG INVALID` in red. |
| **XSS / Mermaid / DOT / CSV formula injection in session/tool/agent IDs** | HTML uses `html/template` + `textContent` + JSON `<>&` escaping; Mermaid strips/escapes brackets, quotes, newlines, semicolons; DOT escapes `\"` and control chars; CSV prefixes leading `=`, `+`, `-`, `@`, `\t`, `\r` formula triggers or quotes safely per RFC 4180. |
| **Scale (100+ sessions, 2,000+ calls, 100+ calls in 1 session)** | Lazy per-session rendering in HTML (only active session's SVG DOM is mounted; switching sessions takes `<20ms`). Go build completes in `<250ms` for 2,000+ calls. |
| **Observe-only DB (0 decisions, N observed_events)** | Builds session graphs directly from `observed_events` (`node_type: "observed_call"`) with `schema_sha256` & `args_sha256` intact. |
| **Empty DB** | Valid empty `GraphDocument` with 0 sessions and graceful empty-state UI/Mermaid/DOT/CSV output. |
