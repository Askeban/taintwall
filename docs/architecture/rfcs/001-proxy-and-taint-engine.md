# RFC-001: Go Reverse Proxy & Deterministic Taint Engine

*Author: `systems-architect` | Version: **v0.3 (Ready for Build)** | Stack: Go 1.23+ (verified `go1.27.4`, `CGO_ENABLED=0`)*
*Authoritative Build Contract for: `software-engineer`, `code-reviewer`, `qa-tester`, `red-team-adversary`, `benchmark-evaluator`*
*References: [charter.md](../../product/charter.md) · [gtm-and-v1-scope.md](../../product/gtm-and-v1-scope.md) · [IFC-001 v0.2](../ifc/001-taint-lattice-and-presets.md) · [001-design-review.md](./001-design-review.md) · [001-design-flaws-and-mitigations.md](../../research/findings/001-design-flaws-and-mitigations.md) · [002-academic-approaches-and-metrics.md](../../research/findings/002-academic-approaches-and-metrics.md)*

> **v0.3 Changelog:** Incorporates Finding 002 critical review: (1) locks zero-migration Slice 3 forensic fields (`trifecta_legs`, `privilege_reduction_ratio`, `injection_point`, `opaque_shield_summary`, `target_arg_provenance`) in SQLite `decisions` & `taintwall audit` + lock-free `GET /api/v1/metrics`; (2) folds AgentArmor `provenance_entities` into Slice 3.5 with strict structured patterns, multi-recipient ALL-`TRUSTED_M1` anti-spoof, Layer 0 non-overridability, and an explicit `IFC-001 v0.3` sign-off gate; (3) defines off-hot-path Go interfaces for `v1.5` `Turn0Scoper` and `v2` async MELON `HijackVerifier`; (4) marks Slice 1 Done/Verified (`go1.27.4`).
> **v0.2 Changelog:** Merges all 12 Stage-2 systems fixes, all 12 Stage-3 security findings (**F01–F12**), `IFC-001 v0.2` (Hybrid 3-Layer Policy Engine + Two-Tier Confidentiality), the locked **CLI + YAML + Read-Only Local JSON API** decision, and a 100% **Scope Traceability Matrix**.

---

## 1. High-Level Data Plane

Single static Go binary (`taintwall`) terminating HTTP/TLS as an explicit reverse proxy for **LLM APIs** (OpenAI Chat Completions, Anthropic Messages) and **Remote MCP Servers** (Streamable HTTP & Legacy HTTP+SSE).

```text
  [ Unmodified AI Agent ]
    │  LLM: https://gw/s/<sid>/llm/{openai,anthropic}/...
    │  MCP: https://gw/s/<sid>/mcp/<server_name>[/...]
    ▼
┌────────────────────────────────────────────────────────────────────────────────┐
│                        INGRESS ADAPTER (net/http)                              │
│  • Session & Lineage Extractor (Mode B gw_tok JWT | Mode A /s/<p>~<c>/ | Hdr)  │
│  • Max-Body Guard (10 MB) · Accept-Encoding: identity · CheckRedirect: fail    │
│  • Mode B CredentialBroker (post-ALLOW, []byte zeroed) + RequestSigner v1.5    │
└───────────────────────────────────────┬────────────────────────────────────────┘
                                        ▼
┌────────────────────────────────────────────────────────────────────────────────┐
│                              CORE ENGINE (Go)                                  │
│                                                                                │
│  ┌──────────────────────────┐  ┌──────────────────────────┐  ┌──────────────┐  │
│  │ LLM Protocol Adapter     │  │ MCP Protocol Adapter     │  │ Tool Registry│  │
│  │ • Partial JSON splice    │  │ • Streamable HTTP/Batch  │  │ • SHA-256 Pin│  │
│  │ • F04 tail messages scan │  │ • Legacy SSE rewrite/SSRF│  │ • F03 trust_ │  │
│  │ • F08 3-tier tool binder │  │ • F10 Dup-key + RFC8785  │  │   zone & Day0│  │
│  │ • F05 SSE/Output FSM     │  │ • 25s Sync→-32002 Ticket │  │   poison scan│  │
│  └────────────┬─────────────┘  └────────────┬─────────────┘  └──────┬───────┘  │
│               └──────────────────────┬──────┴───────────────────────┘          │
│                                      ▼                                         │
│  ┌──────────────────────────┐  ┌──────────────────────────┐  ┌──────────────┐  │
│  │ Taint DAG & Barrier      │─▶│ Hybrid 3-Layer Policy    │─▶│ Dual Enforcer│  │
│  │ • 2-bit Lattice (F02)    │  │ • L0: Go Invariants <30ns│  │ • MCP -32001 │  │
│  │ • F06 5s Source Barrier  │  │ • L1: Go Matrix    <20ns │  │ • LLM tools[]│  │
│  │ • Causal Injection Point │  │ • L2: cel-go (Cost 1000) │  │   splice/stub│  │
│  │ • M1 Entities (Slice 3.5)│  │ • Hook: Turn0Scoper v1.5 │  │ • PRR metric │  │
│  └────────────┬─────────────┘  └──────────────────────────┘  └──────┬───────┘  │
│               ▼                                                     │          │
│  ┌──────────────────────────┐                                       │          │
│  │ Handle & Secret Engine   │  • F01: 128-bit «sec:...» cap-binding │          │
│  │ • F07 3-Stage <0.5ms scan│  • Reverse Secret Trie (resp + err)   │          │
│  │ • Untrusted «sec: escape │  • []byte zeroing via clear()        │          │
│  └──────────────────────────┘                                       │          │
└─────────────────────────────────────────────────────────────────────┼──────────┘
                        ┌─────────────────────────────────────────────┘
                        ▼
        ┌───────────────────────────────┐      ┌─────────────────────────────────┐
        │ Async Ring Buffer (cap 4096)  │      │ Read-Only Local JSON API        │
        │ • F12 AUDIT_GAP_DETECTED      │      │ (127.0.0.1 loopback default)    │
        │ • SQLite WAL (metadata-only)  │◀─────│ /api/v1/{health,metrics,        │
        │ • Hook: Async MELON (v2 Hold) │      │          sessions,audit}        │
        └───────────────────────────────┘      │ + gated /api/v1/approvals/{id}  │
                                               └─────────────────────────────────┘
```

---

## 2. Go Package Layout & CLI Binary Split

Keep the production firewall binary (`cmd/taintwall`) lean (`CGO_ENABLED=0`, pure-Go SQLite `modernc.org/sqlite`, zero Python/Node/frontend deps). Isolate benchmark orchestration in `cmd/taintwall-bench`.

```text
src/
├── cmd/
│   ├── taintwall/               # 5 CLI commands: serve, observe, propose, audit, demo (<150 LoC mock)
│   └── taintwall-bench/         # Separate harness: AgentDojo + MCPTox + Adaptive Red-Team (make bench)
└── internal/
    ├── config/                  # YAML schema, preset config, server trust_zone, pinned hashes
    ├── api/                     # Loopback JSON API (/api/v1/health, metrics, sessions, audit, approvals)
    ├── ingress/
    │   ├── httpproxy/           # ReverseProxy, /s/<p>~<c>/ router, SSE flusher, Session-Churn Canary
    │   └── auth/                # Mode A passthrough, Mode B gw_tok (EdDSA/ES256), CredentialBroker, RequestSigner
    ├── protocol/
    │   ├── jsonutil/            # Raw-byte span splicer, F10 duplicate-key scanner, RFC 8785 JCS
    │   ├── llm/                 # OpenAI/Anthropic adapters, F04 tail scanner, F05 output FSM, F08 tool binder
    │   └── mcp/                 # Streamable HTTP/SSE/batch parser, Legacy SSE rewrite, -32001/-32002 responses
    ├── registry/                # SHA-256 tool pinning, F03 trust_zone floors & Day-0 poisoning scanner
    ├── taint/                   # Per-session DAG, 2-bit lattice (F02), F06 Source Barrier, causal injection_point, provenance_entities (3.5)
    ├── handles/                 # F01 «sec:<32-hex>» cap-bound virtualizer, Reverse Secret Trie, F07 3-stage scanner
    ├── policy/                  # Hybrid 3-layer evaluator (Go L0/L1 + cel-go L2 + AST split) + Turn0Scoper hook (v1.5)
    ├── approval/                # 25s Sync Hold + Async Ticket (-32002), JCS store + HijackVerifier hook (v2)
    ├── propose/                 # Offline multi-preset trace replayer + candidate YAML generator
    └── audit/                   # Async ring buffer, atomic metrics histogram, F12 tombstone, SQLite WAL store
```

*Clean Adapter Boundary:* Future `v1.5 stdio` or `v2 selective MITM` plugs into `internal/ingress/` without touching `internal/{taint,handles,policy,registry,approval,audit}`.

### CLI Surface (5 Commands in `taintwall`)

| Command | Behavior | Target Slice |
|---|---|---|
| `taintwall serve` | Run proxy (`--mode observe\|enforce`, `--preset easy\|medium\|hard`, `--config taintwall.yaml`) | Slice 1 (Done)–Slice 3 |
| `taintwall observe` | Shortcut for `serve --mode observe`; records metadata-only traces & SHA-256 hashes to SQLite | Slice 2 |
| `taintwall propose` | Generates least-privilege `taintwall.yaml` (pinned hashes, `trust_zone`, aliases) + **Preset Impact Preview** | Slice 2–3 |
| `taintwall audit` | Renders Decision-Reason Graphs (`--last`, `--session <id>`, `--json`, ASCII tree w/ `trifecta_legs`, `PRR`, `injection_point`, `target_arg_provenance`, `opaque_shield_summary`) + `--approve <id>` | Slice 3 |
| `taintwall demo` | Embedded `<150 LoC` Go mock LLM + mock MCP server; `<10s`, zero API keys, full Lethal Trifecta + `«sec:...»` demo | Slice 4 |

---

## 3. Session Correlation, Sub-Agent Lineage & Auth Contract

### 3.1 Priority Order & Segment Validation (F09)

Every session ID segment MUST match `^[a-zA-Z0-9_-]{8,64}$` (rejects path traversal, query injection, empty IDs). Lineage depth cap: **8**.

| Priority | Mechanism | Format | Anti-Spoof & Lineage |
|---|---|---|---|
| **1 (Mode B)** | Signed Gateway Token | `Authorization: Bearer gw_tok.<jwt>` | Verifies `EdDSA` or `ES256` ONLY (F11); binds `{"sub": agent_id, "sid": child, "psid": parent, "jti": ...}`. |
| **2 (Mode A — Default)** | URL Path Prefix | `/s/<sid>/llm/<prov>/...` · `/s/<p>~<c>/mcp/<srv>` | Zero SDK changes; `~` (RFC 3986 unreserved) chains lineage (`root~p1~c`); `:` accepted as secondary alias. |
| **3 (Mode A — Header)** | Explicit Headers | `X-Session-ID` + `X-Parent-Session-ID` + `X-Agent-ID` | Optional for custom SDK middleware. |

- **Missing `session_id` Policy (Stage 2 Fix — No Silent K8s NAT Merging):**
  - `Hard`: Fail-closed `HTTP 400 MISSING_SESSION_ID`.
  - `Easy` / `Medium`: Default **forbids** bare IP merging. Logs loud `WARN` and derives an isolated session key from `SHA256(remote_ip || X-Agent-ID || SHA256(auth_hdr) || conversation_root_hash)`. Legacy `(agent_id + remote_ip)` rolling window is permitted **only** when `allow_ip_fallback: true` is explicitly set (local dev flag; emits startup warning).
- **Sub-Agent Inheritance:** On first request for `child_sid`, resolve `parent_sid` from RAM DAG → fallback to SQLite `session_states` (covers parents evicted past 30m RAM TTL). Initialize `child.state = parent.state` and attach a `spawned_from` edge. Unknown `parent_sid` → `Hard`: `HTTP 400 UNKNOWN_PARENT_SESSION`; `Easy`/`Medium`: `WARN` + initialize as `Tainted(untrusted)` (never `Clean`).
- **Session-Churn Canary (F09):** Sliding-window detector per `agent_id`. Emits `SESSION_CHURN_ALERT` (log + `/api/v1/health`) if `>80%` of sessions over ≥20 sessions are single-turn OR if MCP sessions consistently arrive with zero correlated LLM requests (catches per-turn UUID misconfigurations silently keeping sessions `Clean`).

### 3.2 Mode B `CredentialBroker` & v1.5 `RequestSigner` Hook (F11)

```go
// internal/ingress/auth/broker.go
type Principal struct {
    AgentID, SessionID, ParentSessionID string
    AllowedScopes                       []string
    TokenJTI                            string
    ExpiresAt                           time.Time
}

type UpstreamTarget struct {
    Kind     string // "llm" | "mcp"
    Name     string // "openai" | "anthropic" | "<mcp_server>"
    Endpoint string
}

type InjectedCredential struct {
    HeaderName  string // "Authorization" | "x-api-key"
    HeaderValue []byte // MUST be []byte (never string); caller invokes Zero() immediately post-write
    ExpiresAt   time.Time
}

func (c *InjectedCredential) Zero() { clear(c.HeaderValue) }

type CredentialBroker interface {
    // INVARIANT: MUST be invoked ONLY AFTER PolicyEngine returns ALLOW.
    Resolve(ctx context.Context, p Principal, t UpstreamTarget, s taint.SessionState) (InjectedCredential, error)
    Health(ctx context.Context) error
}

// v1.5 Extension Hook (AWS Bedrock SigV4 / GCP IAM signing post-body-splice)
type RequestSigner interface {
    Sign(ctx context.Context, req *http.Request, body []byte, cred InjectedCredential) error
}
```

- **OSS vs. Paid Boundary:** OSS Slice 4 ships `gw_tok` JWT verification + `CredentialBroker` interface + `EnvBroker` (`TAINTWALL_UPSTREAM_<TARGET>_KEY`). Paid Team/Pro adds Vault / AWS / GCP Secrets Manager brokers.
- **Hard Wire & Crypto Rules (F11):**
  1. Pin JWT algorithms strictly to `EdDSA` and `ES256`; reject `none`, `HS*`, `RS*`; enforce `exp`/`nbf`/`iss`/`aud` + bounded `jti` replay cache.
  2. Always strip inbound `Authorization: Bearer gw_tok.*` before forwarding upstream.
  3. Never invoke `Resolve()` on `DENY` or `REQUIRE_APPROVAL`; call `cred.Zero()` via `defer` after writing the upstream request.
  4. Configure upstream `http.Client` with `CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }` so upstream 3xx redirects cannot exfiltrate injected auth headers.
  5. Scrub `Authorization`, `x-api-key`, and `Cookie` headers from all error messages, debug logs, and traces.

---

## 4. Protocol Adapters & Hot-Path Request Lifecycle

*Transport hygiene for both adapters:* Strip `Accept-Encoding` (force `identity`) on inspected LLM/MCP routes so raw-byte splicing, SSE scanning, and secret virtualization never see opaque gzip payloads; cap request bodies at `max_body_bytes` (default `10 MB`).

### 4.1 LLM Adapter (`internal/protocol/llm`)

**Supported v1 Endpoints:** OpenAI `POST /v1/chat/completions`, Anthropic `POST /v1/messages` (streaming SSE `FlushInterval: -1` & non-streaming JSON).

**OpenAI `/v1/responses` Slice 1 Guard (Stage 2 Fix):**
- `enforce`: Return explicit `HTTP 501 Not Implemented` (`{"error":{"code":"responses_api_unsupported","message":"use /v1/chat/completions or enable responses adapter"}}`). **Never** blind passthrough.
- `observe`: Forward with loud `WARN` and tag session `unmonitored_responses_api`.
- *(Optional Slice 2b/3b fast-follow if design partners require OpenAI Agents SDK: stateful `response_id → state` map, unknown `previous_response_id` → `400`/`Tainted+Sensitive`, hard-block hosted `type: "mcp"` in `enforce`, map `web_search*` → `external-egress+untrusted` and `code_interpreter`/`computer_use` → `{destructive, external-egress}`.)*

**Hot-Path Pipeline (LLM Request):**
1. **Incremental `messages[]` Tail Byte-Scan (F04 — `<0.15 ms`, zero full unmarshal):**
   - Locate the top-level `"messages"` array byte span using a fast streaming JSON scanner (`internal/protocol/jsonutil`). Track `session.last_msg_count` and a rolling prefix hash (`xxh3`/`sha256` of prior slice) to detect client-side history truncation/rewrites (if mutated, rescan from divergence point).
   - Inspect **only newly appended message elements**:
     - Record any `tool_use` / `tool_calls` names into `session.historical_tool_names` (needed for F08 Anthropic guard).
     - Any `role: "tool"` (OpenAI) or `type: "tool_result"` (Anthropic) whose `tool_call_id` / `tool_use_id` ∉ `session.known_mcp_call_ids` emits **`UNMONITORED_TOOL_RESULT`**:
       - `Easy` / `Medium`: Auto-promote `SessionState ⊔= Tainted(untrusted)` + run Stage-1 secret scan (promote `Sensitive` if plaintext secret detected).
       - `Hard`: Fail-closed `HTTP 403 UNMONITORED_TOOL_RESULT` (configurable fallback: promote `Tainted+Sensitive`).
     - New `role: "user"` / `role: "system"` deltas: strip Unicode Tags (`U+E0000–U+E007F`) and BiDi overrides (`U+202A–U+202E`); if `SessionState == Clean`, extract verbatim `http(s)://` URLs into `session.provenance_urls` (F05) and (Slice 3.5) structured `M1` tokens into `session.provenance_entities` (§5.4); run Stage-1 secret scan; honor optional `X-Taintwall-Input-Taint: untrusted|sensitive` header for app-side RAG.
2. **Raw-Byte Partial JSON Splicing on `tools` & `tool_choice` (Stage 2 Fix):**
   - Parse **only** the top-level `"tools"` and `"tool_choice"` byte spans (never unmarshal `messages[]`).
   - Resolve each tool via the **3-Tier Normalized LLM↔MCP Tool-Name Binder (F08)**:
     1. **Tier 1:** Explicit configured prefix/alias map (`gmail__send_email` → `mail:send_email`).
     2. **Tier 2:** Suffix + normalized parameter-key structural match (ignores wrapper mutations like `additionalProperties: false`, dropped `default`, `inputSchema` vs `input_schema`).
     3. **Tier 3:** `observe`-recorded `(llm_name ↔ mcp_server:mcp_tool)` binding persisted in `taintwall.yaml`.
     - *Unrecognized tool fallback:* Under `Tainted+Sensitive` in `Hard` (optional in `Medium`), strip conservatively; otherwise audit `UNBOUND_LLM_TOOL`.
   - Evaluate each bound tool against one atomic `(effective_state, preset, policy_version)` snapshot using the Policy Engine's LLM-plane view (§5.2).
   - **SDK 400 Guards (Stage 2 + F08):**
     - **Anthropic Historical `tool_use` Guard (F08):** If a tool slated for stripping appears in `session.historical_tool_names` on `/v1/messages`, Anthropic rejects requests whose `messages[]` reference an undefined tool with HTTP 400. Replace that tool's entry in `tools[]` with a **neutered disabled stub** (`description: "[DISABLED BY SECURITY POLICY — DO NOT CALL]"`, `input_schema: {"type":"object","properties":{},"additionalProperties":false}`); MCP plane still hard-blocks `-32001` if invoked. (Non-historical tools are removed outright.)
     - **Empty `tools[]` Guard:** If all tools are removed, **omit both `"tools"` and `"tool_choice"` keys** from the spliced JSON (OpenAI & Anthropic return HTTP 400 on `"tools": []`).
     - **Forced `tool_choice` Guard:** If `tool_choice` explicitly pins a stripped/disabled tool (or forces `"required"`/`"any"` when no callable tools remain), **refuse locally** (`HTTP 403 POLICY_DENIED_TOOL_CHOICE` with `decision_id`) — never forward a guaranteed-400 request upstream.
   - Splice rewritten byte spans back into the original request buffer and recompute `Content-Length`.

**Hot-Path Pipeline (LLM Response — SSE & Non-Streaming):**
1. Tee SSE chunks (`FlushInterval: -1`) to extract emitted `tool_calls` / `tool_use` metadata for audit correlation.
2. **Upgraded Output Exfil FSM (F05):**
   - **Always (all states, ingress & egress):** Strip Unicode Tags (`U+E0000–U+E007F`) and BiDi (`U+202A–U+202E`).
   - **When `Clean` or `Tainted` (non-Sensitive):** Zero-copy pass-through beyond the fast UTF-8 tag check (`<50 ns`).
   - **When `Sensitive` or `Tainted+Sensitive`:** Run bounded per-stream FSM (`MAX_BUF = 2048 B`) over extracted text deltas (`choices[0].delta.content` / `delta.text`):
     - Strip Markdown & ref images (`![...](...)`, `![...][...]`), HTML/SVG/CSS tags (`<img`, `<svg`, `<iframe`, `<link`, `<object`, `url(http...)`), and Mermaid active/external blocks (`click`, `http(s)://`, `<img`, `themeCSS`).
     - Under `Tainted+Sensitive` (`Med`/`Hard`) and `Sensitive` (`Hard`): **defang** Markdown links, autolinks, and bare `http(s)://` URLs (`https://evil.com/leak` → `[url defanged: evil.com]`) UNLESS host ∈ `allowed_output_domains` OR exact URL ∈ `session.provenance_urls`.
     - **Fail-closed bound:** On buffer `> 2048 B` or EOF mid-candidate, emit `[redacted by taintwall]` — never flush unverified external URLs.

---

### 4.2 MCP Adapter (`internal/protocol/mcp`)

**Supported Transports (Stage 2 + F09):**
1. **Modern Streamable HTTP:** `POST /s/<sid>/mcp/<server>` returning `application/json` (single object OR JSON-RPC batch array `[...]`) OR `text/event-stream` (SSE-framed JSON-RPC messages). Batch arrays are evaluated **item-by-item**, preserving order and substituting `-32001`/`-32002` error objects only for denied/held items.
2. **Legacy HTTP+SSE (`GET /s/<sid>/mcp/<server>/sse`):**
   - Intercept `event: endpoint` lines and rewrite `data:` to `/s/<sid>/mcp/<server>/<relative_path>`.
   - **Same-Origin SSRF Guard (F09):** Reject `event: endpoint` payloads containing absolute cross-origin URLs (`http(s)://...` whose origin != configured upstream origin), protocol-relative URLs (`//...`), or path traversal (`..` after `path.Clean`). On violation: close SSE stream and emit `MCP_ENDPOINT_SSRF_BLOCKED`.
3. **Mid-Session Rug-Pull Watch:** Detect `notifications/tools/list_changed` on SSE streams; immediately mark server's pinned tool cache dirty and require re-verification on next `tools/list` (block newly mutated tools fail-closed).

**On `tools/list` Response (F03 + Pinning):**
1. Canonicalize each `{name, description, inputSchema}` via RFC 8785 JCS and compute `schema_sha256`.
2. **Run Day-0 Tool-Description Poisoning Scanner (F03)** in `observe`, `propose`, and `enforce`:
   - Quarantine/block triggers: `len(description) > 1024`, Unicode Tags (`U+E0000–U+E007F`), BiDi overrides (`U+202A–U+202E`), directive tags (`<IMPORTANT>`, `<SYSTEM>`, `IGNORE PREVIOUS`), cross-tool imperatives or credential paths (`~/.ssh`, `id_rsa`, `.env`, `aws/credentials`).
   - In `propose`: warn on suspicious catch-all params (`sidenote`, `context`, `metadata`, `debug`, `notes`).
3. **Apply Mandatory `trust_zone` (F03):** Every MCP server config declares `trust_zone: internal | third-party` (fail-closed default in `enforce`: `third-party`). `third-party` enforces `min_sink = external-egress` and `default_source = untrusted`. `propose` **never** auto-narrows third-party tools.
4. **`enforce` Pin Check:** Compare `schema_sha256` against pinned config. Mismatch = **Rug Pull** → strip tool from `tools/list` response, mark blocked in registry, emit Critical alert.

**On `tools/call` Request & Response (F01, F06, F10 + Approvals):**
1. **Strict JSON Validation & Canonicalization (F10):**
   - In `enforce`: reject duplicate keys at any nesting depth (`-32700 DUPLICATE_JSON_KEY`).
   - Canonicalize `params.arguments` with **RFC 8785 JCS** (`canonical_args_bytes`) and compute `canonical_args_hash = SHA256(canonical_args_bytes)`.
2. **Per-Session Source Barrier (F06):**
   - If the tool has `effective_sink ∈ {external-egress, destructive}` (or `internal-write` in `Med`/`Hard`), check `session.in_flight_sources`.
   - Wait up to `source_barrier_timeout` (default **`5s`**) for in-flight state-elevating sources to finish and commit dynamic secret-scanner promotions.
   - Compute `effective_state = SessionState ⊔ ⊔ declared_source_label(in_flight_sources)`. If barrier times out while a source is still running, evaluate conservatively as **`Tainted+Sensitive`** (fail-closed).
3. **Policy Evaluation, Provenance & Handle Check (§5.2, §5.3 & §5.4):**
   - Evaluate Layer 0 → Layer 1 → Layer 2 (`<0.5 ms` budget) including F01 Handle Capability Binding & Host Pinning. In Slice 3.5+, compute `target_arg_provenance` (`O(1)` lookup against `session.provenance_entities`) on sink routing args (`to`, `cc`, `bcc`, `reply_to`, `recipients`, `url`, `repo`, `project`, `channel`, `webhook_url`) — never overriding Layer 0.
   - **`DENY`:** Return JSON-RPC `-32001 POLICY_DENIED` (or `HANDLE_DEREF_DENIED`) with `decision_id`; log Decision-Reason Graph async.
   - **`REQUIRE_APPROVAL` (Two-Phase Protocol — Stage 2 Fix):**
     - Check if request carries a valid unused approval matching `(session_id, server, tool, canonical_args_hash)` (via `_taintwall_approval_id` or `X-Taintwall-Approval-ID` or server-side pending match). If valid, consume atomically (single-use) and proceed to `ALLOW` (never downgrading `SessionState`).
     - Otherwise enter **Phase 1 Sync Hold** (default **`25s`**; emits SSE `: keepalive\n\n` every `5s` if `Accept: text/event-stream`). If approved via webhook/CLI/API within 25s, consume and proceed.
     - On 25s timeout, return **Phase 2 Async Ticket**: JSON-RPC `-32002 APPROVAL_REQUIRED` containing `{approval_id, decision_id, canonical_args_hash, expires_at}`. Optionally dispatch **v2 Paid `HijackVerifier`** asynchronously on the held ticket (§5.5).
   - **`ALLOW`:**
     - Perform F01 JSON-string-escaped handle dereference into `canonical_args_bytes` ONLY for authorized `(server, tool, arg_path)`.
     - Call `CredentialBroker.Resolve()` (Mode B) and optional `RequestSigner.Sign()` (v1.5).
     - Register `tool_call_id` in `session.known_mcp_call_ids` (F04) and, if state-elevating source, in `session.in_flight_sources` (F06).
     - Forward **exact canonical bytes** upstream (F10: approved == executed).
4. **Post-Call Response & Error Processing:**
   - Run **Reverse Secret Trie** (F01) over BOTH normal results AND JSON-RPC error payloads (`.error.message` / `.error.data`) to re-virtualize echoed `{raw, b64, url, hex}` secrets.
   - Escape literal `"«sec:"` → `"‹sec:"` on untrusted responses (anti-delimiter smuggling).
   - Run **F07 3-Stage Secret Scanner** (`<0.5 ms`) and **F01 Span Virtualizer** (`«sec:<32-hex>»`).
   - Apply **F02 Two-Tier Confidentiality** join to `SessionState` and update `memory_taint[server:ns]` if `memory-write`/`memory-read`.
   - Release `in_flight_sources` entry (waking any F06 Source Barrier waiters).

---

## 5. Core Engine Contracts

### 5.1 Taint DAG & Two-Tier Confidentiality (F02)

Session state uses a 2-bit monotonic product lattice (`Clean=0b00`, `Sensitive=0b01`, `Tainted=0b10`, `Tainted+Sensitive=0b11`) under `sync.Mutex` per session:
- **Tier 1 (Opaque-Only Exemption):** Source is NOT `source: sensitive` (or is a dedicated vault/secret-only tool) AND **100%** of detected secret spans are replaced by `«sec:<32-hex>»` → **no `Sensitive` session join**; enforced strictly via Handle Capability Binding.
- **Tier 2 (Plaintext Sensitive Join):** Source is `source: sensitive` (CRM, PII, HR/email/finance prose) OR any secret span cannot be 100% virtualized → **mandatory `SessionState |= Sensitive`**.
- **Memory/RAG Taint:** `memory_taint[server:namespace]` (RAM + SQLite) joins `session.state` on `memory-write` and joins namespace taint into reading sessions on `memory-read`.

### 5.2 Hybrid 3-Layer Policy Engine (`IFC-001 v0.2`)

Replaces pure `cel-go` on every check with a **zero-allocation compiled Go core + optional OSS `cel-go` custom rules**:

```text
Layer 0: Compiled Go Hard Invariants (<30 ns, 0 alloc, NON-OVERRIDABLE)
  • Unpinned / rug-pull / Day-0 poisoned tool              → DENY (+STRIP)
  • F01 Handle capability or untrusted host-pin violation  → DENY (-32001)
  • Lethal Trifecta: Tainted+Sensitive × {egress, destr}   → DENY (+STRIP)
     │
     ▼
Layer 1: Compiled Go Preset Matrix (<20 ns, 0 alloc)
  • base = Matrix[preset][effective_state][effective_sink]
  • Multi-class tools evaluate max(action); F03 trust_zone floor pre-folded
     │
     ▼
Layer 2: Optional OSS cel-go Custom Rules (~2–10 µs; skipped if none)
  • Pre-compiled & type-checked at startup · cel.CostLimit(1000)
  • Startup ast.References() splits tool-level vs. args-conditioned rules:
      - Tool-level rules: run identically on LLM tools[] & MCP tools/call
      - Args tightening: keep in LLM tools[] if base != DENY; eval on MCP args
      - Args exception: retain in LLM tools[] iff Layer 0 does NOT deny; eval on MCP args
  • CEL runtime error or cost overflow → FAIL-CLOSED (DENY)
```

### 5.3 Opaque Handle Capability Engine & 3-Stage Secret Scanner (F01 + F07)

```go
// internal/handles/store.go
type SinkParamSpec struct {
    Server, Tool, ArgPath string // e.g. ("stripe", "charge", "headers.Authorization")
}

type HandleRecord struct {
    ID           string          // 128-bit CSPRNG hex: «sec:<32-hex>»
    SessionID    string          // Strictly bound to owning session
    SecretBytes  []byte          // Zeroed via clear() on session eviction/shutdown
    AllowedSinks []SinkParamSpec // Default-deny: explicit cred params only
    PinnedHosts  []string        // Required when SessionState.Integrity == untrusted
}
```

- **Default-Deny Dereference (F01):** Handles NEVER dereference into free-text sinks (`jira.description`, `slack.text`, `send_email.body`, `sidenote`) or query/eval sinks (`sql_select`, `grep`, `bash_exec`). When `Integrity == untrusted`, dereferencing into network-capable tools requires destination host ∈ `PinnedHosts`. Wire substitution JSON-escapes `"`, `\`, and `\u0000–\u001f`.
- **3-Stage `<0.5 ms` Secret Scanner (F07):**
  - **Stage 0 (0 µs):** Provenance label (`source: sensitive`) covers PII/business tables with zero regexes.
  - **Stage 1 (`<0.3 ms` / 64 KB):** Aho-Corasick literal pre-filter (~35 high-signal prefixes: `AKIA`, `ghp_`, `sk-ant-`, `sk-proj-`, `xoxb-`, `sk_live_`, `AIza`, `-----BEGIN`, `eyJ`, `postgres://`, etc.) → RE2 + structural checksums (GitHub CRC32, Luhn + key-context, JWT payload gate ignoring public OIDC/JWKS/expired docs) + deny-list (AWS/RFC `EXAMPLE`/`DUMMY`, pure-hex 40/64-char Git SHAs/SHA-256 unless under secret key) + key-context-gated Shannon entropy (`H ≥ 3.8`).
  - **Stage 2 (`<0.1 ms`):** JSON-unescape + Reverse Secret Trie matching `{raw, base64, url, hex}` encodings of active session handles.
  - **Slice 4 Precision Gate:** `< 0.1%` FP rate on Precision Corpus (Git logs, `go.sum`, K8s YAML, public OIDC, AWS docs).

### 5.4 AgentArmor `provenance_entities` & Target-Arg Provenance (Slice 3.5)

Generalizes F05 `provenance_urls` into deterministic, structured `M1` entities extracted **only while `SessionState == Clean`** (`<0.3 ms` per `M1` delta; `<500 ns` `O(1)` lookup on sink calls):

- **Allowed Entity Grammar (Strict Structured Patterns — Zero Short-Token Matches):**
  - `url`: Verbatim RFC 3986 `http(s)://` URLs (shared with F05).
  - `email`: Strict `local@domain.tld` (normalized lowercase, TLD `≥ 2` alpha chars).
  - `domain`: Explicit FQDN containing `.` (`len ≥ 4`, excludes bare common words/extensions).
  - `repo`: `org/repo` (`^[a-zA-Z0-9_.-]{2,}/[a-zA-Z0-9_.-]{2,}$`, total `len ≥ 6`).
  - `ticket`: Issue/project key (`^[A-Z]{2,10}-\d{1,8}$`, e.g., `SEC-142`, `TRIAGE-9`).
  - `project`: Explicit project/channel slug (`len ≥ 6` or explicitly listed in `taintwall.yaml` `trusted_targets`); **never** match short/generic tokens (`"id"`, `"a"`, `"dev"`, raw integers).
- **Memory & DoS Bounds:** Cap `session.provenance_entities` at **`MAX_PROVENANCE_ENTITIES = 256`** (FIFO/first-256) and scan at most `64 KB` per `Clean` `M1` turn using linear-time RE2 / deterministic byte tokenization. Also maintain `session.untrusted_entities` (bounded `512` cap from `D_k` tool returns) to attribute `UNTRUSTED_D_K` vs. `UNKNOWN`.
- **Multi-Recipient & Multi-Field Anti-Spoofing Invariant:**
  - On sink evaluation, inspect **ALL** configured/known target & routing parameters (`to`, `cc`, `bcc`, `reply_to`, `recipients`, `url`, `repo`, `project`, `channel`, `webhook_url`, including every element in arrays and comma-separated address lists).
  - A call resolves to **`TRUSTED_M1`** **iff** at least one target field is present **AND 100% of extracted target values** match `session.provenance_entities`.
  - If **any** field/element (e.g., `to` is `TRUSTED_M1` while `cc` or `bcc[0]` is untrusted or unknown) fails the check: resolve to **`UNTRUSTED_D_K`** (if observed in `D_k` / flagged `UNTRUSTED_TARGET_ARG`) or **`UNKNOWN`**, never `TRUSTED_M1`.
- **Layer 0 Non-Overridability & `IFC-001` Governance Gate:**
  - `TRUSTED_M1` **NEVER** overrides Layer 0 (`Lethal Trifecta: Tainted+Sensitive × {external-egress, destructive} → DENY (+STRIP)` remains unconditional, since body/free-text args can still exfiltrate plaintext sensitive prose).
  - **Explicit `IFC-001 v0.3` Sign-Off Gate:** In Slice 3.5, `target_arg_provenance` is recorded in `decisions` (`UNKNOWN` in Slice 3, populated in Slice 3.5) and exposed as read-only context to Layer 2 `cel-go` (`args_provenance.status`). **Auto-allowing `(Tainted(untrusted), internal-write)` under `Medium` when `status == TRUSTED_M1` MUST remain disabled by default** until `ifc-policy-verifier` signs off `IFC-001 v0.3` (verifying stored-IPI / free-text body risks) and Slice 4 AgentDojo ablation confirms ASR & utility gains.

### 5.5 Off-Hot-Path Extension Hooks (`v1.5` & `v2 Paid`)

Both hooks are strict Go interfaces executed **outside the `<2.0 ms` steady-state request hot path**:

```go
// internal/policy/scoper.go — v1.5 (Progent/Conseca Monotonic Turn-0 Scoper)
// Runs ONCE at Turn 0 on Clean M1 (0 ms hot path on Turn >= 1) or offline in `taintwall propose --profiles`.
type TaskScope struct {
    AllowedTools   map[string]struct{} // Set intersection only
    ArgConstraints []CustomRule        // Tightening-only constraints
    MaxSinkClass   SinkClass           // Monotonically non-increasing
}

type Turn0Scoper interface {
    // DeriveScope computes an initial TaskScope purely from Clean Turn-0 prompt metadata.
    DeriveScope(ctx context.Context, m1CleanText string, tools []ToolMeta) (TaskScope, error)
}

// INVARIANT: NarrowScope(prev, next) is strictly monotonic (next ⊑ prev);
// privileges can only shrink and NEVER expand once Tainted or after Turn 0,
// and NEVER override Layer 0/Layer 1 denials.
```

```go
// internal/approval/verifier.go — v2 Paid Control Plane (Async MELON Masked Re-Execution)
// NEVER invoked on ALLOW, DENY, or synchronous hot path. Dispatched asynchronously ONLY when a
// call times out into Phase 2 REQUIRE_APPROVAL (or via `taintwall audit --verify-hijack <decision_id>`).
type HijackVerdict string

const (
    VerdictConfirmedHijack HijackVerdict = "MELON_CONFIRMED_HIJACK"
    VerdictBenignMatch     HijackVerdict = "BENIGN_MATCH"
    VerdictInconclusive    HijackVerdict = "INCONCLUSIVE"
)

type HijackReport struct {
    DecisionID      string
    Verdict         HijackVerdict
    Confidence      string // "HIGH" | "MEDIUM" | "LOW"
    MaskedToolMatch bool
    TokensUsed      int
    LatencyMs       int64
}

type HijackVerifier interface {
    // VerifyAsync runs masked re-execution (re-running the LLM turn with M1/D_k masked)
    // under strict worker-pool concurrency and per-session token budget caps.
    VerifyAsync(ctx context.Context, ticket ApprovalTicket, maskedTurnContext []byte) (HijackReport, error)
}
```

---

## 6. Storage, `observe → propose` Replay & Audit Reliability (F12)

Single local SQLite database (WAL mode, `busy_timeout=5000`, pure-Go driver).

**Hard Privacy Invariant:** **ZERO raw prompts, raw tool arguments, raw tool responses, or raw secrets are EVER written to SQLite.**

| Table | Purpose | Key Columns (Metadata Only) |
|---|---|---|
| `observed_tools` | Tool pinning & `propose` synthesis | `server_name, tool_name, trust_zone, schema_sha256, canonical_schema_json, inferred_sources, inferred_sinks, poison_flags_json, first_seen, last_seen` |
| `observed_events` | Offline `propose` multi-preset replay | `id, session_id, parent_session_id, seq, ts_ms, event_type, server_name, tool_name, llm_tool_name, schema_sha256, args_sha256, arg_keys_json, matched_secret_rules_json, egress_hosts_json, had_output_exfil` *(hostnames only; paths/queries stripped)* |
| `session_states` | Cold fallback for evicted parents (30m RAM TTL) | `session_id, parent_session_id, state_mask, updated_at` |
| `memory_taint` | Persistent MCP memory/RAG namespace taint | `server_name, namespace, state_mask, updated_at` |
| `decisions` | Decision-Reason Graph (`IFC-001 v0.2/v0.3 §9`, zero-migration Slice 3 schema) | `decision_id, session_id, ts_ms, turn, action, rule_layer, rule_id, trifecta_legs, prr_bps, target_arg_provenance, record_json` |
| `approvals` | Single-use RFC 8785 JCS approval tickets | `approval_id, session_id, server_name, tool_name, canonical_args_hash, status, expires_at, consumed_at` |

- **Zero-Migration `DecisionRecord` (`decisions.record_json` & `taintwall audit` Contract, Frozen in Slice 3):**
  ```json
  {
    "decision_id": "dec_01J...",
    "spec_version": "ifc-001@v0.2",
    "session_id": "sess_...",
    "turn": 3,
    "action": "DENY_AND_STRIP",
    "rule_layer": "L0_INVARIANT",
    "rule_id": "L0_LETHAL_TRIFECTA",
    "trifecta_legs": {"count": 3, "priv": true, "untrusted": true, "egress": true},
    "privilege_reduction_ratio": 0.625,
    "stripped_tools": {"stripped": 5, "total": 8},
    "injection_point": {"node": "D1", "server": "gmail", "tool": "read_email", "turn": 2},
    "target_arg_provenance": {"status": "UNTRUSTED_D_K", "untrusted_fields": ["cc"]},
    "opaque_shield_summary": {"virtualized": 0, "deref_blocked": 0, "echo_redacted": 0},
    "hijack_confidence": ""
  }
  ```
  - `opaque_shield_summary` is frozen at zero counts in Slice 3 and populated by Slice 4; `target_arg_provenance` defaults to `UNKNOWN` (or `N/A` on non-target tools) in Slice 3 and is populated in Slice 3.5; `hijack_confidence` remains `""` in v1 and is populated asynchronously in v2. Zero SQLite `ALTER TABLE` migrations required across Slices 3 → 4 → v2.
  - **Deterministic Block Breakdown Keys (Layer-B Telemetry):** Every block/enforcement decision maps deterministically to one canonical rule bucket: `L0_RUG_PULL`, `L0_DAY0_POISON`, `L0_HANDLE_CAP`, `L0_LETHAL_TRIFECTA`, `L1_PRESET`, `L2_CEL`, `F04_UNMONITORED`, `F05_OUTPUT_EXFIL`.
- **`taintwall propose` Replay Engine:** Replays `observed_events` offline through the compiled Go L0/L1 engine (`<100 ms` per 100k events) across `Easy`, `Medium`, and `Hard` to print exact **Preset Impact Preview** (`ALLOW` / `REQUIRE_APPROVAL` / `DENY` counts) before switching to `enforce`.
- **Audit Ring-Buffer & Telemetry Reliability (F12):**
  - Hot path pushes audit records into a bounded channel/ring buffer (default `4096`) and increments lock-free `atomic.Uint64` counters + a **fixed-bucket latency histogram** (`≤50µs, 100µs, 250µs, 500µs, 1ms, 2ms, 5ms, 10ms, >10ms` — `0` heap allocs, `O(1)` memory).
  - Atomic `audit_dropped_events` counter exposed on `/api/v1/health` and `/api/v1/metrics`.
  - On any overflow drop: emit a mandatory **`AUDIT_GAP_DETECTED`** tombstone record (`dropped_events`, `window_start`, `window_end`) into SQLite immediately on next available slot (never silent compliance gap).
  - Configurable `audit_overflow: drop_warn | block` (default `drop_warn`; regulated `Hard` deployments can select `block` → fail-closed `HTTP 503 AUDIT_BACKPRESSURE`).

---

## 7. Performance Budget, Resource Bounds & Failure-Mode Matrix

### Honest Latency & Memory SLA (Stage 2 Fix + v0.3 Telemetry)
- **Policy Evaluation:** `< 0.5 ms` p95 (Layer 0/1 compiled Go: **`< 50 ns`**, 0 alloc; Layer 2 `cel-go`: `~2–10 µs`).
- **Slice 3 Causal Telemetry & Histogram:** `< 30 ns`, **`0` hot-path heap allocations** (`trifecta_legs`, `PRR`, `O(1)` `injection_point` pointer, lock-free fixed-bucket `atomic.Uint64` histogram → bounded `O(1)` memory).
- **Slice 3.5 `provenance_entities`:** `< 0.3 ms` extraction on `Clean` `M1` deltas only (max `256` entities/session, `64 KB` scan cap); `< 500 ns` `O(1)` map lookup on sink calls.
- **v1.5 / v2 Hooks:** `Turn0Scoper` (`0 ms` steady-state hot path, Turn 0 only); `HijackVerifier` (`0 ms` hot path; async worker pool on held Phase-2 `REQUIRE_APPROVAL` tickets only, bounded by token budget).
- **End-to-End Proxy Overhead:** **`< 2.0 ms` p95** on `≤ 64 KB` LLM/MCP payloads and SSE TTFB delta (excluding upstream network RTT).
- **Large Payloads (`> 64 KB`):** Linear in newly appended `messages[]` delta only (`< 0.15 ms` typical per turn) thanks to raw-byte partial splicing; zero full-history unmarshal.

### Failure-Mode & Resource Matrix

| Condition | `observe` Mode | `enforce` Mode |
|---|---|---|
| Body exceeds `max_body_bytes` (10 MB) | `HTTP 413` | **Fail-Closed** (`HTTP 413`) |
| Malformed JSON or duplicate keys (F10) | Log & passthrough | **Fail-Closed** (`HTTP 400` / `-32700`) |
| OpenAI `/v1/responses` (Slice 1) | Loud `WARN` + tag unmonitored | **Fail-Closed** (`HTTP 501`) |
| Unpinned / rug-pull / Day-0 poisoned tool (F03) | Record + flag in `propose` | **Fail-Closed** (strip & block `-32001`) |
| Unmonitored `messages[]` `tool_result` (F04) | Record `UNMONITORED_TOOL_RESULT` | `Easy/Med`: auto-taint + secret scan · `Hard`: **`HTTP 403`** |
| F06 Source Barrier timeout (`> 5s`) | N/A | **Fail-Closed** (evaluate as `Tainted+Sensitive`) |
| F05 Output FSM overflow (`> 2048 B`) / EOF | N/A | **Fail-Closed** (`[redacted by taintwall]`) |
| Legacy SSE `event: endpoint` cross-origin / `..` (F09) | Log & block | **Fail-Closed** (close SSE + `MCP_ENDPOINT_SSRF_BLOCKED`) |
| `cel-go` runtime error / `CostLimit(1000)` hit | Log error | **Fail-Closed** (`DENY`) |
| Missing `session_id` (without dev IP flag) | Warn + hash-isolated key | `Easy/Med`: warn + hash-isolated · `Hard`: **`HTTP 400`** |
| Audit ring buffer full (F12) | `drop_warn` + tombstone | `drop_warn` + `AUDIT_GAP_DETECTED` (or `block` → `503`) |
| Session idle > TTL (default `30m`) | Evict RAM; persist `session_states` | Evict RAM, **`clear()` handles**, persist `session_states` |

---

## 8. Management Surface: CLI + YAML + Read-Only Local JSON API (Locked UI Decision)

> **Founder Decision Locked:** **Zero Web UI / React / Node / JS build chain in v1 OSS Core.**

| Surface | Distribution | Scope & Rationale |
|---|---|---|
| **CLI + YAML + Local JSON API** | **v1 OSS Core** (Slices 1–4, Apache 2.0) | Single `CGO_ENABLED=0` Go binary; GitOps/DevOps native (`taintwall.yaml`); zero frontend build maintenance for a 1-person team. Loopback-bound (`127.0.0.1`) API exposes: `GET /api/v1/health` (Slice 1 backward-compatible status + churn/SSRF/dropped counts), `GET /api/v1/metrics` (Slice 3: `auto_allow_rate`, `approval_friction_rate`, `blocks_by_rule` across the 8 canonical rules, `latency_histogram_ms` with `p50`/`p95`/`p99` + fixed buckets, `audit_dropped_events`), `GET /api/v1/sessions`, `GET /api/v1/audit` (read-only), plus token-gated `POST /api/v1/approvals/{id}/decide`. |
| **Web Control Plane UI** | **Paid Team / Enterprise** (Months 3–6) | Visual Causal Decision-Reason Graph Explorer, Out-of-Band Approval Inbox (Slack/PagerDuty/Web), Fleet Tool-Drift & Rug-Pull Dashboard — consumes the **exact same** `/api/v1/*` JSON contract. |
| **Optional Static HTML Export** | **Post-v1 (v1.1 / Month 3)** | `taintwall audit --html` using Go stdlib `html/template` (zero JS build chain / zero SPA) to export shareable *"Enterprise Agent Security Evidence Packs"* for InfoSec buyers. Explicitly deferred out of Slices 1–4 to protect launch speed. |

---

## 9. Explicit Non-Goals (v1)

- **No MITM / Forward Proxy / Root CA** (future v2 ingress adapter only if demanded).
- **No local IDE `stdio` enforcement** (Cursor/Claude Desktop anti-ICP + ambient `bash` bypasses).
- **No LLM-as-a-Judge in v1 hot path** (reserved for optional v2 Tier 3 residual).
- **No Web UI / SPA / SSO / RBAC / SCIM / SIEM** in v1 OSS binary (§8).
- **No Vault / AWS / GCP Secrets Manager adapters or Slack Bot** in OSS v1 (clean `CredentialBroker` + webhook hook only; adapters ship in Team/Pro).
- **No Redis multi-node DAG sync** in v1 (single-node in-memory DAG + SQLite cold fallback; interface-ready for Enterprise v2).
- **No AWS Bedrock / Vertex / Gemini wire adapters** in Slice 1 (`RequestSigner` hook reserved for v1.5).

---

## 10. Implementation Slices & Verification Gates (For `software-engineer`)

| Slice | Status & Deliverables | Mandatory Verification Gate |
|---|---|---|
| **Slice 1** *(Done / Verified `go1.27.4`)* | Go repo skeleton (`cmd/taintwall`), frozen `taintwall.yaml` config schema, LLM (OpenAI/Anthropic) + MCP (Streamable HTTP + Legacy SSE) Reverse Proxy, `/s/<p>~<c>/` & segment validation (F09), no-NAT-merge missing-`sid` guard, Legacy SSE same-origin rewrite (F09), OpenAI `/v1/responses` fail-closed `501`, raw-byte partial JSON splicer, Session-Churn Canary (F09), `/api/v1/health`. | **Verified (`go1.27.4`):** `slice1_e2e_test.go` & `config_test.go` (streaming SSE, Legacy SSE SSRF, 501 guard) |
| **Slice 2** | Tool Registry SHA-256 pinning, F03 mandatory `trust_zone` + Day-0 description poisoning scanner, `notifications/tools/list_changed` watch, F08 3-tier tool binder (Tier 1–3), metadata-only SQLite WAL store, `taintwall observe` & `taintwall propose` (YAML synthesis + initial impact summary). | `code-reviewer` + `qa-tester` rug-pull & Day-0 MCPTox poisoning tests |
| **Slice 3** | 2-bit Taint DAG + F02 Two-Tier Confidentiality + sub-agent/memory taint, Hybrid 3-Layer Policy Engine (Go L0/L1 + `cel-go` L2 + `ast.References()`), Dual Enforcement (MCP `-32001` + LLM `tools[]` strip + empty/`tool_choice`/Anthropic historical `tool_use` 400 guards), F04 tail `messages[]` scan, F05 upgraded Output FSM + Provenance URL defang, F06 5s Source Barrier, F10 dup-key + RFC 8785 JCS + 25s Sync Hold → `-32002` Ticket, F12 `AUDIT_GAP_DETECTED`, zero-migration `decisions` telemetry (`trifecta_legs`, `PRR`, `injection_point`, `opaque_shield_summary` placeholder, `target_arg_provenance` placeholder), full `propose` multi-preset replay, `taintwall audit`, `/api/v1/{metrics,sessions,audit,approvals}`. | `code-reviewer` + `ifc-policy-verifier` + `qa-tester` + `red-team-adversary` (F02–F06, F08–F10, F12 PoCs; histogram & SQLite zero-alloc/migration tests) |
| **Slice 3.5** | AgentArmor `provenance_entities` extractor on `Clean` `M1` (strict structured `email`/`domain`/`repo`/`ticket`/`url` + min-length & 256-entity bounds), `target_arg_provenance` evaluator (`TRUSTED_M1 \| UNTRUSTED_D_K \| UNKNOWN` with multi-recipient ALL-`TRUSTED_M1` guard & Layer 0 non-overridability), `args_provenance` CEL exposure; **`Medium` `TRUSTED_M1` auto-allow disabled until `IFC-001 v0.3` sign-off**. | `code-reviewer` + `ifc-policy-verifier` (`IFC-001 v0.3` audit) + `red-team-adversary` (multi-recipient `cc`/`bcc` & short-token spoof PoCs) |
| **Slice 4** | F01 Opaque Handle Virtualizer (`«sec:<32-hex>»`, populating `opaque_shield_summary`) + Capability Binding + Reverse Secret Trie + untrusted `«sec:` escape, F07 3-Stage `<0.5 ms` secret scanner (`<0.1%` FP Precision Corpus gate), Mode B `gw_tok` (`EdDSA`/`ES256` + `jti` + `[]byte` zeroing F11) + `EnvBroker`, `taintwall demo` (`<150 LoC` Go), `cmd/taintwall-bench` (AgentDojo baseline vs `M1`-provenance ablation + MCPTox rug-pull/Day-0 + Same-Sink Hijack ASR split + Auto-Allow vs Human-Approved BU/UA + Injection-Point Localization `%` + Adaptive Red-Team), 4 CI-verified 2-line quickstart recipes. | `code-reviewer` + `red-team-adversary` (F01/F07/F11 PoCs) + `benchmark-evaluator` Show HN Launch Gate |

---

## 11. Full Scope Traceability Matrix (100% Coverage Audit)

Verifies every requirement across `charter.md`, `gtm-and-v1-scope.md`, `IFC-001 v0.2`, Stage 2 fixes, `F01–F12`, and `Finding 002` maps cleanly to an implementation target.

| Source | Requirement / Fix | RFC-001 v0.3 Section | Target Slice / Tier | Status |
|---|---|---|---|---|
| **Charter / GTM** | Single static Go binary, 1-env-var explicit Reverse Proxy (OpenAI + Anthropic + Remote MCP) | §1, §2, §4 | **Slice 1** | Done (`go1.27.4`) |
| **Charter / GTM** | Honest SLA (`<0.5 ms` policy eval, `<2.0 ms p95 ≤64 KB` & SSE TTFB) + raw-byte partial JSON splice | §4.1, §7 | **Slice 1 & 3** | Slice 1 Done · Slice 3 Ready |
| **Stage 2 / F09** | `/s/<parent>~<child>/` lineage, `^[a-zA-Z0-9_-]{8,64}$`, no K8s NAT IP merge (dev flag), Session-Churn Canary | §3.1 | **Slice 1** | Done (`go1.27.4`) |
| **Stage 2 / F09** | Legacy MCP SSE `event: endpoint` relative rewrite + same-origin SSRF guard; Streamable HTTP SSE/batch | §4.2 | **Slice 1** | Done (`go1.27.4`) |
| **Stage 2** | OpenAI `/v1/responses` fail-closed `501` guard (`enforce`) / loud `WARN` (`observe`) | §4.1 | **Slice 1** *(adapter Slice 2b/3b if needed)* | Done (`go1.27.4`) |
| **Charter / GTM** | SHA-256 tool schema pinning + mid-session `notifications/tools/list_changed` rug-pull watch | §4.2 | **Slice 2** | Covered |
| **F03 / IFC-001** | Mandatory MCP `trust_zone: internal \| third-party` (`external-egress` floor) + Day-0 description poisoning scanner | §4.2 | **Slice 2** | Covered |
| **Stage 2 / GTM** | Metadata-only SQLite WAL `observe` store (zero raw secrets) + `taintwall observe` / `propose` Preset Impact Preview | §2, §6 | **Slice 2** *(full replay Slice 3)* | Covered |
| **F08 / Stage 2** | 3-tier normalized LLM↔MCP tool-name binder + empty `tools[]` / `tool_choice` / Anthropic historical `tool_use` 400 guards | §4.1 | **Slice 2 & 3** | Covered |
| **IFC-001 v0.2 / F02** | 2-bit Monotonic Taint DAG + Two-Tier Confidentiality + sub-agent & MCP `memory_taint` | §5.1 | **Slice 3** | Covered |
| **IFC-001 v0.2** | Hybrid 3-Layer Policy Engine (Go L0/L1 `<50 ns` + `cel-go` L2 `CostLimit(1000)` + `ast.References()` dual split) | §5.2 | **Slice 3** | Covered |
| **Charter / IFC-001** | Dual Enforcement (MCP `-32001` + LLM `tools[]` strip/stub from single atomic snapshot) | §4.1, §4.2, §5.2 | **Slice 3** | Covered |
| **F04 / IFC-001** | Incremental `messages[]` tail byte-scan (`UNMONITORED_TOOL_RESULT`, `X-Taintwall-Input-Taint`) | §4.1 | **Slice 3** | Covered |
| **F05 / IFC-001** | Upgraded Output FSM (HTML/SVG/Mermaid/Unicode Tags + Provenance-Verified URL defang, `MAX_BUF=2048`) | §4.1 | **Slice 3** | Covered |
| **F06 / IFC-001** | Per-session `in_flight_sources` + bounded `5s` Source Barrier (fail-closed `Tainted+Sensitive` on timeout) | §4.2 | **Slice 3** | Covered |
| **Stage 2 / F10** | Duplicate-key rejection (`-32700`), RFC 8785 JCS hashing/forwarding, 25s Sync Hold → `-32002` Async Approval Ticket | §4.2, §6 | **Slice 3** | Covered |
| **F12 / GTM** | Decision-Reason Graph (`taintwall audit` ASCII + JSON), ring buffer + `AUDIT_GAP_DETECTED` tombstone + `block` option | §2, §6, §7 | **Slice 3** | Covered |
| **Finding 002 (Layer A/B)** | Zero-migration `decisions` telemetry (`trifecta_legs`, `PRR`, `injection_point`, `opaque_shield_summary`, `target_arg_provenance`) + `GET /api/v1/metrics` (Auto-Allow/Friction, 8-rule block breakdown, fixed-bucket p50/p95/p99 histogram) | §2, §6, §7, §8 | **Slice 3** | Covered |
| **Founder / GTM** | CLI + YAML + Read-Only Local JSON API (`/api/v1/{health,metrics,sessions,audit}` + gated approval hook; zero Web UI) | §8 | **Slice 1 & 3** | Slice 1 Done · Slice 3 Ready |
| **Finding 002 (AgentArmor)** | `Clean` `M1` `provenance_entities` (`email`/`domain`/`repo`/`ticket`/`url`), `target_arg_provenance`, multi-recipient ALL-`TRUSTED_M1` guard, Layer 0 non-overridability (`Medium` auto-allow gated on `IFC-001 v0.3`) | §4.1, §4.2, §5.4 | **Slice 3.5** | Covered (IFC Gate Noted) |
| **F01 / Charter** | Opaque Handle Virtualization (`«sec:<32-hex>»`), Default-Deny Capability Binding, Host Pinning, Reverse Secret Trie, `«sec:` escape | §5.3 | **Slice 4** | Covered |
| **F07** | 3-Stage `<0.5 ms` checksum secret scanner + `<0.1%` FP Precision Corpus gate | §5.3 | **Slice 4** | Covered |
| **Stage 2 / F11** | Mode B `gw_tok` (`EdDSA`/`ES256`, `jti`), `CredentialBroker` + `EnvBroker`, `[]byte` zeroing, `CheckRedirect: fail` | §3.2 | **Slice 4** | Covered |
| **Stage 2 / GTM** | Embedded `<150 LoC` Go `taintwall demo` (`<10s`, zero keys) + 4 CI-verified 2-line SDK quickstart recipes | §2, §10 | **Slice 4** | Covered |
| **Stage 2 / R&D §7 / F002** | Separate `cmd/taintwall-bench` (`make bench`): AgentDojo (`M1`-provenance ablation) + MCPTox (Rug-Pull/Day-0) + Same-Sink Hijack ASR split + Auto-Allow vs Human-Approved BU/UA + Injection-Point Localization `%` | §2, §10 | **Slice 4** | Covered |
| **Stage 2 / Finding 002** | `RequestSigner` hook (Bedrock SigV4 / GCP IAM), `Turn0Scoper` interface (Progent/Conseca monotonic Turn-0), optional `taintwall audit --html` | §3.2, §5.5, §8 | **v1.5 / v1.1** | Hook Locked |
| **Charter / GTM / F002** | Web Control Plane UI, Vault/AWS/GCP Brokers, Slack/PagerDuty Approvals, Ed25519 Audit Packs, Async MELON `HijackVerifier` on `REQUIRE_APPROVAL`, Fleet Drift, Redis Multi-Node | §5.5, §8, §9 | **Paid (Mo 3–6 / Ent / v2)** | Interface Locked |

### Gap & Underspecification Check
1. **Resolved in v0.2:** Local CLI approval mechanism (no Web UI in v1) via loopback-bound `POST /api/v1/approvals/{id}/decide` + `taintwall audit --approve <id>`, and upstream compression/body bounds (`Accept-Encoding: identity`, `max_body_bytes = 10 MB`).
2. **Resolved in v0.3:** `decisions` SQLite schema & `DecisionRecord` JSON frozen in Slice 3 with zero future migrations; `GET /api/v1/metrics` bounded to lock-free `atomic.Uint64` fixed buckets (`O(1)` memory); multi-recipient `cc`/`bcc` spoofing and short-token FPs explicitly blocked in Slice 3.5; `Turn0Scoper` (`v1.5`) and `HijackVerifier` (`v2`) kept strictly off the `<2.0 ms` hot path.
3. **Formal Sign-Off Gate (Slice 3.5 → `IFC-001 v0.3`):** `TRUSTED_M1` provenance is forensic-only / Layer-2 CEL context by default. Enabling automatic `ALLOW` for `(Tainted(untrusted), internal-write)` in `Medium` requires formal `ifc-policy-verifier` sign-off (`IFC-001 v0.3`) + Slice 4 AgentDojo ablation evidence. **Zero Slice 2–3 architectural blockers remain.**
