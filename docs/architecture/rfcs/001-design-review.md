# Architecture Design Review: PM v1 Scope vs. RFC-001 & IFC-001

*Author: `systems-architect` | Reviewed: [gtm-and-v1-scope.md](../../product/gtm-and-v1-scope.md), [001-proxy-and-taint-engine.md](./001-proxy-and-taint-engine.md), [001-taint-lattice-and-presets.md](../ifc/001-taint-lattice-and-presets.md)*
*Status: **Conditional Approve — 12 RFC-001 Fixes Required Before Slice 1 Coding** | Date: Dec 2026*

---

## Executive Verdict

**CONDITIONAL APPROVE.** The PM's wedge, Tier 1 ICP, 4-slice launch gate, and open-core split are architecturally sound and buildable by a 1-person founder + AI agents. **However, `RFC-001` currently has 6 high/blocker data-plane gaps** that would either blow the `<2ms p95` latency promise, crash real SDKs (`400 Bad Request` / HTTP timeouts), or break `IFC-001` soundness in production.

---

## 1. GTM/PM Promises vs. Systems Reality

| PM / GTM Claim | Systems Reality (Where It Breaks Today) | Required Engineering Guardrail |
|---|---|---|
| **`<2.0 ms p95` overhead** on LLM & MCP hot paths | Unmarshaling a 200–500 KB agentic `POST /chat/completions` payload with `encoding/json` takes **3–8 ms** + heavy GC; scanning a 500 KB MCP response with 20 RE2 regexes adds **2–5 ms**. | **Never unmarshal `messages[]`.** Use raw-byte partial JSON splicing (parse/rewrite top-level `tools` & `tool_choice` spans only). Pre-filter secret regexes with literal prefix scan (`Aho-Corasick`). Scope external SLA honestly: **`<0.5 ms` policy eval; `<2.0 ms p95` proxy overhead on `≤64 KB` payloads & SSE TTFB delta**. |
| **Zero-SDK-change Dual Enforcement (`tools[]` strip)** | Three crashes waiting to happen: (1) OpenAI/Anthropic reject `"tools": []` with **HTTP 400**; (2) stripping a tool pinned in `tool_choice` causes **HTTP 400**; (3) LangGraph/PydanticAI prefix MCP tool names (`gmail__send_email`), missing exact-name lookups in `ToolRegistry`. | Omit `tools` & `tool_choice` when empty; refuse cleanly (don't forward broken `tool_choice`) if forced tool is denied; match LLM `tools[]` to MCP `ToolRegistry` by **canonical schema SHA-256** + configured alias pattern, not raw name alone. |
| **Remote MCP Streamable HTTP / SSE** | MCP has **two** HTTP transports: (1) Modern Streamable HTTP (`POST` can return `text/event-stream` or JSON-RPC batch arrays); (2) Legacy HTTP+SSE (`GET /sse` returns `event: endpoint\ndata: /messages?id=...`), which **drops `/s/<sid>/mcp/<server>`** on client POST! | Rewrite Legacy `event: endpoint` URLs to preserve `/s/<sid>/mcp/<server>/...`; parse SSE-framed JSON-RPC results in Streamable HTTP; evaluate JSON-RPC batch arrays item-by-item; watch `notifications/tools/list_changed` for mid-session rug pulls. |
| **OpenAI `/v1/responses` API** (Q4) | Not just a new JSON schema. Server-side `previous_response_id` breaks linear stateless context visibility, and hosted `type: "mcp"` lets OpenAI call MCP servers **directly**, completely bypassing Taintwall! | **Fail-closed in Slice 1** (`501` in `enforce`, loud `WARN` in `observe` — never blind passthrough). Add hardened stateful adapter in Slice 2b/3b only if pilots demand OpenAI Agents SDK (see §2.4). |
| **Missing `session_id` fallback `(agent_id + remote_ip)`** | In Docker/K8s/NAT, `remote_ip` is identical for **all** concurrent users on a pod. Merging sessions causes cross-tenant over-tainting and cross-tenant opaque-handle leakage. | Restrict IP fallback to explicit `allow_ip_fallback: true` (local dev only). In `Easy`/`Medium` without it, log loud `WARN` + isolate via `(remote_ip, X-Agent-ID, SHA256(auth_hdr), conversation_root_hash)`. `Hard` stays `HTTP 400`. |
| **`REQUIRE_APPROVAL` pauses MCP call** | Holding an HTTP `POST /mcp` open for human approval (minutes) triggers **30–60s SDK timeouts** and retry storms. `RFC-001` does not define pause/resume semantics. | **Two-phase protocol:** Sync Hold up to `25s` (with SSE `: keepalive` comments if accepted) → fallback to Async Ticket (`-32002 APPROVAL_REQUIRED` with `approval_id`, `canonical_args_hash`, TTL) consumed single-use on retry. |
| **6 CLI commands in 1 binary (`bench` included)** | `taintwall bench` orchestrates Python suites (AgentDojo/MCPTox) + external LLM-judge APIs — coupling it into the production firewall binary adds bloat and fragile deps. | Keep **5 lean commands** in `taintwall` (`serve`, `observe`, `propose`, `audit`, `demo` using <150 LoC embedded Go mock LLM+MCP). Ship `bench` as `cmd/taintwall-bench` + `make bench`. |

---

## 2. Concrete Architectural Calls on PM's 5 Open Questions

### Q1: Streaming Markdown Image Stripping (`![...](https://...)`) Across SSE Chunks

**Decision:** Gate the filter on `SessionState.Confidentiality == Sensitive` (**0 µs zero-copy bypass** when `Clean` or `Tainted`). When `Sensitive`, run a **bounded per-stream FSM** (`MAX_BUF = 2048` bytes) over extracted SSE text deltas (`choices[0].delta.content` / `delta.text`), catching both Markdown `![alt](url)`, reference images `![alt][ref]`, and HTML `<img src=...>`.

```text
SSE Text Delta ──▶ [Session != Sensitive?] ──YES──▶ Pass-through immediately (0 µs)
                          │ NO
                          ▼
                   [PASS] (bytes.IndexAny("!<") == -1 → emit immediately, ~50 ns)
                     │
         ┌───────────┴────────────┐
       ('!')                    ('<')
         ▼                        ▼
      [BANG] ──('[')──▶ [ALT]   [HTML_TAG] (case-insensitive "<img")
         │                │         │
      (other)          (']')      ('>')
         │                ▼         ▼
       FLUSH          [AFTER_ALT] [EVAL_IMG_SRC]
         │              │     │      ├─ external http(s):// or // → "[image stripped]"
         │            ('(') ('[')    └─ non-img / safe → FLUSH
         │              │     │
         │              ▼     └──▶ (ref-style image while Sensitive) → "[image stripped]"
         │          [URL_SCAN] ──(')')──▶ [EVAL_URL]
         │              │                    ├─ http(s):// or // → "[image stripped]"
         │         (>2048B or EOF)           └─ relative/allowlisted → FLUSH
         │              ▼
         │         FAIL-CLOSED: "[image stripped]"
         ▼
    Emit safe prefix before trigger immediately; hold ONLY candidate slice across chunks.
```

- **Latency impact:** `0 µs` on non-sensitive sessions; `<0.05 ms` CPU per SSE chunk on sensitive sessions; **zero TTFB stall** on normal text; only tokens *inside* `![...]` wait until `)`.
- **Fail-closed bound:** If candidate exceeds `2048` bytes or stream hits EOF mid-image URL while `Sensitive`, emit `[image stripped by taintwall]` — never flush an unverified external URL.

---

### Q2: `observe → propose` Impact Preview Replay Storage (Zero Raw Secrets!)

**Decision:** **Approve** SQLite trace recording in `observe` for offline `propose` replay, with a **hard invariant: ZERO raw prompts, raw args, raw responses, or raw secrets ever touch SQLite.**

```text
[observe traffic] ──▶ Non-blocking ring buffer (cap 4096) ──▶ SQLite (WAL mode)
                                                                ├─ observed_tools
                                                                └─ observed_events (metadata only)
[taintwall propose] ──▶ Synthesize candidate YAML ──▶ Offline TaintDAG Replay (Easy / Med / Hard)
                                                      └─ Output: exact ALLOW / APPROVAL / DENY counts
```

**Exact SQLite Schema (Safe for SOC2 / Regulated Pilots):**
- `observed_tools(server_name, tool_name, schema_sha256, canonical_schema_json, inferred_sources, inferred_sinks, first_seen, last_seen)`
- `observed_events(id, session_id, parent_session_id, seq, ts_ms, event_type, server_name, tool_name, schema_sha256, args_sha256, arg_keys_json, matched_secret_rules_json, egress_hosts_json, had_md_image)`
  - Stores **keys only** (`["to","subject"]`), **rule IDs only** (`["aws_access_key"]`), and **hostnames only** (`api.stripe.com`, stripping URL paths/queries so `?k=SECRET` is never stored).
  - Replaying 100k events across all 3 presets in Go takes `<100 ms`.

---

### Q3: Mode B `CredentialBroker` Interface Boundary (OSS vs. Team/Pro)

**Decision:** **Approve the split.** Ship `gw_tok.<jwt>` verification + `CredentialBroker` interface + `EnvBroker` in **OSS Slice 4**; ship Vault / AWS / GCP Secrets Manager adapters in **Team/Pro**.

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
    HeaderValue string // zeroed from buffer post-write
    ExpiresAt   time.Time
}

type CredentialBroker interface {
    // MUST be invoked ONLY AFTER PolicyEngine returns ALLOW.
    Resolve(ctx context.Context, p Principal, t UpstreamTarget, s taint.SessionState) (InjectedCredential, error)
    Health(ctx context.Context) error
}
```

- **Hard Wire Rules:** (1) Always strip inbound `Authorization: Bearer gw_tok.*` before forwarding upstream; (2) Never call `Resolve()` on `DENY` or `REQUIRE_APPROVAL` (taint-gated brokering invariant); (3) `EnvBroker` resolves `TAINTWALL_UPSTREAM_<TARGET>_KEY` with zero external dependencies.

---

### Q4: OpenAI `/v1/responses` API (Stateful Context Visibility)

**Decision:** **Defer full adapter out of Slice 1, but enforce a Slice 1 Fail-Closed Guard.** Schedule `OpenAIResponsesAdapter` as **Slice 2b / 3b** (pre-launch fast-follow if Tier 1 design partners use OpenAI Agents SDK).

| Phase | Behavior on `/v1/responses` |
|---|---|
| **Slice 1** | `enforce`: Return explicit `501 Not Implemented` (`use /v1/chat/completions or enable responses adapter`). `observe`: Log loud `WARN` + tag session unmonitored. **Never silent passthrough in `enforce`.** |
| **Slice 2b / 3b (If Needed)** | 1. **Stateful tracking:** Keep `response_id → {session_id, state_snapshot}` map (RAM + SQLite cold fallback). On request with `previous_response_id`: join `session.state ⊔= prev.state`. Unknown `previous_response_id` → `Hard`: `HTTP 400`; `Easy/Med`: promote to `Tainted+Sensitive` (fail-safe).<br>2. **Hosted tools:** **Hard-block `type: "mcp"` in `enforce`** (OpenAI calls MCP server directly, bypassing proxy!). Classify `web_search*` as `external-egress + untrusted`; `code_interpreter`/`computer_use` as `{destructive, external-egress}` and strip per preset.<br>3. **Wire adapter:** Flat `tools[]` schema + named SSE events (`response.output_text.delta`). |

---

### Q5: Sub-Agent & Memory Taint Propagation Wire Contract

**Decision:** Use **`~` (RFC 3986 unreserved, zero percent-encoding or scheme-parser issues)** as the zero-SDK-change URL lineage delimiter (accepting `:` as secondary alias), backed by cold SQLite parent lookups.

```text
Priority 1 (Mode B, tamper-proof):  gw_tok JWT claim {"sid": "child", "psid": "parent"}
Priority 2 (Mode A, zero-SDK):      /s/<parent_sid>~<child_sid>/llm/...  (supports chain: root~p1~child, max depth 8)
Priority 3 (Mode A, header):        X-Session-ID: <child_sid> + X-Parent-Session-ID: <parent_sid>
```

- **Inheritance semantics:**
  1. On first call for `child_sid`, resolve `parent_sid` from RAM DAG → fallback to SQLite `session_states` (handles parents evicted past 30m RAM TTL).
  2. Set `child.state = parent.state` and attach a `spawned_from` edge in the DAG so `taintwall audit` renders the full cross-agent causal tree.
  3. **Unknown `parent_sid`:** `Hard` → fail-closed `HTTP 400 UNKNOWN_PARENT_SESSION`; `Easy`/`Medium` → `WARN` + initialize child as `Tainted(untrusted)` (never `Clean`).
- **MCP Memory / RAG Taint (v1 boundary):** Track `memory_taint[server:namespace] → max_label` in RAM + SQLite. Tools tagged `memory-write` join `session.state` into the namespace; `memory-read` joins namespace taint into the reading session.
- **Explicit v1 Threat-Model Honesty:** Direct in-process Python vector DB calls (bypassing MCP) and rogue Mode A sub-agents that rewrite their own base URL env var are outside Mode A proxy visibility (Mode B JWT `psid` closes lineage spoofing).

---

## 3. Exact Changes Required in `RFC-001`

| # | Gap in `RFC-001` | Severity | Concrete Fix | Target Slice |
|---|---|---|---|---|
| 1 | Full JSON unmarshal of large LLM requests breaks `<2ms` budget | **High** | Partial byte-span JSON splicing for `tools`/`tool_choice` only (untouched `messages[]`); literal pre-filter before secret regexes; clarify SLA (`<0.5ms` eval, `<2ms p95 ≤64KB`). | Slice 1 & 3 |
| 2 | LLM `tools[]` stripping crashes SDKs (`tools: []`, `tool_choice`, tool prefixes) | **High** | Omit empty `tools`/`tool_choice`; refuse forced denied `tool_choice` cleanly; match LLM tools to MCP `ToolRegistry` via canonical schema SHA-256 + alias map. | Slice 2 & 3 |
| 3 | MCP Streamable HTTP SSE responses, batch arrays & Legacy `event: endpoint` | **High** | Rewrite Legacy `event: endpoint` URLs to preserve `/s/<sid>/mcp/<server>`; parse SSE-framed `tools/call` responses; evaluate JSON-RPC batches item-wise; handle `tools/list_changed`. | Slice 1 & 2 |
| 4 | Missing SSE Markdown image (`![...](https://...)` & `<img`) filter | **Blocker** | Add `Sensitive`-gated bounded FSM (`MAX_BUF=2048`) in `internal/protocol/llm` (§2 Q1); fail-closed redact on overflow/EOF. | Slice 3 |
| 5 | `REQUIRE_APPROVAL` HTTP/MCP pause & timeout protocol undefined | **High** | Add Sync Hold (`25s` + SSE keepalive) → Async Ticket (`-32002 APPROVAL_REQUIRED` with `approval_id`, `canonical_args_hash`, TTL) single-use retry contract. | Slice 3 |
| 6 | Missing `session_id` IP fallback merges multi-tenant K8s pods | **High** | Gate IP fallback behind `allow_ip_fallback: true` (dev only); otherwise warn + isolate by auth/root hash (`Easy/Med`) or `HTTP 400` (`Hard`). | Slice 1 |
| 7 | OpenAI `/v1/responses` unhandled (risk of blind passthrough) | **High** | Slice 1 fail-closed `501` guard in `enforce`; optional Slice 2b/3b stateful adapter blocking `type: "mcp"` and tracking `response_id → state`. | Slice 1 / 3b |
| 8 | Sub-agent & MCP memory taint wire contract missing | **Blocker** | Add `/s/<parent>~<child>/`, `X-Parent-Session-ID`, JWT `psid`, cold SQLite `session_states`, and MCP `memory_taint[server:ns]` table. | Slice 3 |
| 9 | `observe → propose` replay storage schema & secret hygiene undefined | **Medium** | Define metadata-only `observed_tools` + `observed_events` SQLite tables (zero raw values/secrets) + offline multi-preset replay engine. | Slice 2 |
| 10 | Opaque Handle (`«sec:h1»`) session isolation & JSON-safe escaping | **Blocker** | Scope handle map strictly to `(session_id, handle_id)`; use high-entropy random IDs (not sequential `h1`); perform JSON-string-aware substitution & escaping on deref. | Slice 4 |
| 11 | `CredentialBroker` interface & taint-gated resolution order unspecified | **Medium** | Lock `CredentialBroker` interface (§2 Q3); call `Resolve()` strictly post-`ALLOW`; strip `gw_tok` header upstream; ship `EnvBroker` in OSS. | Slice 4 |
| 12 | `bench` harness bundled into production CLI binary | **Low** | Keep embedded Go `demo` in `cmd/taintwall`; separate AgentDojo/MCPTox harness into `cmd/taintwall-bench` + `make bench`. | Slice 4 |

---

## 4. Stage 3 Research Handoff → `ai-security-researcher`

Before locking Slice 3 & Slice 4 designs, `ai-security-researcher` should attack and formally resolve these 5 problems:

1. **Confused-Deputy Handle Forgery & Opaque Handle (`«sec:h1»`) Soundness:**
   - If handles are predictable (`«sec:h1»`), an attacker in untrusted input can inject literal `«sec:h1»` into an *allowed* internal sink argument to trick Taintwall into dereferencing a real secret! Even with random handle IDs (`«sec:9f3a8c12»`), what if untrusted input reflects a handle or forces partial-substring/oracle leaks (e.g., SQL `LIKE`, regex tools, Base64/URL-encoded secrets in MCP responses)?
   - **Deliverable:** Formal threat analysis + required wire invariants (random entropy, untrusted-input delimiter sanitization, per-handle authorized sink sets, nested/encoded secret extraction rules).
2. **Can Handle-Isolated Confidentiality Defeat Session Over-Tainting Soundly?**
   - Under `IFC-001`, reading a secret elevates the entire session to `Sensitive` (causing `Tainted+Sensitive` blocks on later benign calls). If Opaque Handle Virtualization guarantees raw secret bytes **never enter the LLM context** (only `«sec:9f3a8c12»` does), is it sound to keep `SessionState` non-`Sensitive` while enforcing `Sensitive` policy *only* on calls carrying a handle? Or do **control-flow / existence / length side channels** break soundness?
   - **Deliverable:** Formal soundness verdict (FIDES/CaMeL comparison) + concrete rule recommendation for `IFC-001 v0.2`.
3. **Deterministic Secret-Scanner Precision vs. Recall Under `<0.5ms`:**
   - What Go-friendly detector set (prefixes + RE2 + entropy + key-name context) hits high recall on real credentials/PII without false-positive auto-promotions on Git SHAs, UUIDs, public OIDC tokens, or documentation examples (which silently trigger false `Tainted+Sensitive` blocks)?
4. **LLM-Output Covert Exfil Channels Beyond `![...](https://...)`:**
   - Audit rendering-layer exfil vectors across Markdown/Slack/Notion/React renderers: link auto-unfurling (`[x](https://evil.com/LEAK)`), `<img`/`<svg`/`<link>`, Mermaid `click`/CSS `url()`, Unicode tag smuggling. Which MUST be stripped deterministically in v1 when `Sensitive`?
5. **Adversarial-Proof Benchmark Methodology (AgentDojo + MCPTox):**
   - Define the exact in-scope vs. out-of-scope task split for a network reverse proxy, fair regex-DLP and LLM-judge baseline configs, and metrics (ASR, benign utility/FPR, p95 latency, $/1k calls) so the Slice 4 Show HN benchmark withstands hostile security-researcher scrutiny.
