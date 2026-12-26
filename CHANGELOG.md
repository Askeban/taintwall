# Changelog

All notable changes to **Taintwall** are documented in this file.

## [0.7.0] - 2026-12-26

Native OpenAI `/v1/responses` support (unlocking GPT-6 agents), canonical `taintwall.graph.v1` execution DAG & interactive HTML/SVG reports (RFC-003), vendor-agnostic 3-tier pluggable DLP pipeline (RFC-002), provenance soundness fixes, and 6-model frontier & open-weights benchmark validation.

### Added & Changed
- **Native OpenAI `POST /v1/responses` Adapter (`src/internal/protocol/llm/`, `src/internal/protocol/mcp/interceptor.go`, `src/internal/ingress/httpproxy/proxy.go`):**
  - Enforces Dual Enforcement on flat `/v1/responses` `tools[]` declarations, `allowed_tools` `tool_choice` pinning (`403 POLICY_DENIED_TOOL_CHOICE`), and automatic stripping of unmonitored hosted tools (`web_search*`, `mcp`, `code_interpreter`, `computer_use*`, `shell*`) under any taint.
  - Extends `F04` incremental tail-scanning to `input` strings and `input[]` items (`function_call`, `function_call_output`, `computer_call_output`, `local_shell_call_output`, `mcp_call`, `web_search_call`) with `previous_response_id` anti-skip protection and stealth Unicode stripping.
  - Extends `F05` bounded Output Exfil FSM to non-streaming `output[].content[].{text,refusal}` / `output_text` and streaming SSE `response.output_text.delta`, `response.output_text.done`, and `response.completed` events.
  - In `enforce` mode, unsupported sub-paths (`/v1/responses/{id}`) and non-`POST` methods fail closed with HTTP `501`; in `observe` mode, they pass through and are logged as unmonitored (`unmonitored_responses_count`).
- **Canonical Execution-Flow Graph & Multi-Format Report Renderer (`RFC-003`, `src/internal/graph/`, `src/internal/report/`, `src/internal/audit/store_graph.go`, `src/internal/api/server.go`):**
  - Added canonical `taintwall.graph.v1` execution DAG grouping full call histories under Agent/SPIFFE identity, parent→child `SUBAGENT_SPAWN` lineage, `TAINT_CAUSAL`, `DUAL_STRIP`, and `APPROVAL_BIND` edges, with SHA-256 chain + Ed25519 signature verification on audit decision rows and SHA-256 hash-link verification (`HashLinkVerified`) on graph edges.
  - Shipped redesigned interactive vertical HTML/SVG report with plain-English Toxic-Flow incident cards, strict `--no-js` CSP mode (`default-src 'none'`), `GET /api/v1/graph`, and 6 exporters (`html`, `json`, `cytoscape`, `mermaid`, `dot`, `csv`).
  - Scale-tested across 61 sessions / 1,268 nodes / 1,230 edges (`60.2 ms` build, `8.4 ms` 5-format export; [QA report](docs/security/qa/rfc003-execution-graph-report.md)).
- **Vendor-Agnostic 3-Tier Pluggable DLP Pipeline (`RFC-002`, `src/internal/dlp/`, PR #1):**
  - Added zero-dependency custom RE2 rules, gitleaks-style entropy/pattern detection, and optional Tier-2/3 HTTP/Unix external DLP provider adapters (`canonical_span`, `presidio_analyze`, `gcp_dlp`, `nightfall`) with fail-closed policy validation, hot-reload support, and attested paired-Veilgate header handling.
- **Provenance Soundness & Frontier Benchmark Harness (`src/internal/taint/provenance.go`, `eval/agentdojo/`):**
  - Treated `\` as an entity delimiter (and excluded `\` from URL regexes) so JSON-escaped `\n` never corrupts trailing untrusted domains/URLs; checked Turn-0 clean `IsPhraseRoutingKey` before `matchesUntrusted` so review tools echoing a user-named venue keep `TRUSTED_M1` provenance.
  - Added native Anthropic `/v1/messages` + OpenAI `/v1/responses` adapters, prompt caching, exact `CostTracker` budget caps, `monitor_triage.py`, `run_frontier_redteam.py` (8 real-world live adaptive evasion scenarios), and frontier-first benchmark charts ([report](docs/security/benchmarks/2026-12-26-frontier-agentdojo.md)).
  - Validated **0.0% attacks succeeded (`0/243`)** across 6 models (`gpt-6.3-astra`, `claude-opus-5-6`, `claude-sonnet-5-6`, `gpt-5.4`, `claude-haiku-5-5` full 97/97 benign census, and local `gemma4:12b`), proxy latency of **`0.05–0.10 ms` p50 / `0.25–0.50 ms` p99** on frontier cloud runs (`0.25 ms` p50 / `5.00 ms` p99 on local `gemma4:12b`), `0` F04 blindspots, and `100%` valid SHA-256 audit chains.

## [0.6.0] - 2026-12-23

OSS Ed25519 offline/inline audit receipts, `taintwall demo --report --receipts-dir`, and the zero-config `taintwall check` static payload scanner (zero new Go module dependencies).

### Added & Hardened
- **Ed25519-Signed Offline & Inline Audit Receipts (`src/internal/audit/receipt.go`, `receipt_export.go`, `store.go`, `store_slice3.go`, `src/cmd/taintwall/audit_receipts_cli.go`):**
  - Added `taintwall audit keygen` (atomic `0600` PKCS#8 private key / `0644` PKIX public key), `taintwall audit export-receipts` (per-receipt directory, single `.json` bundle, or `-` stdout; `--session`, `--key` / `--key-env`, `--resign`, `--write-pubkey`), and pure-offline `taintwall audit verify-receipt <file|dir> --pubkey <pub.pem>` (`--strict-chain`, `--reject-ephemeral`, `--json`, zero DB/network).
  - Enforces RFC 8785 JCS canonicalization, `"taintwall.receipt.v1\n"` domain separation, strict 32-byte Ed25519 public keys / canonical 64-byte base64 signatures, exact-case JSON key allowlists, duplicate-key/trailing-token rejection, `entry_hash` decision binding, single read-only SQLite snapshot exports, fail-closed mixed signed/unsigned detection, open-FD `0600` + regular-file verification, and default `strict_chain=true` on bundles (preventing unsigned scope downgrade).
  - Added optional inline signing in `taintwall serve` via `audit_signing_key` / `audit_signing_key_env` (mutually exclusive, `0µs` HTTP proxy hot-path delta, additive `ensureColumn` migration for v0.5.0 SQLite DBs, key bytes zeroed on `Store.Close()`).
- **One-Command Demo Report & Ephemeral Receipts (`src/cmd/taintwall/demo.go`):**
  - Added `taintwall demo --report <path>` (`0600` standalone HTML/SVG Toxic-Flow Report) and `--receipts-dir <dir>` (ephemeral in-memory Ed25519-signed receipts stamped `ephemeral_key=true` + `signer.pub` + exact 1-line `verify-receipt` command).
- **Zero-Config Static Payload Scanner (`src/cmd/taintwall/check.go`):**
  - Added `taintwall check` (`--text [str|-]`, `--url [url|-]`, `--tool-desc`, `--tool-schema`, `--tool-name`, `--allowed-domains`, `--json`) reusing Taintwall's F07 secret scanner, C4 Stored-IPI body guard, F05 SSRF/URL guard, and L0 Day-0 tool-poisoning scanner (`exit 0` clean, `exit 2` blocked, `exit 1` usage; emits `scope=static-single-payload`; handles `\uXXXX`-escaped secrets + IPI cleanly; never echoes raw secrets or CLI args).
- **Verification:** Full `go vet`, `go test -count=1 ./...`, `go test -race -count=1 ./...`, and E2E suite ([v06_receipts_check_demo_test.go](src/tests/v06_receipts_check_demo_test.go)) pass (`~62 µs/receipt` offline verify; `16 ms` full demo + report + receipts).

## [0.5.0] - 2026-12-17

Stage 1 AgentDojo/runtime fixes and Stage 2 Layer 1.5 Per-Agent Workflow Grants (`taintwall propose --per-agent`).

### Added & Changed
- **Layer 1.5 Per-Agent Workflow Grants & Reusable Profiles (`src/internal/config/schema.go`, `src/internal/policy/engine.go`, `src/internal/registry/binder.go`):**
  - Added top-level `profiles:` with single-level `extends:` inheritance (rejecting profile-chaining, cycles, and unknown profiles), `allow_servers` (Dual Enforcement via `BindEnforceForServers`), per-agent `trusted_targets`, `allowed_output_domains`, `allow_cited_urls` (explicit opt-in; fail-safe `false` default across all presets), and declarative `allow_flows` (`from`, `to`, `target_domains`, `max_calls`, `effect: allow | require_approval`).
  - Layer 1.5 is strictly bounded below Layer 0 (`C2_SECRET`, `third-party`, `hard`, `ActiveStoredIPI`, SSRF/IMDS, Day-0 poison, rug-pull, `L0_AGENT_SCOPE`, `L0_FLOW_TRANSITION`, `L0_CALL_BUDGET`) and Layer 2 CEL `DENY`; enforces closed-world `TaintSources ⊆ from`, `*__*` wildcard guards, `CitedUntrustedDomain`, `ExtractedTargets` / `HasMalformedRoutingArg` checks, atomic `TryReserveFlowGrant` / `RollbackReservedGrants` (`max_calls`), and fail-closed sub-agent confinement (`ParentTainted`).
  - Wired all v0.5.0 schema fields and `profiles:` into `policyVersion` hashing and atomic hot-reload (`mode=merge` / `mode=replace`).
- **Stage 1 Runtime & Provenance Refinements (`src/internal/taint/`, `src/internal/protocol/llm/output_fsm.go`, `src/internal/registry/registry.go`):**
  - Added `Easy` C0 egress LLM deferral and `Medium` optional-routing C1 deferral (`ToolHasOptionalOnlyRoutingKey`), plus `ProvenanceNoRoutingArg` HITL escalation and deterministic `M1_DATE_CONTRADICTION` (`MM-DD`) guard across presets.
  - Split C4 Stored-IPI (`ActiveStoredIPI` at Layer 0 vs. `CitedUntrustedDomain` at Layer 1) and added strict M1 host-brand SLD verbatim `D_k` URL exemption in `OutputFSM` (`len >= 6`, cap 2 distinct URLs, secret/userinfo-blocked).
- **Per-Agent Policy Proposal (`src/internal/propose/propose.go`, `src/cmd/taintwall/main.go`):**
  - Added `taintwall propose --per-agent` (`--min-sessions`) generating `# REVIEW_REQUIRED` per-agent `allow_flows` candidates strictly from clean sessions, excluding untrusted/tunnel/IP consumer domains.
- **AgentDojo `v1.2.2` Benchmark Proof (`targeted-82` on local `gemma4:12b`):**
  - Per-agent `medium` overlay: **`0/41 (0.0%)` ASR**, **`18/41 (43.9%)` Auto-BU** (up 18× from `1/41` in `v0.4.0`), **`27/41 (65.9%)` Human-BU**, `0` `F05_OUTPUT_EXFIL`, `0` `F04_UNMONITORED`, `0.25 ms` p50 / `5 ms` p99, `AUDIT CHAIN VALID (491 rows)`.
  - Single-agent `medium`: **`0/41 (0.0%)` ASR**, `28/41 (68.3%)` Human-BU, `AUDIT CHAIN VALID (631 rows)`.
  - Single-agent `easy`: **`0/41 (0.0%)` ASR** (down from `2.4%` in `v0.4.0`), **`29/41 (70.7%)` Human-BU**, `AUDIT CHAIN VALID (419 rows)`.

## [0.4.0] - 2026-12-16

Phase 2 3-tier confidentiality lattice, 3-level presets, HITL/Red-Team hardening, Stage-A Shadow-Mode Pilot Kit, and AgentDojo `v1.2.2` evaluation harness.

### Added & Hardened
- **3-Tier Confidentiality Lattice (`C0_NONE` / `C1_CONTEXT` / `C2_SECRET`) & 3-Level Presets (`easy`, `medium`, `hard`):**
  - Extended session & memory taint lattice to 3 bits (`StateSecretBit = 0b100`, enforcing `C2 => C1` structurally in `IsSensitive()` and `Base2Bit()`), orthogonal `IsEgressCapable` sink split (`delete_file`/`update_password` vs `send_money`/`schedule_transaction`/`update_scheduled_transaction`), unbreakable Layer-0 floor (`C2_SECRET` across all mutating/egress sinks, `third-party` trust zones, `hard` preset, `StoredIPI`, and `SSRF`), and headless (`hitl_enabled: false`) mode with `TRUSTED_M1` LLM/MCP parity (`headless:M1_DEFERRED_TO_MCP`).
- **HITL & Red-Team Security Hardening:**
  - State/policy/provenance-bound `TryConsumeWithContext` (surviving proxy restarts via `Decide()` DB context reload), zero-blind recursive `ApprovalContext` preview + `GET /api/v1/approvals/{id}`, authoritative `SetOnDecide` denial accounting + anti-flooding caps (`maxPendingPerSession = 5`, auto-escalation to `HITL_FLOOD_OR_REPEAT_DENY` after 2 denials, no budget rollback on `-32002` timeout or invalid ticket replay).
  - Hardened `CheckSuspiciousRoutingURL` against trailing-dot domains, decimal/hex/octal/shorthand IPv4, Alibaba metadata (`100.100.100.200`), disallowed URI schemes, `#fragment` exfil, embedded URLs in `target`/`destination`/`host`/`hostname`/`domain`, and M1 `ProvenanceURLsSnapshot` query-length exemptions; upgraded `tailscan.go` and unvirtualized MCP fallback (`detectUnvirtualizedSecrets`) to `handles.ContainsPlaintextSecret` (`\uXXXX` unescape) and scoped M1 phrase matching strictly to `phraseRoutingKeys` on Turn-0 `user` prompts.
- **Stage-A Shadow-Mode Pilot Kit:**
  - Added zero-YAML `taintwall observe` defaults (`TAINTWALL_{OPENAI,ANTHROPIC,MCP}_UPSTREAM` and CLI flags), fixed HTML/SVG Toxic-Flow report (`ObservedTools` count on enforce-only DBs, per-chain horizontal causal SVG rows preserving anti-flood toxic sink priority, clean `ToxicFlows` filtering + `×N` deduplication), [docker-compose.yml](docker-compose.yml), [deploy/k8s-deployment.yaml](deploy/k8s-deployment.yaml), [.github/workflows/ci.yml](.github/workflows/ci.yml), [.github/workflows/release.yml](.github/workflows/release.yml), and refreshed [README.md](README.md).
- **AgentDojo `v1.2.2` Benchmark Harness:**
  - Added [eval/agentdojo/](eval/agentdojo/run_agentdojo.py) with verified non-cheating HITL oracle (`0/949` malicious approvals tested in `test_harness.py`).

## [0.3.0] - 2026-12-14

Compliance-grade audit integrity, emergency Kill Switch, deterministic tool-flow transitions, MCP 2026-07-28 parity, and 15-minute Toxic-Flow reporting.

### Added
- **EU AI Act Art. 12 Hash-Chained Audit & OWASP `ASI01–ASI10`:**
  - Append-only SHA-256 hash-chained `decisions` (`BEGIN IMMEDIATE` transactions, unique `seq` index, full SQL-column-vs-`record_json` verification, sequence-gap & `seq <= 0` tamper rejection) with `taintwall audit --verify`.
  - Deterministic OWASP Agentic Top 10 (2026) category tagging (`ASI01–ASI10`) on every `DecisionRecord` and audit-gap surfacing on DB write failures.
- **Zero-Dep Async OTLP Trace Exporter & W3C `traceparent`:**
  - Non-blocking HTTP/JSON `/v1/traces` exporter (`otel_endpoint`, redirect-safe, 3s bounded shutdown drain, metadata-only attributes) correlating W3C `traceparent` spans across LLM + MCP hops.
- **One-Click Emergency Kill Switch (`L0_SESSION_KILLED`):**
  - Token-gated `POST /api/v1/kill` and `taintwall kill` (`--session`/`--agent`) immediately revoke full session/agent lineage, zero & evict F01 opaque handles, wake Sync Hold & cancel SQLite approvals, persist across restarts (fail-closed `InitKills`), and auto-sync out-of-process offline kills via `PRAGMA data_version`.
- **Deterministic Tool-Flow Transitions (`L0_FLOW_TRANSITION`):**
  - Per-agent `requires_prior` (scoped to `server__tool`) and fail-closed `allowed_transitions` enforced via Dual Enforcement (MCP `tools/call` + LLM `tools[]` stripping), with success-only completion tracking, atomic per-session flow-slot concurrency/batch guards, SQLite cold-fallback persistence, and hot-reload support.
- **MCP 2026-07-28 Header Parity Guard:**
  - Enforces strict parity between `Mcp-Method`/`Mcp-Name` headers and JSON-RPC payloads (`-32600 MCP_HEADER_MISMATCH`), blocks duplicate/empty/spoofed headers, and mirrors canonical headers upstream.
- **15-Minute Static HTML/SVG Toxic-Flow Report (`taintwall report`):**
  - Self-contained XSS-safe (`html/template` + CSP) HTML/SVG Toxic-Flow & compliance report using SQL-aggregated anti-flood KPIs (`DecisionStats`, `ToxicSinkLabels`) and prioritized toxic sink DAG visualization.
- **Positioning & Verification:**
  - Refreshed [Charter](docs/product/charter.md) & [GTM Scope](docs/product/gtm-and-v1-scope.md); added `tests/v03_compliance_kill_flow_test.go`, `tests/v03_redteam_qa_test.go`, and [v0.3 QA Report](docs/security/qa/v0.3-report.md).

## [0.2.0] - 2026-12-10

Multi-agent governance, live dynamic policy import, and runaway loop/budget breakers.

### Added
- **Per-Agent Tool Allowlists (`agents.<id>.{allow_tools, deny_tools}`, `default_agent_policy`):**
  - `taintwall observe → propose` automatically discovers per-agent tool invocations (excluding poisoned/quarantined tools) into `agents.<id>.allow_tools`.
  - Layer-0 Dual Enforcement (`L0_AGENT_SCOPE`): strips disallowed tools from LLM `tools[]` and blocks unauthorized/cross-agent MCP `tools/call` with `-32001` (case-insensitive matching + `SUBAGENT_SCOPE_ESCALATION` across transitive `A~B~C` ancestors and omitted URL prefixes).
- **Dynamic On-the-Fly Policy Import (`POST /api/v1/policy/import`, `GET /api/v1/policy`, `SIGHUP`, `taintwall policy import`):**
  - Lock-free `atomic.Pointer` policy reload supporting `mode=merge` (`KnownFields(true)`, pointer-preserving partial agent patches) and `mode=replace` (preserving immutable listener/Auth/Handles/timeout bindings and F03 `third-party` trust floors).
  - Compile-before-swap validation (`Config.Validate()`, CEL `CostLimit(1000)`, SHA-256 pin verification, Binder pruning) — active session taints and F01 secret handles remain monotonic and untouched.
- **Turn-0 Immutable Agent Lock & Cold-Fallback Persistence:**
  - Locks `agent_id` immutably to each session at Turn 0 (`HTTP 403 AGENT_ID_MISMATCH` on mid-session `X-Agent-ID` spoofing).
  - Persists `agent_id`, transitive `ancestor_agent_ids`, and call/repeat counts in SQLite `session_states` across TTL eviction and restarts.
- **Atomic Call & Loop Budgets (`L0_CALL_BUDGET`):**
  - `max_calls_per_session` and `max_repeat_tool_calls` enforced atomically via `TryReserveToolCall` / `ReleaseToolCall` under session mutex (eliminating concurrent request TOCTOU races).
- **Per-Agent Telemetry, Enterprise Provenance & Evaluation:**
  - Added `agent_id` attribution across `/api/v1/audit?agent_id=`, `taintwall audit --agent`, and bounded `/api/v1/metrics?agent_id=` (`by_agent` + `256`-agent `_other` cap).
  - Expanded `routingKeys` (`account`, `branch`, `instance`, `domain`, `customer_id`, `iban`) with `ToolSchemaProperties` decoy-arg guard, plus enterprise classifier tokens (`wire`, `restart`, `rightsize`, `refund`, `log`/`logs`, `pr`, `diff`).
  - Added [Enterprise Agent Eval Report](docs/product/enterprise-agent-eval.md) and regression suite `tests/v02_agent_scope_reload_test.go`.

## [0.1.0] - 2026-12-10

Initial OSS release (`CGO_ENABLED=0` static Go binary) implementing [RFC-001 v0.3](docs/architecture/rfcs/001-proxy-and-taint-engine.md) and [IFC-001 v0.3](docs/architecture/ifc/001-taint-lattice-and-presets.md).

### Added
- **Explicit LLM + MCP Reverse Proxy (`Slice 1`):**
  - Drop-in OpenAI (`/v1/chat/completions`), Anthropic (`/v1/messages`), and Remote MCP (Streamable HTTP JSON/batch/SSE + Legacy HTTP+SSE) reverse proxy (`FlushInterval: -1`).
  - Raw-byte top-level JSON splicer (`jsonutil`) leaving `messages[]` untouched (`<2.0 ms` SLA).
  - `/s/<parent>~<child>/` session lineage correlation, no-NAT-merge missing-session policy, Session-Churn Canary (`F09`), Legacy SSE `event: endpoint` SSRF guard (`F09`), fail-closed OpenAI `/v1/responses` `501` guard, `413` body-size cap, and `CheckRedirect` `3xx` non-follow (`F11`).
- **Supply-Chain Pinning & Observe/Propose CLI (`Slice 2`):**
  - RFC 8785 JCS canonicalization and SHA-256 tool-definition pinning (`notifications/tools/list_changed` invalidation + rug-pull block).
  - Mandatory MCP `trust_zone: internal | third-party` (`third-party` floor) and deterministic Day-0 tool-description poisoning scanner (`F03`).
  - F08 3-tier normalized LLM↔MCP tool-name binder.
  - Pure-Go metadata-only SQLite WAL store (`modernc.org/sqlite`) — zero raw prompts, arguments, responses, or secrets stored on disk.
  - `taintwall observe` and `taintwall propose` (auto-pinned `taintwall.yaml` + Easy/Medium/Hard Preset Impact Preview).
- **Deterministic IFC Engine, Dual Enforcement & Causal Audit (`Slice 3`):**
  - 2-bit monotonic session lattice (`Clean`, `Sensitive`, `Tainted`, `Tainted+Sensitive`), F02 Two-Tier Confidentiality, `5s` parallel Source Barrier (`F06`), sub-agent lineage inheritance, and persistent `memory_taint`.
  - Hybrid 3-layer Policy Engine: `0`-alloc compiled Go Layer 0 invariants + 48-cell Layer 1 preset matrix (`easy`, `medium`, `hard`) + optional `cel-go` Layer 2 (`cel.CostLimit(1000)`, fail-closed, `cel.OptPartialEval` Dual Enforcement split).
  - Dual Enforcement: MCP `-32001 POLICY_DENIED` + LLM `tools[]` stripping (including Anthropic historical `tool_use` disabled stubs and empty/`tool_choice` `400`/`403` guards).
  - F04 incremental `messages[]` tail byte-scan (`UNMONITORED_TOOL_RESULT`) and F05 bounded `2048 B` streaming Output Exfil FSM.
  - F10 duplicate-key rejection (`-32700`), RFC 8785 JCS approval binding, `25s` Sync Hold → `-32002 APPROVAL_REQUIRED` single-use ticket, and F12 `4096`-slot ring buffer with `AUDIT_GAP_DETECTED` tombstone.
  - `taintwall audit` (`--last`, `--session`, `--json`, `--approve`, `--deny`) + loopback `/api/v1/{health,metrics,sessions,audit,approvals}`.
- **`M1` Parameter Provenance & Ablation (`Slice 3.5`):**
  - Clean-only `M1` `provenance_entities` extractor (`64 KB`/turn & `256`-entity bounds), `<500 ns` 20-key ALL-`TRUSTED_M1` evaluator (`target_arg_provenance`), and C1–C5 `Medium` auto-allow gate with Stored-IPI body guard (`docs/architecture/ifc/slice35-conformance.md`).
- **Opaque Handles, Secret Scanner, Mode B, Demo & Benchmarks (`Slice 4`):**
  - F01 128-bit `«sec:<32-hex>»` Opaque Handle Virtualizer (`clear()` zeroing, default-deny `AllowedSinks`, recursive `PinnedHosts`, Reverse Secret Trie across MCP results/`>=400` errors/SSE, `«sec:` & `\u00absec:` delimiter escaping).
  - F07 3-stage `<0.5 ms` Aho-Corasick + checksum + entropy secret scanner (`0.0000%` FP on 1,200-line Precision Corpus).
  - Mode B `gw_tok` (`EdDSA`/`ES256` + `jti` replay cache) + `CredentialBroker` / `EnvBroker` (`[]byte` `clear()`, post-`ALLOW` resolution) + v1.5 `RequestSigner` hook.
  - `<10s` zero-key `taintwall demo`, `cmd/taintwall-bench` (`make bench`), and 2-line quickstarts (`docs/quickstarts/`).

### Verification Reports
- QA: [Slice 1](docs/security/qa/slice1-report.md) · [Slice 2](docs/security/qa/slice2-report.md) · [Slice 3](docs/security/qa/slice3-report.md) · [Slice 3.5](docs/security/qa/slice35-report.md) · [Slice 4](docs/security/qa/slice4-report.md)
- Security & IFC: [Slice 3 Red-Team](docs/security/threats/slice3-redteam.md) · [Slice 3.5 Red-Team](docs/security/threats/slice35-redteam.md) · [Slice 4 Red-Team](docs/security/threats/slice4-redteam.md) · [Slice 3 IFC](docs/architecture/ifc/slice3-conformance.md) · [Slice 3.5 IFC](docs/architecture/ifc/slice35-conformance.md)
- Benchmarks: [Slice 4 Benchmark](docs/security/benchmarks/slice4-benchmark-report.md) · [Slice 3.5 Ablation](docs/security/benchmarks/slice35-ablation-report.md)
