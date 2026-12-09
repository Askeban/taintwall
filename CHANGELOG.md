# Changelog

All notable changes to **Taintwall** are documented in this file.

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
