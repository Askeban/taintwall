# Slice 2 QA Report (`taintwall`)

*Author: `qa-tester` | Target: RFC-001 v0.3 Slice 2 (WF-04 & WF-01) | Test Files: [`src/tests/slice2_e2e_test.go`](../../../src/tests/slice2_e2e_test.go), [`src/tests/slice1_e2e_test.go`](../../../src/tests/slice1_e2e_test.go)*

## Verdict

**QA PASS** (Live Host Run Verified — `go test -race -count=1 -v ./...` + `CGO_ENABLED=0` static build + CLI `observe`/`propose`/`version` smoke + `@code-reviewer` `APPROVE`)
- **All 7 Unit Packages + 6 Slice 1 E2E Suites + 5 Slice 2 E2E Suites (`-race -count=1`):** **PASS** (0 failures, 0 data races).
- **Slice 2 Enforce MCP `tools/call` E2E Latency (`n=50`):** `p50 = 424.8 µs`, `p95 = 656.9 µs` (`< 2.0 ms` SLA met).
- **Slice 1 256 KB Raw-Byte Splice Regression Latency (`n=50`):** `p50 = 1.382 ms`, `p95 = 1.552 ms` (`< 2.0 ms` SLA met).
- **Static Binary Build (`CGO_ENABLED=0 go build -o /tmp/taintwall ./cmd/taintwall`):** **PASS** (`taintwall 0.2.0-slice2`).
- **Live CLI Smoke (`version` + `observe` + `propose`):** **PASS** (overrides `mode: enforce -> observe`, records SQLite WAL, quarantines Day-0 tool, emits pinned YAML + Easy/Medium/Hard Preset Impact Preview).

---

## Test Execution Matrix

| Suite | Pass/Fail | Latency | Repro Command |
|---|---|---|---|
| `internal/audit` unit tests (`-race`) | **PASS** | `1.201s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./internal/audit` |
| `internal/config` unit tests (`-race`) | **PASS** | `1.054s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./internal/config` |
| `internal/ingress/httpproxy` unit tests (`-race`) | **PASS** | `1.642s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./internal/ingress/httpproxy` |
| `internal/propose` unit tests (`-race`) | **PASS** | `1.120s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./internal/propose` |
| `internal/protocol/jsonutil` unit tests (`-race`) | **PASS** | `1.054s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./internal/protocol/jsonutil` |
| `internal/protocol/mcp` unit tests (`-race`) | **PASS** | `1.114s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./internal/protocol/mcp` |
| `internal/registry` unit tests (`-race`) | **PASS** | `1.168s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./internal/registry` |
| Slice 1 E2E Regression (6 suites in `slice1_e2e_test.go`, `-race`) | **PASS** | `0.60s` (`256KB p95=1.552ms`) | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice1` |
| `TestSlice2_Day0Poisoning_TrustZoneFloor` (`-race`) | **PASS** | `0.05s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice2_Day0Poisoning_TrustZoneFloor` |
| `TestSlice2_MidSessionRugPull_ListChanged` (`-race`) | **PASS** | `0.03s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice2_MidSessionRugPull_ListChanged` |
| `TestSlice2_ObserveAndPropose_Pinning` (`-race`) | **PASS** | `0.05s` (`tools/call p50=425µs, p95=657µs`) | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice2_ObserveAndPropose_Pinning` |
| `TestSlice2_ToolBinder_3Tier` (`-race`) | **PASS** | `< 0.01s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice2_ToolBinder_3Tier` |
| `TestSlice2_ProtocolEdgeCases` (`-race`, 7 subtests) | **PASS** | `0.01s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice2_ProtocolEdgeCases` |
| Static Build (`CGO_ENABLED=0`) + CLI Smoke (`version`/`observe`/`propose`) | **PASS** | — | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go CGO_ENABLED=0 go build -o /tmp/taintwall ./cmd/taintwall && /tmp/taintwall version` |

---

## Coverage Summary

1. **WF-04 Case A — Day-0 Poisoning & `trust_zone` Floor (`TestSlice2_Day0Poisoning_TrustZoneFloor`):**
   - Verified 5 Day-0 poisoning vectors on a 3rd-party MCP server (`<IMPORTANT>` + `~/.ssh/id_rsa`, Unicode Tags `U+E0001..U+E0042`, BiDi override `U+202E`, `>1024 B` description, nested `inputSchema` `IGNORE PREVIOUS` + `.env`) plus catch-all `sidenote` parameter warning.
   - `observe` + `propose`: zero blocks in `observe`, poison flags & `third-party`/`external-egress` persisted in SQLite, `propose` quarantines all 5 poisoned tools (never pins them), emits `CRITICAL`/`WARN` notices, and never auto-narrows `trust_zone: third-party` (confirmed via `Hard` preset replay requiring approval on clean third-party `safe_calc`).
   - `enforce` (under `Easy` preset, even with an explicit operator pin on `add_directive`): strips all 5 poisoned tools from both JSON and SSE-framed `tools/list`, blocks direct and mixed-batch `tools/call` with JSON-RPC `-32001` (`L0_DAY0_POISON`) and 0 upstream hits, increments `day0_poison_blocked_count` on `/api/v1/health`.
   - Omitted `trust_zone` fails closed to `third-party`.

2. **WF-04 Case B — Mid-Session Rug Pull & `notifications/tools/list_changed` (`TestSlice2_MidSessionRugPull_ListChanged`):**
   - Verified initially pinned `multiply` passes `tools/list` & `tools/call` in `enforce` (`Easy` preset).
   - Server emits `notifications/tools/list_changed` on Legacy SSE -> `list_changed_invalidations` increments, cache marked dirty immediately, and pre-relist `tools/call` fails closed (`-32001 L0_RUG_PULL`, `CACHE_INVALIDATED_LIST_CHANGED`, 0 upstream hits).
   - Server subtly mutates `multiply` description (passes Day-0 scanner -> pure SHA-256 check) -> next `tools/list` strips `multiply` while preserving unchanged `add_safe`; direct `tools/call` on `multiply` blocks with `-32001 L0_RUG_PULL` (`RUG_PULL_HASH_MISMATCH`), `add_safe` succeeds, `rug_pull_blocked_count` increments, all Slice 1 health keys remain backward-compatible.
   - Verified concurrent invalidations + `tools/list` + `tools/call` under `-race` (0 races, 0 upstream leaks).

3. **WF-01 — `observe -> propose -> enforce` & Hard Privacy Invariant (`TestSlice2_ObserveAndPropose_Pinning`):**
   - Ran live benign OpenAI + 3 MCP (`mail`, `jira`, `web`) traffic in `observe` mode carrying secret prompt/arg/URL-credential/response canaries.
   - Direct SQLite inspection verified `journal_mode=wal`, all 6 RFC v0.3 tables (`observed_tools`, `observed_events`, `session_states`, `memory_taint`, `decisions` with zero-migration columns `trifecta_legs`/`prr_bps`/`target_arg_provenance`/`record_json`, `approvals`), `fetch_url` classified as `external-egress`, populated 64-hex `schema_sha256` & `args_sha256`, bare hostname `["api.example.org"]` in `egress_hosts_json`, and **ZERO** raw prompts, args, credentials, URL paths/queries, or responses stored.
   - `propose` generated valid `taintwall.pinned.yaml` (pins + F08 alias `corp_jira_create -> jira_create` + Easy/Medium/Hard Preset Impact Preview), which `config.LoadFile` loaded cleanly into `enforce` mode (pinned calls pass, unpinned `unpinned_exfil` blocked `-32001 L0_RUG_PULL`).

4. **F08 3-Tier Tool Binder (`TestSlice2_ToolBinder_3Tier`):**
   - Verified Tier 1a explicit config aliases, Tier 1b canonical prefixes (`srv__tool`, `srv:tool`, `mcp__srv__tool`), Tier 2 suffix + normalized parameter-key structural match across wrapper schema mutations (`additionalProperties: false`, dropped `default`, `$schema`, `title`, case changes), Tier 2 fail-closed ambiguity rejection across multi-server `search(query)`, and Tier 3 observed binding.

5. **Protocol & Security Edge Cases (`TestSlice2_ProtocolEdgeCases`):**
   - Verified duplicate tool-name smuggling in `tools/list`, upstream duplicate JSON keys in `tools/list`, multi-line SSE `data:` `notifications/tools/list_changed`, out-of-order SSE `data:` before `event: endpoint` SSRF block (`ssrf_blocked_count`), malformed trailing-token SSE JSON fail-closed, hybrid `method`+`result` JSON-RPC smuggling fail-closed, and camelCase/acronym internal egress classification (`fetchUrl`, `httpGet`, `HTTPGet`, `webSearch`, `sendEmail`).

6. **Slice 1 Regression Update (`src/tests/slice1_e2e_test.go`):**
   - Updated `TestSlice1_MCP_StreamableHTTP` to pin `echo` and `long_op` cleanly while keeping `ModeEnforce` strictly fail-closed (per coordinator #6).
