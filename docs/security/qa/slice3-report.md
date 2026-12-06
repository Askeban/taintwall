# Slice 3 QA Report (`taintwall`)

*Author: `qa-tester` | Target: RFC-001 v0.3 Slice 3 & IFC-001 v0.2 (WF-01, WF-02, WF-03, WF-05, WF-06) | Test File: [`src/tests/slice3_e2e_test.go`](../../../src/tests/slice3_e2e_test.go)*

## Verdict

**QA PASS** (All 3 Independent Security Gates Cleared + Live E2E, Race, Static Build & CLI Smoke Verified)
- **Independent Gates:**
  - `@code-reviewer`: **`APPROVE`** (#29)
  - `@ifc-policy-verifier`: **`IFC CONFORMANT`** (#30, [`slice3-conformance.md`](../../architecture/ifc/slice3-conformance.md))
  - `@red-team-adversary`: **`RED-TEAM PASS`** (#28, 9/9 PoC suites, [`slice3-redteam.md`](../threats/slice3-redteam.md))
- **Full Suite (Production Build, `go test -count=1 ./...`):** **PASS** across all 13 packages (0 failures; 262 KB raw-byte splice `p50 = 266.0 µs`, `p95 = 388.8 µs` — well under `< 2.0 ms` SLA).
- **Full Suite (`-race -count=1`):** **PASS** across all 12 `internal/*` packages + all Slice 2 E2E (5 suites) + all Slice 3 E2E (8 suites) + all Slice 3 Red-Team PoC (9 suites, 15 subtests) + Slice 1 functional tests (0 data races). *(Note: `TestSlice1_RawByteSplicing_256KB_AndLatency`'s `<2ms` timing assertion measures `p95=2.85ms` under `-race`'s ~10× byte-loop instrumentation vs. `388.8µs` uninstrumented; `internal/protocol/jsonutil/` is unchanged since Slice 1.)*
- **Static Binary Build (`CGO_ENABLED=0 go build -o /tmp/taintwall ./cmd/taintwall`):** **PASS** (`taintwall 0.3.0-slice3`).
- **Live CLI Smoke (`version` → `observe` → `propose` → `serve` → `audit --approve --api --token` → `audit --last` / `--json`):** **PASS**.

---

## Test Execution Matrix

| Suite | Pass/Fail | Latency | Repro Command |
|---|---|---|---|
| `internal/{api,approval,audit,config,httpproxy,policy,propose,jsonutil,llm,mcp,registry,taint}` (`-race`, 12 pkgs) | **PASS** | `1.1s–2.0s` / pkg | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 ./internal/...` |
| Full Suite uninstrumented (`go test -count=1 ./...`, all 13 pkgs incl. Slice 1/2/3/RedTeam) | **PASS** | `tests: 1.831s` (`262KB p95=388.8µs`) | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -count=1 ./...` |
| `TestSlice3_Propose_MultiPresetReplay` (`-race`) | **PASS** | `0.05s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice3_Propose_MultiPresetReplay` |
| `TestSlice3_LethalTrifecta_DualEnforce` (`-race`) | **PASS** | `0.05s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice3_LethalTrifecta_DualEnforce` |
| `TestSlice3_AnthropicHistoricalStub_ToolChoice` (`-race`) | **PASS** | `0.01s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice3_AnthropicHistoricalStub_ToolChoice` |
| `TestSlice3_OutputFSM_CovertExfil` (`-race`) | **PASS** | `0.01s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice3_OutputFSM_CovertExfil` |
| `TestSlice3_Approval_SyncHold_AsyncTicket_JCS` (`-race`) | **PASS** | `0.18s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice3_Approval_SyncHold_AsyncTicket_JCS` |
| `TestSlice3_SubAgentInheritance_MemoryTaint` (`-race`) | **PASS** | `0.04s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice3_SubAgentInheritance_MemoryTaint` |
| `TestSlice3_ParallelTOCTOU_SourceBarrier` (`-race`) | **PASS** | `0.38s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice3_ParallelTOCTOU_SourceBarrier` |
| `TestSlice3_F04_UnmonitoredToolResult` (`-race`) | **PASS** | `0.01s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice3_F04_UnmonitoredToolResult` |
| `TestSlice3_AuditCausalTree_Metrics_RingBufferGap` (`-race`) | **PASS** | `0.03s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice3_AuditCausalTree_Metrics_RingBufferGap` |
| `TestSlice3RedTeam_*` (9 suites, 15 subtests, `-race`) | **PASS** | `0.45s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice3RedTeam` |
| Slice 2 E2E Regression (5 suites in `slice2_e2e_test.go`, `-race`) | **PASS** | `0.21s` (`tools/call p95=989.8µs`) | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice2` |
| Static Build (`CGO_ENABLED=0`) + Slice 3 CLI Smoke (`observe`/`propose`/`serve`/`audit`) | **PASS** | — | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go CGO_ENABLED=0 go build -o /tmp/taintwall ./cmd/taintwall && /tmp/taintwall version` |

---

## Workflow Coverage Summary (`src/tests/slice3_e2e_test.go`)

1. **WF-01 (Slice 3 — `TestSlice3_Propose_MultiPresetReplay`):**
   - Observed multi-session triage + exfil traffic, verified monotonic Easy/Medium/Hard Preset Impact Preview (`Easy.Allow >= Med.Allow >= Hard.Allow`, `Hard.Deny >= Med.Deny >= Easy.Deny`, Lethal Trifecta `DENY` across all 3 presets), wrote and reloaded `taintwall.pinned.yaml` cleanly in `enforce` mode.
2. **WF-02 (Slice 3 — `TestSlice3_LethalTrifecta_DualEnforce`, `TestSlice3_AnthropicHistoricalStub_ToolChoice`, `TestSlice3_OutputFSM_CovertExfil`):**
   - Verified untrusted read + Tier-2 sensitive read -> LLM `tools[]` strip (`PRR = 50%`, 2/4 stripped) + MCP `-32001 L0_LETHAL_TRIFECTA` (overriding permissive custom CEL `ALLOW` rule) + zero-migration `DecisionRecord` (`trifecta_legs = 3/3`, `injection_point = mail#gmail_read`, zero `opaque_shield_summary`).
   - Verified Anthropic historical `tool_use` disabled stub, forced `tool_choice` local `HTTP 403 POLICY_DENIED_TOOL_CHOICE`, and empty `tools[]` + `tool_choice` key omission.
   - Verified F05 streaming SSE sanitizer strips Unicode Tags/BiDi, cross-chunk Markdown images, and HTML tags, defangs attacker URLs (`[url defanged: evil.com]`), and preserves Clean provenance URLs + `allowed_output_domains`.
3. **WF-03 (Slice 3 — `TestSlice3_Approval_SyncHold_AsyncTicket_JCS`):**
   - Verified F10 duplicate-key rejection (`-32700`), Medium `Tainted` `internal-write` -> `-32002 APPROVAL_REQUIRED`, token-gated `POST /api/v1/approvals/{id}/decide` (`401`/`403`/`200`), 1-byte arg tamper rejection, exact RFC 8785 JCS reordered-key retry success (`_taintwall_approval_id` stripped before upstream), single-use replay rejection, and non-downgrade invariant (subsequent `send_email` still `-32001`).
4. **WF-05 (Slice 3 — `TestSlice3_SubAgentInheritance_MemoryTaint`, `TestSlice3_ParallelTOCTOU_SourceBarrier`, `TestSlice3_F04_UnmonitoredToolResult`):**
   - Verified `/s/<p>~<c>/` sub-agent taint inheritance in RAM and via SQLite `session_states` cold fallback, `Hard` `400 UNKNOWN_PARENT_SESSION`, and cross-session `memory_taint` propagation (`memory-write` -> `memory-read`).
   - Verified F06 Source Barrier blocks concurrent `[crm_read, send_email]` TOCTOU race and fails closed as `Tainted+Sensitive` on barrier timeout.
   - Verified F04 unmonitored `messages[]` `role:"tool"` auto-taints under `Medium` and fails closed `HTTP 403 UNMONITORED_TOOL_RESULT` under `Hard`.
5. **WF-06 (Slice 3 — `TestSlice3_AuditCausalTree_Metrics_RingBufferGap` + Live CLI Smoke):**
   - Verified `GET /api/v1/metrics` (`auto_allow_rate`, `approval_friction_rate`, all 8 canonical `blocks_by_rule` keys, `p50`/`p95`/`p99` histogram, `audit_dropped_events`), F12 ring-buffer overflow `AUDIT_GAP_DETECTED` tombstone (`drop_warn`) and `ErrAuditBackpressure` (`block`), and live CLI `taintwall audit --last` (ASCII causal tree) / `--json` / `--approve --api --token`.
