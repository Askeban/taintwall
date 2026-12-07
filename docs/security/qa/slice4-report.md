# Slice 4 QA Report (`taintwall`)

*Author: `qa-tester` | Target: RFC-001 v0.3 Slice 4 (WF-02, WF-05, WF-06) | Test File: [`src/tests/slice4_e2e_test.go`](../../../src/tests/slice4_e2e_test.go)*

## Verdict

**QA PASS** (All 3 Independent Security & Benchmark Gates Cleared + Live E2E, Race, Static Build & `taintwall demo` Verified)
- **Independent Gates:**
  - `@code-reviewer`: **`APPROVE`** (#45)
  - `@red-team-adversary`: **`RED-TEAM PASS`** (#46, 7/7 PoC suites, [`slice4-redteam.md`](../threats/slice4-redteam.md))
  - `@benchmark-evaluator`: **`BENCHMARK PASS`** (#41, [`slice4-benchmark-report.md`](../benchmarks/slice4-benchmark-report.md))
- **Full Suite (Uninstrumented, `go test -count=1 ./...`):** **PASS** across all 14 test packages (`api`, `approval`, `audit`, `config`, `handles`, `ingress/auth`, `ingress/httpproxy`, `policy`, `propose`, `protocol/jsonutil`, `protocol/llm`, `protocol/mcp`, `registry`, `taint`, and `tests` covering Slices 1–4 + Red-Team).
- **All `internal/...` Unit Tests (`-race -count=1`):** **PASS** across all 14 internal packages (0 data races).
- **Slice 4 E2E & Red-Team Suites (`-race -count=1 -v ./tests -run TestSlice4`):** **PASS** (4 Slice 4 E2E suites + 7 Red-Team PoC suites, 0 data races).
- **Static Binary Build (`CGO_ENABLED=0 go build -o /tmp/taintwall ./cmd/taintwall`):** **PASS** (`taintwall 0.4.0-slice4`).
- **Live `taintwall demo` (`<10s`, zero API keys):** **PASS** (`6ms`, exit 0; full `observe -> propose -> enforce` + `«sec:...»` + `-32001 L0_LETHAL_TRIFECTA` + ASCII causal tree).

---

## Test Execution Matrix

| Suite | Pass/Fail | Latency | Repro Command |
|---|---|---|---|
| Full Suite uninstrumented (`./...`, 14 test pkgs) | **PASS** | `tests: 1.802s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -count=1 ./...` |
| `internal/...` unit tests (`-race -count=1`, 14 pkgs) | **PASS** | `1.07s–1.75s` / pkg | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 ./internal/...` |
| `TestSlice4_OpaqueHandle_CapAndEchoGuard` (`-race`) | **PASS** | `0.02s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice4_OpaqueHandle_CapAndEchoGuard` |
| `TestSlice4_SecretScanner_PrecisionGate` (`-race`) | **PASS** | `0/1000 FP (0.0000%)` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice4_SecretScanner_PrecisionGate` |
| `TestSlice4_ModeB_GwTok_EnvBroker_Zeroing` (`-race`) | **PASS** | `0.01s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice4_ModeB_GwTok_EnvBroker_Zeroing` |
| `TestSlice4_QuickstartsAndExampleConfig` (`-race`) | **PASS** | `< 0.01s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice4_QuickstartsAndExampleConfig` |
| `TestSlice4RedTeam_*` (7 suites, `-race`) | **PASS** | `0.15s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice4RedTeam` |
| Static Build (`CGO_ENABLED=0`) + `/tmp/taintwall demo` | **PASS** | `6ms` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go CGO_ENABLED=0 go build -o /tmp/taintwall ./cmd/taintwall && /tmp/taintwall demo` |

---

## Workflow Coverage Summary (`src/tests/slice4_e2e_test.go`)

1. **WF-02 Slice 4 (`TestSlice4_OpaqueHandle_CapAndEchoGuard` & `TestSlice4_SecretScanner_PrecisionGate`):**
   - Verified `vault:read_secret` virtualizes `sk-ant-api03-...` to `«sec:<32-hex>»` and Tier-1 Opaque-Only Exemption keeps the session `Clean`.
   - Verified authorized `stripe_charge.auth_header` (`pinned_hosts: ["api.stripe.com"]`) dereferences the real secret onto the wire, while confused-deputy `jira_create.description` blocks fail-closed (`-32001 L0_HANDLE_CAP`).
   - Verified Reverse Secret Trie scrubs `{raw, base64, hex, url}` echoes across both normal MCP results and JSON-RPC error `.message`/`.data`, untrusted `«sec:` is escaped to `‹sec:`, and `DecisionRecord.OpaqueShieldSummary` (`virtualized`, `deref_blocked`, `echo_redacted`) is populated in `/api/v1/audit`.
   - Verified F07 Precision Corpus (`0/1000` FPs = `0.0000%`, `< 0.1%` gate).
2. **WF-05 Slice 4 (`TestSlice4_ModeB_GwTok_EnvBroker_Zeroing`):**
   - Verified Mode B `gw_tok` `EdDSA` and `ES256` authentication strips inbound `gw_tok.*` and injects `TAINTWALL_UPSTREAM_<TARGET>_KEY` via `EnvBroker` strictly post-`ALLOW`.
   - Verified `alg: none`, `HS256`, and replayed `jti` return `HTTP 401` with `0` `Resolve()` calls, Lethal Trifecta `DENY` (`-32001`) skips `Resolve()`, and `InjectedCredential.Zero()` scrubs `[]byte` via `clear()`.
3. **WF-06 (`TestSlice4_QuickstartsAndExampleConfig` + `/tmp/taintwall demo`):**
   - Verified `src/taintwall.example.yaml` loads & validates cleanly and all 4 quickstart recipes (`docs/quickstarts/{openai,anthropic,langgraph,remote-mcp}.md`) contain valid drop-in routes.
   - Verified `taintwall demo` runs offline with zero API keys in `6ms` (`<10s` SLA).
