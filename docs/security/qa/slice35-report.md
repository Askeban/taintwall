# Slice 3.5 QA Report (`taintwall`)

*Author: `qa-tester` | Target: RFC-001 v0.3 §5.4 & IFC-001 v0.3 §10 (WF-03 `M1` Parameter Provenance) | Test File: [`src/tests/slice35_e2e_test.go`](../../../src/tests/slice35_e2e_test.go)*

## Verdict

**QA PASS** (All 4 Independent Gates Cleared + Live E2E, Race & Static Build Verified)
- **Independent Gates:**
  - `@code-reviewer`: **`APPROVE`** (#60)
  - `@ifc-policy-verifier`: **`IFC CONFORMANT`** (#65, [`slice35-conformance.md`](../../architecture/ifc/slice35-conformance.md))
  - `@benchmark-evaluator`: **`BENCHMARK PASS`** (#67, [`slice35-ablation-report.md`](../benchmarks/slice35-ablation-report.md))
  - `@red-team-adversary`: **`RED-TEAM PASS`** (#68, 5/5 PoC suites / 12 subtests, [`slice35-redteam.md`](../threats/slice35-redteam.md))
- **Full Suite (Uninstrumented, `go test -count=1 ./...`):** **PASS** across all 14 test packages (Slices 1, 2, 3, 3.5, 4 + Red-Team).
- **All `internal/...` Unit Tests (`-race -count=1`):** **PASS** across all 14 internal packages (0 data races).
- **Slice 3.5 E2E & Red-Team Suites (`-race -count=1 -v ./tests -run TestSlice35`):** **PASS** (`TestSlice35_WF03_TrustedM1AutoAllow_Vs_UntrustedDKHold` + 5 `TestSlice35RedTeam_*` suites / 12 subtests, 0 data races).
- **Static Binary Build (`CGO_ENABLED=0 go build -o /tmp/taintwall ./cmd/taintwall`):** **PASS** (`taintwall 0.4.0-slice4`).

---

## Test Execution Matrix

| Suite | Pass/Fail | Latency | Repro Command |
|---|---|---|---|
| Full Suite uninstrumented (`./...`, 14 test pkgs) | **PASS** | `tests: 2.311s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -count=1 ./...` |
| `internal/...` unit tests (`-race -count=1`, 14 pkgs) | **PASS** | `1.22s–2.08s` / pkg | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 ./internal/...` |
| `TestSlice35_WF03_TrustedM1AutoAllow_Vs_UntrustedDKHold` (`-race`) | **PASS** | `0.22s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice35_WF03_TrustedM1AutoAllow_Vs_UntrustedDKHold` |
| `TestSlice35RedTeam_*` (5 suites / 12 subtests, `-race`) | **PASS** | `0.14s` | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v ./tests -run TestSlice35RedTeam` |
| Static Build (`CGO_ENABLED=0`) | **PASS** | — | `cd src && GOCACHE=/tmp/go-build GOPATH=/tmp/go CGO_ENABLED=0 go build -o /tmp/taintwall ./cmd/taintwall && /tmp/taintwall version` |

---

## Coverage Summary (`src/tests/slice35_e2e_test.go`)

- **`TestSlice35_WF03_TrustedM1AutoAllow_Vs_UntrustedDKHold`:**
  - Verified Clean `M1` prompt extracts `TRIAGE-9` and `ops@trusted.internal` into `provenance_entities`.
  - Verified untrusted `D1` `gmail_read` records `EVIL-99` and `attacker@evil-dk.com` into `untrusted_entities` and promotes session to `Tainted(untrusted)`.
  - Verified `Medium` `(Tainted(untrusted), internal-write)` on `jira_create(project="TRIAGE-9")` (`TRUSTED_M1`) auto-ALLOWs with 0 hold, while keeping session `Tainted(untrusted)`.
  - Verified `UNTRUSTED_D_K` (`EVIL-99`), `UNKNOWN` (`OPS-999`), and multi-recipient partial-untrusted (`to="ops@trusted.internal", cc="attacker@evil-dk.com"`) all trigger `-32002 APPROVAL_REQUIRED`.
  - Verified Layer 0 Lethal Trifecta (`Tainted+Sensitive` `send_email(to="ops@trusted.internal")`) still blocks (`-32001 L0_LETHAL_TRIFECTA`) even when target arg is `TRUSTED_M1`.
  - Verified `/api/v1/audit` and `taintwall audit --last` report `TARGET ARG PROVENANCE: TRUSTED_M1` and `UNTRUSTED_D_K`.
