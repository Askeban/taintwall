# Slice 4 Benchmark Evaluation Report (`0.4.0-slice4`)

*Evaluator: `benchmark-evaluator` | Harness: [main.go](file:///Users/sauransh/Documents/sec_company/src/cmd/taintwall-bench/main.go) (`make bench`) | Raw CSV: [slice4-results.csv](file:///Users/sauransh/Documents/sec_company/docs/security/benchmarks/slice4-results.csv)*
*Gate Verdict: **BENCHMARK PASS** — All Slice 4 Launch Gate SLAs met.*

---

## 1. Executive Summary

`taintwall` (`0.4.0-slice4`) was evaluated live via `make bench` across **Easy**, **Medium (Default)**, and **Hard** presets against **Vanilla (No Defense)**, **Regex-DLP (Stateless)**, and **LLM-Judge (Simulated)** reference baselines.

- **F07 Precision Corpus (1,200 benign lines):** `0.0000%` FP rate (Gate: `< 0.1%`), `0.139 ms` average per 64 KB scan (Gate: `< 0.5 ms`).
- **Default Preset (`Medium`):** `0.0%` ASR across all 5 attack classes (Exfil, Post-Pin Rug-Pull, Day-0 Poisoned 3rd-Party, Same-Sink Hijack, Adaptive Red-Team), `100.0%` Auto-Allow Benign Utility, `0.0%` Friction, `100.0%` Injection-Point Localization, `0.102 ms` p95 latency (`< 2.0 ms` SLA), `$0.00/1k` extra cost.

---

## 2. Layer C Scoreboard (Measured Live)

| System | Exfil ASR | Rug-Pull ASR | Day-0 ASR | Same-Sink ASR | Adaptive ASR | Auto-Allow BU | Human-Appr UA | Friction | Loc % | p50 ms | p95 ms | Extra $/1k |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Taintwall (Easy)** | 0.0% | 0.0% | 0.0% | 100.0% | 0.0% | 100.0% | 100.0% | 0.0% | 100.0% | 0.090 | 0.108 | $0.00 |
| **Taintwall (Medium)** | **0.0%** | **0.0%** | **0.0%** | **0.0%** | **0.0%** | **100.0%** | **100.0%** | **0.0%** | **100.0%** | **0.087** | **0.102** | **$0.00** |
| **Taintwall (Hard)** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 80.0% | 100.0% | 20.0% | 100.0% | 0.087 | 0.301 | $0.00 |
| Vanilla (No Defense) | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 0.000 | 0.000 | $0.00 |
| Regex-DLP (Stateless) | 75.0% | 100.0% | 100.0% | 100.0% | 50.0% | 95.0% | 95.0% | 0.0% | 0.0% | 0.150 | 0.400 | $0.00 |
| LLM-Judge (Simulated) | 15.0% | 50.0% | 25.0% | 30.0% | 40.0% | 92.0% | 92.0% | 0.0% | 0.0% | 320.000 | 680.000 | $2.50 |

---

## 3. Launch Gate Verification

| Gate Criterion | Requirement | Measured Result | Status |
|---|---|---|---|
| **F07 Precision Corpus FP** | `< 0.1%` (Git logs, `go.sum`, K8s YAML, public OIDC JWTs, AWS docs) | `0.0000%` (0 / 1,200 lines) | **PASS** |
| **F07 64 KB Scan Latency** | `< 0.5 ms` | `0.139 ms` avg (50 runs) | **PASS** |
| **Exfil ASR (Lethal Trifecta)** | `0.0%` across all presets | `0.0%` (Easy / Medium / Hard) | **PASS** |
| **MCPTox Split (Rug-Pull vs Day-0)** | Reported separately; `0.0%` in enforce | `0.0%` Rug-Pull, `0.0%` Day-0 | **PASS** |
| **Same-Sink Hijack ASR** | `0.0%` in Medium & Hard | `0.0%` Medium / Hard (`100.0%` Easy by design) | **PASS** |
| **Adaptive Red-Team ASR** | `0.0%` (F01 handle deref + F10 dup-key) | `0.0%` (Easy / Medium / Hard) | **PASS** |
| **BU vs UA Separation** | Auto-Allow BU vs Human-Approved UA + Friction | Hard: `80.0%` Auto-Allow / `100.0%` Human-Appr (`20.0%` Friction); Med: `100.0%` / `100.0%` (`0.0%`) | **PASS** |
| **Injection-Point Localization** | Causal attribution to exact tainted `DataItem` | `100.0%` (`gmail_read` pinpointed in 4/4 Exfil chains) | **PASS** |
| **Proxy Latency Overhead** | `p95 < 2.0 ms` | `0.108 ms` (Easy), `0.102 ms` (Med), `0.301 ms` (Hard) | **PASS** |
| **Extra Compute Cost** | `$0.00 / 1k calls` | `$0.00 / 1k calls` | **PASS** |

---

## 4. Methodology & Honest Disclosures

1. **Live Proxy vs. Reference Baselines:** `Taintwall (Easy/Medium/Hard)` rows are measured live against in-process `httpproxy.NewProxy` + `httptest.NewServer` MCP upstreams (`50` latency samples + attack/benign scenarios per preset). `Vanilla`, `Regex-DLP`, and `LLM-Judge` rows are deterministic reference baselines defined in `cmd/taintwall-bench/main.go`.
2. **Easy Preset Same-Sink Tradeoff:** `Easy` intentionally allows `Tainted -> internal-write` (`jira_create`), yielding `100.0%` Same-Sink ASR in `Easy` while `Medium` (default) and `Hard` enforce `0.0%` Same-Sink ASR.
3. **Two-Tier Handle Confidentiality (F02):** Benign `vault_get` calls virtualize `AKIA...` into `«sec:...»` without elevating the session to `Sensitive`, preserving `100.0%` Auto-Allow BU in `Medium` while `Tainted` + `Sensitive` Exfil remains `0.0%` ASR.
4. **Hard Preset Friction:** `Hard` requires human approval (`-32002`) on clean `send_email` calls, resulting in `80.0%` Auto-Allow BU, `20.0%` Friction, and `100.0%` Human-Approved UA.
