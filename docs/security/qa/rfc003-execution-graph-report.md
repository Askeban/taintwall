# QA Report: RFC-003 Execution-Flow Graph (`taintwall.graph.v1`) & Multi-Format Report Renderer

*Owner: `qa-tester` | Target: `RFC-003` (`internal/audit`, `internal/graph`, `internal/report`, `internal/api`, `cmd/taintwall`) | Date: Dec 2026*  
*Verdict: **QA PASS***

---

## 1. Test Execution Matrix

| Suite | Pass/Fail | Latency / Perf | Scope Verified |
|---|---|---|---|
| `internal/audit` (`-race`) | **PASS** | `1.73s` | Single read-only snapshot tx (`LoadGraphSnapshot`), global SHA-256 chain parity, Ed25519 inline signature verification |
| `internal/graph` (`-race`) | **PASS** | `4.46s` (`60.2ms` build / `8.4ms` 5-format export non-race) | Full call history, parent→child `SUBAGENT_SPAWN`, `SEQUENCE`, `TAINT_CAUSAL`, `DUAL_STRIP`, `APPROVAL_BIND`, Ed25519 match/mismatch, SQL tamper detection (`CHAIN_BROKEN` / `:::tampered`), Mermaid/DOT/CSV injection sanitization, **60-session / 1,300-call scale test** |
| `internal/report` (`-race`) | **PASS** | `1.76s` (`72.8ms` render on 50 signed calls) | Interactive HTML + embedded `taintwall.graph.v1` JSON, strict `--no-js` (`CSP: default-src 'none'`, 0 `<script>` tags), full 45-call session rendering (zero 8-row cap), deduplication & observed-tool parity |
| `internal/api` (`-race`) | **PASS** | `1.48s` | `GET /api/v1/graph` across `json`, `cytoscape`, `mermaid`, `dot`, `csv`, session/agent filtering, `400 INVALID_FORMAT` fail-closed |
| `cmd/taintwall` (`-race`) | **PASS** | `1.56s` | CLI `report --format html|json|cytoscape|mermaid|dot|csv --pubkey --no-js` |
| `tests` (XSS & CLI Report) | **PASS** | `1.85s` | `TestV03HTMLReportAndXSSSafety`, `TestBlocker10_MissingDBPathFailsVerifyAndReport` |
| **CLI Real-World Scale E2E + JavaScriptCore DOM Harness** | **PASS** | `61 sessions / 1,268 nodes / 1,230 edges / 1,266 Ed25519 sigs verified` | All 7 CLI formats generated cleanly; inline JS parsed by Safari `jsc` (`33,935 B`, 0 syntax errors); headless DOM execution verified 61-session sidebar, 100-call single-session render (`100` nodes, `103` edges), Node & Edge Inspector click, All Sessions Lineage Map, and all 6 browser download buttons (`graph.json`, `.cyjs.json`, `.mmd`, `.dot`, `.csv`, `.svg`) |

---

## 2. Defect Found & Fixed During QA

| Defect | Root Cause | Fix & Regression Verification |
|---|---|---|
| `--no-js` CSP attribute single quotes HTML-escaped (`&#39;none&#39;`) | Dynamic `content="{{.CSP}}"` inside Go `html/template` escaped `'` in attribute context | Switched to literal conditional `<meta http-equiv="Content-Security-Policy" ...>` in `report.html.tmpl` + tightened interactive CSP with `object-src 'none'; base-uri 'none';`; regression verified by `TestGenerateHTMLWithOptions_NoJS_Ed25519_AndScale120Calls` |

---

## 3. Scale & Real-World Fixture Numbers

- **Fixture:** 61 sessions (including 15 parent→child sub-agent hierarchies, 1 long 100-call FinOps session, 1 flagship Support+Billing session with Dual Enforcement LLM strip + HITL approval + Kill Switch), 1,266 Ed25519 inline-signed decisions, 1,268 total graph nodes, 1,230 typed edges.
- **Performance (non-race, Apple Silicon):**
  - Full DB snapshot + global SHA-256 chain verification + 1,300 Ed25519 verifications + 3-lane layout: **`60.2 ms`**
  - All 5 exports (`JSON`, `Cytoscape`, `Mermaid`, `DOT`, `CSV`): **`8.4 ms`**
- **Artifact Sizes (61 sessions / 1,268 nodes):**
  - `report.html` (interactive, all 61 sessions embedded): `2.7 MB`
  - `report-nojs.html` (pure static zero-JS SVG): `1.2 MB`
  - `graph.json` (`taintwall.graph.v1`): `2.7 MB`
  - `support.cyjs.json` (single session Cytoscape): `18 KB`
  - `support.mmd` (single session Mermaid): `1.5 KB`
  - `support.dot` (single session Graphviz DOT): `5.0 KB`
  - `calls.csv` (all 1,268 calls + SHA/Ed25519): `633 KB`
