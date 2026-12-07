# IFC-001 v0.3 Conformance Report — Slice 3.5 (`M1` Parameter Provenance)

*Verifier: `ifc-policy-verifier` | Spec: [001-taint-lattice-and-presets.md](./001-taint-lattice-and-presets.md) (v0.3 §10) & [001-proxy-and-taint-engine.md](../rfcs/001-proxy-and-taint-engine.md) (v0.3 §5.4) | Verdict: **IFC CONFORMANT***

---

## 1. Conformance Matrix (`IFC-001 v0.3 §10`)

| IFC-001 v0.3 Requirement | Implementation | Status |
|---|---|---|
| **§10.1 Clean-Only `M1` Extraction & Freeze** | `taint/provenance.go:109-133` (`s.state != StateClean` no-op); `llm/tailscan.go:280` (`(role == "user" \|\| role == "system") && sess.State() == taint.StateClean`) | **PASS** |
| **§10.1 Resource & DoS Bounds** | `MaxProvenanceScanBytes = 64 KB`, `MaxProvenanceEntities = 256` FIFO, `MaxUntrustedEntities = 512` FIFO (`taint/provenance.go:12-14,118-154,182-184`) | **PASS** |
| **§10.1 Sub-Agent Inheritance** | `taint/dag.go:405-424` copies `provenanceURLs`, `provenanceEntities`, and `untrustedEntities` from RAM parent (empty for unknown parent) | **PASS** |
| **§10.2 Strict Structured Entity Grammar** | `taint/provenance.go:62-67,178-276,615-652` — exact normalized equality for `url`, `email`, `domain` (`len >= 6`, `>= 1` label `>= 3`, TLD `>= 2` alpha, file extensions excluded), `repo` (`len >= 6`), `ticket` (`^[A-Z]{2,10}-\d{1,8}$`, `len >= 6`), `project` (`#slug` `>= 5`, `len >= 6` with `-`/`_`, or `trusted_targets`); rejects `id`, `org`, `a.co`, `main.go` | **PASS** |
| **§10.3 Multi-Recipient ALL-`TRUSTED_M1` Invariant** | `taint/provenance.go:280-445` — recursively walks all 20 routing keys, splits `,`/`;`, extracts all `<...>` + display-name smuggling, checks every array element, fails closed to `UNKNOWN` on non-string/null/numeric/empty/opaque values, aggregates `UNTRUSTED_D_K > UNKNOWN > TRUSTED_M1` (`N/A` on `read-only` w/ 0 routing args) | **PASS** |
| **§10.4 `Medium` `(Tainted, internal-write)` Gate (C1–C5)** | `policy/engine.go:275-293` — requires `PresetMedium && StateTainted && SinkInternalWrite && TRUSTED_M1 && !StoredIPIBodyDetected`; Layer 0 (`L0_LETHAL_TRIFECTA`, `L0_RUG_PULL`, `L0_DAY0_POISON`, `L0_HANDLE_CAP`) returns unconditionally before L1; Layer 2 tightening overrides auto-allow; never downgrades `SessionState` | **PASS** |
| **§10.4 C4 Stored-IPI & Free-Text Body Guard** | `taint/provenance.go:450-541` — inspects all non-routing string args for stealth Unicode, zero-width/whitespace-normalized IPI directives, active exfil markup, case-insensitive untrusted `http(s)://` URLs not in `provenance_urls`/`allowed_output_domains`, handle delimiters, and Stage-1 secrets; fails closed to `REQUIRE_APPROVAL` (`STORED_IPI_BODY_DETECTED`) | **PASS** |
| **§7.4 Layer-2 `cel-go` `args_provenance` Exposure** | `policy/engine.go:162,184,367-370,389` — exposes read-only `args_provenance.{status,untrusted_fields}` on MCP plane and marks `args_provenance` unknown in LLM-plane `cel.PartialVars` | **PASS** |
| **§9 Auditability & Zero-Migration Schema** | `mcp/interceptor.go:249-280,569-594`, `cmd/taintwall/main.go` — populates `DecisionRecord.TargetArgProvenance` + `decisions.target_arg_provenance` (`SpecVersion: "ifc-001@v0.3"`) | **PASS** |

---

## 2. Audit Findings Resolved Before Sign-Off

| ID | Severity | Resolution Verified |
|---|---|---|
| IFC-S35-1 | **BLOCKER** | `taint/provenance.go:62,486-501` — made `provURLRE` case-insensitive (`(?i)`) and normalized URLs in `HasProvenanceURL` check (blocking `HTTPS://evil.com/...` C4 bypass), plus zero-width/whitespace normalization (`normalizeForDirectiveCheck`) before `storedIPIDirectives`. |
| IFC-S35-2 | **BLOCKER** | `llm/tailscan.go:280` — guarded `inspectUserOrSystemText` with `(role == "user" \|\| role == "system") && sess.State() == taint.StateClean` so Anthropic `assistant` text blocks cannot populate `M1` `provenance_entities`. |
| IFC-S35-3 | **WARN** | `taint/dag.go:419-421` — sub-agent children now also copy `untrustedEntities` from RAM parent to preserve `UNTRUSTED_D_K` / `untrusted_fields` attribution. |

---

## 3. Test Verification

Executed with `-race -count=1`:
```text
ok  github.com/sec-company/taintwall/internal/taint
ok  github.com/sec-company/taintwall/internal/policy
ok  github.com/sec-company/taintwall/internal/protocol/llm
ok  github.com/sec-company/taintwall/internal/protocol/mcp
```
