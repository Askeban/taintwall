# IFC-001 v0.2 Conformance Report — Slice 3 (`taintwall`)

*Verifier: `ifc-policy-verifier` | Spec: [001-taint-lattice-and-presets.md](./001-taint-lattice-and-presets.md) (v0.2) & [001-proxy-and-taint-engine.md](../rfcs/001-proxy-and-taint-engine.md) (v0.3) | Verdict: **IFC CONFORMANT***

---

## 1. Conformance Summary

| IFC-001 v0.2 Requirement | Implementation | Status |
|---|---|---|
| **2-bit Monotonic Lattice & Join ($\sqcup$)** | `src/internal/taint/dag.go:20-34,442-477`; SQLite `session_states` bitwise-OR upsert (`store_slice3.go:42`) | **PASS** |
| **F02 Two-Tier Confidentiality** | `taint/dag.go:483-499` (`tier1_opaque` exemption vs. `tier2_plaintext` mandatory `Sensitive` join); `mcp/interceptor.go:453-481` | **PASS** |
| **48-Cell Preset Matrix (`Easy`/`Med`/`Hard` × 4 states × 4 sinks)** | `src/internal/policy/engine.go:65-87` (0-alloc `EvalFast`) & `src/internal/propose/propose.go:349-447` (offline replay) | **PASS** |
| **Layer 0 Non-Overridability** | `policy/engine.go:229-256,282-285` (`L0_DAY0_POISON`, `L0_RUG_PULL`, `L0_HANDLE_CAP`, `L0_LETHAL_TRIFECTA` short-circuit before L1/L2) | **PASS** |
| **F03 `trust_zone` Floors & Multi-Class Sinks** | `registry/types.go:77-88`, `registry/classifier.go` (`ResolveEffectiveSink`), `policy/engine.go:241-244,292-302` | **PASS** |
| **Layer 2 `cel-go` (`CostLimit(1000)`, Fail-Closed, AST Split)** | `policy/engine.go:154-204,342-441` (`cel.CostLimit(1000)`, fail-closed on runtime/cost error, `cel.PartialVars` + `OptPartialEval` for LLM-plane `args` rules) | **PASS** |
| **Dual Enforcement Consistency (MCP `-32001` ↔ LLM `tools[]`)** | `protocol/llm/dual.go:90-128`, `registry/registry.go:454-482` (`ToolLayer0Status`), shared `ResolveEffectiveSink`, F08 Anthropic stub + empty `tools[]` + forced `tool_choice` 403 | **PASS** |
| **F04 `UNMONITORED_TOOL_RESULT` Auto-Taint** | `protocol/llm/tailscan.go:44-245`, `httpproxy/proxy.go:356-388` (`Easy/Med`: auto-taint + Stage-1 secret scan + DecisionRecord; `Hard`: HTTP 403; ingress Unicode Tags/BiDi strip) | **PASS** |
| **F05 Covert Output Exfil FSM** | `protocol/llm/output_fsm.go` (Unicode Tags/BiDi always; Markdown/HTML/SVG/Mermaid strip when `Sensitive`; provenance/allowlist URL defang; `MAX_BUF=2048` fail-closed) | **PASS** |
| **F06 Per-Session Source Barrier** | `taint/dag.go:502-584`, `mcp/interceptor.go:233-235,381-391` (`5s` wait on `external-egress`/`destructive` and `Med`/`Hard` `internal-write`; timeout fails closed to `Tainted+Sensitive`) | **PASS** |
| **Sub-Agent `/s/<p>~<c>/` & `memory_taint` Inheritance** | `httpproxy/session.go:93-146`, `taint/dag.go:272-391,586-637` (RAM → SQLite cold fallback, pre-warmed child anti-spoof, DB read errors fail closed to `Tainted+Sensitive`, `Hard` 400 / `Easy,Med` `Tainted` on unknown parent) | **PASS** |
| **Out-of-Band Approvals Never Reset Taint** | `approval/manager.go`, `mcp/interceptor.go:280-352` (RFC 8785 JCS hash binding, atomic CAS single-use consumption, zero mutation of `Session.state`) | **PASS** |
| **Slice 3.5 `TRUSTED_M1` Auto-Allow Gate** | Verified absent across `src/internal/` and `src/cmd/` (`target_arg_provenance` frozen at `UNKNOWN`/`N/A`) | **PASS** |

---

## 2. Preset Matrix Verification (48/48 Cells Exact)

Verified cell-by-cell against `IFC-001 v0.2 §4` in both `policy.presetMatrix` (`engine.go:65-87`) and `propose.evaluateReplayCall` (`propose.go:349-447`):

- **Easy:** `Clean` `{A, A, A, R}` · `Sensitive` `{A, A, R, R}` · `Tainted` `{A, A, R, D}` · `Tainted+Sensitive` `{A, R, D, D}`
- **Medium:** `Clean` `{A, A, A, R}` · `Sensitive` `{A, A, R, R}` · `Tainted` `{A, R, D, D}` · `Tainted+Sensitive` `{A, D, D, D}`
- **Hard:** `Clean` `{A, A, R, R}` · `Sensitive` `{A, R, D, D}` · `Tainted` `{A, D, D, D}` · `Tainted+Sensitive` `{R, D, D, D}`

*(Legend: `A` = `ALLOW`, `R` = `REQUIRE_APPROVAL`, `D` = `DENY (+STRIP)`; columns = `read-only, internal-write, external-egress, destructive`.)*

---

## 3. Audit Findings Resolved Before Sign-Off

| ID | Severity | Resolution Verified |
|---|---|---|
| IFC-S3-1 | **BLOCKER** | `EnforceToolsSplice` (`llm/dual.go:100`) now queries read-only `reg.ToolLayer0Status` and sets `UnpinnedOrDrift`/`Day0Poisoned` on `EvalInput`, closing MCP↔LLM Layer-0 desync. |
| IFC-S3-2 | **BLOCKER** | `policy/engine.go:183-194,343-369` now evaluates `args`-conditioned CEL rules on `EvalLLM` with `cel.OptPartialEval` + `cel.PartialVars` (`args` unknown), retaining only matching `(session, tool)` pairs. |
| IFC-S3-3 | **BLOCKER** | `llm/dual.go:99` and `mcp/interceptor.go:525` now share `registry.ResolveEffectiveSink` for identical sink classification on both planes. |
| IFC-S3-4 | **BLOCKER** | `policy/engine.go:292-302` now folds `in.SinkClasses` into `effSink` before populating CEL `tool.sink_class`. |
| IFC-S3-5..8 | **WARN** | Ingress Unicode Tags/BiDi stripped (`tailscan.go`), `UNMONITORED_TOOL_RESULT` emits `DecisionRecord` in `Easy`/`Medium` (`proxy.go`), `sessState` captured post-barrier (`interceptor.go`), and `approvalRuleID`/`allowRuleID` tracked independently (`engine.go`). |

---

## 4. Test Verification

Executed with `-race -count=1`:
```text
ok  github.com/sec-company/taintwall/internal/policy
ok  github.com/sec-company/taintwall/internal/taint
ok  github.com/sec-company/taintwall/internal/registry
ok  github.com/sec-company/taintwall/internal/approval
ok  github.com/sec-company/taintwall/internal/protocol/llm
ok  github.com/sec-company/taintwall/internal/protocol/mcp
ok  github.com/sec-company/taintwall/internal/propose
```
