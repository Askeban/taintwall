# Company & Product Charter — v1.0 (Locked)

*Status: **LOCKED** by Founder — Dec 2026*

---

## 1. One-Line Pitch
A self-hosted, single-binary **Cross-Cloud Runtime Execution-Flow & Information-Flow Control Plane** (Go reverse proxy, `<2ms`) that deploys inside your VPC as a common gateway on Day 1 (and scales to per-agent K8s native sidecars) to stop prompt-injection data exfiltration, enforce deterministic tool-flow transitions, virtualize secrets into wire handles (`«sec:h1»`), and emit EU AI Act Art. 12 tamper-evident audit trails—with zero agent SDK rewrites.

## 2. Locked Product & GTM Decisions (Roundtable Verdict)

| Decision | Locked Choice |
|---|---|
| **Deployment Topology** | **Cross-Cloud BYOC VPC (AWS/Azure/GCP/On-Prem) Single Binary:** Starts as one common HTTP/SSE reverse proxy (Day-1 URL swap) and scales into Kubernetes native sidecars (`127.0.0.1` + Mode B token swap)—zero MITM, zero Root CA hacks. |
| **Distribution Motion** | **15-Minute Shadow-Mode Wedge + Builder PLG:** Zero-block `observe` -> `propose` + static HTML/SVG **Toxic-Flow & Compliance Report**, plus public **AgentDojo & MCPTox** benchmark proof. |
| **Target Buyer** | AI Platform / AppSec / Staff Engineers shipping multi-cloud production agents (LangGraph, OpenAI/Anthropic SDKs, FastMCP) and CISOs requiring runtime enforcement & EU AI Act Art. 12 audit proof. |
| **Core Defensible Moat** | 1. **Opaque Handle Virtualization (`«sec:h1»`)** on the wire (LLM never sees raw secrets; defeats paraphrase/encoding exfil & solves label creep).<br>2. **Dual Enforcement + Deterministic Flow Transitions:** Block tainted/out-of-order MCP calls (`L0_FLOW_TRANSITION`) **and** strip disallowed tools from the next LLM call.<br>3. **Observe → Propose + Toxic-Flow Report:** Auto-pins tool hashes (`Mcp-Method`/`Mcp-Name` verified), drafts least-privilege scopes, and renders 15-min static SVG DAGs.<br>4. **One-Click Kill Switch + EU AI Act Art. 12 Audit:** Instant session/agent revocation + SHA-256 hash-chained SQLite logs + async OTLP (`traceparent`) + OWASP `ASI01–10` tags. |
| **Policy UX** | User-selectable **Easy / Medium (Default) / Hard** strictness presets over a formal 4-state taint lattice ([001-taint-lattice-and-presets.md](../architecture/ifc/001-taint-lattice-and-presets.md)). |
| **Monetization** | Open-core single-binary proxy (Apache 2.0 OSS includes full IFC engine, opaque handles, `taintwall check`, and single-session Ed25519 offline/inline audit receipts) → Paid Team/Enterprise Control Plane (Mode B Vault Credential Brokering, Out-of-Band Slack/Webhook Approvals, KMS/HSM & Rekor Enterprise Audit Packs / S3 / SIEM, Multi-Node Fleet Sync & Drift Alerts). |
| **Tech Stack (v1)** | **Go** (single static binary, stdlib `net/http` ReverseProxy + SSE streaming, official `cel-go`, SQLite/Postgres audit store). |

## 3. Hard Security Invariants
1. **Lethal Trifecta Block (3-Tier `C0/C1/C2`):** Confirmable secret/credential flows (`C2_SECRET`), all `Tainted + Sensitive` `third-party` MCP tools, `Hard` preset, and `C4`/SSRF vectors are **always `DENY + STRIP`**. For context-prose (`C1_CONTEXT`) internal tools, strictness scales across **Hard** (`DENY+STRIP`), **Medium** (Step-Up HITL for `TRUSTED_M1` / non-egress `destructive`; `DENY+STRIP` for untrusted targets), and **Easy** (warned Step-Up HITL for verbatim `M1`/`D_k` targets; `DENY+STRIP` for synthesized `UNKNOWN` targets). Headless agents with `hitl_enabled: false` fail closed to `DENY + STRIP`.
2. **Zero LLM in Graph Construction:** Nodes, edges, and fingerprints are built 100% deterministically (no LLM context summarization → zero taint laundering).
3. **Fail-Closed on Security Paths:** Parse errors, unknown tool hashes, or missing policy snapshots never silently `ALLOW` in `enforce` mode.
4. **Out-of-Band Approvals Only:** Single-use, canonical-args-hashed, expiring approvals that never reset session taint to `Clean`.

## 4. Explicit v1 Non-Goals (Scope Guardrails)
- **No MITM / Forward Proxy / Root CA** (future v2 ingress adapter only if demanded).
- **No local IDE `stdio` enforcement** (avoid OS/IDE/MDM support trap and ambient `bash` bypasses).
- **No LLM-as-a-Judge in v1 hot path** (hook reserved for Tier 3 residual in v2).
- **No interactive web UI / SCIM** in v1 (CLI + loopback API + static self-contained HTML/SVG reports + OTLP/SQLite first).

## 5. Phased Execution Plan
```text
Phase 1: Go Proxy + Session Correlator + Tool Hash Pinning + Observe Mode
   │
   ▼
Phase 2: Taint Graph + CEL Presets (Easy/Med/Hard) + Dual Enforcement (MCP Block + LLM Tool Strip)
   │
   ▼
Phase 3: Opaque Handle Virtualization («sec:h1») + Mode B Cred Brokering + AgentDojo/MCPTox Benchmark
```
