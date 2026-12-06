# Company & Product Charter — v1.0 (Locked)

*Status: **LOCKED** by Founder — Dec 2026*

---

## 1. One-Line Pitch
A self-hosted, single-binary **Go LLM + MCP Taint Firewall** (Reverse Proxy) that brings FIDES/CaMeL-grade Information-Flow Control to **unmodified AI agents** with 1 env var—using deterministic taint tracking, Opaque Handle Virtualization, and dual tool-stripping in under 2ms.

## 2. Locked Product & GTM Decisions (Roundtable Verdict)

| Decision | Locked Choice |
|---|---|
| **Architecture Path** | **Path 1: Explicit Reverse Proxy** (LLM + Remote MCP HTTP/SSE) — zero MITM, zero IDE TLS-pinning hacks, zero ambient local-shell bypasses. |
| **Distribution Motion** | **Bottom-Up Builder PLG:** 2-minute local/staging OSS binary (`OPENAI_BASE_URL` + MCP URL swap) + public **AgentDojo & MCPTox** benchmark proof. |
| **Target Buyer** | AI Platform / AppSec / Staff Engineers shipping custom production agents (LangGraph, OpenAI/Anthropic SDKs, internal/customer-facing MCP agents). |
| **Core Defensible Moat** | 1. **Opaque Handle Virtualization (`«sec:h1»`)** on the wire (LLM never sees raw secrets; defeats paraphrase/encoding exfil & solves label creep).<br>2. **Dual Enforcement:** Block tainted MCP calls **and** strip disallowed tools from the next LLM call.<br>3. **Observe → Propose Mode:** Auto-pins tool hashes & drafts least-privilege scopes.<br>4. **Taint-Gated Credential Brokering (Mode B):** Agent never holds real upstream keys. |
| **Policy UX** | User-selectable **Easy / Medium (Default) / Hard** strictness presets over a formal 4-state taint lattice ([001-taint-lattice-and-presets.md](../architecture/ifc/001-taint-lattice-and-presets.md)). |
| **Monetization** | Open-core single-binary proxy → Paid Team/Enterprise Control Plane (Mode B Vault Credential Brokering, Out-of-Band Slack/Webhook Approvals, Ed25519 Signed Decision-Reason Audit Graphs, Fleet Drift Alerts). |
| **Tech Stack (v1)** | **Go** (single static binary, stdlib `net/http` ReverseProxy + SSE streaming, official `cel-go`, SQLite/Postgres audit store). |

## 3. Hard Security Invariants
1. **Lethal Trifecta Block:** `Tainted + Sensitive → external-egress | destructive` is **always `DENY + STRIP`** across all presets (Easy, Medium, Hard).
2. **Zero LLM in Graph Construction:** Nodes, edges, and fingerprints are built 100% deterministically (no LLM context summarization → zero taint laundering).
3. **Fail-Closed on Security Paths:** Parse errors, unknown tool hashes, or missing policy snapshots never silently `ALLOW` in `enforce` mode.
4. **Out-of-Band Approvals Only:** Single-use, canonical-args-hashed, expiring approvals that never reset session taint to `Clean`.

## 4. Explicit v1 Non-Goals (Scope Guardrails)
- **No MITM / Forward Proxy / Root CA** (future v2 ingress adapter only if demanded).
- **No local IDE `stdio` enforcement** (avoid OS/IDE/MDM support trap and ambient `bash` bypasses).
- **No LLM-as-a-Judge in v1 hot path** (hook reserved for Tier 3 residual in v2).
- **No heavy enterprise web UI / SCIM / SIEM** in v1 (CLI + local API + structured audit log first).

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
