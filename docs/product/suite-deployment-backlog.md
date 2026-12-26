# Suite Deployment & Packaging Backlog (Deferred Until Active User Feedback)

*Status: **TODO / Deferred** — Captured from Dec 2026 Product/Architecture/GTM Roundtable. Do not build until validated by real customer pull.*

## 1. Paired Mode & Single-Pod Packaging (Deferred)
- [ ] **`paired_mode: true` static flag** (explicit config, never dynamic wire downgrade):
  - Veilgate: switch `output_dlp.action` from `redact` → `annotate` (pass raw bytes over `127.0.0.1`/mTLS + set `X-DLP-Hits` header so Taintwall can virtualize secrets into `«sec:h1»`). Keep Input cmd-injection DLP `on`.
  - All 3 binaries: standardize `X-Blocked-By: taintwall|veilgate|llm-router` + `X-Decision-ID` + W3C `traceparent` on deny/error responses.
  - Shared single canonical `pins.json` mounted read-only across Taintwall + Veilgate (`fsnotify` reload).
  - Enforce attested `X-Taint-State` (strip client-supplied header at Taintwall; downstream LLM Router trusts only mTLS SPIFFE peer or signed `gw_tok` claim).
- [ ] **1-Pod Localhost Co-Location Bundle (`sec-control-plane`):**
  - Single Docker Compose + Helm Umbrella chart running Taintwall (`:8080`, Hop 1) → Veilgate (`:8081`, MCP) + LLM Router (`:8082`, LLM) over `127.0.0.1` (`~0.08ms` loopback hop, 1 URL swap).
- [ ] **Day-90 K8s Scale Topology:**
  - Taintwall as per-agent Native Sidecar (isolated handle vault) + centralized Veilgate & LLM Router fleets over SPIFFE mTLS.

## 2. Positioning & GTM Notes (Deferred)
- **Topology pitch:** Single front door (`Agent → Taintwall`, max 2 hops per path). Never call all 3 "gateways":
  - **Taintwall:** Runtime Information-Flow Firewall (*Active Push Flagship*).
  - **Veilgate:** Zero-Trust MCP Access Gateway (*Passive Inbound Magnet* → README bridges to Taintwall).
  - **LLM Router:** Taint-Aware LLM Traffic & Cost Router (*Expansion Module* via `X-Taint-State` residency pinning).
- **Soundbite:** *"Veilgate proves who; Taintwall proves why; LLM Router proves where."*
