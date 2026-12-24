# PRD: General, Non-Bottleneck DLP Integration (`Taintwall`)

*Owner: `product-manager` | Companion RFC: [`002-dlp-integration-architecture.md`](../architecture/rfcs/002-dlp-integration-architecture.md) | Charter: [`charter.md`](./charter.md)*
*Status: **LOCKED by Founder** | Date: Dec 2026 | Mode: **Design & Planning Only (Zero Code Changes)***

---

## 1. Founder Office-Hours Framing & R1 Current-State Summary

### Exact Buyer & Urgent Trigger
| Dimension | Definition |
|---|---|
| **Champion** | Staff AI Platform Engineer / AppSec Lead shipping LangGraph, OpenAI/Anthropic SDK, or FastMCP agents into production. |
| **Economic Buyer** | VP Engineering / CTO (Series A–C SaaS) or CISO (Regulated Mid-Market: FinTech, HealthTech). |
| **Urgent Pain ("Pay Now")** | 1. **Custom internal secrets miss static scanners:** Orgs have internal prefixes (`acme_live_...`, internal JWTs, proprietary IDs) that Taintwall's hardcoded scanner misses.<br>2. **Compliance mandates PII/PHI/PCI detection:** HIPAA/GDPR/PCI deals stall unless PII/PHI spans elevate session taint (`C1_CONTEXT`) or mask safely.<br>3. **Existing DLP breaks Taintwall's core moat:** Teams already run Veilgate (`dlp_rules.json`), Presidio, or Cloud DLP—but pre-Taintwall `[REDACTED]` rewrites destroy `«sec:<32-hex>»` Opaque Handle Virtualization and downstream tool re-hydration. |
| **5-Minute Onboarding Hook** | Paste 10 lines under `dlp.custom_rules:` in `taintwall.yaml` → run `taintwall check` (dry-run byte-span preview, zero raw secret output) → run `taintwall observe` to see matched rule IDs before turning on `enforce`. |

### R1 Verified Current-State Baseline (Zero Code Changes)
- **Taintwall (`src/internal/handles/scanner.go`) is 100% static/hardcoded:**
  - Compiles 16 fixed `stage1Patterns` (`AKIA`, `gh`, `sk-ant-`, `sk-`, `_live_`, `xox`, `AIza`, `-----BEGIN`, `://`, `glpat-`, `npm_`, `pypi-`, `SG.`, `hf_`, `dop_v1_`, `eyJ`), static `buildStage1AC()` 128-ASCII DFA, `keyContextSecretRE` (entropy `>= 3.8`), and `keyContextCardRE` (Luhn).
  - `src/internal/config/schema.go` exposes `HandlesConfig` (`AllowedSinks`, `PinnedHosts`) and `MCPToolConfig.Sources`, but **zero** `dlp` / `custom_rules` / `providers` block.
  - All 5 callers (`mcp/interceptor.go`, `llm/tailscan.go`, `llm/output_fsm.go`, `taint/provenance.go`, `cmd/taintwall/check.go`) hard-call `handles.ScanSecrets` / `ContainsPlaintextSecret` / `VirtualizePayload` (`handles/store.go`).
- **Veilgate (`/tmp/veilgate-secure-gateway`) is startup-loaded & destructively redacting:**
  - `dlp_rules.json` + `config.yaml` (`server.dlp_rules_path`) load 8 `input_blocklist` substrings and 5 `output_redact_patterns` at startup (`cmd/gateway/main.go:69`; `Proxy.ReloadConfig` does not reload `p.scanner`).
  - `internal/scanner/scanner.go` (`ScanOutput`) destructively calls `re.ReplaceAllString(result, "[REDACTED]")` in `internal/proxy/streamable.go:332` and `proxy.go:633, 1025`, emitting only `DLPRedacted: bool` on `/internal/events/stream`. `paired_mode` (`annotate` + `X-DLP-Hits`) is deferred in [`suite-deployment-backlog.md`](./suite-deployment-backlog.md).
- **LLM Router (`/tmp/llm-router-go`) has zero DLP scanning:**
  - `internal/gateway/auth.go` and `proxy.go` consume signed `gw_tok.<jwt>` / attested `X-Taint-State` (`0..3`) for `vpc`/`zdr` model pinning (`FilterPoolBySecurity`) and clean-only caching.

### Why Pre-Taintwall `[REDACTED]` Breaks the Control Plane
```text
BROKEN (Standalone Veilgate / Inline SWG before Taintwall):
  MCP raw "sk-live-123" ──▶ Veilgate ScanOutput ──▶ "[REDACTED]" ──▶ Taintwall ScanSecrets
                                                                      ├─ 0 matches → NO «sec:h1» minted!
                                                                      ├─ DereferenceJSONArgs() fails re-hydration
                                                                      ├─ Reverse Secret Trie blinded to echoes
                                                                      └─ Risk: Session stays Clean (C0) if unmarked!

FIXED (Non-Destructive Span / Annotate Contract):
  MCP raw "sk-live-123" ──▶ Veilgate paired_mode (annotate + X-DLP-Hits over 127.0.0.1/mTLS)
                              OR Taintwall YAML / Presidio /analyze (start_byte..end_byte)
                                      │
                                      ▼
                            Taintwall Virtualizer
                              ├─ C2_SECRET + virtualize → mints «sec:<32-hex>» + Reverse Trie
                              ├─ C1_CONTEXT + annotate  → keeps text readable + joins StateSensitive
                              └─ Pre-redacted fallback  → promotes StateSensitive/StateSecret (fail-closed)
```

---

## 2. R2. Market & Landscape Comparison (Product & Deployment Fit)

### Paid Enterprise / Cloud SaaS DLP Vendors

| Vendor | Deployment Model | Protocol / API & Auth | Span / Annotation vs. Destructive Rewrite | Latency / VPC & Privacy Fit | Cost Model | Taintwall Tier |
|---|---|---|---|---|---|---|
| **Google Cloud Sensitive Data Protection (Cloud DLP)** | Cloud SaaS API | REST / gRPC (`projects.content.inspect`); GCP IAM / OAuth | **Non-destructive:** UTF-8 byte offsets + `InfoType` + `Likelihood` (separate from `deidentify`) | ~30–120 ms RTT; VPC Service Controls; raw text leaves pod to GCP API | Usage-based per GB inspected | **Tier 3** (Async audit or opt-in sync batch/doc gate) |
| **AWS Comprehend PII & Bedrock Guardrails** | Cloud SaaS API | AWS SDK / REST via PrivateLink + SigV4 | **Non-destructive (`Comprehend`):** `BeginOffset`/`EndOffset` codepoints + `Type`/`Score`. `Guardrails` returns assessment or `ANONYMIZE` | ~30–120 ms RTT; PrivateLink keeps traffic on AWS backbone | Per-character / 100-char unit | **Tier 3** (Opt-in sync high-risk gate or async audit) |
| **Azure AI Language PII / Purview** | Cloud SaaS + Disconnected Container option | REST API + API Key / Entra ID (or local Docker REST) | **Non-destructive:** UTF-16/char offsets + category + confidence score | ~40–150 ms SaaS; **~10–30 ms local container** | Per 1k text records / M365 E5 | **Tier 3** (SaaS) / **Tier 2** (Disconnected container) |
| **Nightfall AI** | Cloud SaaS Developer DLP | REST (`/v3/scan`) + Bearer API Key + Webhook | **Non-destructive:** exact `byteRange` / `codePointRange` + confidence | ~40–150 ms RTT; ZDR options, external SaaS egress | Per-volume / per-seat SaaS | **Tier 3** (Clean span API; async or opt-in sync) |
| *(Contrast)* **Cloudflare DLP / Netskope / Skyhigh (SWG/ICAP)** | Inline Forward Proxy / ICAP | HTTP Proxy / ICAP `REQMOD`/`RESPMOD` | **Predominantly destructive** inline block or `[REDACTED]` rewrite | ~5–40 ms edge/pop; breaks `«sec:h1»` if placed before Taintwall | Enterprise seat / bandwidth | **Bypass before Taintwall** or ICAP metadata bridge |

### Self-Hosted / Open-Source DLP, Secret & PII Engines

| Engine | Deployment Model | Protocol / API & Auth | Span / Annotation vs. Destructive Rewrite | Latency / VPC & Privacy Fit | Cost Model | Taintwall Tier |
|---|---|---|---|---|---|---|
| **Taintwall Native + YAML Pattern Packs** | Embedded in Go binary (`CGO_ENABLED=0`) | In-process Go `DLPInspector` (`taintwall.yaml` startup AC/RE2) | **Non-destructive:** native UTF-8 `[start_byte, end_byte)` spans | **`< 0.3 ms` / 64 KB**; 100% air-gapped VPC/pod | Apache 2.0 OSS ($0) | **Tier 0/1** (Always-on hot path) |
| **Gitleaks / TruffleHog / Kingfisher** | Go/Rust CLI, Go lib (`Gitleaks`), or local sidecar | Go lib / CLI / HTTP sidecar | **Non-destructive:** byte/line offsets + RuleID (`TruffleHog` adds live verification) | ~0.5–3 ms local (excluding live verify); zero network egress | MIT (`Gitleaks`), **AGPL-3.0** (`TruffleHog`), Apache-2.0 (`Kingfisher`, uses Vectorscan CGO) | **Tier 1** (YAML/Gitleaks rule import) / **Tier 2** (Sidecar; avoids AGPL/CGO) |
| **Microsoft Presidio (`/analyze`)** | Self-hosted Python FastAPI VPC sidecar | HTTP/JSON REST (`POST /analyze`) over `127.0.0.1` / UDS | **Non-destructive:** `/analyze` emits char offsets + `entity_type` + `score` *(never call `/anonymize` pre-Taintwall)* | ~5–30 ms local VPC/pod; 100% inside customer VPC | MIT ($0, infra CPU/RAM) | **Tier 2** (Primary OSS PII/NLP sidecar) |
| **Vectorscan / Hyperscan (+ `cel-go`)** | C/C++ SIMD sidecar daemon + in-process `cel-go` | Local HTTP/JSON over UDS / `127.0.0.1` | **Non-destructive:** native UTF-8 byte offsets across 1,000s of org regexes | `< 1 ms` sidecar scan; keeps `CGO_ENABLED=0` in `taintwall` | BSD-3 / Apache-2.0 ($0) | **Tier 2** (High-scale custom enterprise rule sidecar) |
| **LLM Guard / NeMo Guardrails / Llama Guard** | Self-hosted Python / GPU inference sidecar | HTTP/REST | Mixed classifier + Presidio/anonymize | ~15–150+ ms CPU/GPU; **breaks `<2ms` & Zero-LLM invariants** | MIT / Apache-2.0 (GPU cost) | **Tier 3 / Off-hot-path only** |

### Why We Do NOT Rebuild Presidio or Full SaaS DLP Inside Taintwall
- **Protect the `<2ms` Go Wedge & `CGO_ENABLED=0` Binary:** Embedding Python/spaCy NLP or C++ Vectorscan (`CGO`) bloats a 15-minute single Go binary into a heavy GPU/C++ runtime and breaks air-gapped cross-compilation.
- **Zero-LLM-in-Hot-Path Invariant (`charter.md §3`):** Probabilistic/LLM-judge scanners introduce non-determinism and 50–150ms tail latency; Taintwall stays deterministic at the proxy layer and delegates heavy NLP/SaaS DLP cleanly via a span contract.
- **Own the IFC + Handle Layer, Not Commodity Regex:** Enterprises already trust Presidio, Cloud DLP, or Nightfall for PII taxonomy. Taintwall wins by converting **any** engine's spans into `«sec:<32-hex>»` handles, `C0/C1/C2` taint joins, tool stripping, and EU AI Act Art. 12 proof.

---

## 3. R3. Product Boundaries, Non-Destructive Contract & Packaging

### Strict 3-Product Boundary (`charter.md §2` & `AGENTS.md`)

| Product | Owns (Core Essence) | Explicit DLP Responsibilities | Never Duplicates |
|---|---|---|---|
| **Taintwall** (`Askeban/taintwall`) | Runtime IFC, 4-state taint lattice, `«sec:<32-hex>»` handles, EU AI Act Art. 12 DAG | • `DLPInspector` SPI & overlap resolver<br>• Tier-0/1 native + startup-compiled YAML rule packs<br>• Tier-2 stdlib `net/http` JSON over UDS/`127.0.0.1` sidecar client (zero gRPC/CGO in `go.mod`)<br>• `observe` `matched_secret_rules_json` & `taintwall check` parity | MCP OAuth/OIDC/SPIFFE sprawl, LLM cost/failover routing, in-process NLP/CGO engines |
| **Veilgate** (`Askeban/veilgate-secure-gateway`) | MCP perimeter auth/RBAC, SHA-256 tool pinning, transports | • Input cmd-injection DLP (`-32003`)<br>• Standalone `[REDACTED]` output DLP<br>• **`paired_mode` (`output_dlp.action: annotate`)**: passes raw bytes + attested `X-DLP-Hits` / `X-DLP-Spans` over `127.0.0.1`/mTLS | Taint DAG, `«sec:<32-hex>»` handle vault, LLM `tools[]` stripping |
| **LLM Router** (`Askeban/llm-router-go`) | OpenAI-compat LLM routing, cost/failover, caching | • Reads attested `X-Taint-State` / `gw_tok` (`Sensitive`/`Secret` → `vpc: true, zdr: true` sovereign models; clean-only cache) | Any secret/PII scanning or DLP rule evaluation |

### Canonical Non-Destructive Span & Execution Contract (Aligned with RFC-002)
1. **UTF-8 Byte-Span Contract (`DLPSpan`):** Every internal/external inspector maps detections into `payload_bytes` UTF-8 byte offsets `[start_byte, end_byte)` with `rule_id`, `info_type`, `sensitivity_tier` (`C2_SECRET | C1_CONTEXT`), `confidence`, `action` (`virtualize | annotate | redact | block`), and `engine_id`.
2. **Stage-2 JSON `\uXXXX` & Offset Normalization:** Taintwall unescapes JSON string leaves before inspection (matching `virtualizeJSONStrings` in `scanner.go:308-359`), splices `«sec:<32-hex>»` on decoded leaves, and adapters convert UTF-16 (Azure) or codepoints (Presidio/Comprehend) to UTF-8 byte indices—out-of-bounds spans fail closed.
3. **Overlap Precedence & Pre-Redaction Guardrails:**
   - Deterministic overlap precedence: **`block > virtualize > redact > annotate`**, then **`C2_SECRET > C1_CONTEXT`**, then **longest span**, then **earliest `start_byte`**.
   - **Rewrite-only engine isolation:** If an external tool only offers `/anonymize`, Taintwall sends a *copy* to the sidecar and retains original `payload_bytes`.
   - **Pre-redacted upstream sentinel & `X-DLP-*` anti-spoof:** Strip untrusted `X-DLP-*` headers at **both Veilgate and Taintwall response edges** unless arriving from an attested `paired_mode` peer (`127.0.0.1`/mTLS); if upstream already rewrote to `[REDACTED]`, Taintwall fails closed on confidentiality (`StateSensitive` / `StateSecret`), never `Clean`.
4. **Mode & Streaming Guardrails (`<2ms` Hot-Path SLA):**
   - **`observe` mode:** Zero wire mutation, zero handle minting; persists only `RuleID`s in `observed_events.matched_secret_rules_json` (`src/internal/audit/store.go:60,165`) for `taintwall propose` (zero raw secrets stored/logged).
   - **SSE `llm_output` streaming:** Uses **Tier 0/1 bounded sliding-window only** (`MAX_BUF = 2048 B` in `output_fsm.go:20`); supports `redact | block` (or post-stream `annotate`), never handle minting. Synchronous Tier 2/3 runs only on buffered payloads (`mcp_response`, `mcp_error`, `llm_tool_result`, `llm_user_delta`, non-streaming `llm_output`).
   - **Fail Policy (`enforce`):** Tier 2/3 defaults to **`fail_policy: deny`** (`-32001` / `HTTP 503`) whenever `action` is `virtualize | redact | block` (preventing raw secret or PII/PCI leakage on outage), reserving `escalate_taint` (`StateTaintedSecret`) strictly for annotation-only rules.

### Open-Core vs. Paid Enterprise Packaging (`charter.md §2`)

> **Monetization Principle:** Core secret/PII detection, custom YAML rules, local OSS sidecar integration, and single-session cryptographic receipts stay **100% free in Apache 2.0 OSS**. Paid tiers monetize SaaS DLP governance, fleet distribution, and enterprise compliance automation.

| Tier | Included DLP & Control-Plane Capabilities |
|---|---|
| **OSS Core** (Apache 2.0 — `$0`) | • Built-in 3-stage scanner + **declarative `dlp.custom_rules` YAML packs** (`<0.5ms` AC/RE2)<br>• **Gitleaks rule-import helper** (TOML/YAML → `taintwall.yaml`)<br>• `taintwall check` dry-run parity + `observe` mode `matched_secret_rules_json`<br>• **Tier-2 Local Sidecar SPI** (stdlib HTTP/JSON over UDS/`127.0.0.1`) + reference Docker/Compose recipes for **Microsoft Presidio (`/analyze`)** & **Vectorscan**<br>• Consumer support for **Veilgate `paired_mode`** (`annotate` + attested `X-DLP-Hits`) |
| **Team / Pro** (`$499–$999/mo` or `~$20/agent/mo`) | • **Managed Tier-3 SaaS DLP Connectors** (Google Cloud DLP, Nightfall `/v3/scan`, AWS Comprehend, Azure AI Language) with ZDR & egress residency guardrails<br>• **Fleet Rule-Pack Sync & Hit-Rate / Drift Alerts** across gateway nodes<br>• **Signed SIEM / S3 / Rekor Audit Export** (mapping DLP rule hits & spans without storing raw secrets) |
| **Enterprise** (`$50k–$250k ACV`) | • Multi-node cluster rule/DAG sync & **SPIFFE mTLS** attested `paired_mode` fleet orchestration (`Taintwall + Veilgate + LLM Router`)<br>• **EU AI Act Art. 12 / HIPAA / PCI / OWASP `ASI01–10` Compliance Packs** (DLP span-to-control attribution)<br>• Air-gapped disconnected Azure/Presidio/Vectorscan deployment bundles & SLA |

---

## 4. Self-Serve User Extensibility & Phased Integration Plan

### Self-Serve Developer Experience (Day-1 Config Ergonomics)
Users extend Taintwall without writing Go code or rebuilding the binary:
```yaml
# taintwall.yaml (5-minute self-serve onboarding — aligned with RFC-002 §5)
dlp:
  # Tier 1: Startup-compiled Aho-Corasick + RE2 (0 hot-path compile overhead)
  custom_rules:
    - id: "custom.acme_internal_pat"
      prefixes: ["acme_pat_"]             # Literal AC pre-filter slice (optional)
      pattern: '\bacme_pat_[A-Za-z0-9]{32}\b'
      info_type: "SECRET_CREDENTIAL"      # SECRET_CREDENTIAL | PII_DIRECT | FINANCIAL_PCI | PHI | CUSTOM
      sensitivity_tier: "C2_SECRET"       # C2_SECRET -> «sec:h1» | C1_CONTEXT -> StateSensitive
      action: "virtualize"                # virtualize | annotate | redact | block
      contexts: ["mcp_response", "mcp_error", "llm_tool_result", "llm_user_delta", "llm_output"]

  # Paired Veilgate Header Trust (Anti-Spoof Boundary)
  paired_veilgate:
    enabled: false                        # Must be true + attested loopback/mTLS to honor X-DLP-Hits
    trusted_spiffe_ids: ["spiffe://corp.internal/ns/mcp/sa/veilgate"]

  # Tier 2 / Tier 3 External Inspectors (stdlib net/http JSON over 127.0.0.1, UDS, or HTTPS)
  providers:
    - id: "presidio_vpc"
      tier: 2                             # 2 (local VPC/UDS) | 3 (SaaS / async)
      transport: "unix"                   # unix | http | https
      endpoint: "/var/run/presidio/analyze.sock"
      adapter: "presidio_analyze"         # canonical_span | presidio_analyze | gcp_dlp | aws_comprehend | azure_pii | nightfall
      mode: "sync"                        # sync | async
      timeout: "25ms"
      max_concurrent: 32
      contexts: ["mcp_response", "llm_tool_result"] # Never sync on SSE llm_output
      default_action: "annotate"
      default_tier: "C1_CONTEXT"
      fail_policy: "escalate_taint"       # deny (mandatory default for virtualize|redact|block) | escalate_taint
      circuit_breaker:
        failure_threshold: 5
        open_cooldown: "30s"
```
1. Validate offline: `taintwall check --config taintwall.yaml --text - < sample.json` (outputs byte spans `start:end`, matched `rule_id`, and proposed action—never raw secrets).
2. Shadow test in prod/staging: `taintwall observe` logs `RuleID` hits into SQLite `observed_events` and previews preset impact in `taintwall propose`.

### Phased Rollout Roadmap

```text
Phase 1 (v1 Immediate Wedge)          Phase 2 (Local VPC Ecosystem)         Phase 3 (Enterprise SaaS & Audit)
┌───────────────────────────────┐    ┌───────────────────────────────┐    ┌────────────────────────────────┐
│ • Declarative YAML            │    │ • Stdlib HTTP/UDS DLPInspector│    │ • Cloud DLP / Nightfall /      │
│   dlp.custom_rules (AC/RE2)   │───▶│   sidecar SPI (zero gRPC/CGO) │───▶│   Comprehend / Azure adapters  │
│ • Gitleaks PCRE->RE2 import   │    │ • Mask Tier-0/1 secrets pre-  │    │ • Async DLP_ASYNC_ALERT audit  │
│ • check / observe / OutputFSM │    │   egress + Presidio/Vectorscan│    │   (64MB cap) & batch sync gates│
│ • Veilgate paired_mode        │    │ • Circuit breaker + buffered- │    │ • includeQuote:false, error    │
│   (annotate + X-DLP-Hits)*    │    │   only Tier-2 sync            │    │   suppression & Art. 12 packs  │
└───────────────────────────────┘    └───────────────────────────────┘    └────────────────────────────────┘
 *Subject to Founder Decision #1 (unlocking deferred suite-deployment-backlog.md item)
```

- **Phase 1 — Hot-Path Custom Rules + Veilgate Pairing (Immediate v1 Wedge):**
  - Startup-compiled `dlp.custom_rules` (upgrade `acNode` bitmask beyond 64 bits to support `100+` YAML rules in AC+RE2 within `<0.5ms` p95 on `<=64 KB`), Stage-2 `\uXXXX` JSON leaf coverage, and response-side `observed_events` hook for `taintwall propose`.
  - Extend `OutputFSM` for prose secrets, secret-prefix holdbacks, and `tool_calls` (`llm_output` SSE supports `redact | block` / post-stream `annotate`, never handle minting); full parity across `mcp/interceptor.go`, `llm/tailscan.go`, `taint/provenance.go`, and `taintwall check`.
  - CLI Gitleaks translator (`taintwall policy import --from-gitleaks`) with PCRE→RE2 validation (rejecting/flagging unsupported lookaheads/backreferences) generating clean `taintwall.yaml` rules.
  - Activate Veilgate `paired_mode` (`output_dlp.action: annotate` + attested `X-DLP-Hits` over `127.0.0.1`/mTLS, stripping untrusted `X-DLP-*` at both Veilgate & Taintwall response edges) so `Veilgate + Taintwall` preserve `«sec:<32-hex>»` handles while keeping standalone Veilgate `[REDACTED]` intact.
- **Phase 2 — Local VPC Sidecar Ecosystem (Non-Bottleneck Tier 2):**
  - Stdlib `net/http` JSON client over UDS / `127.0.0.1` implementing `DLPInspector` with per-context routing, `timeout` + `circuit_breaker`, UTF-16/rune-to-UTF-8 byte-offset normalization, `fail_policy: deny` default for `virtualize | redact | block`, and **masking Tier-0/1 secrets before Tier-2/3 egress** + HTTP error-body suppression.
  - Official reference sidecar containers/configs for **Microsoft Presidio (`/analyze`)** (PII → `C1_CONTEXT` `annotate`) and **Vectorscan** (1,000s of enterprise regexes).
- **Phase 3 — Enterprise SaaS DLP & Compliance Control Plane:**
  - Async post-hoc audit (`DLP_ASYNC_ALERT` / `AUDIT_GAP`, bounded by `64MB` async queue byte cap) + opt-in sync batch connectors for Cloud DLP (`byteRange`, `includeQuote: false`), Nightfall (`/v3/scan` `byteRange`), AWS Comprehend, and Azure AI Language (masking Tier-0/1 secrets pre-egress + suppressing upstream HTTP error bodies).
  - Fleet rule-pack distribution, hit-rate drift monitoring, and SIEM / EU AI Act Art. 12 compliance attribution (metadata-only).

---

## 5. Scope Cuts, Trade-Offs & Measurable Success Criteria

### Must-Have v1 (Phase 1) vs. Explicitly Out of Scope (1-Person Discipline)

| Must-Have in Phase 1 | Explicitly Out of Scope (Cut / Deferred) |
|---|---|
| • Declarative `dlp.custom_rules` YAML (`acNode` >64-bit bitmask + RE2, `sensitivity_tier`, `action`)<br>• Gitleaks TOML→YAML translator (PCRE→RE2 validation)<br>• `taintwall check`, `OutputFSM` SSE (`redact \| block`) & response-side `observed_events` parity<br>• Non-destructive `DLPSpan` SPI & overlap resolver<br>• Pre-redacted upstream sentinel (`StateSensitive`/`StateSecret`)<br>• Veilgate `paired_mode` (`annotate` + attested `X-DLP-Hits`, pending Founder Decision #1) | • Embedding Presidio/spaCy, Python, CGO Vectorscan, or TruffleHog (AGPL) inside `taintwall`<br>• gRPC / Protobuf sidecar transport in `src/go.mod` (use stdlib HTTP/JSON + UDS)<br>• Synchronous Tier-2/3 DLP or handle minting on SSE `llm_output` token streams<br>• LLM-as-a-Judge / NeMo / Llama Guard in hot path<br>• ICAP/SWG inline proxy replacement or Web Rule Builder UI |

### Key Trade-Offs
- **Stdlib HTTP/JSON over UDS vs. gRPC:** Slightly higher framing overhead (~0.1ms) than gRPC, but keeps `src/go.mod` dependency-minimal and matches Presidio/Vectorscan/SaaS REST APIs natively.
- **Standalone YAML Translator vs. Embedding Gitleaks:** Translating `gitleaks.toml` regexes into `dlp.custom_rules` with PCRE→RE2 validation avoids pulling CLI/git dependencies into Taintwall's binary while giving users 100+ instant community rules inside Taintwall's AC/RE2 hot path.
- **`fail_policy: deny` Default on `virtualize | redact | block`:** Risks `503`/`-32001` availability errors if a user's Presidio sidecar crashes, vs. silently leaking raw secrets or PII/PCI if `escalate_taint` were the default. Confidentiality wins by default (`charter.md §3`).

### Measurable Success Criteria

| Dimension | Target Gate |
|---|---|
| **Hot-Path Latency** | Tier-0/1 (native + 100 YAML custom rules) **`< 0.5 ms` p95** on `<= 64 KB`; total proxy overhead **`< 2.0 ms` p95**; zero SSE TTFB regression. |
| **Sidecar Latency (Phase 2)** | UDS Presidio `/analyze` p95 **`< 30 ms`** on buffered MCP/tool payloads (`<= 64 KB`), strictly bypassed on SSE `llm_output`. |
| **Security & Privacy** | **0** raw secrets persisted in SQLite/`taintwall check`/`X-DLP-*`/OTLP/error bodies (`includeQuote: false`); **100%** fail-closed coverage on malformed spans, `virtualize \| redact \| block` sidecar outages, and pre-redacted upstreams; **0** `«sec:...»` handle breakage in Veilgate `paired_mode`. |
| **Detection & Accuracy** | **>= 99% TPR** on custom-rule + Gitleaks-imported benchmark corpus; **<= 1% benign FPR** across AgentDojo/MCPTox benign suite; verified UTF-8 byte-offset parity on multi-byte/CJK + `\uXXXX` payloads. |
| **Adoption & Commercial Validation** | **>= 30%** of active OSS pilots configure `dlp.custom_rules` or Gitleaks import in Week 1; **>= 5** design partners validate Presidio `annotate` or Veilgate `paired_mode` in staging; **>= 3** Team/Enterprise LOIs triggered by SaaS DLP / compliance audit pack pull. |

---

## 6. Decisions Locked by Founder

- [x] **Decision 1 — Unlock Veilgate `paired_mode` in Phase 1 (LOCKED):** Ship Veilgate `output_dlp.action: annotate` + attested `X-DLP-Hits` (`127.0.0.1`/mTLS) in Phase 1 so `Veilgate → Taintwall` co-deployments preserve `«sec:<32-hex>»` handles while keeping standalone Veilgate `[REDACTED]` intact.
- [x] **Decision 2 — OSS vs. Enterprise Split for DLP (LOCKED):** Declarative YAML rules, Gitleaks import, and local UDS/HTTP sidecar SPI (Presidio/Vectorscan) stay in **Apache 2.0 OSS**; managed SaaS DLP connectors (Cloud DLP, Nightfall, Comprehend, Azure) + fleet rule sync + compliance audit packs go in **Team/Enterprise**.
- [x] **Decision 3 — Strict `fail_policy: deny` Default UX (LOCKED):** Enforce `fail_policy: deny` (`-32001` / `HTTP 503`) whenever a Tier-2/3 rule uses `action: virtualize | redact | block`; allow `escalate_taint` (`StateTaintedSecret`) only on `action: annotate` rules.
- [x] **Decision 4 — Gitleaks Rule-Import Scope (LOCKED):** Ship a lightweight TOML/YAML translator (`taintwall policy import --from-gitleaks`) in Phase 1 instead of embedding the Gitleaks Go library.
