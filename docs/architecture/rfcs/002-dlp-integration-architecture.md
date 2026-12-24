# RFC-002: General, Non-Bottleneck DLP Integration Architecture

*Author: `systems-architect` | Status: **Draft (Design & Planning Only)** | Target: `Askeban/taintwall` (`CGO_ENABLED=0`, Go 1.26+)*
*References: [charter.md](../../product/charter.md) · [RFC-001](./001-proxy-and-taint-engine.md) · [IFC-001](../ifc/001-taint-lattice-and-presets.md) · [suite-deployment-backlog.md](../../product/suite-deployment-backlog.md) · [003-suite-attack-scenarios-and-agentdojo.md](../../research/findings/003-suite-attack-scenarios-and-agentdojo.md)*

> **Core Thesis:** External and custom DLP engines MUST integrate with Taintwall over a **non-destructive UTF-8 byte-span annotation contract** (`DLPSpan`) behind a tiered `DLPInspector` SPI. Pre-Taintwall destructive `[REDACTED]` rewriting destroys `«sec:<32-hex>»` Opaque Handle Virtualization, blinds Reverse Secret Trie echo protection, and silently downgrades `C2_SECRET` detection. Keeping Taintwall as the single virtualization and lattice-join authority preserves `< 0.5 ms` inline secret scanning (`< 2.0 ms` proxy p95 SLA) while allowing local VPC sidecars (Tier 2) and Cloud SaaS DLP APIs (Tier 3) without `CGO_ENABLED=0` or gRPC bloat in `src/go.mod`.

---

## 1. R1: Current-State Baseline & The `[REDACTED]` Seam Proof

### 1.1 Taintwall (`Askeban/taintwall`) — Verified Code Baseline

| Component & File | Exact Symbols & Observed Behavior | Static/Hardcoded vs. Configurable |
|---|---|---|
| **Secret Scanner**<br>`src/internal/handles/scanner.go` | • `SecretMatch{RuleID, Start, End, Value}` (UTF-8 byte offsets `[Start:End]`).<br>• `stage1Patterns` (16 compiled regexes + literal prefixes: `aws_access_key`/`AKIA`, `github_token`/`gh`, `anthropic_key`/`sk-ant-`, `openai_key`/`sk-`, `stripe_key`/`_live_`, `slack_token`/`xox`, `gcp_api_key`/`AIza`, `private_key_pem`/`-----BEGIN`, `db_conn_uri`/`://`, `gitlab_token`/`glpat-`, `npm_token`/`npm_`, `pypi_token`/`pypi-`, `sendgrid_key`/`SG.`, `hf_token`/`hf_`, `do_token`/`dop_v1_`, `jwt_token`/`eyJ`).<br>• `buildStage1AC()` / `runStage1AC()`: static 128-ASCII branchless Aho-Corasick DFA (`acNode.mask` is `uint64` at L67, capping bitmask slots at 64 total rules).<br>• `keyContextSecretRE` (Shannon entropy `H >= 3.8` + `hasMixedCharClasses`), `keyContextCardRE` (`validLuhn`), `denyListSubstrings`, `pureHexRE`, `isSecretJWT()`.<br>• `ScanSecrets()` + `deduplicateOverlapping()` + `ContainsPlaintextSecret()`.<br>• `(s *Store) VirtualizePayload()`: (1) `EscapeUntrustedHandles`, (2) `RevirtualizeEchoes`, (3) `ScanSecrets` span splice to `«sec:<32-hex>»`, (4) Stage-2 `virtualizeJSONStrings` (`json.Marshal` without `SetEscapeHTML(false)` / `UseNumber()`). | **100% Static / Hardcoded** at compile time. Zero custom YAML regexes, zero external DLP adapters, and `uint64` AC bitmask caps rules at 64 (`<= 47` custom slots). |
| **Handle Vault**<br>`src/internal/handles/store.go` | • `Store.Mint()` creates 128-bit CSPRNG `HandleRecord{ID, SessionID, SecretBytes, AllowedSinks, PinnedHosts, encodings}`.<br>• `Store.DereferenceJSONArgs()` enforces session ownership, `forbiddenTools`/`forbiddenArgKeys`, `AllowedSinks`, and `PinnedHosts`.<br>• `Store.RevirtualizeEchoes()` scans `{raw, b64, rawB64, urlB64, urlEsc, hexLower, hexUpper, jsonEscaped}` via `buildSecretEncodings`.<br>• `EscapeUntrustedHandles()` (L447–456) rewrites literal `«sec:` and `(?i)\\u00absec:` when `untrusted == true`. | `AllowedSinks`/`PinnedHosts` configurable; `EscapeUntrustedHandles` misses partial `\u00ab...\u0073ec\u003a` escapes and only runs when `untrusted == true`. |
| **Config Schema**<br>`src/internal/config/schema.go` | • `Config.Handles` (`HandlesConfig{AllowedSinks, PinnedHosts}`), `MCPToolConfig.Sources` (`trusted \| untrusted \| sensitive`), `Rules []CustomRule` (`cel-go`), `AllowedOutputDomains`, `TrustedTargets`. | **No** `dlp:` / `custom_patterns:` / `providers:` block exists in `Config` today. |
| **MCP Interceptor & Proxy**<br>`src/internal/protocol/mcp/interceptor.go`<br>`src/internal/ingress/httpproxy/mcp_sse.go`<br>`src/internal/ingress/httpproxy/proxy.go` | • `ProcessCallResponse()` (L1114) and `VirtualizeSSECallData()` (L1090, wired via `mcp_sse.go:358-367`) invoke `VirtualizePayload(...)` or `detectUnvirtualizedSecrets()`.<br>• `FinalizeCallsWithVirtualization()` (L1159) drives `RecordMCPToolReturn()` (Tier-1 opaque exemption vs Tier-2 `StateSensitive`/`StateSecret`).<br>• HTTP `>=400` MCP errors (`proxy.go:1084-1095`) run `RevirtualizeEchoes` only (no `ScanSecrets`). | Hardcoded to `handles`; `mcp_error` lacks secret scanning and `DLPInspector` hooks. |
| **LLM Tail Scanner**<br>`src/internal/protocol/llm/tailscan.go` | • `handleToolResult()` (L261–268) checks `IsKnownMCPCallID` / `VerifyAndConsumeBlockedMCPCallID` and runs `handles.ContainsPlaintextSecret([]byte(text))` on unmonitored `tool_result`s.<br>• `inspectUserOrSystemText()` (L317) calls `handles.ContainsPlaintextSecret([]byte(cleaned))` on `user`/`system`/`developer` deltas. | Hardcoded boolean secret check; **never mutates `messages[]` today** (non-virtualizing). |
| **LLM Output FSM**<br>`src/internal/protocol/llm/output_fsm.go` | • `OutputFSM` (`MaxOutputBuf = 2048` at L20): L122 bypasses buffering when `!f.state.IsSensitive()`; `findIncompleteCandidateStart` (L554) holds URL/markup prefixes only (no secret prefixes).<br>• `llmSSESanitizer.processLine()` (L799) inspects `choices[0].delta.content` and `delta.text` only (skips `tool_calls[].function.arguments`, `partial_json`, `thinking`, multi-line `data:`). | `allowedDomains` configurable; URL-focused FSM skips non-sensitive sessions, secret-prefix holdbacks, and tool-arg/thinking deltas. |
| **Body Provenance**<br>`src/internal/taint/provenance.go` | • `CheckBodySafety()` / `classifyTextPayloadSafety()` (L1003, L1522) call `handles.ContainsPlaintextSecret` and hardcoded `storedIPIStage1SecRE`. | Hardcoded. |
| **Taint Lattice**<br>`src/internal/taint/dag.go` | • 3-bit monotonic product lattice (`IFC-001 v0.4`, L21–51): `StateSensitive` (`0b001`, `C1_CONTEXT`), `StateTainted` (`0b010`), `StateSecretBit` (`0b100`, `C2_SECRET` -> `StateSecret=0b101`, `StateTaintedSecret=0b111`). | Fixed lattice; `RecordMCPToolReturn` consumes virtualization counts and sensitivity bits. |
| **Audit Store & Propose**<br>`src/internal/audit/store.go`<br>`src/internal/propose/propose.go` | • `observed_events` (L45–63) defines `matched_secret_rules_json` (`ObservedEvent.MatchedSecretRules` at L165), storing rule IDs only.<br>• `propose.go:431` excludes any session with `len(ev.MatchedSecretRules) > 0` from clean baseline proposals. | Schema ready, **but `RecordObservedEvent` currently has no response-side hook in `src/`** and `propose.go` does not distinguish `C1_CONTEXT` vs `C2_SECRET`. |
| **Static CLI**<br>`src/cmd/taintwall/check.go` | • `executeCheck()` (L105, L122, L130) runs `handles.ScanSecrets` & `handles.ContainsPlaintextSecret`, emits `"start:end"` byte spans only, and locally scrubs via `redactSecretSpans()` before `taint.CheckBodySafety()`. | Hardcoded to `handles`; does not load YAML custom DLP rules yet. |

### 1.2 Companion Repos (`Veilgate` & `LLM Router`) — Verified Code Baseline

| Repo & File | Exact Symbols & Observed Behavior | Seam & Config Drift Notes |
|---|---|---|
| **Veilgate**<br>`/tmp/veilgate-secure-gateway/dlp_rules.json`<br>`cmd/gateway/main.go:69`<br>`internal/scanner/scanner.go`<br>`internal/proxy/proxy.go`<br>`internal/proxy/streamable.go`<br>`internal/telemetry/events.go` | • `dlp_rules.json` defines `input_blocklist` (8 substrings: `rm -rf`, `wget `, `curl `, `;`, `DROP TABLE`, `INSERT INTO`, `UPDATE SET`, `DELETE FROM`), `output_redact_patterns` (5 regexes: `sk-`, `AKIA`, `ghp_`, `glpat-`, `xox`), and `output_redact_replacement: "[REDACTED]"`.<br>• `cmd/gateway/main.go:69` calls `scanner.NewTokenScannerFromRules(cfg.Server.DLPRulesPath)` once at startup.<br>• `BasicScanner.ScanOutput()` (`scanner.go:85-101`) destructively calls `re.ReplaceAllString(result, replacement)` and returns only a `string` (no span offsets, no `annotate` mode).<br>• `streamable.go:279-286` (and `proxy.go:582-589, 975-981`) blocks input via JSON-RPC `-32003`; `streamable.go:332` (and `proxy.go:633, 1025`) calls `p.scanner.ScanOutput(string(respBytes))`, sets `auditRec.Status = "success_redacted"`, and emits `ToolCallEvent.DLPRedacted` (`events.go:33`). | **Verified Config-Reload Gap:** `Proxy.ReloadConfig()` (`proxy.go:198-250`) reloads upstreams/rate limits but **does not reload `p.scanner`**, contradicting `deploy/k8s/README.md:13` ConfigMap hot-reload claims.<br>**Custom Replacement Trap:** Because `output_redact_replacement` is configurable (`!= "[REDACTED]"`), Taintwall cannot rely solely on literal `"[REDACTED]"` string matching without `paired_mode` `X-DLP-Hits`.<br>**Deferred Seam:** `paired_mode` / `output_dlp.action: annotate` is listed as deferred in `docs/product/suite-deployment-backlog.md:5-7`. |
| **LLM Router**<br>`/tmp/llm-router-go/internal/gateway/auth.go`<br>`/tmp/llm-router-go/internal/gateway/proxy.go` | • `ExtractPrincipalAndTaint()` (`auth.go`) parses `gw_tok.<jwt>` (EdDSA/ES256) + `X-Taint-State` monotonic join (`0..3` bitmask `TaintState`), with `RequireGwTokForTaint` anti-spoof.<br>• `FilterPoolBySecurity()` pins `Sensitive` turns to `vpc`/`zdr` models; `proxy.go:280` restricts `exactCache` strictly to `TaintClean` non-streaming turns. | **Zero DLP scanning.** Relies entirely on upstream Taintwall / signed `gw_tok` for `X-Taint-State` accuracy. |

### 1.3 ASCII Seam Proof: Why Destructive Pre-Redaction Breaks Taintwall

In Scenario S16 (`003-suite-attack-scenarios-and-agentdojo.md`) — `MCP (raw secret) → Veilgate/SWG → Taintwall → Agent` — destructive `[REDACTED]` rewriting before Taintwall creates three simultaneous failures:

```text
  BROKEN SEAM (Pre-Taintwall Destructive Rewrite):
  [MCP Server] ──("token":"sk-live-999...")──► [Veilgate / SWG] ──("token":"[REDACTED]")──► [Taintwall]
                                                 │                                            │
                                                 └─ ScanOutput() overwrites                   ├─ 1. ScanSecrets("[REDACTED]") -> 0 hits!
                                                    bytes with "[REDACTED]"                   │     Store.Mint() NEVER CALLED -> No «sec:h1».
                                                                                              │     Authorized DereferenceJSONArgs() FAILS (gets "[REDACTED]").
                                                                                              ├─ 2. Reverse Secret Trie EMPTY -> buildSecretEncodings()
                                                                                              │     never registers {raw,b64,url,hex}; partial/echoed leaks bypass.
                                                                                              └─ 3. virtCount == 0 & no X-DLP-Hits -> Session stays Clean
                                                                                                    instead of C2_SECRET / C1_CONTEXT (SILENT DOWNGRADE!).

  FIXED SEAM (Non-Destructive Span / Annotation Contract — Topology: Agent → Taintwall → Veilgate → MCP):
  [MCP Server] ──(raw secret)──► [Paired Veilgate] ──(resp.Body raw + attested resp.Header X-DLP-Hits)──► [Taintwall ModifyResponse] ──(«sec:h1», X-DLP-* stripped)──► [Agent]
                                   │                                                                         │
                                   └─ Strip untrusted MCP X-DLP-* first;                                     ├─ 1. Mint «sec:<32-hex>» + SecretBytes in Store
                                      output_dlp.action: annotate (mTLS/127.0.0.1)                           ├─ 2. Register encodings in Reverse Secret Trie
                                                                                                             └─ 3. Apply Tier-1 exempt OR Tier-2 C1/C2 join
```

---

## 2. R2: Paid Enterprise & Open-Source DLP Landscape

### 2.1 Paid Enterprise / Cloud SaaS DLP Vendors (+ Inline SWG/ICAP Contrast)

| Engine / Vendor | Deployment Model | Protocol / API & Auth | Span/Annotation vs. Destructive Rewrite | Latency / VPC & Privacy Fit | Cost Model | Taintwall Integration Feasibility (Tier) |
|---|---|---|---|---|---|---|
| **Google Cloud Sensitive Data Protection (Cloud DLP)** | Managed GCP Cloud SaaS | REST (`POST /v2/projects/{projectId}/content:inspect`) & gRPC; GCP IAM / OAuth2 / ADC | **Non-destructive:** `content:inspect` returns `InspectResult.findings[].location` (`byteRange` UTF-8 + `codepointRange`) + `infoType` + `likelihood`. (`deidentify` is a separate endpoint.) | ~30–120 ms RTT; VPC Service Controls + regional endpoints; raw payload leaves VPC to GCP API. | Usage-based per GB inspected (+ storage/transform tiers). | **Tier 3** (async audit or explicit opt-in sync gate on buffered docs; violates `<2 ms` hot path). |
| **AWS Comprehend PII & Bedrock Guardrails** | Managed AWS Cloud SaaS (PrivateLink supported) | HTTPS JSON REST (`DetectPiiEntities` / `ApplyGuardrail`); AWS SigV4 (pairs with RFC-001 `RequestSigner`) | **Non-destructive (`Comprehend`):** returns `BeginOffset` / `EndOffset` (codepoint offsets needing UTF-8 conversion) + `Type` + `Score`. `Bedrock Guardrails` returns assessment (`NONE`/`GUARDRAIL_INTERVENED`) or `ANONYMIZE` rewrite. | ~30–120 ms RTT via PrivateLink; regional AWS data boundary; raw text sent to AWS inference service. | Per-character / 100-char unit (`Comprehend`) or per-1,000 text units (`Bedrock`). | **Tier 3** (opt-in sync high-risk gate or async audit; requires codepoint→UTF-8 normalization). |
| **Microsoft Azure AI Language PII & Purview** | Managed Azure Cloud SaaS **or** Disconnected Docker Container | HTTPS JSON REST (`POST /language/:analyze-text`, `kind: PiiEntityRecognition`); Entra ID / API key | **Non-destructive:** returns `offset` & `length` (UTF-16 code units by default unless `stringIndexType=Utf8CodeUnit`), `category`, `confidenceScore` (separate `redactedText` field ignored). | ~40–150 ms RTT (SaaS) or ~10–30 ms local VPC (disconnected container); E5/Azure boundary. | Per 1,000 text records (SaaS) / E5 + commitment tier (container). | **Tier 3 (SaaS)** / **Tier 2 (disconnected container)** with strict UTF-16→UTF-8 offset conversion. |
| **Nightfall AI** | Developer Cloud DLP SaaS | HTTPS JSON REST (`POST /v3/scan`); Bearer API key | **Non-destructive:** returns `findings[].location.byteRange` and `codePointRange` + detector UUID + `confidence` + ZDR option. | ~40–150 ms RTT; TLS egress to Nightfall cloud (ZDR available, still external egress). | Per-volume / per-seat SaaS contract. | **Tier 3** (cleanest SaaS byte-span API; opt-in sync batch or async audit). |
| *(Contrast)* **Inline SSE / SWG / ICAP (Cloudflare DLP, Netskope, Skyhigh)** | Network forward proxy / SWG / ICAP server | ICAP (`REQMOD`/`RESPMOD`) or HTTP forward proxy / webhook | **Predominantly Destructive / Block:** inline `[REDACTED]` rewrite or HTTP 403 block; limited span metadata passed downstream. | ~10–80 ms; sits at network egress/perimeter (often requires Root CA / MITM, violating `charter.md §4`). | Enterprise per-user / SWG license. | **Incompatible pre-Taintwall** unless configured in bypass/shadow webhook mode or paired with Taintwall placed *before* SWG egress. |

### 2.2 Self-Hosted / Open-Source DLP, Secret & PII Engines

| Engine / Project | Deployment Model | Protocol / API & Auth | Span/Annotation vs. Destructive Rewrite | Latency / VPC & Privacy Fit | Cost Model / License | Taintwall Integration Feasibility (Tier) |
|---|---|---|---|---|---|---|
| **Taintwall Native 3-Stage + YAML Pattern Packs** | Embedded in-process Go (`CGO_ENABLED=0`) | In-process Go call (`handles.ScanSecrets` + startup-compiled AC/RE2 YAML pack) | **Non-destructive:** exact UTF-8 `[start_byte, end_byte)` spans (`action: virtualize \| annotate \| redact \| block`). | **`< 0.3 ms` / 64 KB** (`< 0.5 ms` budget); 100% local VPC, zero network egress. | **Apache 2.0** (OSS Core). | **Tier 0 / Tier 1 (Always-on hot path)**. |
| **Gitleaks / TruffleHog / Kingfisher** | Self-hosted CLI / Go lib (`Gitleaks`), Rust+Vectorscan (`Kingfisher`), Go daemon (`TruffleHog`) | Local Go/CLI or HTTP sidecar over `127.0.0.1` / UDS (no external auth needed on UDS) | **Non-destructive:** byte/line offsets + rule ID; `TruffleHog` adds optional live credential verification (disabled in hot path). | `~0.5–3 ms` local in-process/UDS (excluding live verification); zero external egress. | `Gitleaks` (**MIT**), `Kingfisher` (**Apache-2.0**), `TruffleHog` (**AGPL-3.0** — copyleft requires sidecar isolation, never embed!). | **Tier 1** (import Gitleaks TOML/YAML regex rules into native AC/RE2) / **Tier 2** (isolated sidecar for TruffleHog/Kingfisher). |
| **Microsoft Presidio (`Analyzer`)** | Self-hosted Python FastAPI VPC/pod sidecar | HTTP/JSON REST (`POST /analyze`); loopback/UDS or VPC mTLS | **Non-destructive (`/analyze`):** returns `start`, `end` (Unicode codepoint indices), `entity_type`, `score`. **Never** call `/anonymize` before Taintwall. | `~5–30 ms` local VPC/pod (spaCy/NER model-dependent); 100% inside VPC. | **MIT** License (free OSS; compute cost only). | **Tier 2 (Primary OSS PII/NLP sidecar)** — requires codepoint→UTF-8 conversion. |
| **Vectorscan / Hyperscan + `cel-go`** | Self-hosted C/C++ SIMD daemon + in-process `cel-go` (`src/go.mod`) | HTTP/JSON over `127.0.0.1` or Unix Domain Socket (`UDS`) — keeps `taintwall` `CGO_ENABLED=0` | **Non-destructive:** native UTF-8 byte `[from, to)` offsets for 1,000s of simultaneous org regexes; `cel-go` gates context/sinks. | `< 0.5–2 ms` local UDS/loopback; 100% local VPC, zero external egress. | **BSD-3-Clause** (Vectorscan) / **Apache-2.0** (`cel-go`). | **Tier 2 (High-scale custom regex sidecar)** without sacrificing `CGO_ENABLED=0` single-binary build. |
| **ProtectAI LLM Guard / NeMo Guardrails / Llama Guard** | Self-hosted Python / GPU ML inference sidecar | HTTP/JSON REST (`127.0.0.1` / VPC) | **Mixed:** LLM Guard wraps Presidio/transformers (often rewrites); Llama Guard emits binary/category verdicts (no byte spans). | `~15–150+ ms` CPU/GPU; high memory footprint; local VPC. | **MIT** / **Apache-2.0** / Llama Community License. | **Tier 3 / Off-hot-path only** — violates `< 2 ms` SLA and `charter.md §3` ("Zero LLM in graph/hot path"). |

---

## 3. R3: General, Non-Bottleneck Integration Architecture

### 3.1 Tiered Data-Plane & Control-Plane Architecture

```text
  [ Agent ] ◄──► [ Taintwall Proxy (net/http, CGO_ENABLED=0) ] ◄──► [ Paired Veilgate / MCP / LLM ]
                      │  • Inbound/Outbound: Strip untrusted X-DLP-* (never leak X-DLP-* to Agent)
                      │  • Tier 0/1 masks C2_SECRET spans w/ fixed-len placeholders BEFORE Tier 2/3 egress
                      ▼
       ┌────────────────────────────────────────────────────────────────────────────────────────┐
       │  BUFFERED PAYLOADS (mcp_response, mcp_sse, mcp_error, llm_tool_result, llm_user_delta) │
       │  (UTF-8 validate + bounded Stage-2 JSON leaf coalescing BEFORE Tier 2/3 DLPInspector)  │
       └──────────────┬────────────────────────────────┬───────────────────────────────────┬────┘
                      │ Sync (<0.5ms)                  │ Opt-in Sync (15-50ms)             │ Async / Opt-in Sync
                      ▼                                ▼                                   ▼
       ┌──────────────────────────┐    ┌────────────────────────────────────┐   ┌───────────────────────────┐
       │ TIER 0/1: Inline Go      │    │ TIER 2: Local VPC Sidecar          │   │ TIER 3: Cloud SaaS        │
       │ • Native Stage-1 AC+RE2  │    │ • stdlib net/http JSON (127.0.0.1  │   │ • Cloud DLP / AWS /       │
       │ • Startup YAML ([4]uint64│    │   or UDS; zero gRPC in src/go.mod) │   │   Azure / Nightfall       │
       │   bitset, 100+ rules)    │    │ • Presidio /analyze, Vectorscan,   │   │ • includeQuote: false     │
       │ • Reverse Secret Trie    │    │   Paired Veilgate resp.Header      │   │ • Async byte-capped queue │
       │ • SSE llm_output ONLY    │    │ • Per-provider Circuit Breaker     │   │   (max_queue_bytes: 64MB) │
       │   (OutputFSM <=2048 B)   │    │ • Reads masked C2 placeholders     │   │ • Explicit ZDR warning    │
       └──────────────┬───────────┘    └───────────────┬────────────────────┘   └──────────┬────────────────┘
                      └────────────────────────────────┴───────────────────────────────────┘
                                                       ▼
       ┌────────────────────────────────────────────────────────────────────────────────────────┐
       │  CANONICAL SPAN MERGER & VIRTUALIZER (Single Authority inside Taintwall)               │
       │  1. Validate UTF-8 + normalize UTF-16/codepoint offsets -> [start_byte, end_byte)      │
       │  2. Wire-splice precedence (interval subtraction): block > virtualize > redact >       │
       │     annotate -> C2_SECRET > C1_CONTEXT -> longest span -> earliest start_byte          │
       │  3. Lattice aggregation (monotonic ⊔ across ALL spans): C1_CONTEXT PII never dropped   │
       │  4. mode == "observe": ZERO mutation, ZERO Mint(); log RuleIDs to SQLite               │
       │  5. mode == "enforce": virtualize («sec:...») | redact ("[REDACTED]"+join) | annotate  │
       └──────────────┬────────────────────────────────────────────────────────────────────────┘
                      ▼
       [ SQLite WAL (RuleIDs only; ZERO raw secrets) ] + [ X-Taint-State / gw_tok -> LLM Router ]
```

### 3.2 `DLPInspector` Go SPI & Canonical UTF-8 Byte-Span Contract

Every built-in, YAML-compiled, paired-Veilgate, sidecar, or SaaS DLP engine adapts to one vendor-agnostic Go interface (`internal/dlp`):

```go
package dlp

import "context"

type ContentContext string

const (
	ContextMCPResponse   ContentContext = "mcp_response"
	ContextMCPError      ContentContext = "mcp_error"
	ContextLLMToolResult ContentContext = "llm_tool_result"
	ContextLLMUserDelta  ContentContext = "llm_user_delta"
	ContextLLMOutput     ContentContext = "llm_output" // SSE uses Tier 0/1 only
)

type SensitivityTier string

const (
	TierC1Context SensitivityTier = "C1_CONTEXT" // maps to taint.StateSensitive
	TierC2Secret  SensitivityTier = "C2_SECRET"  // maps to taint.StateSecretBit
)

type DLPAction string

const (
	ActionBlock      DLPAction = "block"      // precedence 4 (highest)
	ActionVirtualize DLPAction = "virtualize" // precedence 3: mint «sec:<32-hex>»
	ActionRedact     DLPAction = "redact"     // precedence 2: "[REDACTED]" + taint join
	ActionAnnotate   DLPAction = "annotate"   // precedence 1: keep raw + taint join
)

const MaxSpansPerResponse = 4096

type DLPInspectRequest struct {
	PayloadBytes    []byte            `json:"payload_bytes"` // Validated UTF-8 bytes or masked coalesced JSON leaves
	ContentContext  ContentContext    `json:"content_context"`
	Mode            string            `json:"mode"` // "observe" | "enforce"
	SessionID       string            `json:"session_id"`
	Server          string            `json:"server,omitempty"`
	Tool            string            `json:"tool,omitempty"`
	UpstreamHeaders map[string]string `json:"-"` // Attested paired-mode resp.Header only; never logged
}

type DLPSpan struct {
	StartByte       int             `json:"start_byte"`       // Inclusive UTF-8 byte index
	EndByte         int             `json:"end_byte"`         // Exclusive UTF-8 byte index
	RuleID          string          `json:"rule_id"`          // e.g. "custom.acme_pat", "presidio.US_SSN"
	InfoType        string          `json:"info_type"`        // SECRET_CREDENTIAL | PII_DIRECT | FINANCIAL_PCI | PHI | CUSTOM
	SensitivityTier SensitivityTier `json:"sensitivity_tier"` // "C2_SECRET" | "C1_CONTEXT"
	Confidence      string          `json:"confidence"`       // "HIGH" | "MEDIUM" | "LOW"
	Action          DLPAction       `json:"action"`           // "virtualize" | "annotate" | "redact" | "block"
	EngineID        string          `json:"engine_id"`        // e.g. "taintwall.stage1", "presidio.vpc", "veilgate.dlp"
}

type DLPInspectResponse struct {
	Spans             []DLPSpan `json:"spans"`
	UpstreamRedacted  bool      `json:"upstream_redacted,omitempty"` // True if [REDACTED] / unbacked hit detected
	EngineLatencyMs   float64   `json:"engine_latency_ms"`
}

type DLPInspector interface {
	ID() string
	Tier() int // 0, 1, 2, or 3
	SupportsContext(ctx ContentContext, streaming bool) bool
	Inspect(ctx context.Context, req DLPInspectRequest) (DLPInspectResponse, error)
}
```

### 3.3 Mandatory Normalization, Coalescing, Precedence, Streaming & Anti-Spoof Contracts

1. **UTF-8 Validation, Offset Normalization & Span Bounds Checking:**
   - **Pre-Scan UTF-8 Validation:** Before invoking external offset-sensitive engines, validate `utf8.Valid(req.PayloadBytes)`. Invalid byte sequences (e.g., `\xff` expanding `+2` bytes if coerced to `U+FFFD` `0xEF 0xBF 0xBD`) shift all downstream offsets; in `enforce` mode, invalid UTF-8 in text/JSON payloads MUST fail closed (`deny` for `virtualize | redact | block`, else `StateTaintedSecret`) rather than silently coercing.
   - **Codepoint / UTF-16 → UTF-8 Conversion:** Adapters for codepoint-indexed (Presidio, AWS Comprehend) or UTF-16-indexed (Azure AI Language without `Utf8CodeUnit`) engines MUST build a single `O(N)` index table over `req.PayloadBytes` to emit exact UTF-8 `[StartByte, EndByte)`.
   - **Fail-Closed Bounds & Volume Caps:** Reject any response exceeding `MaxSpansPerResponse` (`4096`), and validate every span satisfies `0 <= StartByte < EndByte <= len(req.PayloadBytes)`, `utf8.RuneStart(req.PayloadBytes[StartByte])`, and `(EndByte == len || utf8.RuneStart(req.PayloadBytes[EndByte]))`. Any violation returns an inspector error and triggers `fail_policy`.
2. **Stage-2 JSON Leaf Coalescing, Double-Encoded JSON, Keys & Delimiter Escaping:**
   - **Single-Call Leaf Coalescing (No N+1 Sidecar DoS):** External Tier-2/3 inspectors MUST NOT be called once per JSON string leaf. Taintwall extracts decoded string leaves (plus `map[string]any` keys), packs them into one coalesced buffer separated by `\n` (recording `[leafIdx, leafStart, leafEnd)` offsets), invokes Tier-2/3 **at most once per payload**, and maps returned spans back to individual leaves/keys.
   - **Double-Encoded JSON & Structural Fidelity:** MCP `result.content[0].text` frequently embeds JSON-encoded strings inside JSON strings; Taintwall performs bounded recursive JSON string unescaping (max depth `2`) before leaf extraction. Re-encoding MUST preserve large integers (`> 2^53`) and `<>&` characters (`json.NewDecoder` with `UseNumber()` + `json.NewEncoder` with `SetEscapeHTML(false)`, or direct JSON string-token span splicing).
   - **Staged Tier-0/1 → Tier-2/3 Secret Masking:** Before sending coalesced leaves to Tier-2/3 sidecars or Cloud SaaS APIs, Tier-0/1 `C2_SECRET` spans are replaced in the outbound inspection copy with **fixed-byte-length inert placeholders** (`«sec_mask:<same-len>»` or `X`s) so raw `AKIA`/`sk-` secrets never egress to Presidio or Cloud DLP while byte offsets remain 1:1 aligned.
   - **`EscapeUntrustedHandles` Coverage (`store.go:447–456`):** Extend delimiter escaping beyond literal `«sec:` and `\u00absec:` to cover all partial Unicode-escaped variants (e.g., `\u00ab...\u0073ec\u003a`, by re-running `EscapeUntrustedHandles` on decoded Stage-2 strings before `ScanSecrets`) and apply it unconditionally across **all** MCP tool responses and `llm_tool_result`s (not only `untrusted == true`).
3. **Wire-Splice Precedence vs. Lattice Aggregation & Explicit `redact` Semantics:**
   - **Wire-Splice Resolution (Interval Subtraction):** Overlapping spans on the same buffer resolve deterministically by: **(1) Action:** `block` (4) > `virtualize` (3) > `redact` (2) > `annotate` (1); **(2) Tier:** `C2_SECRET` > `C1_CONTEXT`; **(3) Length:** longest `(EndByte - StartByte)`; **(4) Position:** earliest `StartByte` (tie-break: `RuleID`). When a higher-precedence `virtualize` span lies *inside* a wider `redact` span, perform **interval subtraction** so `[outerStart:innerStart)` and `[innerEnd:outerEnd)` still receive `[REDACTED]` while the inner token becomes `«sec:<32-hex>»`.
   - **Lattice Join Aggregation (Orthogonal to Wire Splice):** Compute `SessionState` as the monotonic `⊔` over **all** detected spans before splice truncation. An overlapping `C1_CONTEXT` PII span MUST NOT be dropped by a `C2_SECRET` Tier-1 opaque exemption unless both spans are 100% co-extensive on the exact same secret token.
   - **Explicit `redact` Semantics:** Irreversible `[REDACTED]` substitution (no `HandleRecord` minted) **MUST** still join `SessionState |= StateSensitive` (or `StateSecret` if `C2_SECRET`) because surrounding context may remain sensitive.
4. **Rewrite-Only Engine Isolation & Pre-Redacted Upstream Sentinel:**
   - **Preferred (`annotate`):** Paired Veilgate (`output_dlp.action: annotate`) and Presidio (`/analyze`) return non-destructive spans/headers alongside raw bytes.
   - **Tee / Sidecar Isolation:** For rewrite-only `/anonymize` endpoints, Taintwall sends a masked copy, retains original `payload_bytes`, and maps unambiguous diffs only; **ambiguous diffs on `virtualize | redact | block` engines MUST fail closed to `deny`** (never `StateTaintedSecret`).
   - **Pre-Redacted Upstream Sentinel:** If upstream bytes contain `[REDACTED]` (or paired Veilgate `X-DLP-Hits` / `DLPRedacted: true` without raw bytes), Taintwall cannot mint `«sec:...»` handles and **must fail closed on confidentiality** (`SessionState |= StateSensitive`, or `StateSecret` if credential rule flagged). Note: Veilgate's `output_redact_replacement` is configurable (`!= "[REDACTED]"`), so reliable upstream-redaction signaling requires `paired_mode` `X-DLP-Hits`.
5. **Streaming `OutputFSM`, MCP SSE, `mcp_error` & `tailscan` Reality Alignment:**
   - **LLM SSE `llm_output` (`output_fsm.go:122, 554, 799`):** Today `OutputFSM` skips buffering when `!f.state.IsSensitive()`, holds back URL/markup prefixes only, and `llmSSESanitizer` skips `tool_calls[].function.arguments`, `partial_json`, `thinking`, and multi-line SSE `data:`. Phase 1/2 extends `OutputFSM` with: (a) a Tier-0/1 rolling suffix holdback (`<= 256 B` within `MaxOutputBuf = 2048 B`) for secret prefixes (`AKIA`, `sk-`, `ghp_`, `-----BEGIN`, etc.) **even when `!IsSensitive()`**; (b) inspection of `tool_calls[].function.arguments`, `partial_json`, `thinking`, and coalesced multi-line `data:` events; and (c) action restriction on SSE `llm_output` to **`redact | block`** (or post-stream `annotate` / kill-switch) — **never first-token `virtualize`**, because raw tokens cannot be retroactively un-flushed from prior SSE frames and Tier-2/3 sync calls stay excluded (`SupportsContext(ContextLLMOutput, true) == false`) to protect `< 2 ms` TTFB.
   - **MCP SSE `tools/call` (`mcp_sse.go:358–367`):** Unlike LLM token streams, MCP `text/event-stream` tool-call events deliver discrete JSON-RPC payloads via `onPayload`. MCP SSE `tools/call` **MUST** invoke the full buffered `DLPInspector` pipeline (including opt-in sync Tier 2) identically to `application/json` `ProcessCallResponse()` — closing any `text/event-stream` bypass.
   - **`mcp_error` (`proxy.go:1084–1095`) & `tailscan` (`tailscan.go:261–263`):** Wire `DLPInspector` into HTTP `>=400` MCP error responses (currently `RevirtualizeEchoes`-only) and unmonitored `llm_tool_result` / `llm_user_delta` scans (`tailscan.go` never mutates `messages[]` today; Phase 1 supports `annotate | block`, or read-only `redact` if virtualized without unbounded `AllowedSinks`).
6. **`observe` Mode Contract & `propose.go` Parity:**
   - In `mode == "observe"`, Taintwall executes inspectors read-only: **zero wire mutation**, **zero `Store.Mint()`**, **zero blocking**. Phase 1 adds a response-side `RecordObservedEvent` hook persisting matched `RuleID`s into `observed_events.matched_secret_rules_json` (`src/internal/audit/store.go:60, 165`) and extends `propose.go:431` to distinguish `C1_CONTEXT` vs `C2_SECRET` rules during clean-session filtering.
7. **Upstream `X-DLP-*` Topology, Anti-Spoofing & Tier-2/3 Privacy Hygiene:**
   - **Header Direction (`Agent → Taintwall → Veilgate → MCP`):** `X-DLP-Hits` / `X-DLP-Spans` flow on **upstream `resp.Header`** from Veilgate into Taintwall's `ModifyResponse`. Veilgate **MUST** strip any `X-DLP-*` headers arriving from untrusted upstream MCP servers before attaching its own attested headers; Taintwall **MUST** strip `X-DLP-*` from `resp.Header` before forwarding responses to the Agent, and ignore `X-DLP-*` unless arriving from an explicitly configured `paired_mode` peer over attested loopback/UDS or SPIFFE mTLS (`suite-deployment-backlog.md:10`).
   - **Zero-Echo SaaS/Sidecar Hygiene:** Adapters **MUST** set `includeQuote: false` (Google Cloud DLP), omit `beforeContext`/`afterContext` (Nightfall), ignore `analysis_explanation` (Presidio), and suppress upstream DLP HTTP 4xx/5xx response bodies from logs and SQLite (never persist raw secret snippets).

---

## 4. Latency Budgets, Concurrency & Failure-Mode Matrix

### 4.1 Tiered Execution, Transport & Backpressure Bounds

- **Zero gRPC / CGO Bloat & AC Bitset Scaling:** Tier-2 sidecar transport uses Go stdlib `net/http` JSON over `127.0.0.1` or Unix Domain Sockets (`http.Transport{DialContext: unixDialer}`), keeping `src/go.mod` free of `google.golang.org/grpc` and preserving `CGO_ENABLED=0`. Inside `internal/handles/scanner.go:67`, replace `acNode.mask` (`uint64`, 64-rule cap) with a fixed `[4]uint64` / slice bitset so `100+` custom YAML / Gitleaks rules compile cleanly.
- **Concurrency, Circuit Breaker & Byte-Bounded Backpressure:**
  - Tier 0/1 runs lock-free inline (`< 0.5 ms` p95 on `<= 64 KB`; startup-compiled AC + RE2). `taintwall policy import --from-gitleaks` validates and rejects/transforms PCRE lookarounds (`(?!...)`, `(?<=...)`) incompatible with Go RE2.
  - Tier 2/3 adapters enforce bounded `max_concurrent` semaphores (default `32`), per-call `context.WithTimeout` (`15–50 ms` Tier 2; `250 ms` opt-in sync Tier 3), and a **per-provider circuit breaker** (`failure_threshold: 5`, `open_cooldown: 30s`) that fast-fails directly to `fail_policy` without piling up tail latency.
  - Tier-3 async worker queues are bounded by **both count (`1024`) and total buffered bytes (`max_queue_bytes: 64MB`)**; overflow emits `AUDIT_GAP_DETECTED`. Async `DLP_ASYNC_ALERT` findings write a tamper-evident audit decision and optionally elevate the active session's taint (`StateSensitive` / `StateSecret`) or trigger the kill switch on the next turn.

| Tier | Engine Class | Execution Path | Latency Budget | Default `fail_policy` (`enforce` Mode) |
|---|---|---|---|---|
| **Tier 0 / Tier 1** | Native Stage-1 (`scanner.go`) + Startup-Compiled YAML AC/RE2 Rules (`[4]uint64` bitset) + Reverse Secret Trie | Sync inline on all routes (including SSE `llm_output` via `OutputFSM`) | **`< 0.5 ms` p95** (within `< 2.0 ms` proxy SLA) | Deterministic in-process; panic/error → fail-closed `DENY` / `StateSecret`. |
| **Tier 2** | Self-Hosted VPC Sidecar (Presidio `/analyze`, Vectorscan daemon, Gitleaks/Kingfisher UDS, Paired Veilgate `annotate`) | Selective sync on buffered payloads only (`mcp_response`, `mcp_sse`, `mcp_error`, `llm_tool_result`, `llm_user_delta`, non-stream `llm_output`) | `5–30 ms` local VPC/UDS | **`deny` mandatory** (`-32001` / `HTTP 503`) whenever provider can emit `virtualize \| redact \| block`; `escalate_taint` (`StateTaintedSecret`) valid **only** for `annotate`-only providers (`Config.Validate()` enforces). |
| **Tier 3** | Cloud SaaS DLP APIs (Cloud DLP, Comprehend, Azure PII, Nightfall) & ML/LLM Guardrails | Async out-of-band (`observe`/audit) **or** explicit opt-in sync gate on buffered batch/doc tools | `30–150+ ms` RTT | **Async:** emit `DLP_ASYNC_ALERT` + optional next-turn taint/kill (`AUDIT_GAP_DETECTED` on `64MB` queue overflow). **Opt-in Sync:** `deny` when `virtualize \| redact \| block`, else `escalate_taint`. Explicit privacy egress warning at startup. |

### 4.2 Failure-Mode Matrix

| Condition / Attack Vector | `observe` Mode | `enforce` Mode |
|---|---|---|
| **Tier 2/3 timeout, HTTP 5xx, semaphore full, or open circuit breaker** on `virtualize \| redact \| block` provider | Log `DLP_INSPECTOR_ERROR` + passthrough | **Fail-Closed `deny`** (`-32001` / `HTTP 503 DLP_UNAVAILABLE`) — prevents unmasked/unredacted secret leakage (`Config.Validate()` rejects `escalate_taint`). |
| **Tier 2/3 timeout, 5xx, or open circuit** on `annotate`-only provider with `fail_policy: escalate_taint` | Log `DLP_INSPECTOR_ERROR` | **Fail-Closed `escalate_taint`**: join `SessionState \|= StateTaintedSecret` (never `Clean`). |
| **Invalid UTF-8 payload, >4096 spans, or out-of-bounds `DLPSpan`** | Log `DLP_INVALID_SPAN` | **Fail-Closed** (`deny` for `virtualize \| redact \| block`; `StateTaintedSecret` for `annotate`). |
| **Pre-redacted `[REDACTED]` / custom-masked upstream payload** without raw bytes | Record sentinel in audit | **Fail-Closed Confidentiality**: zero handle minted; promote `SessionState \|= StateSensitive` (or `StateSecret` if credential `X-DLP-Hits`). |
| **Untrusted client/MCP sends `X-DLP-Hits` / `X-DLP-Spans`** | Strip + log `DLP_SPOOFED_HEADER` | **Strip & Ignore** unless attested `paired_mode` (loopback/UDS/mTLS peer); Veilgate strips untrusted MCP `X-DLP-*`, Taintwall strips before Agent. |
| **Invalid RE2 regex, PCRE lookaround, or bad `custom_rules[].id`** | Refuse startup (fail-fast config validation) | **Refuse startup** (`Config.Validate()` error). |
| **SSE `llm_output` chunk splits secret across frames** | Scan buffered window; record `RuleID` | `OutputFSM` (`MaxOutputBuf = 2048 B`, secret-prefix holdback even when `!IsSensitive()`) redacts (`redact \| block`) or fails closed (`[redacted by taintwall]`). |
| **Rewrite-only sidecar returns ambiguous diff without spans** | Tee only; log diff warning | **Fail-Closed `deny`** if provider owns `virtualize \| redact \| block`; `StateTaintedSecret` only if `annotate`-only. |

---

## 5. Config Schema Sketch (`dlp:` in `taintwall.yaml`) & `taintwall check` Parity

```yaml
dlp:
  # Tier 1: Compiled at startup into Aho-Corasick ([4]uint64 bitset) + RE2 (0 hot-path compile)
  custom_rules:
    - id: "custom.acme_internal_pat"       # Validated: ^[a-zA-Z0-9._-]{1,64}$
      prefixes: ["acme_pat_"]             # Literal AC pre-filter (optional; pure RE2 if omitted)
      pattern: '\bacme_pat_[A-Za-z0-9]{32}\b'
      info_type: "SECRET_CREDENTIAL"      # SECRET_CREDENTIAL | PII_DIRECT | FINANCIAL_PCI | PHI | CUSTOM
      sensitivity_tier: "C2_SECRET"       # C2_SECRET | C1_CONTEXT
      action: "virtualize"                # virtualize | annotate | redact | block
      contexts: ["mcp_response", "mcp_error", "llm_tool_result", "llm_user_delta", "llm_output"]

  # Paired Veilgate Header Trust (Anti-Spoof Boundary)
  paired_veilgate:
    enabled: false                        # Must be true + attested loopback/mTLS to honor resp.Header X-DLP-Hits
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
      max_queue_bytes: 67108864           # 64MB async queue byte cap (Tier 3)
      circuit_breaker:
        failure_threshold: 5
        open_cooldown: "30s"
      contexts: ["mcp_response", "llm_tool_result"] # Never sync on SSE llm_output
      default_action: "annotate"
      default_tier: "C1_CONTEXT"
      fail_policy: "escalate_taint"       # Config.Validate() requires "deny" if action in {virtualize, redact, block}
```

- **`Config.Validate()` Invariants:** Enforce `custom_rules[].id` against `^[a-zA-Z0-9._-]{1,64}$`, validate RE2 compilation, and reject `fail_policy: escalate_taint` on any provider configured with `virtualize | redact | block`.
- **`taintwall check` & `policy import` Parity:** `taintwall check --config taintwall.yaml --text ...` loads the identical Tier 0/1 `dlp.custom_rules` (and optional `--dlp-sidecar` flag), while `taintwall policy import --from-gitleaks` validates/rejects PCRE lookarounds incompatible with Go RE2.

---

## 6. Cross-Product Wire Boundaries & Explicit Non-Goals

### 6.1 Cross-Product Boundaries (`docs/product/charter.md`)

1. **Taintwall (`Askeban/taintwall`):** Sole owner of `DLPInspector` SPI, Tier-1 YAML AC/RE2 custom rules, Tier-2/3 HTTP/UDS client adapters, `«sec:<32-hex>»` Handle Minting & Dereferencing, `C0/C1/C2` lattice joins, `observed_events.matched_secret_rules_json`, `taintwall check`, and stripping `X-DLP-*` before responding to the Agent.
2. **Veilgate (`Askeban/veilgate-secure-gateway`):** Sole owner of MCP perimeter auth (OIDC/SPIFFE/RFC 8693), CEL RBAC, tool pins, Input cmd-injection DLP (`-32003`), stripping untrusted upstream MCP `X-DLP-*` headers, and **`paired_mode` / `output_dlp.action: annotate`** (emitting raw bytes + attested `resp.Header` `X-DLP-Hits` / `X-DLP-Spans` over loopback/mTLS). Standalone Veilgate retains `[REDACTED]` rewriting.
3. **LLM Router (`Askeban/llm-router-go`):** Sole owner of residency/robustness routing via signed `gw_tok` / `X-Taint-State` (`Sensitive`/`Secret` → `vpc: true, zdr: true` models, clean-only `exactCache`). **Zero DLP engine logic inside LLM Router.**

### 6.2 Explicit Non-Goals

- **No LLM-as-a-Judge in the synchronous hot path:** Violates `< 2.0 ms` proxy SLA and `charter.md §3` ("Zero LLM in Graph Construction").
- **No CGO / embedded C/C++ libraries (`libhs` / `vectorscan`) in `taintwall`:** Preserves `CGO_ENABLED=0` static single-binary builds; Vectorscan integrates strictly as a Tier-2 UDS/loopback sidecar.
- **No gRPC client dependencies in `src/go.mod`:** Tier-2/3 adapters use stdlib `net/http` JSON REST (Google Cloud DLP REST `content:inspect`, Presidio REST, etc.) to keep the binary lean.
- **No MITM / Forward Proxy / Root CA:** Network-perimeter SWG/ICAP inspection remains outside Taintwall's architecture (`charter.md §4`).
- **No raw secret persistence:** Never store raw matched secret substrings in SQLite, audit JSON, `X-DLP-*` headers, logs, or OTLP attributes.
- **No code modifications in this RFC:** Zero changes under `src/`, `go.mod`, or companion repositories.
