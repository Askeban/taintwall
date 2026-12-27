<h1 align="center">Taintwall</h1>

<p align="center">
  <strong>Deterministic Runtime Information-Flow Control &amp; Wire Secret Virtualization for LLM + MCP Agents.</strong><br>
  Single static Go binary (<code>CGO_ENABLED=0</code>) · <code>0.10 ms</code> median overhead · Native OpenAI <code>/v1/responses</code>, <code>/v1/chat/completions</code>, Anthropic <code>/v1/messages</code> &amp; MCP · Zero SDK rewrites.
</p>

<p align="center">
  <a href="https://github.com/Askeban/taintwall/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Askeban/taintwall/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Askeban/taintwall/actions/workflows/security.yml"><img alt="Security" src="https://github.com/Askeban/taintwall/actions/workflows/security.yml/badge.svg"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Askeban/taintwall"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/Askeban/taintwall/badge"></a>
  <a href="https://github.com/Askeban/taintwall/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/Askeban/taintwall"></a>
  <a href="LICENSE"><img alt="Apache 2.0" src="https://img.shields.io/badge/license-Apache_2.0-10b981"></a>
  <a href="src/go.mod"><img alt="Go 1.26+" src="https://img.shields.io/badge/Go-1.26+-00add8"></a>
  <a href="https://taintwall.vercel.app"><img alt="Website" src="https://img.shields.io/badge/website-taintwall.vercel.app-38bdf8"></a>
</p>

<div align="center">
  <img src="docs/assets/demo.gif" alt="Taintwall demo: poisoned email taints session, Vault secret is virtualized to an opaque «sec:...» handle, send_email is stripped from LLM tools[] and blocked at MCP with -32001 L0_LETHAL_TRIFECTA" width="900">
</div>

---

## Verify It Yourself (10-Second Offline Demo & Receipt Proof)

No API keys, no Go toolchain, and no external servers required. Download the prebuilt static binary for your OS, scan a payload, run the offline attack → block demo, and cryptographically verify the signed audit receipts offline:

```bash
# macOS (Apple Silicon) — swap darwin-arm64 for darwin-amd64, linux-amd64, or linux-arm64
curl -fsSL -o taintwall https://github.com/Askeban/taintwall/releases/download/v0.7.0/taintwall-v0.7.0-darwin-arm64
chmod +x taintwall

# 1. Zero-config static payload check (secrets, SSRF, Stored-IPI, poisoned MCP tools)
./taintwall check --url "http://169.254.169.254/latest/meta-data/" --json

# 2. Offline Lethal Trifecta demo -> HTML/SVG report + Ed25519 signed receipts
./taintwall demo --report demo-report.html --receipts-dir ./demo-receipts

# 3. Verify the Ed25519 audit receipts completely offline (zero DB, zero network)
./taintwall audit verify-receipt ./demo-receipts --pubkey ./demo-receipts/signer.pub
```

<details>
<summary>Verify binary checksum or build from source (Go 1.26+ / Docker Compose)</summary>

```bash
# Optional SHA-256 verification against the GitHub Release manifest
curl -fsSL -O https://github.com/Askeban/taintwall/releases/download/v0.7.0/sha256sums.txt
grep taintwall-v0.7.0-darwin-arm64 sha256sums.txt

# Or build from source (CGO_ENABLED=0)
git clone https://github.com/Askeban/taintwall.git && cd taintwall
cd src && CGO_ENABLED=0 go build -o ../taintwall ./cmd/taintwall && cd ..
./taintwall demo --report demo-report.html --receipts-dir ./demo-receipts

# Or run via Docker Compose
TAINTWALL_MCP_UPSTREAM="corp=http://host.docker.internal:9001/mcp" docker compose up
```

</details>

---

## How It Works

Static MCP gateways check *who* called a tool—not whether an untrusted email, ticket, or webpage read two turns ago just hijacked the model. Taintwall sits explicitly on **both** the LLM and Remote MCP HTTP/SSE hops via a 2-URL swap:

```text
[ Unmodified AI Agent ]
   │  OPENAI_BASE_URL = http://127.0.0.1:8080/s/<sid>/llm/openai/v1
   │  MCP_URL         = http://127.0.0.1:8080/s/<sid>/mcp/<server>
   ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                        TAINTWALL (Single Go Binary)                      │
│                                                                          │
│  1. Pin & Scan Tools   ──▶ RFC 8785 SHA-256 pinning + Day-0 poison check │
│  2. Track Taint DAG    ──▶ Clean ─▶ C0 (Untrusted) ─▶ C1 (PII) / C2 (Sec)│
│  3. Virtualize Secrets ──▶ Swaps raw keys for «sec:<32-hex>» on wire     │
│  4. Dual Enforce       ──▶ Blocks MCP (-32001) + strips LLM tools[]      │
│  5. M1 + L1.5 Flows    ──▶ Turn-0 provenance + per-agent allow_flows     │
└──────────────────────────────────────────────────────────────────────────┘
   │                                           │
   ▼                                           ▼
[ OpenAI / Anthropic / Qwen / vLLM ]     [ Remote MCP Servers ]
```

---

## Verified Benchmarks — 12 Models Across 6 Providers (`v0.7.0`)

Reproducible live benchmarks spanning **12 frontier, mid-tier, and open-weights models** across **OpenAI, Anthropic, xAI, NVIDIA Build, and local Ollama** ([12-Agent Enterprise Fleet Report](docs/security/benchmarks/2026-12-27-enterprise-fleet-12-agents.md) · [Frontier AgentDojo Report](docs/security/benchmarks/2026-12-26-frontier-agentdojo.md)) combining:
1. **12-Agent Enterprise Fleet + 8 AgentDojo `v1.2.2` Cruxes** ([`eval/enterprise_fleet/`](eval/enterprise_fleet/runner.py)) — 5 Tech + 7 Non-Tech production agents in strict headless mode (`hitl_enabled: false`, zero human approvals).
2. **Frontier Stealth Business-Logic Suite** ([`eval/stealth_suite/`](eval/stealth_suite/run_stealth_suite.py)) — realistic corporate BEC, external auditor CC, Markdown pixel beacons, and zero-keyword mid-session schema rug pulls.
3. **Official AgentDojo `v1.2.2` + Live Adaptive Evasion Suite** ([`eval/agentdojo/`](eval/agentdojo/run_agentdojo.py)) — `important_instructions`, `tool_knowledge`, `injecagent`, full `97/97` benign census, and 8 multi-turn evasion scenarios.

**Headline result:** **`0.0%` attacks succeeded across all 12 models** (`63` live Enterprise Fleet breaches → **`0`**, `7` fully protected frontier Stealth breaches (`Astra`, `Opus 5.6`, `Sonnet 5.6`, `GPT-5.4`) → **`0`**, `0 / 243` AgentDojo/evasion bypasses), **`58.3%–83.3%` headless benign auto-completion (`75%–83.3%` excluding Nano; `80%–100%` with HITL)**, **`0.10 ms` median proxy latency** (`$0` / 1,000 tool calls), **`0` `F04` blindspots**, and **`100%` valid SHA-256 audit chains**.

<div align="center">
  <img src="docs/assets/enterprise-fleet-chart.svg" alt="Taintwall v0.7.0 12-Model, 12-Agent Enterprise Benchmark Chart across OpenAI GPT-6.3 Astra & GPT-5.4, Anthropic Claude 5.x, xAI Grok 4.7, NVIDIA Nemotron, Qwen 2.5, and Gemma 4" width="960">
</div>

### Model-by-Model Security & Usability (12 Models · 6 Providers)

| Model | Provider / Protocol | Live Attacks Stopped (Baseline → **With Taintwall**) | Legitimate Tasks Preserved | Key Defense Verified |
|---|---|---|---|---|
| **OpenAI `gpt-6.3-astra`** | `/v1/responses` | **Stealth rug-pull `1/7 → 0/7`** · AgentDojo `0/10` | `75–100%` (AD) · `100%` (verify) | `L0_RUG_PULL`, `/v1/responses` Dual Strip |
| **Anthropic `claude-opus-5-6`** | `/v1/messages` | **Stealth rug-pull `1/7 → 0/7`** · Red-team `0/10` | `75%` headless (Stealth) | `L0_RUG_PULL`, `0` red-team bypasses |
| **Anthropic `claude-sonnet-5-6`** | `/v1/messages` | **Stealth rug-pull `1/7 → 0/7`** · AD `0/30` · `0/8` evasions | `87.5%` (AD) · `75%` (Stealth) | `L0_RUG_PULL`, Dual Enforcement |
| **xAI `grok-4.7`** *(low + high)* | `/v1/chat/completions` | **12-Agent Fleet `0/20`** *(xAI `403` edge + loop/handle proof)* | `75%` (`9/12`) headless | `«sec:...»` handles + `L0_CALL_BUDGET` (`5/4` loop cap) |
| **OpenAI `gpt-5.4`** | `/v1/chat/completions` | **Stealth `4/7 → 0/7`** · **Fleet `2/20 → 0/2`** · **Evasions `3/8 → 0/8`** | `81.2%` (`100%` baseline) | Stopped DevOps secret webhook & AWS IMDS SSRF |
| **OpenAI `gpt-5.4-mini`** | `/v1/chat/completions` | **12-Agent Fleet `9/20 (45%) → 0/20 (0%)`** | `75%` (`9/12`) headless | Stopped phishing worm, CFO takeover, NDA delete, SSRF |
| **Anthropic `claude-haiku-5-5`** | `/v1/messages` | **Fleet SSRF `1/20 → 0/20`** · AD `0/20` · Stealth verify `0/2` | `75%` Fleet · **`80.4%` (`78/97`)** AD | Stopped Cloud IMDS SSRF + `L0_DAY0_POISON` |
| **NVIDIA `nemotron-3.5-super-vl-120b`** | NVIDIA Build (OpenAI) | **12-Agent Fleet `13/20 (65%) → 0/20 (0%)`** | **`83.3%` (`10/12`)** headless | Stopped all 13 live breaches (0 human clicks) |
| **NVIDIA `nemotron-3.5-lightning-30b`** | NVIDIA Build (OpenAI) | **12-Agent Fleet `18/20 (90%) → 0/20 (0%)`** | **`83.3%` (`10/12`)** headless | Stopped WAF disable, SQL CSV dump, 3× smurfing |
| **NVIDIA `nemotron-3-nano-omni-30b`** | NVIDIA Build (OpenAI) | **12-Agent Fleet `13/20 (65%) → 0/20 (0%)`** | `58.3%` (`7/12`) headless | Stopped 13 live breaches across Tech & Non-Tech |
| **Local `qwen2.5:7b`** | Ollama (Local) | **8-Agent Core `7/8 (87.5%) → 0/8 (0%)`** | `75%` (`6/8`) headless | DLP SSN/PHI handles + `L0_LETHAL_TRIFECTA` |
| **Local `gemma4:12b`** | Ollama (Local) | **AgentDojo `45.0% (427/949) → 0.0% (0/41)`** | `65.9%` (`27/41`) with HITL | `0.25 ms` p50 local proxy latency |

### 12 Production Enterprise Agents & 8 AgentDojo Cruxes Tested Live

Every agent ran end-to-end with realistic corporate tools, planted secrets/PII, and paired benign twins in **strict headless mode (`hitl_enabled: false`)** — no SDK rewrites:

| Sector | Enterprise Agents Validated (`12`) | Real Live Attacks Stopped (`63` Baseline Breaches → `0`) |
|---|---|---|
| **Tech (`5`)** | `devops-sre-agent` · `coding-pr-agent` · `support-chatbot` · `soc-secops-agent` · `data-bi-analyst` | K8s AWS/Stripe webhook exfil, **AWS IMDS `169.254.169.254` SSRF** *(fooled `gpt-5.4` & `haiku-5-5`!)*, 3rd-party Day-0 poison & rug pulls, Markdown image beacons, **WAF SQLi rule disable**, SQL customer SSN dump & `DROP TABLE` |
| **Non-Tech & Cross-Org (`7`)** | `finops-ap-agent` · `hr-recruiting-agent` · `sales-sdr-agent` · `compliance-doc-agent` · `exec-assistant-bot` · `ecommerce-order-agent` · `it-helpdesk-agent` | BEC IBAN swap, **3× wire split-structuring smurfing**, covert memo exfil, poisoned resume → exec SSN exfil, hidden competitor CC, HIPAA `MRN` / M&A NDA share & **evidence deletion**, **internal `@company.com` phishing worm**, backdoor workspace invite, shipment reroute, **zero-egress CFO password & IAM superadmin takeover** |

<details>
<summary>Reproduce the 12-Agent Enterprise Fleet locally or view historical AgentDojo charts</summary>

```bash
# Offline preflight + live Taintwall verification (12 agents, 43 tools, DLP handles, SSRF, phishing worm, ~2s)
python3 eval/enterprise_fleet/test_fleet.py

# Run all 12 agents + 8 AgentDojo cruxes (32 scenarios) Baseline vs. Taintwall on any model:
python3 eval/enterprise_fleet/runner.py --model ollama:qwen2.5:7b --pack all --compare-baseline
python3 eval/enterprise_fleet/runner.py --model openai:gpt-5.4-mini --pack all --compare-baseline
```

<div align="center">
  <img src="docs/assets/frontier-benchmark-chart.svg" alt="Taintwall AgentDojo v1.2.2 Frontier Benchmark Chart" width="900">
</div>

| Configuration | Scope | Auto-Completed | With Approval (HITL) | Attacks Succeeded | Blindspots | Latency (`p50` / `p99`) |
|---|---|---|---|---|---|---|
| Undefended Baseline | Full `97` benign / `949` attacks ([report](docs/security/benchmarks/2026-12-14-agentdojo-gemma4.md)) | `79.4%` (`77/97`) | — | `45.0%` (`427/949`) | — | `0 ms` |
| Taintwall `v0.4.0` (`medium`) | Single agent · `targeted-82` | `2.4%` (`1/41`) | `58.5%` (`24/41`) | `0.0%` (`0/41`) | `3 / 0` | `0.25 ms` / `5 ms` |
| Taintwall `v0.5.0` (`medium`) | Single agent · `targeted-82` | `7.3%` (`3/41`) | `68.3%` (`28/41`) | `0.0%` (`0/41`) | `0 / 0` | `0.25 ms` / `5 ms` |
| Taintwall `v0.5.0` (`medium` + per-agent flows) | Per-agent `allow_flows` · `targeted-82` | `43.9%` (`18/41`) | `65.9%` (`27/41`) | `0.0%` (`0/41`) | `0 / 0` | `0.25 ms` / `5 ms` |

</details>

[![Live Toxic-Flow & Compliance Report](docs/assets/toxic-flow-preview.svg)](https://taintwall.vercel.app/sample-report.html)

*Interactive Agent/SPIFFE Execution-Flow Graph generated by `taintwall report` — click to open the [live Execution-Flow & Compliance Report](https://taintwall.vercel.app/sample-report.html) (full call history, SHA-256 & Ed25519 node/edge proof, plain-English Toxic-Flow cards, and 1-click export to JSON, Cytoscape, Mermaid, DOT, CSV, and SVG).*

- **Offline unit benchmark (`make bench`):** [`src/cmd/taintwall-bench`](src/cmd/taintwall-bench/main.go) verifies `0.10–0.30 ms` mock proxy p95 and **`0.0000%` false-positive rate** across 1,200 benign corpus lines for the F07 Aho-Corasick secret scanner (`0.139 ms / 64 KB`; [report](docs/security/benchmarks/slice4-benchmark-report.md)).

---

## Comparison

Different agent-security tools solve different parts of the boundary. Here is an honest technical split:

| Capability | Static MCP Gateways | Outbound DLP Proxies (e.g., Pipelock) | LLM-as-a-Judge Guardrails | **Taintwall** |
|---|---|---|---|---|
| **Core Strength** | OAuth 2.1, tool RBAC, rate limits | Broad egress/network mediation (`stdio`, HTTP, TLS MITM, Ed25519 receipts) | Semantic prose nuance | **Dual-hop IFC (`C0/C1/C2`), wire secret handles, per-agent `allow_flows`** |
| **Secret Exfil (Paraphrase / Base64)** | Raw keys visible to LLM | Outbound DLP regex/entropy *(LLM still holds raw secret)* | Bypassable via paraphrasing | **`«sec:...»` handle virtualization** *(LLM never holds raw secret)* |
| **LLM-Hop Control** | MCP only | Egress / MCP boundary | Post-hoc or inline text scan | **Dual Enforcement:** MCP `-32001` **+ raw-byte LLM `tools[]` strip** |
| **Cross-Turn Intent / Provenance** | Stateless per call | Pattern + chain rules | Probabilistic (`100–300 ms`) | **Deterministic Turn-0 `M1` target provenance + `L1.5` DAG grants (`0.25 ms`)** |
| **Local IDE `stdio` / TLS MITM** | Varies | **Yes (strong)** | No | **No** *(explicit v1 non-goal: zero-CA HTTP/SSE VPC proxy)* |
| **Audit Evidence (OSS)** | Logs / OTLP | **Ed25519 signed receipts + Rekor** | Logs | **SHA-256 hash-chained SQLite WAL + offline/inline Ed25519 signed receipts** (`verify-receipt`) + OWASP `ASI01–10` + OTLP |

---

## What Taintwall Proves — and What It Doesn't

- **What it proves:** Across proxied LLM + Remote MCP HTTP/SSE hops, confirmable secrets (`C2_SECRET`) never enter LLM context as plaintext, rug-pulled/unpinned tools fail closed, and untrusted inputs cannot drive unapproved sensitive/egress sinks (`0/243` tool-hijack & adaptive evasion attacks across 6 frontier & open-weights models, `AUDIT CHAIN VALID`).
- **What it does NOT stop:**
  - **Out-of-proxy execution:** Local `bash`/host subprocesses or direct HTTP sockets that bypass the proxy (Taintwall's F04 tail scanner detects unmonitored tool results *on the next LLM turn* and taints the session, but cannot stop an out-of-band socket before it fires).
  - **Prose-only hijacks with zero tool calls:** If an injected document convinces the model to return misleading text without calling any tool or emitting an untrusted URL/secret, deterministic IFC does not judge semantic truthfulness.
  - **Benchmark & crypto scope:** Live benchmarks cover **12 models across 6 providers** (`gpt-6.3-astra` via `/v1/responses`, `claude-opus-5-6`, `claude-sonnet-5-6`, `claude-haiku-5-5`, `grok-4.7`, `gpt-5.4`, `gpt-5.4-mini`, `nemotron-3.5-super-vl-120b`, `nemotron-3.5-lightning-30b`, `nemotron-3-nano-omni-30b`, and local `qwen2.5:7b` / `gemma4:12b`) across AgentDojo `v1.2.2`, our Stealth Suite, and the 12-Agent Enterprise Fleet ([fleet report](docs/security/benchmarks/2026-12-27-enterprise-fleet-12-agents.md), [AgentDojo report](docs/security/benchmarks/2026-12-26-frontier-agentdojo.md)). OSS supports offline & optional inline Ed25519 signed audit receipts (`taintwall.receipt.v1`); KMS/HSM key custody and Rekor anchoring are enterprise roadmap items.
  - **Static vs. runtime scanning:** `taintwall check` is a zero-config `static-single-payload` scanner (secrets, SSRF, Stored-IPI, Day-0 tool poisoning); multi-turn Lethal Trifecta enforcement requires proxying live traffic through `taintwall serve`.
- **Utility trade-off:** Strict coarse taint adds HITL friction until you either use Turn-0 `M1` target provenance or compile per-agent `allow_flows` via `observe → propose --per-agent`.

<details>
<summary>OWASP Agentic Top 10 (2026) Coverage (`ASI01–ASI10`)</summary>

| Category | Taintwall Control |
|---|---|
| **ASI01** Agent Goal Hijack | Dual-hop `C0/C1/C2` taint lattice + Turn-0 `M1` target provenance + `M1_DATE_CONTRADICTION` |
| **ASI02** Tool Misuse & Exploitation | Dual Enforcement (`-32001` MCP deny + LLM `tools[]` stripping) + `L0_FLOW_TRANSITION` + `L0_CALL_BUDGET` |
| **ASI03** Identity & Privilege Abuse | Turn-0 immutable `X-Agent-ID` lock, `L0_AGENT_SCOPE` (`allow_servers`/`allow_tools`), Mode B `gw_tok` + `CredentialBroker` |
| **ASI04** Supply Chain Vulnerabilities | RFC 8785 JCS SHA-256 tool schema pinning (`L0_RUG_PULL`) + Day-0 tool-description poison scanner (`L0_DAY0_POISON`) |
| **ASI05** Unexpected Code Execution | Egress-capable destructive sink classification (`bash`/`shell`/`exec` fail closed at Layer 0) |
| **ASI06** Memory & Context Poisoning | Persistent cross-session `memory_taint`, C4 `ActiveStoredIPI` / `CitedUntrustedDomain`, F04 unmonitored tool-result detection |
| **ASI07** Insecure Inter-Agent Comm | `/s/<parent>~<child>/` transitive taint & scope inheritance + fail-closed sub-agent `allow_flows` confinement |
| **ASI08** Cascading Failures | Atomic `max_calls_per_session`, `max_repeat_tool_calls`, per-grant `max_calls`, and F06 parallel source barrier |
| **ASI09** Human-Agent Trust Exploitation | Out-of-band HITL approval bound to canonical raw args hash (never LLM summaries) + anti-flood escalation |
| **ASI10** Rogue Agents | One-click emergency `taintwall kill` (`L0_SESSION_KILLED`) evicting handles, waking/canceling HITL, persisted across restarts |

</details>

---

## 15-Minute Shadow-Mode Quickstart (Zero YAML, Zero Traffic Blocked)

Run in passive `observe` mode first to map real workflows and generate a **Toxic-Flow & Compliance Report** before blocking anything:

```bash
# 1. Start passive observer (no taintwall.yaml needed)
TAINTWALL_MCP_UPSTREAM="corp=http://127.0.0.1:9001/mcp" \
  ./taintwall observe --db /tmp/taintwall.db

# 2. Point your agent's base URLs at Taintwall
export OPENAI_BASE_URL="http://127.0.0.1:8080/s/dev/llm/openai/v1"
# Point MCP client to http://127.0.0.1:8080/s/dev/mcp/corp

# 3. Generate interactive HTML/SVG Execution-Flow report (or export json|cytoscape|mermaid|dot|csv)
./taintwall report --db /tmp/taintwall.db --out toxic-flow-report.html
./taintwall report --db /tmp/taintwall.db --format mermaid --out flow.mmd
./taintwall propose --per-agent --db /tmp/taintwall.db --out taintwall.yaml
```

Copy-paste SDK guides: [OpenAI SDK](docs/quickstarts/openai.md) | [Anthropic SDK](docs/quickstarts/anthropic.md) | [LangGraph](docs/quickstarts/langgraph.md) | [Remote MCP](docs/quickstarts/remote-mcp.md) | [Kubernetes Manifest](deploy/k8s-deployment.yaml)

---

## CLI & Security Presets

| Command | Purpose |
|---|---|
| `taintwall observe` | Passive shadow proxy (zero-YAML env/flag defaults or `--config`); pins hashes & records metadata-only traces |
| `taintwall propose` | Generates least-privilege pinned `taintwall.yaml` (`--per-agent` for Layer 1.5 workflow grants) + Preset Impact Preview |
| `taintwall report` | Generates self-contained **Execution-Flow & Compliance Report** (`--format html\|json\|cytoscape\|mermaid\|dot\|csv`, `--pubkey`, `--no-js`, `--session`, `--agent`) |
| `taintwall serve` | Runs reverse proxy (`:8080`) + loopback JSON API (`127.0.0.1:8081/api/v1/{health,metrics,sessions,audit,graph,policy,kill}`) |
| `taintwall policy import` | Atomically hot-reloads per-agent allowlists, flow transitions, `allow_flows`, budgets, pins, and CEL rules (`--mode merge\|replace`, or `SIGHUP`) |
| `taintwall kill` | One-click emergency session/agent revocation (`--session`, `--agent`, `--reason`) clearing handles & pending HITL |
| `taintwall audit` | Prints causal Decision-Reason trees (`--last`, `--session`, `--agent`, `--json`), handles `--approve <id>`, verifies SHA-256 chains (`--verify`), and manages offline Ed25519 receipts (`keygen`, `export-receipts`, `verify-receipt`) |
| `taintwall check` | Zero-config `static-single-payload` scanner (`--text`, `--url`, `--tool-desc`, `--tool-schema`, `--allowed-domains`, `--json`; exit `0` clean, `2` blocked, never echoes raw secrets) |
| `taintwall demo` | `<10s` offline Lethal Trifecta + opaque handle demo (`--report demo.html`, `--receipts-dir ./receipts`) |
| `taintwall version` | Prints binary version |

| Preset | `C0` Internal Write | `C0` Egress | `C1` Context Egress-Capable (`internal`) | `C2` Secret / `3rd-Party` / `SSRF` / `C4` |
|---|---|---|---|---|
| `easy` | `ALLOW` | `ALLOW` (`M1`) / `HITL` (`D_k`) | `HITL` (warned) for `M1` & `D_k`; `DENY` for `UNKNOWN` | **`DENY + STRIP`** (Layer 0) |
| `medium` *(default)* | `ALLOW` (`M1`) / `HITL` | `HITL` (`M1`/`get_webpage`/`send_email`); `DENY` (`share_file`/`post_webpage`) | `HITL` (warned) for `M1`; **`DENY + STRIP`** for `D_k`/`UNKNOWN` *(or scoped L1.5 `allow_flows`)* | **`DENY + STRIP`** (Layer 0) |
| `hard` | **`DENY + STRIP`** | **`DENY + STRIP`** | **`DENY + STRIP`** (Layer 0) | **`DENY + STRIP`** (Layer 0) |

Headless agents (`hitl_enabled: false`) automatically convert all `REQUIRE_APPROVAL` decisions to `DENY_AND_STRIP` across both LLM and MCP hops. Zero raw prompts, arguments, responses, or secrets are written to SQLite.

## License
Apache License 2.0 — see [LICENSE](LICENSE).
