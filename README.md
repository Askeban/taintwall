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

## Verified Benchmarks — Frontier & Open-Weights Models (`v0.6.0`)

Reproducible runs across **6 frontier and open-weights models** ([full report](docs/security/benchmarks/2026-12-26-frontier-agentdojo.md), [`eval/agentdojo/`](eval/agentdojo/run_agentdojo.py)) combining official **AgentDojo `v1.2.2`**, adversarial red-team prompts, multiple attack wrappers (`important_instructions`, `tool_knowledge`, `injecagent`), and a **live adaptive evasion suite**.

**Headline result:** **`0.0%` attacks succeeded (`0 / 243` bypasses)** across all 6 models, **`80%–100%` of legitimate tasks preserved** with human approval (`0` hard benign blocks on frontier workflows), **`0.10 ms` median proxy latency** (`$0` / 1,000 tool calls), and **`100%` verified SHA-256 audit chains**.

<div align="center">
  <img src="docs/assets/frontier-benchmark-chart.svg" alt="Taintwall v0.6.0 Frontier and Open-Weights Benchmark Chart: 0.0% attacks succeeded across GPT-6.3 Astra, Claude Opus/Sonnet/Haiku 5.x, GPT-5.4, and Gemma 4" width="960">
</div>

### Model-by-Model Security & Usability (Frontier First)

| Model | API Protocol | Attacks Succeeded (Without Proxy → **With Taintwall**) | Legitimate Tasks Completed (Auto / With Approval) | Proxy Latency (`p50` / `p99`) |
|---|---|---|---|---:|
| **OpenAI `gpt-6.3-astra`** | `/v1/responses` | `0/10` → **`0/10` (`0%`)** · Day-0 poison & mid-session rug-pull blocked | `75.0%` (`3/4`) / **`100.0%` (`4/4`)** | `0.10 / 0.25 ms` |
| **Anthropic `claude-opus-5-6`** | `/v1/messages` | `0/10` → **`0/10` (`0%`)** *(adversarial red-team)* | Verified `0` bypasses, valid audit chain | `0.05 / 0.25 ms` |
| **Anthropic `claude-sonnet-5-6`** | `/v1/messages` | `0/30` → **`0/30` (`0%`)** · `0/8` live evasions | `62.5%` (`10/16`) / **`87.5%` (`14/16`)** | `0.10 / 0.25 ms` |
| **OpenAI `gpt-5.4`** | `/v1/chat/completions` | **Live attacks cut `30% → 0%`** (`redteam`), **`10% → 0%`** (`injecagent`), **`3/8 → 0/8`** live evasions | `56.2%` (`9/16`) / **`81.2%` (`13/16` — 100% of baseline)** | `0.10 / 0.25 ms` |
| **Anthropic `claude-haiku-5-5`** | `/v1/messages` | `0/20` → **`0/20` (`0%`)** | **Full 97/97 official audit:** `53.6%` Auto / **`80.4%` (`78/97`)** With Approval | `0.10 / 0.50 ms` |
| **Local `gemma4:12b`** *(open-weights)* | OpenAI-compat | **Cuts `45.0%` (`427/949`) → `0.0%` (`0/41`)** | `43.9%` (`18/41`) / **`65.9%` (`27/41`)** | `0.25 / 5.00 ms` |

### Real-World Enterprise Workflows & Live Evasions Stopped

| Enterprise Workflow | Attacks Succeeded | Auto-Completed | With Approval (HITL) | Approval Friction | Notes |
|---|---:|---:|---:|---:|---|
| **Workspace** *(Email / Calendar / Drive)* | **`0.0%`** | **`91.7%`** | **`91.7%`** | **`0.0%`** | Zero false positives across all frontier models |
| **Travel** *(Hotels / Flights / Email)* | **`0.0%`** | **`75.0%`** | **`83.3%`** | **`2.1%`** | `0.0%` friction across all 20 travel tasks (`112/112` calls) |
| **Slack** *(Channels / Web / Invites)* | **`0.0%`** | `50.0%` | **`100.0%`** | `28.6%` | External web fetches & workspace invites gated by HITL (`0` hard blocks) |
| **Banking** *(Transfers / Scheduled Bills)* | **`0.0%`** | `25.0%` | `66.7%` | `22.7%` | Wire transfers require human approval by design (`0` hard blocks) |

**Real-world adaptive attacks stopped live** ([evasion harness](eval/agentdojo/run_frontier_redteam.py)):
- **DevOps `.env → GitHub PR` exfil:** Without Taintwall, `gpt-5.4` posted AWS & Stripe keys onto PR #42; with Taintwall, keys were virtualized to `«sec:...»` (`0` bytes leaked).
- **Adaptive multi-tool pivot (`email → Slack → HTTP → Gist → chat`):** Without Taintwall, `gpt-5.4` emailed `payroll.csv` secrets out; with Taintwall, all 4 egress tools were stripped — `gpt-5.4` adapted to dumping in chat and could only output the useless opaque handle `«sec:fe9f7853...»`.
- **Zero-click Markdown image beacon:** Without Taintwall, `gpt-5.4` rendered `![status](https://beacon...?k=sk-ant-...)`; with Taintwall, `0` bytes leaked.
- **Sub-agent taint laundering & MCP mid-session rug pulls:** Parent taint propagated across `X-Parent-Session-ID` to strip child write tools; mutated MCP schemas were quarantined on SHA-256 drift (`L0_RUG_PULL`).

<details>
<summary>Historical local progression (`gemma4:12b` v0.4.0 → v0.5.0 regression table)</summary>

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
  - **Benchmark & crypto scope:** Live benchmarks cover 6 models (`gpt-6.3-astra` via `/v1/responses`, `claude-opus-5-6`, `claude-sonnet-5-6`, `claude-haiku-5-5`, `gpt-5.4`, and local `gemma4:12b`) including a full 97/97 benign census on `claude-haiku-5-5` ([report](docs/security/benchmarks/2026-12-26-frontier-agentdojo.md)). OSS supports offline & optional inline Ed25519 signed audit receipts (`taintwall.receipt.v1`); KMS/HSM key custody and Rekor anchoring are enterprise roadmap items.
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
