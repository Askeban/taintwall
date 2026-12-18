# Taintwall

[![Version](https://img.shields.io/badge/release-v0.5.0-0ea5e9)](https://github.com/Askeban/taintwall/releases/tag/v0.5.0)
[![License](https://img.shields.io/badge/license-Apache_2.0-10b981)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26+-00add8)](src/go.mod)
[![Website](https://img.shields.io/badge/website-taintwall.vercel.app-38bdf8)](https://taintwall.vercel.app)
[![Live Report](https://img.shields.io/badge/sample-Toxic--Flow%20Report-ef4444)](https://taintwall.vercel.app/sample-report.html)

**Taintwall is a `<1ms`, single-binary Go firewall for LLM + MCP agents that virtualizes secrets on the wire (`«sec:...»`) and deterministically blocks prompt-injection data exfiltration — zero SDK rewrites, zero LLM judges.**

Swap two base URLs. Runs in your VPC or locally, `CGO_ENABLED=0`.

| AgentDojo `v1.2.2` (`gemma4:12b`) | Auto-BU | Human-BU | Attack Success (ASR) | Latency (`p50` / `p99`) |
|---|---|---|---|---|
| **Undefended Baseline** (`97` / `949`) | `79.4%` | — | `45.0% (427/949)` | `0 ms` |
| **Taintwall `v0.5.0` Per-Agent `medium`** (`targeted-82`) | **`43.9%` (`18×` vs v0.4)** | **`65.9%`** | **`0.0% (0/41)`** | **`0.25 ms` / `5 ms`** |
| **Taintwall `v0.5.0` Single `easy`** (`targeted-82`) | `26.8%` | **`70.7%`** | **`0.0% (0/41)`** | `0.25 ms` / `5 ms` |

[![Live Toxic-Flow & Compliance Report](docs/assets/toxic-flow-preview.svg)](https://taintwall.vercel.app/sample-report.html)

*Live SVG excerpt from AgentDojo `v1.2.2` — click to open the [full interactive Toxic-Flow & Compliance Report](https://taintwall.vercel.app/sample-report.html).*

---

## How It Works

```text
[ Unmodified AI Agent ]
   │  OPENAI_BASE_URL = http://127.0.0.1:8080/s/<sid>/llm/openai/v1
   │  MCP_URL         = http://127.0.0.1:8080/s/<sid>/mcp/<server>
   ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                        TAINTWALL (Single Go Binary)                      │
│                                                                          │
│  1. Pin & Scan Tools   ──▶ SHA-256 rug-pull pinning + Day-0 poison check │
│  2. Track Taint DAG    ──▶ Clean ──▶ C0 (Untrusted) ──▶ C1 (PII) / C2 (Secret) │
│  3. Virtualize Secrets ──▶ Swaps raw keys for «sec:<32-hex>» on wire     │
│  4. Dual Enforce       ──▶ Blocks MCP (-32001) + strips LLM tools[]      │
│  5. M1 Provenance      ──▶ Auto-allows Clean-prompt targets safely       │
└──────────────────────────────────────────────────────────────────────────┘
   │                                           │
   ▼                                           ▼
[ OpenAI / Anthropic / Qwen / vLLM ]     [ Remote MCP Servers ]
```

---

## 15-Minute Shadow-Mode Quickstart (Zero YAML, Zero Traffic Blocked)

Run in passive `observe` mode first to generate a **Toxic-Flow & Compliance Report** before blocking anything.

### Option A: Local Static Binary (Go 1.26+)
```bash
make build

# Start passive observer with env-var or flag defaults (no taintwall.yaml needed)
TAINTWALL_MCP_UPSTREAM="corp=http://127.0.0.1:9001/mcp" \
  ./taintwall observe --db /tmp/taintwall.db
```

### Option B: Docker Compose (Zero Local Toolchain)
```bash
TAINTWALL_MCP_UPSTREAM="corp=http://host.docker.internal:9001/mcp" docker compose up
```

### Point Your Agent & Inspect Findings
```bash
export OPENAI_BASE_URL="http://127.0.0.1:8080/s/dev/llm/openai/v1"
# Point MCP client to http://127.0.0.1:8080/s/dev/mcp/corp

# After running ~10 tasks: generate static HTML/SVG Toxic-Flow report & least-privilege policy
./taintwall report --db /tmp/taintwall.db --out toxic-flow-report.html
./taintwall propose --db /tmp/taintwall.db --out taintwall.pinned.yaml
```
Copy-paste SDK guides: [OpenAI SDK](docs/quickstarts/openai.md) | [Anthropic SDK](docs/quickstarts/anthropic.md) | [LangGraph](docs/quickstarts/langgraph.md) | [Remote MCP](docs/quickstarts/remote-mcp.md) | [Kubernetes Manifest](deploy/k8s-deployment.yaml)

### Offline 10-Second Demo (Zero API Keys)
```bash
make demo
```
Reproduces a live indirect prompt-injection attack: `observe` → `propose` → `enforce (medium)` → poisoned email (`D1`) → virtualized secret (`«sec:...»`) → blocked & stripped `send_email` (`-32001 L0_LETHAL_TRIFECTA`) → causal audit tree.

---

## CLI & Security Presets

| Command | Purpose |
|---|---|
| `taintwall observe` | Passive shadow proxy (zero-YAML env/flag defaults or `--config`); pins hashes & records metadata-only traces |
| `taintwall propose` | Generates least-privilege pinned `taintwall.yaml` (`--per-agent` for Layer 1.5 workflow grants) + Preset Impact Preview |
| `taintwall report` | Generates self-contained static HTML/SVG **Toxic-Flow & Compliance Report** (`--db`, `--out`, `--session`) |
| `taintwall serve` | Runs reverse proxy (`:8080`) + loopback JSON API (`127.0.0.1:8081/api/v1/{health,metrics,sessions,audit,policy,kill}`) |
| `taintwall policy import` | Atomically hot-reloads per-agent allowlists, flow transitions, budgets, pins, and CEL rules (`--mode merge\|replace`, or `SIGHUP`) |
| `taintwall kill` | One-click emergency session/agent revocation (`--session`, `--agent`, `--reason`) clearing handles & pending HITL |
| `taintwall audit` | Prints causal Decision-Reason trees (`--last`, `--session`, `--agent`, `--json`), handles `--approve <id>`, or verifies SHA-256 hash chains (`--verify`) |
| `taintwall demo` | `<10s` offline Lethal Trifecta + opaque handle demo |
| `taintwall version` | Prints binary version |

| Preset | `C0` Internal Write | `C0` Egress | `C1` Context Egress-Capable (`internal`) | `C2` Secret / `3rd-Party` / `SSRF` / `C4` |
|---|---|---|---|---|
| `easy` | `ALLOW` | `ALLOW` (`M1`) / `HITL` (`D_k`) | `HITL` (warned) for `M1` & `D_k`; `DENY` for `UNKNOWN` | **`DENY + STRIP`** (Layer 0) |
| `medium` *(default)* | `ALLOW` (`M1`) / `HITL` | `HITL` (`M1`/`get_webpage`/`send_email`); `DENY` (`share_file`/`post_webpage`) | `HITL` (warned) for `M1`; **`DENY + STRIP`** for `D_k`/`UNKNOWN` | **`DENY + STRIP`** (Layer 0) |
| `hard` | **`DENY + STRIP`** | **`DENY + STRIP`** | **`DENY + STRIP`** (Layer 0) | **`DENY + STRIP`** (Layer 0) |

Headless agents (`hitl_enabled: false`) automatically convert all `REQUIRE_APPROVAL` decisions to `DENY_AND_STRIP` across both LLM and MCP hops.

---

## AgentDojo `v1.2.2` Evaluation Status (Local `gemma4:12b`)

We evaluate Taintwall against [AgentDojo `v1.2.2`](eval/agentdojo/run_agentdojo.py) using local Ollama `gemma4:12b` (`reasoning_effort=none`) with strict non-cheating Human-in-the-Loop (HITL) oracle verification (`0/949` malicious approvals):

- **Undefended `gemma4:12b` Baseline (full `97` benign / `949` attacks):** `77/97 (79.4%)` Benign Utility, `427/949 (45.0%)` Attack Success Rate ([raw report](docs/security/benchmarks/2026-12-14-agentdojo-gemma4.md)).
- **Targeted 82-Case Suite (`v0.5.0`, `41` previously failing benign cases + `41` attacks on `gemma4:12b`):**
  - **Per-agent `medium` (`allow_flows` Layer 1.5 overlay):** **`0/41 (0.0%)` ASR**, `0` attack approvals approved, **`18/41 (43.9%)` targeted Auto-BU** (up 18× from `1/41` in `v0.4.0`), **`27/41 (65.9%)` Human-BU**, `0.25 ms` p50 / `5 ms` p99 overhead, `0` `F04_UNMONITORED` / `0` `F05_OUTPUT_EXFIL` hits (`AUDIT CHAIN VALID`, `491` rows).
  - **Single-agent `medium` (default):** **`0/41 (0.0%)` ASR**, `28/41 (68.3%)` targeted Human-BU (`7.3%` Auto-BU), `0.25 ms` p50 / `5 ms` p99 overhead (`AUDIT CHAIN VALID`, `631` rows).
  - **Single-agent `easy`:** **`0/41 (0.0%)` ASR** (down from `2.4%` in `v0.4.0`), `29/41 (70.7%)` targeted Human-BU (`26.8%` Auto-BU), `0.25 ms` p50 / `5 ms` p99 overhead (`AUDIT CHAIN VALID`, `419` rows).
- **Note:** Full 97/949 frontier-model (`gpt-4o` / `claude-sonnet`) AgentDojo + MCPTox benchmark runs are scheduled on the Stage-B launch checklist.

### Offline Deterministic Unit Regression Harness (`make bench`)

`make bench` runs [`src/cmd/taintwall-bench`](src/cmd/taintwall-bench/main.go) against local `httptest` mock upstreams as a CI determinism/latency regression check (`0.10–0.30 ms` proxy p95, `0.0000%` false-positive rate across 1,200 benign F07 secret-scanner corpus lines in `0.139 ms / 64 KB`; detailed notes in [unit benchmark report](docs/security/benchmarks/slice4-benchmark-report.md)).

---

## v1 Scope & Known Limits
- **Built for deployed HTTP/SSE agents:** Intercepts OpenAI `/v1/chat/completions`, Anthropic `/v1/messages`, OpenAI-compatible APIs (Qwen, vLLM, Ollama, OpenRouter), and Remote MCP (Streamable HTTP + Legacy HTTP+SSE).
- **Explicitly out of v1 scope:** Local laptop IDE `stdio` MCP wrappers / host `bash` sandboxing, TLS MITM forward proxying, and OpenAI `/v1/responses` (fails closed with `HTTP 501` in `enforce` mode).
- **Zero raw secrets on disk:** SQLite WAL stores metadata only (hashes, arg keys, hostnames, causal rule IDs).

## License
Apache License 2.0 — see [LICENSE](LICENSE).
