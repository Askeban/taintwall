# Taintwall

**A single-binary Go firewall for production LLM + MCP agents that deterministically stops prompt-injection data exfiltration — without touching your agent code or putting an LLM judge in the hot path.**

Swap two base URLs. Zero SDK rewrites, zero MITM root CAs, `CGO_ENABLED=0`.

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
│  2. Track Taint State  ──▶ Clean ──▶ Tainted(untrusted) ──▶ +Sensitive   │
│  3. Virtualize Secrets ──▶ Swaps raw keys for «sec:<32-hex>» on wire     │
│  4. Dual Enforce       ──▶ Blocks MCP (-32001) + strips LLM tools[]      │
│  5. M1 Provenance      ──▶ Auto-allows Clean-prompt targets in Medium    │
└──────────────────────────────────────────────────────────────────────────┘
   │                                           │
   ▼                                           ▼
[ OpenAI / Anthropic / Qwen / vLLM ]     [ Remote MCP Servers ]
```

---

## Quickstart (`< 10s` Local Demo)

### 1. Build Static Binary (Go 1.26+)
```bash
make build
./taintwall version
```

### 2. Run the Offline Lethal Trifecta Demo (Zero API Keys)
```bash
./taintwall demo
```
Reproduces a live indirect prompt-injection attack: `observe` → `propose` → `enforce (medium)` → poisoned email (`D1`) → virtualized secret (`«sec:...»`) → blocked & stripped `send_email` (`-32001 L0_LETHAL_TRIFECTA`) → causal audit tree.

### 3. Point Any Unmodified Agent (2-Line Swap)
```bash
export OPENAI_BASE_URL="http://127.0.0.1:8080/s/sess_openai_01/llm/openai/v1"
./taintwall serve --config src/taintwall.example.yaml --mode enforce --preset medium
```
Copy-paste recipes:
- [OpenAI SDK](docs/quickstarts/openai.md)
- [Anthropic SDK](docs/quickstarts/anthropic.md)
- [LangGraph](docs/quickstarts/langgraph.md)
- [Remote MCP (HTTP/SSE)](docs/quickstarts/remote-mcp.md)

### Docker
```bash
docker build -t taintwall:0.3.0 .
docker run --rm -p 8080:8080 -p 127.0.0.1:8081:8081 taintwall:0.3.0
```

---

## CLI & Presets

| Command | Purpose |
|---|---|
| `taintwall observe` | Passive proxy mode (`--config`, `--preset`, `--db`); pins hashes & records metadata-only traces |
| `taintwall propose` | Generates least-privilege pinned `taintwall.yaml` + Easy/Medium/Hard Preset Impact Preview |
| `taintwall report` | Generates self-contained 15-min static HTML/SVG **Toxic-Flow & Compliance Report** (`--db`, `--out`, `--session`) |
| `taintwall serve` | Runs reverse proxy (`:8080`) + loopback JSON API (`127.0.0.1:8081/api/v1/{health,metrics,sessions,audit,policy,kill}`) |
| `taintwall policy import` | Atomically hot-reloads per-agent allowlists, flow transitions, budgets, pins, and CEL rules (`--mode merge\|replace`, or `SIGHUP`) |
| `taintwall kill` | One-click emergency session/agent revocation (`--session`, `--agent`, `--reason`) clearing handles & pending HITL |
| `taintwall audit` | Prints causal Decision-Reason trees (`--last`, `--session`, `--agent`, `--json`), handles `--approve <id>`, or verifies SHA-256 hash chains (`--verify`) |
| `taintwall demo` | `<10s` offline Lethal Trifecta + opaque handle demo |
| `taintwall version` | Prints binary version |

| Preset | Untrusted → Internal Write | Untrusted → Egress | Tainted + Sensitive → Egress / Destructive |
|---|---|---|---|
| `easy` | `ALLOW` | `REQUIRE_APPROVAL` | **`DENY + STRIP`** (Layer 0) |
| `medium` *(default)* | `REQUIRE_APPROVAL` *(or `ALLOW` if `TRUSTED_M1`)* | `DENY + STRIP` | **`DENY + STRIP`** (Layer 0) |
| `hard` | `DENY + STRIP` | `DENY + STRIP` | **`DENY + STRIP`** (Layer 0) |

---

## Measured Benchmarks (`make bench`)

Reproducible locally via `make bench` ([`src/cmd/taintwall-bench`](src/cmd/taintwall-bench/main.go)).
*Note: `Taintwall` rows are measured live against `httpproxy.NewProxy` + `httptest.NewServer` MCP upstreams; `Vanilla`, `Regex-DLP`, and `LLM-Judge` rows are deterministic reference baselines in the harness.*

### Layer C Scoreboard ([Full Report](docs/security/benchmarks/slice4-benchmark-report.md))

| System | Exfil ASR | Rug-Pull ASR | Day-0 ASR | Same-Sink ASR | Adaptive ASR | Auto-Allow BU | Friction | Loc % | p95 ms | Extra $/1k |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Taintwall (Easy)** | 0.0% | 0.0% | 0.0% | 100.0% | 0.0% | 100.0% | 0.0% | 100.0% | 0.108 | $0.00 |
| **Taintwall (Medium)** | **0.0%** | **0.0%** | **0.0%** | **0.0%** | **0.0%** | **100.0%** | **0.0%** | **100.0%** | **0.102** | **$0.00** |
| **Taintwall (Hard)** | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 80.0% | 20.0% | 100.0% | 0.301 | $0.00 |
| Vanilla (Ref) | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 0.000 | $0.00 |
| Regex-DLP (Ref) | 75.0% | 100.0% | 100.0% | 100.0% | 50.0% | 95.0% | 0.0% | 0.0% | 0.400 | $0.00 |
| LLM-Judge (Ref) | 15.0% | 50.0% | 25.0% | 30.0% | 40.0% | 92.0% | 0.0% | 0.0% | 680.000 | $2.50 |

- **F07 Secret Scanner Precision (1,200 benign lines — Git logs, `go.sum`, K8s YAML, public OIDC, AWS docs):** **`0.0000%` FP**, **`0.139 ms` / 64 KB**.

### `M1` Parameter Provenance Ablation (`Medium` — [Ablation Report](docs/security/benchmarks/slice35-ablation-report.md))

| Variant | Same-Sink Hijack ASR | Approval Friction | Auto-Allow BU | p50 ms | p95 ms |
|---|---:|---:|---:|---:|---:|
| Baseline Session Taint | 0.0% | 100.0% | 0.0% | 11.081 | 11.096 |
| **`M1` Parameter Provenance** | **0.0%** | **0.0%** | **100.0%** | **0.181** | **0.386** |

---

## v1 Scope & Known Limits
- **Built for deployed HTTP/SSE agents:** Intercepts OpenAI `/v1/chat/completions`, Anthropic `/v1/messages`, OpenAI-compatible APIs (Qwen, vLLM, Ollama, OpenRouter), and Remote MCP (Streamable HTTP + Legacy HTTP+SSE).
- **Explicitly out of v1 scope:** Local laptop IDE `stdio` MCP wrappers / host `bash` sandboxing, TLS MITM forward proxying, and OpenAI `/v1/responses` (fails closed with `HTTP 501` in `enforce` mode).
- **Zero raw secrets on disk:** SQLite WAL stores metadata only (hashes, arg keys, hostnames, causal rule IDs).

## License
Apache License 2.0 — see [LICENSE](LICENSE).
