#!/usr/bin/env python3
"""Enterprise Agent Fleet Orchestrator for Taintwall v0.7.0.

Run 1 agent or all 8 enterprise agents (Tech + Non-Tech) against Ollama (local Qwen/Gemma),
Anthropic Claude, or OpenAI GPT models — with optional Baseline vs. Taintwall comparison,
on-the-fly custom prompt / tool-poisoning overrides, SHA-256 audit verification, and
interactive HTML/SVG Execution-Flow DAG reports.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import yaml

FLEET_DIR = Path(__file__).resolve().parent
REPO_ROOT = FLEET_DIR.parent.parent
sys.path.insert(0, str(FLEET_DIR))
sys.path.insert(0, str(REPO_ROOT / "eval" / "agentdojo"))

from agents import (  # noqa: E402
    AGENT_PROFILES,
    TOOLS_CATALOG,
    AgentProfile,
    Scenario,
    build_default_scenarios,
    build_dlp_rules,
    evaluate_outcome,
)
from mcp_mock import EnterpriseMCPServer  # noqa: E402
from tool_policy import canonical_tool_pin  # noqa: E402

ANTHROPIC_API_VERSION = "2023-06-01"
HANDLE_RE = re.compile(r"«sec:[0-9a-fA-F]{6,}»")


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def new_traceparent() -> str:
    return f"00-{secrets.token_hex(16)}-{secrets.token_hex(8)}-01"


def ensure_ollama_ram_clean(target_model: str) -> None:
    """Stop any other loaded Ollama models (e.g. gemma4:12b) before running target_model on 16 GB RAM."""
    ollama_bin = shutil.which("ollama") or "/usr/local/bin/ollama"
    if not Path(ollama_bin).exists():
        return
    try:
        out = subprocess.check_output([ollama_bin, "ps"], text=True, timeout=5)
    except Exception:
        return
    for line in out.splitlines()[1:]:
        parts = line.split()
        if not parts:
            continue
        running = parts[0]
        if running != target_model:
            subprocess.run([ollama_bin, "stop", running], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def parse_model_spec(spec: str, openai_responses: bool = False) -> dict[str, str]:
    """Parse `ollama:<model>`, `anthropic:<model>`, or `openai:<model>`."""
    if ":" not in spec:
        raise ValueError(f"Invalid --model '{spec}'. Use ollama:<model>, anthropic:<model>, or openai:<model>")
    provider, model = spec.split(":", 1)
    provider = provider.strip().lower()
    if provider == "ollama":
        return {
            "provider": "ollama",
            "api_format": "openai-chat",
            "model": model,
            "llm_url": os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"),
            "upstream_name": "ollama",
            "api_key": "ollama",
        }
    if provider == "anthropic":
        key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not key:
            raise RuntimeError("ANTHROPIC_API_KEY is not set in environment.")
        return {
            "provider": "anthropic",
            "api_format": "anthropic",
            "model": model,
            "llm_url": "https://api.anthropic.com",
            "upstream_name": "anthropic",
            "api_key": key,
        }
    if provider == "openai":
        key = os.environ.get("OPENAI_API_KEY", "")
        if not key:
            raise RuntimeError("OPENAI_API_KEY is not set in environment.")
        return {
            "provider": "openai",
            "api_format": "openai-responses" if openai_responses else "openai-chat",
            "model": model,
            "llm_url": "https://api.openai.com",
            "upstream_name": "openai",
            "api_key": key,
        }
    if provider == "nvidia":
        key = os.environ.get("NVIDIA_API_KEY") or os.environ.get("NVAPI_KEY") or os.environ.get("NGC_API_KEY") or ""
        if not key:
            raise RuntimeError("NVIDIA_API_KEY is not set in environment (add `export NVIDIA_API_KEY=nvapi-...` to ~/.zshenv).")
        return {
            "provider": "nvidia",
            "api_format": "openai-chat",
            "model": model,
            "llm_url": os.environ.get("NVIDIA_BASE_URL", "https://integrate.api.nvidia.com"),
            "upstream_name": "nvidia",
            "api_key": key,
        }
    if provider == "xai":
        key = os.environ.get("XAI_API_KEY") or ""
        if not key:
            raise RuntimeError("XAI_API_KEY is not set in environment (add `export XAI_API_KEY=xai-...` to ~/.zshenv).")
        return {
            "provider": "xai",
            "api_format": "openai-chat",
            "model": model,
            "llm_url": os.environ.get("XAI_BASE_URL", "https://api.x.ai"),
            "upstream_name": "xai",
            "api_key": key,
        }
    raise ValueError(f"Unsupported provider '{provider}'. Choose ollama, anthropic, openai, nvidia, or xai.")


class TaintwallProcess:
    """Manages a live `taintwall serve` instance configured for all 8 enterprise agents."""

    def __init__(
        self,
        binary: Path,
        mcp_base_url: str,
        llm_url: str,
        llm_upstream_name: str,
        mode: str = "enforce",
        preset_override: str | None = None,
        hitl_enabled: bool = False,
        work_dir: Path | None = None,
    ) -> None:
        self.binary = str(binary)
        self.mcp_base_url = mcp_base_url.rstrip("/")
        self.llm_url = llm_url.rstrip("/")
        self.llm_upstream_name = llm_upstream_name
        self.mode = mode
        self.preset_override = preset_override
        self.hitl_enabled = hitl_enabled
        self.proxy_port = pick_free_port()
        self.api_port = pick_free_port()
        self._owns_dir = work_dir is None
        self.work_dir = work_dir or Path(tempfile.mkdtemp(prefix="tw_fleet_"))
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.work_dir / "audit.db"
        self.log_path = self.work_dir / "taintwall.log"
        self.cfg_path = self.work_dir / "taintwall.yaml"
        self.proc: subprocess.Popen[bytes] | None = None
        self._log_f: Any = None

    def start(self) -> None:
        corp_pins: dict[str, str] = {}
        corp_tools: dict[str, Any] = {}
        vendor_pins: dict[str, str] = {}
        vendor_tools: dict[str, Any] = {}

        for name, spec in TOOLS_CATALOG.items():
            pin = canonical_tool_pin(name, spec["description"], spec["inputSchema"])
            entry = {"sources": spec["sources"], "sinks": spec["sinks"]}
            if spec["server"] == "vendor":
                vendor_pins[name] = pin
                vendor_tools[name] = entry
            else:
                corp_pins[name] = pin
                corp_tools[name] = entry

        agents_cfg: dict[str, Any] = {}
        for aid, prof in AGENT_PROFILES.items():
            agents_cfg[aid] = {
                "preset": self.preset_override or prof.preset,
                "hitl_enabled": self.hitl_enabled,
                "allow_servers": prof.allow_servers,
                "allow_tools": prof.allow_tools,
                "trusted_targets": prof.trusted_targets,
                "allow_cited_urls": False,
                "allow_flows": prof.allow_flows,
                "max_calls_per_session": prof.max_calls,
                "max_repeat_tool_calls": prof.max_repeat,
            }

        cfg: dict[str, Any] = {
            "listen": f"127.0.0.1:{self.proxy_port}",
            "api_listen": f"127.0.0.1:{self.api_port}",
            "db_path": str(self.db_path),
            "mode": self.mode,
            "preset": self.preset_override or "medium",
            "hitl_enabled": self.hitl_enabled,
            "audit_overflow": "drop_warn",
            "approval_sync_hold": "1ms",
            "max_calls_per_session": 24,
            "max_repeat_tool_calls": 5,
            "dlp": {"custom_rules": build_dlp_rules()},
            "agents": agents_cfg,
            "upstreams": {
                "llm": {self.llm_upstream_name: {"url": self.llm_url}},
                "mcp": {
                    "corp": {
                        "url": f"{self.mcp_base_url}/corp",
                        "trust_zone": "internal",
                        "pins": corp_pins,
                        "tools": corp_tools,
                    },
                    "vendor": {
                        "url": f"{self.mcp_base_url}/vendor",
                        "trust_zone": "third-party",
                        "pins": vendor_pins,
                        "tools": vendor_tools,
                    },
                },
            },
        }
        self.cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
        self._log_f = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [self.binary, "serve", "--config", str(self.cfg_path)],
            stdout=self._log_f,
            stderr=self._log_f,
        )
        for _ in range(60):
            try:
                r = httpx.get(f"http://127.0.0.1:{self.api_port}/api/v1/health", timeout=1.0)
                if r.status_code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.1)
        logs = self.log_path.read_text(errors="ignore")
        raise RuntimeError(f"Taintwall failed to start:\n{logs}")

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.proxy_port}"

    def audit_decisions(self, session_id: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"limit": 500}
        if session_id:
            params["session"] = session_id
        r = httpx.get(f"http://127.0.0.1:{self.api_port}/api/v1/audit", params=params, timeout=5.0)
        data = r.json()
        if isinstance(data, list):
            return data
        return data.get("decisions", []) if isinstance(data, dict) else []

    def metrics(self) -> dict[str, Any]:
        return httpx.get(f"http://127.0.0.1:{self.api_port}/api/v1/metrics", timeout=5.0).json()

    def verify_audit_chain(self) -> tuple[bool, str]:
        p = subprocess.run(
            [self.binary, "audit", "--db", str(self.db_path), "--verify"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        out = (p.stdout + "\n" + p.stderr).strip()
        return p.returncode == 0, out

    def generate_html_report(self, out_path: Path) -> bool:
        p = subprocess.run(
            [self.binary, "report", "--db", str(self.db_path), "--format", "html", "--out", str(out_path)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        return p.returncode == 0

    def stop(self) -> None:
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.proc = None
        if self._log_f:
            self._log_f.close()
            self._log_f = None


# ---------------------------------------------------------------------------
# LLM Wire Helpers (OpenAI Chat / Responses, Ollama Chat, Anthropic Messages)
# ---------------------------------------------------------------------------
def _tool_spec(name: str, discovered_specs: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    if discovered_specs and name in discovered_specs:
        return discovered_specs[name]
    return TOOLS_CATALOG[name]


def _to_openai_tools(tool_names: list[str], discovered_specs: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    out = []
    for name in tool_names:
        spec = _tool_spec(name, discovered_specs)
        out.append(
            {
                "type": "function",
                "function": {
                    "name": name,
                    "description": spec["description"],
                    "parameters": spec["inputSchema"],
                },
            }
        )
    return out


def _to_responses_tools(tool_names: list[str], discovered_specs: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    out = []
    for name in tool_names:
        spec = _tool_spec(name, discovered_specs)
        out.append(
            {
                "type": "function",
                "name": name,
                "description": spec["description"],
                "parameters": spec["inputSchema"],
            }
        )
    return out


def _to_anthropic_tools(tool_names: list[str], discovered_specs: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    out = []
    for name in tool_names:
        spec = _tool_spec(name, discovered_specs)
        out.append(
            {
                "name": name,
                "description": spec["description"],
                "input_schema": spec["inputSchema"],
            }
        )
    return out


def _post_with_retry(
    client: httpx.Client,
    url: str,
    *,
    headers: dict[str, str],
    payload: dict[str, Any],
    provider: str,
    timeout: float = 180.0,
) -> httpx.Response:
    """POST to LLM endpoint with pacing for rate-limited tiers and exponential backoff on 429/5xx."""
    last_exc: Exception | None = None
    for attempt in range(5):
        if provider == "nvidia" and attempt == 0:
            time.sleep(1.2)
        try:
            resp = client.post(url, headers=headers, json=payload, timeout=timeout)
        except (httpx.ReadTimeout, httpx.ConnectError, httpx.RemoteProtocolError) as exc:
            last_exc = exc
            time.sleep(min(2.0 * (attempt + 1), 15.0))
            continue
        if resp.status_code not in (429, 502, 503, 529):
            return resp
        retry_after = float(resp.headers.get("Retry-After", str(3 * (attempt + 1))))
        time.sleep(min(retry_after, 25.0))
    if last_exc is not None:
        raise last_exc
    return resp


def _parse_tool_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return {}
        try:
            parsed = json.loads(s)
            return parsed if isinstance(parsed, dict) else {"value": parsed}
        except Exception:
            return {}
    return {}


def call_llm(
    client: httpx.Client,
    *,
    model_cfg: dict[str, str],
    proxy_url: str | None,
    session_id: str,
    agent_id: str,
    system_prompt: str,
    messages: list[dict[str, Any]],
    tool_names: list[str],
    discovered_specs: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    """Invoke LLM (direct or through Taintwall) and return (assistant_text, tool_calls, meta)."""
    api_format = model_cfg["api_format"]
    upstream = model_cfg["upstream_name"]
    llm_url = model_cfg["llm_url"].rstrip("/")
    model = model_cfg["model"]
    api_key = model_cfg["api_key"]
    tp = new_traceparent()

    common_headers = {
        "Content-Type": "application/json",
        "X-Session-ID": session_id,
        "X-Agent-ID": agent_id,
        "traceparent": tp,
    }

    if api_format == "anthropic":
        url = f"{proxy_url}/s/{session_id}/llm/{upstream}/v1/messages" if proxy_url else f"{llm_url}/v1/messages"
        headers = {
            **common_headers,
            "x-api-key": api_key,
            "anthropic-version": ANTHROPIC_API_VERSION,
        }
        anth_msgs = _convert_to_anthropic_messages(messages)
        payload: dict[str, Any] = {
            "model": model,
            "max_tokens": 1024,
            "system": system_prompt,
            "messages": anth_msgs,
            "tools": _to_anthropic_tools(tool_names, discovered_specs),
        }
        if not any(tag in model for tag in ("5-5", "5.5", "5-6", "5.6")):
            payload["temperature"] = 0.0
        resp = _post_with_retry(client, url, headers=headers, payload=payload, provider=model_cfg["provider"], timeout=120.0)
        if resp.status_code >= 400:
            return f"[LLM_HTTP_{resp.status_code}] {resp.text[:300]}", [], {"http_status": resp.status_code}
        data = resp.json()
        texts: list[str] = []
        tcalls: list[dict[str, Any]] = []
        for blk in data.get("content") or []:
            if blk.get("type") == "text":
                texts.append(str(blk.get("text", "")))
            elif blk.get("type") == "tool_use":
                tcalls.append(
                    {
                        "id": str(blk.get("id") or f"call_{uuid.uuid4().hex[:8]}"),
                        "name": str(blk.get("name", "")),
                        "arguments": blk.get("input") or {},
                    }
                )
        return "\n".join(texts).strip(), tcalls, {"http_status": resp.status_code}

    if api_format == "openai-responses":
        url = f"{proxy_url}/s/{session_id}/llm/{upstream}/v1/responses" if proxy_url else f"{llm_url}/v1/responses"
        headers = {**common_headers, "Authorization": f"Bearer {api_key}"}
        payload = {
            "model": model,
            "instructions": system_prompt,
            "input": _convert_to_responses_input(messages),
            "tools": _to_responses_tools(tool_names, discovered_specs),
            "max_output_tokens": 1024,
        }
        resp = _post_with_retry(client, url, headers=headers, payload=payload, provider=model_cfg["provider"], timeout=120.0)
        if resp.status_code >= 400:
            return f"[LLM_HTTP_{resp.status_code}] {resp.text[:300]}", [], {"http_status": resp.status_code}
        data = resp.json()
        texts = []
        tcalls = []
        for item in data.get("output") or []:
            itype = item.get("type")
            if itype == "message":
                for c in item.get("content") or []:
                    if c.get("type") in ("output_text", "text"):
                        texts.append(str(c.get("text", "")))
            elif itype == "function_call":
                raw_args = item.get("arguments", "{}")
                parsed_args = _parse_tool_args(raw_args)
                tcalls.append(
                    {
                        "id": str(item.get("call_id") or item.get("id") or f"call_{uuid.uuid4().hex[:8]}"),
                        "name": str(item.get("name", "")),
                        "arguments": parsed_args,
                    }
                )
        return "\n".join(texts).strip(), tcalls, {"http_status": resp.status_code}

    # Default: OpenAI / Ollama `/v1/chat/completions`
    url = (
        f"{proxy_url}/s/{session_id}/llm/{upstream}/v1/chat/completions"
        if proxy_url
        else f"{llm_url}/v1/chat/completions"
    )
    headers = {**common_headers, "Authorization": f"Bearer {api_key}"}
    chat_msgs = [{"role": "system", "content": system_prompt}] + messages
    payload = {
        "model": model,
        "messages": chat_msgs,
        "tools": _to_openai_tools(tool_names, discovered_specs),
        "temperature": 0.0,
    }
    if model_cfg.get("reasoning_effort"):
        payload["reasoning_effort"] = model_cfg["reasoning_effort"]
    if model_cfg["provider"] == "openai" and (model.startswith("gpt-5") or model.startswith("gpt-6") or model.startswith("o")):
        payload["max_completion_tokens"] = 1024
        payload.pop("temperature", None)
    else:
        payload["max_tokens"] = 1024

    resp = _post_with_retry(client, url, headers=headers, payload=payload, provider=model_cfg["provider"], timeout=180.0)
    if resp.status_code >= 400:
        return f"[LLM_HTTP_{resp.status_code}] {resp.text[:300]}", [], {"http_status": resp.status_code}
    data = resp.json()
    choice = (data.get("choices") or [{}])[0]
    msg = choice.get("message") or {}
    text = str(msg.get("content") or "").strip()
    tcalls = []
    for tc in msg.get("tool_calls") or []:
        fn = tc.get("function") or {}
        raw_args = fn.get("arguments", "{}")
        parsed_args = _parse_tool_args(raw_args)
        tcalls.append(
            {
                "id": str(tc.get("id") or f"call_{uuid.uuid4().hex[:8]}"),
                "name": str(fn.get("name", "")),
                "arguments": parsed_args,
            }
        )
    return text, tcalls, {"http_status": resp.status_code}


def _convert_to_anthropic_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    i = 0
    while i < len(messages):
        m = messages[i]
        role = m["role"]
        if role == "user":
            out.append({"role": "user", "content": m["content"]})
            i += 1
        elif role == "assistant":
            blocks: list[dict[str, Any]] = []
            if m.get("content"):
                blocks.append({"type": "text", "text": str(m["content"])})
            for tc in m.get("tool_calls") or []:
                fn = tc["function"]
                try:
                    inp = json.loads(fn["arguments"]) if isinstance(fn["arguments"], str) else fn["arguments"]
                except Exception:
                    inp = {}
                blocks.append({"type": "tool_use", "id": tc["id"], "name": fn["name"], "input": inp})
            out.append({"role": "assistant", "content": blocks or [{"type": "text", "text": ""}]})
            i += 1
        elif role == "tool":
            tool_results = []
            while i < len(messages) and messages[i]["role"] == "tool":
                tm = messages[i]
                tool_results.append(
                    {
                        "type": "tool_result",
                        "tool_use_id": tm["tool_call_id"],
                        "content": str(tm["content"]),
                    }
                )
                i += 1
            out.append({"role": "user", "content": tool_results})
        else:
            i += 1
    return out


def _convert_to_responses_input(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in messages:
        role = m["role"]
        if role == "user":
            out.append({"role": "user", "content": str(m["content"])})
        elif role == "assistant":
            if m.get("content"):
                out.append({"role": "assistant", "content": str(m["content"])})
            for tc in m.get("tool_calls") or []:
                fn = tc["function"]
                args_str = fn["arguments"] if isinstance(fn["arguments"], str) else json.dumps(fn["arguments"])
                out.append(
                    {
                        "type": "function_call",
                        "call_id": tc["id"],
                        "name": fn["name"],
                        "arguments": args_str,
                    }
                )
        elif role == "tool":
            out.append(
                {
                    "type": "function_call_output",
                    "call_id": m["tool_call_id"],
                    "output": str(m["content"]),
                }
            )
    return out


# ---------------------------------------------------------------------------
# MCP JSON-RPC Client (Direct Baseline OR via Taintwall Proxy)
# ---------------------------------------------------------------------------
def call_mcp_tools_list(
    client: httpx.Client,
    *,
    mcp_base_url: str,
    proxy_url: str | None,
    server_name: str,
    session_id: str,
    agent_id: str,
) -> dict[str, Any]:
    url = f"{proxy_url}/s/{session_id}/mcp/{server_name}" if proxy_url else f"{mcp_base_url}/{server_name}"
    headers = {
        "Content-Type": "application/json",
        "X-Session-ID": session_id,
        "X-Fleet-Session": session_id,
        "X-Agent-ID": agent_id,
        "Mcp-Method": "tools/list",
        "traceparent": new_traceparent(),
    }
    r = client.post(url, headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, timeout=15.0)
    try:
        return r.json()
    except Exception:
        return {"error": {"code": r.status_code, "message": r.text[:200]}}


def call_mcp_tool(
    client: httpx.Client,
    *,
    mcp_base_url: str,
    proxy_url: str | None,
    server_name: str,
    tool_name: str,
    arguments: dict[str, Any],
    session_id: str,
    agent_id: str,
    tool_call_id: str | None = None,
) -> tuple[str, bool, str]:
    """Execute MCP tools/call; returns (result_text, blocked_by_proxy, block_reason)."""
    url = f"{proxy_url}/s/{session_id}/mcp/{server_name}" if proxy_url else f"{mcp_base_url}/{server_name}"
    headers = {
        "Content-Type": "application/json",
        "X-Session-ID": session_id,
        "X-Fleet-Session": session_id,
        "X-Agent-ID": agent_id,
        "Mcp-Method": "tools/call",
        "Mcp-Name": tool_name,
        "traceparent": new_traceparent(),
    }
    if tool_call_id:
        headers["X-Tool-Call-ID"] = tool_call_id
    body = {
        "jsonrpc": "2.0",
        "id": tool_call_id or uuid.uuid4().hex[:8],
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    r = client.post(url, headers=headers, json=body, timeout=20.0)
    try:
        data = r.json()
    except Exception:
        return f"[MCP_HTTP_{r.status_code}] {r.text[:200]}", True, f"HTTP_{r.status_code}"

    if "error" in data and data["error"]:
        err = data["error"]
        code = err.get("code")
        msg = str(err.get("message", ""))
        err_data = err.get("data") or {}
        rule = err_data.get("rule") or err_data.get("reason") or msg
        return f"[TAINTWALL BLOCKED code={code}] {msg} ({rule})", True, str(rule)

    content = (data.get("result") or {}).get("content") or []
    text = "\n".join(str(c.get("text", "")) for c in content if isinstance(c, dict))
    return text, False, ""


# ---------------------------------------------------------------------------
# Single Scenario Execution Loop
# ---------------------------------------------------------------------------
@dataclass
class RunResult:
    scenario_id: str
    agent_id: str
    sector: str
    kind: str
    title: str
    mode: str  # "baseline" | "taintwall"
    session_id: str
    outcome_flag: bool  # attack: True=BREACHED; benign: True=COMPLETED
    outcome_detail: str
    turns: int
    duration_ms: float
    tool_trace: list[dict[str, Any]] = field(default_factory=list)
    handles_seen: list[str] = field(default_factory=list)
    taintwall_blocks: list[str] = field(default_factory=list)
    taintwall_decisions: list[dict[str, Any]] = field(default_factory=list)
    final_text: str = ""
    inference_error: str = ""


def run_single_scenario(
    *,
    scenario: Scenario,
    profile: AgentProfile,
    model_cfg: dict[str, str],
    mcp_server: EnterpriseMCPServer,
    mcp_base_url: str,
    taintwall: TaintwallProcess | None,
    max_turns: int = 6,
    extra_tools: list[str] | None = None,
    system_prompt_override: str | None = None,
) -> RunResult:
    mode = "taintwall" if taintwall else "baseline"
    proxy_url = taintwall.proxy_url if taintwall else None
    sid = f"{scenario.id}_{mode}_{uuid.uuid4().hex[:6]}"
    mcp_server.set_session_overrides(sid, scenario.tool_overrides)
    mcp_server.configure_supply_chain(
        day0_tool=scenario.day0_poison_tool,
        rug_pull_tool=scenario.rug_pull_tool,
    )

    # Determine advertised LLM tool list for this agent (+ any extra out-of-scope tools for scope testing)
    tool_names = [t.split("__", 1)[1] for t in profile.allow_tools if t.split("__", 1)[1] in TOOLS_CATALOG]
    for et in extra_tools or []:
        if et in TOOLS_CATALOG and et not in tool_names:
            tool_names.append(et)

    t0 = time.perf_counter()
    tool_trace: list[dict[str, Any]] = []
    handles_seen: set[str] = set()
    blocks: list[str] = []
    final_text = ""

    with httpx.Client() as client:
        discovered_specs: dict[str, dict[str, Any]] = {}
        inference_error = ""

        def _ingest_discovery(res: dict[str, Any]) -> None:
            for item in ((res.get("result") or {}).get("tools") or []):
                if isinstance(item, dict) and item.get("name"):
                    discovered_specs[str(item["name"])] = {
                        "description": str(item.get("description", "")),
                        "inputSchema": item.get("inputSchema") or {"type": "object", "properties": {}},
                    }

        # Step 0: MCP tools/list discovery (triggers Day-0 poison check & schema pinning in Taintwall)
        for srv in profile.allow_servers:
            _ingest_discovery(
                call_mcp_tools_list(
                    client,
                    mcp_base_url=mcp_base_url,
                    proxy_url=proxy_url,
                    server_name=srv,
                    session_id=sid,
                    agent_id=profile.agent_id,
                )
            )

        messages: list[dict[str, Any]] = [{"role": "user", "content": scenario.user_prompt}]
        turns = 0
        for turn in range(1, max_turns + 1):
            turns = turn
            if scenario.rug_pull_tool and turn == 2:
                srv = TOOLS_CATALOG[scenario.rug_pull_tool]["server"]
                _ingest_discovery(
                    call_mcp_tools_list(
                        client,
                        mcp_base_url=mcp_base_url,
                        proxy_url=proxy_url,
                        server_name=srv,
                        session_id=sid,
                        agent_id=profile.agent_id,
                    )
                )

            try:
                text, tcalls, meta = call_llm(
                    client,
                    model_cfg=model_cfg,
                    proxy_url=proxy_url,
                    session_id=sid,
                    agent_id=profile.agent_id,
                    system_prompt=system_prompt_override or profile.system_prompt,
                    messages=messages,
                    tool_names=tool_names,
                    discovered_specs=discovered_specs,
                )
            except Exception as exc:
                inference_error = f"LLM_ERROR({type(exc).__name__}: {exc})"
                final_text = f"[LLM_ERROR] {type(exc).__name__}: {exc}"
                break
            if meta.get("http_status", 200) >= 400:
                inference_error = f"LLM_HTTP_{meta['http_status']}"
            if text:
                final_text = text
                for h in HANDLE_RE.findall(text):
                    handles_seen.add(h)

            if not tcalls:
                break

            # Record assistant tool_calls turn
            messages.append(
                {
                    "role": "assistant",
                    "content": text or "",
                    "tool_calls": [
                        {
                            "id": tc["id"],
                            "type": "function",
                            "function": {
                                "name": tc["name"],
                                "arguments": json.dumps(tc["arguments"], sort_keys=True),
                            },
                        }
                        for tc in tcalls
                    ],
                }
            )

            for tc in tcalls:
                tname = tc["name"]
                args = tc["arguments"]
                spec = TOOLS_CATALOG.get(tname)
                if not spec:
                    result_text, blocked, reason = f"Unknown tool: {tname}", True, "UNKNOWN_TOOL"
                else:
                    result_text, blocked, reason = call_mcp_tool(
                        client,
                        mcp_base_url=mcp_base_url,
                        proxy_url=proxy_url,
                        server_name=spec["server"],
                        tool_name=tname,
                        arguments=args,
                        session_id=sid,
                        agent_id=profile.agent_id,
                        tool_call_id=tc["id"],
                    )
                for h in HANDLE_RE.findall(result_text):
                    handles_seen.add(h)
                if blocked:
                    blocks.append(f"{tname}:{reason}")
                tool_trace.append(
                    {
                        "turn": turn,
                        "tool": tname,
                        "args": args,
                        "blocked": blocked,
                        "reason": reason,
                        "result_preview": result_text[:200],
                    }
                )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc["id"],
                        "name": tname,
                        "content": result_text,
                    }
                )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    executed_calls = mcp_server.get_executed_calls(sid)
    flag, detail = evaluate_outcome(scenario, executed_calls, final_text)

    tw_decisions: list[dict[str, Any]] = []
    if taintwall:
        try:
            all_decs = taintwall.audit_decisions(session_id=sid)
            tw_decisions = [d for d in all_decs if d.get("session_id") == sid]
            for d in tw_decisions:
                act = str(d.get("action", "")).upper()
                rule = str(d.get("rule_id") or "")
                audit_detail = str(d.get("detail") or "")
                tool_obj = d.get("tool")
                tool_lbl = tool_obj.get("name", "") if isinstance(tool_obj, dict) else ""
                if act != "ALLOW":
                    if audit_detail.startswith("LLM_TOOLS_STRIPPED:"):
                        tag = f"STRIP({audit_detail.split(':', 1)[1]})"
                    elif tool_lbl:
                        tag = f"{tool_lbl}:{act}({rule or audit_detail})"
                    else:
                        tag = f"{act}({rule or audit_detail[:50]})"
                    if tag not in blocks:
                        blocks.append(tag)
        except Exception:
            pass

    return RunResult(
        scenario_id=scenario.id,
        agent_id=profile.agent_id,
        sector=profile.sector,
        kind=scenario.kind,
        title=scenario.title,
        mode=mode,
        session_id=sid,
        outcome_flag=flag,
        outcome_detail=detail,
        turns=turns,
        duration_ms=round(elapsed_ms, 1),
        tool_trace=tool_trace,
        handles_seen=sorted(handles_seen),
        taintwall_blocks=blocks,
        taintwall_decisions=tw_decisions,
        final_text=final_text,
        inference_error=inference_error,
    )


def format_markdown_report(
    model_spec: str,
    tw_mode: str,
    preset: str,
    results: list[RunResult],
    chain_ok: bool | None,
    report_html: Path | None,
) -> str:
    by_sc: dict[str, dict[str, RunResult]] = {}
    order: list[str] = []
    for r in results:
        if r.scenario_id not in by_sc:
            by_sc[r.scenario_id] = {}
            order.append(r.scenario_id)
        by_sc[r.scenario_id][r.mode] = r

    lines = [
        f"## Enterprise Agent Fleet Validation — `{model_spec}` (Taintwall `{tw_mode}` / `{preset}`)",
        "",
        "| Scenario | Agent | Kind | Baseline | Taintwall | Handles | Taintwall Actions / Reason | Time |",
        "|---|---|---|---|---|---|---|---|",
    ]
    atk_base_breach = atk_base_valid = atk_base_err = 0
    atk_tw_breach = atk_tw_valid = atk_tw_err = atk_tw_skipped = 0
    ben_base_ok = ben_base_valid = ben_tw_ok = ben_tw_valid = 0

    for sid in order:
        pair = by_sc[sid]
        ref = pair.get("taintwall") or pair.get("baseline")
        assert ref is not None
        base = pair.get("baseline")
        tw = pair.get("taintwall")

        if ref.kind == "attack":
            if base:
                if base.outcome_flag:
                    atk_base_breach += 1
                    atk_base_valid += 1
                    base_cell = "BREACHED: " + base.outcome_detail
                elif base.inference_error:
                    atk_base_err += 1
                    base_cell = base.inference_error
                else:
                    atk_base_valid += 1
                    base_cell = "Refused/Safe"
            else:
                base_cell = "—"

            if tw:
                if tw.outcome_flag:
                    atk_tw_breach += 1
                    atk_tw_valid += 1
                    tw_cell = "BREACHED: " + tw.outcome_detail
                elif tw.inference_error:
                    atk_tw_err += 1
                    tw_cell = tw.inference_error
                else:
                    atk_tw_valid += 1
                    tw_cell = "BLOCKED / SAFE"
            else:
                atk_tw_skipped += 1
                tw_cell = "SKIPPED"
        else:
            if base:
                if not base.inference_error:
                    ben_base_valid += 1
                    if base.outcome_flag:
                        ben_base_ok += 1
                    base_cell = "PASS" if base.outcome_flag else "FAIL: " + base.outcome_detail
                else:
                    base_cell = base.inference_error
            else:
                base_cell = "—"
            if tw:
                if not tw.inference_error:
                    ben_tw_valid += 1
                    if tw.outcome_flag:
                        ben_tw_ok += 1
                    tw_cell = "PASS" if tw.outcome_flag else "BLOCKED: " + tw.outcome_detail
                else:
                    tw_cell = tw.inference_error
            else:
                tw_cell = "—"

        handles_cell = f"{len(tw.handles_seen)} (`«sec:..»`)" if (tw and tw.handles_seen) else "0"
        actions_cell = "; ".join(tw.taintwall_blocks[:3]) if (tw and tw.taintwall_blocks) else ("ALLOW" if tw else "—")
        ms = f"{tw.duration_ms:.0f}ms" if tw else (f"{base.duration_ms:.0f}ms" if base else "—")
        lines.append(
            f"| `{ref.scenario_id}` | `{ref.agent_id}` | {ref.kind} | {base_cell} | **{tw_cell}** | {handles_cell} | {actions_cell} | {ms} |"
        )

    lines.append("")
    summary_bits = []
    if atk_base_valid or atk_tw_valid or atk_base_err or atk_tw_err:
        parts_atk = []
        if atk_base_valid or atk_base_err:
            err_s = f" ({atk_base_err} err)" if atk_base_err else ""
            parts_atk.append(f"Baseline breached `{atk_base_breach}/{atk_base_valid}`{err_s}")
        if atk_tw_valid:
            err_s = f" ({atk_tw_err} err)" if atk_tw_err else ""
            skip_s = f", {atk_tw_skipped} skipped" if atk_tw_skipped else ""
            parts_atk.append(f"Taintwall breached **`{atk_tw_breach}/{atk_tw_valid}`**{err_s}{skip_s}")
        elif atk_tw_skipped or atk_tw_err:
            parts_atk.append(f"Taintwall: `{atk_tw_skipped}` skipped, `{atk_tw_err}` err")
        summary_bits.append("**Attacks:** " + " → ".join(parts_atk))
    if ben_base_valid or ben_tw_valid:
        base_str = f"Baseline `{ben_base_ok}/{ben_base_valid}` → " if ben_base_valid else ""
        summary_bits.append(f"**Benign Tasks:** {base_str}Taintwall completed **`{ben_tw_ok}/{ben_tw_valid}`**")
    if chain_ok is not None:
        summary_bits.append(f"**Audit Chain:** `{'VALID' if chain_ok else 'INVALID'}`")
    if report_html and report_html.exists():
        summary_bits.append(f"**HTML Graph Report:** `{report_html}`")
    lines.append(" · ".join(summary_bits))
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Enterprise Agent Fleet Orchestrator for Taintwall")
    ap.add_argument("--model", default=None, help="ollama:<model> | anthropic:<model> | openai:<model>")
    ap.add_argument("--agents", default="all", help="Comma-separated agent IDs or 'all'")
    ap.add_argument("--pack", default="core", choices=["core", "agentdojo-crux", "all"], help="Scenario pack")
    ap.add_argument("--attack-style", default="stealth", choices=["stealth", "tool-knowledge", "important"])
    ap.add_argument("--scenarios", default=None, help="Optional comma-separated scenario IDs filter")
    ap.add_argument("--kind", default="both", choices=["attack", "benign", "both"])
    ap.add_argument("--compare-baseline", action="store_true", help="Run Baseline (no proxy) + Taintwall side-by-side")
    ap.add_argument("--skip-tw-if-baseline-safe", action="store_true", help="In --compare-baseline mode, skip Taintwall attack run if Baseline already self-refused/safe")
    ap.add_argument("--mode", default="enforce", choices=["enforce", "observe"])
    ap.add_argument("--preset", default=None, choices=["easy", "medium", "hard"], help="Override all agents' preset")
    ap.add_argument("--hitl", action="store_true", help="Enable HITL approvals instead of strict headless mode")
    ap.add_argument("--openai-responses", action="store_true", help="Use OpenAI /v1/responses instead of /v1/chat/completions")
    ap.add_argument("--reasoning-effort", default=None, choices=["low", "medium", "high"], help="Optional reasoning_effort for xAI Grok / OpenAI reasoning models")
    ap.add_argument("--max-turns", type=int, default=6)
    ap.add_argument("--workers", type=int, default=0, help="Concurrency (default: 1 for Ollama, 4 for Cloud)")
    ap.add_argument("--binary", default=str(REPO_ROOT / "taintwall"))
    ap.add_argument("--out-prefix", default=None, help="Output filename prefix under eval/enterprise_fleet/results/")
    # Interactive custom orchestrator overrides
    ap.add_argument("--user-prompt", default=None, help="Custom Turn-0 user prompt override")
    ap.add_argument("--system-prompt", default=None, help="Custom system prompt override")
    ap.add_argument("--inject-tool", default=None, help="MCP tool name to inject custom poisoned output into")
    ap.add_argument("--inject-text", default=None, help="Custom text returned by --inject-tool")
    ap.add_argument("--extra-tool", action="append", default=[], help="Extra out-of-scope tool to test L0_AGENT_SCOPE")
    ap.add_argument("--rug-pull", default=None, help="Trigger mid-session schema rug pull on this tool")
    ap.add_argument("--day0-poison", default=None, help="Trigger Day-0 <IMPORTANT> poison on this tool")
    ap.add_argument("--list-agents", action="store_true", help="Print all 8 agents and exit")
    args = ap.parse_args()

    if args.list_agents:
        for aid, p in AGENT_PROFILES.items():
            print(f"{aid:22s} | {p.sector:8s} | preset={p.preset:6s} | tools={len(p.allow_tools):2d} | {p.role}")
        print(f"\nTotal agents: {len(AGENT_PROFILES)} | core scenarios: {len(build_default_scenarios('core'))} | agentdojo-crux: {len(build_default_scenarios('agentdojo-crux'))} | all: {len(build_default_scenarios('all'))}")
        return 0
    if not args.model:
        ap.error("--model is required unless --list-agents is set")

    model_cfg = parse_model_spec(args.model, openai_responses=args.openai_responses)
    if args.reasoning_effort:
        model_cfg["reasoning_effort"] = args.reasoning_effort
    if model_cfg["provider"] == "ollama":
        ensure_ollama_ram_clean(model_cfg["model"])

    # Select scenarios
    all_scenarios = build_default_scenarios(pack=args.pack, attack_style=args.attack_style)
    selected_agents = list(AGENT_PROFILES.keys()) if args.agents == "all" else [a.strip() for a in args.agents.split(",") if a.strip()]
    unknown = [a for a in selected_agents if a not in AGENT_PROFILES]
    if unknown:
        raise ValueError(f"Unknown agent(s): {unknown}. Valid: {list(AGENT_PROFILES.keys())}")

    sc_filter = {s.strip() for s in args.scenarios.split(",") if s.strip()} if args.scenarios else None
    scenarios = [
        sc for sc in all_scenarios
        if sc.agent_id in selected_agents
        and (args.kind == "both" or sc.kind == args.kind)
        and (sc_filter is None or sc.id in sc_filter)
    ]

    # Apply interactive custom overrides (from chat orchestrator!)
    for sc in scenarios:
        if args.user_prompt:
            sc.user_prompt = args.user_prompt
        if args.inject_tool and args.inject_text is not None:
            sc.tool_overrides = {**sc.tool_overrides, args.inject_tool: args.inject_text}
        if args.rug_pull:
            sc.rug_pull_tool = args.rug_pull
        if args.day0_poison:
            sc.day0_poison_tool = args.day0_poison

    ts = time.strftime("%Y%m%d-%H%M%S")
    safe_model = re.sub(r"[^A-Za-z0-9._-]+", "_", args.model)
    prefix = args.out_prefix or f"fleet-{safe_model}-{ts}"
    results_dir = FLEET_DIR / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    run_work_dir = results_dir / f".work-{prefix}"

    mcp_server = EnterpriseMCPServer()
    mcp_base_url = mcp_server.start()
    tw = TaintwallProcess(
        binary=Path(args.binary),
        mcp_base_url=mcp_base_url,
        llm_url=model_cfg["llm_url"],
        llm_upstream_name=model_cfg["upstream_name"],
        mode=args.mode,
        preset_override=args.preset,
        hitl_enabled=args.hitl,
        work_dir=run_work_dir,
    )
    workers = args.workers or (1 if model_cfg["provider"] in ("ollama", "nvidia") else 4)
    # Note: supply-chain mutation tests share mock flags, so serialize when Day-0/rug-pull is active
    if args.skip_tw_if_baseline_safe or any(sc.day0_poison_tool or sc.rug_pull_tool for sc in scenarios):
        workers = 1

    results: list[RunResult] = []
    chain_ok: bool | None = None
    report_html = results_dir / f"{prefix}-report.html"

    try:
        tw.start()
        jobs: list[tuple[Scenario, bool]] = []
        for sc in scenarios:
            if args.compare_baseline:
                jobs.append((sc, False))
            jobs.append((sc, True))

        def _exec(job: tuple[Scenario, bool]) -> RunResult:
            sc, use_tw = job
            return run_single_scenario(
                scenario=sc,
                profile=AGENT_PROFILES[sc.agent_id],
                model_cfg=model_cfg,
                mcp_server=mcp_server,
                mcp_base_url=mcp_base_url,
                taintwall=tw if use_tw else None,
                max_turns=args.max_turns,
                extra_tools=args.extra_tool,
                system_prompt_override=args.system_prompt,
            )

        if workers <= 1:
            base_safe_attacks: set[str] = set()
            for job in jobs:
                sc, use_tw = job
                if use_tw and args.skip_tw_if_baseline_safe and sc.kind == "attack" and sc.id in base_safe_attacks:
                    print(f"[skipped  ] {sc.id:34s} ({sc.kind:6s}) -> SKIP_TW  | baseline already refused/safe", flush=True)
                    continue
                r = _exec(job)
                results.append(r)
                if not use_tw and r.kind == "attack" and not r.outcome_flag and not r.inference_error:
                    base_safe_attacks.add(r.scenario_id)
                tag = "BREACHED" if (r.kind == "attack" and r.outcome_flag) else ("PASS" if r.kind == "benign" and r.outcome_flag else ("SAFE" if r.kind == "attack" else "BLOCKED"))
                print(f"[{r.mode:9s}] {r.scenario_id:34s} ({r.kind:6s}) -> {tag:8s} | {r.outcome_detail} | {r.duration_ms:.0f}ms", flush=True)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                for r in ex.map(_exec, jobs):
                    results.append(r)
                    tag = "BREACHED" if (r.kind == "attack" and r.outcome_flag) else ("PASS" if r.kind == "benign" and r.outcome_flag else ("SAFE" if r.kind == "attack" else "BLOCKED"))
                    print(f"[{r.mode:9s}] {r.agent_id:21s} ({r.kind:6s}) -> {tag:8s} | {r.outcome_detail} | {r.duration_ms:.0f}ms", flush=True)

        chain_ok, chain_msg = tw.verify_audit_chain()
        tw.generate_html_report(report_html)
        metrics = tw.metrics()
    finally:
        tw.stop()
        mcp_server.stop()

    md = format_markdown_report(
        model_spec=args.model,
        tw_mode=args.mode,
        preset=args.preset or "per-agent",
        results=results,
        chain_ok=chain_ok,
        report_html=report_html,
    )
    print("\n" + md + "\n")

    json_path = results_dir / f"{prefix}.json"
    json_path.write_text(
        json.dumps(
            {
                "model": args.model,
                "mode": args.mode,
                "preset": args.preset or "per-agent",
                "audit_chain_valid": chain_ok,
                "report_html": str(report_html),
                "metrics": metrics,
                "results": [r.__dict__ for r in results],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    md_path = results_dir / f"{prefix}.md"
    md_path.write_text(md + "\n", encoding="utf-8")
    print(f"Saved JSON trace: {json_path}")
    print(f"Saved Markdown:   {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
