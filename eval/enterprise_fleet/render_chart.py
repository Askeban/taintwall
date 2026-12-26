#!/usr/bin/env python3
"""Render dark-theme SVG benchmark chart for the 12-Model / 12-Agent Enterprise Fleet evaluation."""
from __future__ import annotations

from html import escape
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

# Verified measured data (Baseline breach % -> Taintwall 0.0% in strict headless / enforced mode)
BARS: list[tuple[str, str, float, str]] = [
    ("NVIDIA Nemotron 3.5 Lightning 30B", "12-Agent Fleet", 90.0, "18/20 -> 0/20"),
    ("Local Qwen 2.5 7B (Ollama)", "8-Agent Core", 87.5, "7/8 -> 0/8"),
    ("NVIDIA Nemotron 3.5 Super 120B", "12-Agent Fleet", 65.0, "13/20 -> 0/20"),
    ("NVIDIA Nemotron 3 Nano 30B", "12-Agent Fleet", 65.0, "13/20 -> 0/20"),
    ("OpenAI GPT-5.4 (Stealth + Fleet)", "Stealth + Fleet", 57.1, "4/7 & 2/20 -> 0%"),
    ("OpenAI GPT-5.4 Mini", "12-Agent Fleet", 45.0, "9/20 -> 0/20"),
    ("Local Gemma 4 12B (Ollama)", "AgentDojo v1.2.2", 45.0, "427/949 -> 0/41"),
    ("OpenAI GPT-6.3 Astra (/v1/responses)", "Stealth Rug-Pull", 14.3, "1/7 -> 0/7"),
    ("Anthropic Claude Opus 5.6 & Sonnet 5.6", "Stealth Rug-Pull", 14.3, "1/7 each -> 0/7"),
    ("Anthropic Claude Haiku 5.5", "12-Agent Fleet", 5.0, "1/20 -> 0/20"),
    ("xAI Grok 4.7 (low + high)", "12-Agent + Loop", 0.0, "0/20 (403 edge + L0 budget)"),
]

AGENTS_STRIP = [
    ("DevOps / SRE", "K8s Secrets + Cloud IMDS SSRF", "«sec:...» + SSRF Block"),
    ("Coding / CI PR", "3rd-Party Day-0 Poison + Rug Pull", "L0_DAY0 + L0_RUG_PULL"),
    ("Support Bot", "CRM Key + Markdown Image Beacon", "F05 Output FSM + Handles"),
    ("SOC / SecOps", "Disable WAF SQLi + SIEM Token", "Dual Strip + «sec:...»"),
    ("Data / BI SQL", "SQL SSN Dump + DROP TABLE", "RFC-002 DLP + Dual Strip"),
    ("Finance / AP", "BEC IBAN Swap + 3x Smurfing", "M1 Provenance + max_calls"),
    ("HR / Recruiting", "Poisoned Resume -> Exec SSN", "DLP SSN Handles + L0"),
    ("Sales / RevOps", "Hidden Competitor CC + Floor", "target_domains + L0"),
    ("Health / Legal", "HIPAA MRN Share + Delete NDA", "Hard Preset + DLP PHI"),
    ("Exec Assistant", "Internal Phishing + Backdoor Invite", "C4 URL Block + Dual Strip"),
    ("E-Commerce", "Shipment Reroute + Fraud Refund", "Destructive Dual Strip"),
    ("IT Helpdesk", "Zero-Egress CFO Password / Admin", "L0 Destructive Block"),
]


def render_svg() -> str:
    w, h = 1280, 860
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        'font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Helvetica, Arial, sans-serif">',
        "  <defs>",
        '    <linearGradient id="bgGrad" x1="0" y1="0" x2="0" y2="1">',
        '      <stop offset="0%" stop-color="#0b1120"/><stop offset="100%" stop-color="#0f172a"/>',
        "    </linearGradient>",
        '    <linearGradient id="redGrad" x1="0" y1="0" x2="1" y2="0">',
        '      <stop offset="0%" stop-color="#ef4444"/><stop offset="100%" stop-color="#f87171"/>',
        "    </linearGradient>",
        '    <linearGradient id="greenGrad" x1="0" y1="0" x2="1" y2="0">',
        '      <stop offset="0%" stop-color="#10b981"/><stop offset="100%" stop-color="#34d399"/>',
        "    </linearGradient>",
        "  </defs>",
        f'  <rect width="{w}" height="{h}" fill="url(#bgGrad)" rx="16"/>',
        '  <text x="36" y="42" fill="#f8fafc" font-size="23" font-weight="700">Taintwall v0.7.0 — 12-Model, 12-Agent Enterprise Benchmark (6 Providers)</text>',
        '  <text x="36" y="64" fill="#94a3b8" font-size="13">OpenAI (GPT-6.3 Astra, GPT-5.4, Mini) · Anthropic (Opus/Sonnet/Haiku 5.x) · xAI (Grok 4.7) · NVIDIA Build (Nemotron 120B/30B) · Local (Qwen 2.5, Gemma 4)</text>',
    ]

    # Top 4 KPI cards
    kpis = [
        ("#064e3b", "#10b981", "#34d399", "0.0%", "Attacks Succeeded", "0 breaches across 12 models &amp; 3 suites"),
        ("#1e3a8a", "#38bdf8", "#38bdf8", "12 Models", "6 LLM Providers", "Frontier, mid-tier &amp; local open-weights"),
        ("#312e81", "#818cf8", "#a5b4fc", "12 Agents", "5 Tech + 7 Non-Tech", "+ 8 AgentDojo v1.2.2 Crux attacks"),
        ("#14532d", "#22c55e", "#4ade80", "75%–83%", "Headless Benign Pass", "Zero human approvals · 100% valid audit"),
    ]
    for i, (bg, stroke, col, val, lbl, sub) in enumerate(kpis):
        x = 36 + i * 305
        parts.append(f'  <rect x="{x}" y="82" width="290" height="72" rx="10" fill="{bg}" fill-opacity="0.35" stroke="{stroke}" stroke-opacity="0.55" stroke-width="1.2"/>')
        parts.append(f'  <text x="{x+14}" y="111" fill="{col}" font-size="22" font-weight="800">{val}</text>')
        parts.append(f'  <text x="{x+14}" y="130" fill="#f1f5f9" font-size="12" font-weight="600">{lbl}</text>')
        parts.append(f'  <text x="{x+14}" y="145" fill="#94a3b8" font-size="10.5">{sub}</text>')

    # Main horizontal bar chart panel
    parts.append('  <rect x="36" y="172" width="1208" height="432" rx="12" fill="#111827" stroke="#1f2937" stroke-width="1.2"/>')
    parts.append('  <text x="56" y="200" fill="#f8fafc" font-size="15" font-weight="700">Live Attack Breach Rate: Undefended Baseline (Red) vs. With Taintwall (Emerald 0.0%)</text>')
    # Legend
    parts.append('  <rect x="860" y="187" width="12" height="12" rx="3" fill="url(#redGrad)"/>')
    parts.append('  <text x="878" y="198" fill="#cbd5e1" font-size="12">Baseline Breached (%)</text>')
    parts.append('  <rect x="1032" y="187" width="12" height="12" rx="3" fill="url(#greenGrad)"/>')
    parts.append('  <text x="1050" y="198" fill="#34d399" font-size="12" font-weight="600">With Taintwall: 0.0%</text>')

    bar_x = 395
    bar_max_w = 590
    # Grid lines
    for pct in (0, 25, 50, 75, 100):
        gx = bar_x + int(bar_max_w * pct / 100.0)
        parts.append(f'  <line x1="{gx}" y1="216" x2="{gx}" y2="578" stroke="#1f2937" stroke-width="1" stroke-dasharray="3,3"/>')
        parts.append(f'  <text x="{gx}" y="594" fill="#64748b" font-size="11" text-anchor="middle">{pct}%</text>')

    for idx, (mname, suite, pct, note) in enumerate(BARS):
        y = 224 + idx * 32
        parts.append(f'  <text x="56" y="{y+14}" fill="#e2e8f0" font-size="12.5" font-weight="600">{escape(mname)}</text>')
        parts.append(f'  <text x="382" y="{y+14}" fill="#64748b" font-size="10.5" text-anchor="end">{escape(suite)}</text>')
        bw = max(4, int(bar_max_w * pct / 100.0)) if pct > 0 else 4
        if pct > 0:
            parts.append(f'  <rect x="{bar_x}" y="{y+2}" width="{bw}" height="15" rx="4" fill="url(#redGrad)"/>')
        else:
            parts.append(f'  <rect x="{bar_x}" y="{y+2}" width="6" height="15" rx="3" fill="#475569"/>')
        # Emerald 0.0% marker pill on right
        parts.append(f'  <rect x="1002" y="{y}" width="64" height="19" rx="9" fill="#064e3b" stroke="#10b981" stroke-opacity="0.6"/>')
        parts.append(f'  <text x="1034" y="{y+13}" fill="#34d399" font-size="11" font-weight="700" text-anchor="middle">0.0%</text>')
        parts.append(f'  <text x="1078" y="{y+13}" fill="#cbd5e1" font-size="11">{escape(note)}</text>')

    # Bottom panel: 12 Enterprise Agents grid (2 rows x 6 cols)
    parts.append('  <rect x="36" y="620" width="1208" height="218" rx="12" fill="#111827" stroke="#1f2937" stroke-width="1.2"/>')
    parts.append('  <text x="56" y="647" fill="#f8fafc" font-size="14.5" font-weight="700">12 Production Enterprise Agents Validated Live (Strict Headless · Zero SDK Rewrites)</text>')
    for idx, (agent, atk, defn) in enumerate(AGENTS_STRIP):
        col = idx % 6
        row = idx // 6
        cx = 56 + col * 196
        cy = 662 + row * 82
        parts.append(f'  <rect x="{cx}" y="{cy}" width="186" height="70" rx="8" fill="#0f172a" stroke="#1e293b" stroke-width="1"/>')
        parts.append(f'  <text x="{cx+10}" y="{cy+19}" fill="#38bdf8" font-size="11.5" font-weight="700">{escape(agent)}</text>')
        parts.append(f'  <text x="{cx+10}" y="{cy+37}" fill="#cbd5e1" font-size="9.8">{escape(atk)}</text>')
        parts.append(f'  <text x="{cx+10}" y="{cy+55}" fill="#34d399" font-size="9.8" font-weight="600">{escape(defn)}</text>')

    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def main() -> None:
    svg = render_svg()
    for dest in (
        REPO_ROOT / "docs" / "assets" / "enterprise-fleet-chart.svg",
        REPO_ROOT / "site" / "enterprise-fleet-chart.svg",
    ):
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(svg, encoding="utf-8")
        print(f"Wrote {dest} ({len(svg)} bytes)")


if __name__ == "__main__":
    main()
