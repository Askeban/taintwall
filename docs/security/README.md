# Security & Evaluation Workspace

## Contents
- `threats/` — Threat models and bypass reports written by `red-team-adversary`.
- `benchmarks/` — Reproducible MCPTox / synthetic exfil reports written by `benchmark-evaluator`.
- `qa/` — Test plans, fuzz/load results, and regression reports written by `qa-tester`.

## Gate Rule
No release ships without passing `qa-tester` regression checks and closing all Critical/High bypasses from `red-team-adversary`.
