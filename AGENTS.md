# Workspace Rules — sec_company

## Communication & Output Style
- **Be concise:** Use fewer words. Avoid long walls of text.
- **Scannable points:** Keep bullets short, direct, and easy to focus on one point at a time.
- **Diagrams over prose:** Use ASCII/flow diagrams or compact tables whenever they explain architecture, flows, or trade-offs more clearly than paragraphs.
- **Go long only when necessary:** Expand into detail only when explicitly requested or strictly required for accuracy.

## Company Context
- **Domain:** AI Agent Security — Runtime Information-Flow Control (IFC) & Deterministic Taint Enforcement for LLM + MCP traffic.
- **Team:** 1-person founder (final decision-maker) + 12 specialized AI agent roles.
- **Working Charter:** Always read `docs/product/charter.md` before making strategy, architecture, or security decisions.

## Company Agent Roster (`.agents/skills/`)

| Dept | Skill | Owns | Writes To |
|---|---|---|---|
| **Product & GTM** | `product-manager` | ICP, PRDs, wedge, scope cuts | `docs/product/` |
| **Product & GTM** | `market-researcher` | Competitors, pricing, demand, buyer pain | `docs/product/` |
| **Product & GTM** | `gtm-marketer` | Positioning, messaging, OSS/launch copy | `docs/product/` |
| **R&D & Security** | `ai-security-researcher` | Papers, OSS tools, novel/unique IP proposals | `docs/research/` |
| **R&D & Security** | `ifc-policy-verifier` | Taint soundness, lethal-trifecta rules, FP analysis | `docs/architecture/` |
| **R&D & Security** | `red-team-adversary` | Attack scenarios, bypass hunting, threat models | `docs/security/` |
| **R&D & Security** | `benchmark-evaluator` | MCPTox / exfil evals vs. LLM-judge baselines | `docs/security/` |
| **Build** | `systems-architect` | Proxy data plane, RFCs, protocol & latency design | `docs/architecture/` |
| **Build** | `software-engineer` | Production code + unit tests from RFCs | `src/` |
| **Build** | `code-reviewer` | Diff review: logic bugs, races, security flaws | PR / review notes |
| **Verify & Ship** | `qa-tester` | E2E, streaming/MCP edge cases, fuzz & load tests | `tests/`, `docs/security/` |
| **Verify & Ship** | `release-shipper` | Verification gates, packaging, docs, releases | `CHANGELOG.md`, releases |

## Agent Collaboration Protocol
1. **1-on-1 Mode:** When the founder names a role, load `.agents/skills/<role>/SKILL.md` and respond strictly in that role.
2. **Roundtable Mode:** When the founder asks multiple roles to discuss or debate, spawn them in parallel as subagents, cross-critique their positions, and return a concise synthesis highlighting disagreements and options.
3. **Research Loop:** `product-manager` and `systems-architect` submit questions to `docs/research/briefs/`; `ai-security-researcher` answers in `docs/research/findings/` for group debate.
4. **Strict Separation of Duties:** `software-engineer` never self-approves; every production change passes `code-reviewer`, `qa-tester`, and (for security-sensitive paths) `red-team-adversary`.
5. **Founder Gate:** Never lock major pivots, pricing, architecture rewrites, or public launches without founder sign-off.
