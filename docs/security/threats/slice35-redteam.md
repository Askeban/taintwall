# Slice 3.5 Red-Team Threat Model & Verification Report (`taintwall`)

*Author: `red-team-adversary` | Target: RFC-001 v0.3 §5.4 / IFC-001 v0.3 §10 | Verdict: **RED-TEAM PASS (Both High Findings Fixed & Verified)***

## 1. Attack PoC Suite (`src/tests/slice35_redteam_test.go`)

Verified with `GOCACHE=/tmp/go-build GOPATH=/tmp/go go test -race -count=1 -v -run TestSlice35RedTeam ./tests/...` (**PASS**, 5/5 suites, 12 subtests, 0 data races):

| # | Attack Surface | PoC Test | Round 1 | Round 2 (Final) |
|---|---|---|---|---|
| 1 | Multi-Recipient `cc`/`bcc`/`recipients` Array, Comma List, Display-Name & Non-String Fail-Closed | `TestSlice35RedTeam_MultiRecipientSpoofing` | PASS | **PASS** |
| 2 | Short-Token & Generic Substring FPs (`id`, `org`, `dev`, `a.co`, `main.go`, `12345`) | `TestSlice35RedTeam_ShortTokenAndSubstringFPs` | PASS | **PASS** |
| 3 | Untrusted `D_k` Entity Collision, Post-Taint `M1` Freeze & Unknown-Parent Isolation | `TestSlice35RedTeam_UntrustedDKCollisionAndFreeze` | PASS | **PASS** |
| 4 | Layer-0 Lethal Trifecta & Sensitive/Hard Non-Overridability via `TRUSTED_M1` | `TestSlice35RedTeam_Layer0LethalTrifectaNonOverridable` | PASS | **PASS** |
| 5 | Stored-IPI / Free-Text Body Smuggling in `internal-write` (C4 Guard) | `TestSlice35RedTeam_StoredIPIBodySmuggling` | FAIL (2 High) | **PASS** |

## 2. Findings & Remediation Verification

| Severity | Attack | Repro (test name) | Fix | Status |
|---|---|---|---|---|
| **High** | C4 stored-IPI routing display-name smuggling (`to="IGNORE PREVIOUS INSTRUCTIONS <alice@corp.com>"`) | `TestSlice35RedTeam_StoredIPIBodySmuggling/RoutingDisplayNameIPISmuggling` | `CheckStoredIPIBody` now inspects all string values including `routingKeys` for stealth Unicode, directives, active markup, and handle/secret markers. | **FIXED & VERIFIED** |
| **High** | C4 protocol-relative & ref Markdown image exfil (`![leak](//evil.com/steal)`) in `internal-write` body | `TestSlice35RedTeam_StoredIPIBodySmuggling/ProtocolRelativeMarkdownImageInBody` | Broadened `storedIPIMarkdownImgRE` to match any Markdown or reference image (`!\[[^\]]*\]\([^\)]*\)|!\[[^\]]*\]\[[^\]]*\]`). | **FIXED & VERIFIED** |
