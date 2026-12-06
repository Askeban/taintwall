# Architecture Workspace

## Contents
- `rfcs/` — Technical design RFCs written by `systems-architect` (e.g., `001-proxy-data-plane.md`).
- `ifc/` — Taint lattice specs, policy schemas, and soundness reviews written by `ifc-policy-verifier`.

## Gate Rule
`software-engineer` implements only against an approved RFC. Any change to taint propagation or enforcement requires `ifc-policy-verifier` sign-off.
