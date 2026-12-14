---
name: sec-12-verification
description: Phase 12 of the security review — independent verification gate before the risk register. A fresh-context verifier re-checks every Critical/High (and sampled Medium) finding for false positives using Trail of Bits fp-check when installed, then builds the OWASP ASVS 5.0 coverage matrix from the official CSV. Use when asked to verify findings, check for false positives, or produce ASVS coverage.
---

# Phase 12 — Independent Verification & ASVS Coverage

The phase that produced a finding must not be the one that confirms it. This gate is what lets the report say "verified".

## Part A — False-positive gate

**Scope:** every finding with inherent severity Critical or High (pre-score with `../sec-13-risk-register/scripts/build_risk_register.py --findings security-review/findings --out security-review/outputs/_prescore.csv --validate`), plus a random 20% sample of Mediums (minimum 3), plus every `Needs verification` item touching auth, payments or customer data.

**Who verifies:** spawn the **`sec-verifier`** subagent (one per finding, or batches of ≤ 5, in parallel). It gets only: the finding JSON, the repository, and `raw/`. It does NOT get the phase's reasoning — fresh context is the point.

**Method:**
- If **`fp-check`** (Trail of Bits) is installed, the verifier follows it: data-flow analysis, exploitability, impact, PoC (pseudocode at minimum; executable only against local/staging), devil's-advocate questions, gate review. Its helper agents (`data-flow-analyzer`, `exploitability-verifier`, `poc-builder`) may be used.
- Otherwise the verifier applies the built-in checklist: (1) is the source really attacker-controlled? (2) is every hop to the sink real — middleware order, framework auto-escaping, ORM parameterisation, schema validation? (3) is there a control that fully prevents it (cite file:line)? (4) is the impact real, or only a robustness issue? (5) does a DAST re-test (Phase 11) exist and what did it show?

**Verdicts** — the verifier writes `security-review/verification/<risk-id>.md` and returns one of:
- `TRUE POSITIVE` → set finding `confidence: Confirmed`, add `verification` ref
- `TRUE POSITIVE – lower impact` → adjust impact factors with rationale
- `FALSE POSITIVE` → `status: False Positive`, reason recorded (stays in the register for audit trail)
- `INCONCLUSIVE` → `confidence: Needs verification`, list the missing evidence

Only the orchestrator applies verdicts to `findings/*.json`, so phases and verifiers never edit each other's files.

## Part B — ASVS 5.0 coverage matrix
1. Ask (or read from `context.md`) the target level: **L1** for most early-stage products, **L2** for apps holding sensitive data/B2B SaaS (recommended default here), L3 for high-assurance.
2. Generate the checklist from the official CSV:
```bash
python3 <this-skill-dir>/scripts/asvs_matrix.py --asvs ../sec-library/asvs/asvs-5.0.0.csv \
  --level 2 --findings security-review/findings --out security-review/outputs/asvs-coverage.csv
```
The script lists every requirement up to the level, pre-fills `Linked Risk IDs` from findings that carry an `asvs` field, and sets status `Fail` where an open finding is linked.
3. For each remaining requirement, set status by evidence only: `Pass` (cite file:line/config/tool), `Fail` (create or link a finding), `N/A` (feature not present — say which), `Not assessed`. Edit the CSV's `Status`, `Evidence` and `Notes` columns only; then re-run with `--summarise` to get counts for the report.
Phases may tag findings with `"asvs": ["V8.2.1"]` — IDs must exist in the CSV (the script rejects unknown IDs).

## Output
`verification/*.md`, updated findings (by orchestrator), `outputs/asvs-coverage.csv`, `outputs/asvs-summary.json`.
