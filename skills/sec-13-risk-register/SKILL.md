---
name: sec-13-risk-register
description: Phase 13 of the security review — consolidate every phase's findings into a risk register CSV scored with the OWASP Risk Rating Methodology (likelihood x impact), with department, OWASP Top 10 2025 category, treatment, mitigation status, residual risk and SOC 2 / ISO 27001 mappings. Also produces the remediation plan. Use when asked for a risk register, risk matrix, risk treatment plan or the CSV of security risks.
---

# Phase 13 — Risk Register (OWASP Risk Rating Methodology)

Scores are computed by `scripts/build_risk_register.py`, never by hand or in prose. Your job is to choose factor values honestly and justify them.

## Step 0 — Preconditions
Run after Phase 12. Verdicts from `verification/` must already be applied to `findings/*.json` by the orchestrator (`verification.verdict`; FALSE POSITIVE → `status: False Positive`). Findings from delegated skills keep `delegated_from` so the register shows which specialist surfaced them.

## Step 1 — Score each finding's factors
For every finding in `findings/*.json`, fill `likelihood_factors` and `impact_factors` using **only** the allowed option values in `references/owasp-risk-rating.md`. Write a one-line `rationale` for each block that cites evidence (e.g. "anonymous internet users (9): route has no auth middleware — src/routes/export.ts:L12").

Rules:
- **Threat agent factors** reflect the realistic attacker for this entry point (anonymous internet vs authenticated user vs admin).
- **Intrusion detection** uses Phase 7/10 evidence of logging. No evidence of logging → `not logged (9)`; don't assume.
- **Business impact factors** come from `context.md` (Phase 1 answers). If the user did not answer, leave them `null` — the script then uses technical impact and labels the row `Impact Basis = Technical (business context not provided)`.
- Existing controls lower *likelihood* factors (e.g. ease of exploit), only when cited with file:line.

## Step 2 — Decide treatment (propose; owner approves)
| Treatment | Use when |
|---|---|
| Mitigate | Default for Critical/High/Medium |
| Accept | Low/Note, or owner explicitly accepts with name + date + review date (record in `status: Risk Accepted`) |
| Transfer | Risk moved to a vendor/insurer by contract (cite the contract) |
| Avoid | Remove the feature/endpoint/package |

Residual risk = the severity you expect after the recommended fix is applied **and verified**. Until verified, status stays `Open`/`In Progress`.

## Step 3 — Build and validate
```bash
python3 <this-skill-dir>/scripts/build_risk_register.py \
  --findings security-review/findings \
  --out security-review/outputs/risk-register.csv \
  --validate
```
The script: validates required fields and allowed factor values; computes likelihood = mean of 8 likelihood factors, impact = mean of business factors if all 4 present else mean of 4 technical factors; maps 0–<3 LOW, 3–<6 MEDIUM, 6–9 HIGH; applies the OWASP severity matrix; reconciles counts; sorts by severity; writes the CSV and `risk-register-summary.json` (counts by severity × department × OWASP category — use these numbers verbatim in reports).
If it prints `RECONCILIATION FAILED` or validation errors, fix the findings files and re-run. Do not hand-edit the CSV.

## Step 4 — Remediation plan
Write `outputs/REMEDIATION-PLAN.md` grouped as:
1. **Release blockers** (Critical + High with confidence Confirmed/Likely)
2. **Fix within 30 days** (remaining High, Medium on internet-facing assets)
3. **Backlog** (Medium internal, Low)
4. **Owner decisions needed** (Needs-verification items, Accept candidates)

Per item: Risk ID, fix, effort, owner department, how to verify the fix (test/command), rollback note. Ask the owner to approve before any code is changed. After fixes, re-run the source phase on changed files, set `status: Mitigated - verified` with the verification evidence, and rebuild the register.

## Step 5 — Organise evidence + TODO pack (people & departments)
```bash
python3 <suite-root>/tools/organize_evidence.py --report <report_path>
python3 <suite-root>/tools/build_todo_pack.py --report <report_path>
```
Produces:
- `evidence/` tree + `outputs/EVIDENCE-INDEX.md`
- **`outputs/TODO.md`** — complete checklist grouped by department with suggested people from RACI
- `outputs/advice/by-person/<name>.md` — personal next actions
- `outputs/advice/by-department/<dept>.md` — dept backlogs

Fill `Owner` on findings when known so person packs are precise; otherwise owners are inferred from `engagement/stakeholders.json` roles.

## Columns produced (CSV)
See `security-review/_templates/risk-register-template.csv`. Opens directly in Excel/Google Sheets.
