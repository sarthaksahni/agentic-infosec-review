---
name: sec-14-ciso-report
description: Phase 14 of the security review — write the Security Assessment Report for a CISO / leadership review, assign a mandatory release grade badge (crosshair / cracked iron / reinforced gold / titanium / aegis), and issue a go / no-go recommendation against a defined release gate using only the risk register and findings files. Use when asked for the security assessment report, a CISO review pack, an executive security summary, or whether the product is ready to go live.
---

# Phase 14 — Security Assessment Report & Release Gate

Inputs (only these): `outputs/risk-register.csv`, `outputs/risk-register-summary.json`, `outputs/asvs-coverage.csv`, `outputs/asvs-summary.json`, `verification/*.md`, `dast-authorisation.md`, `findings/*.json` (for `coverage_notes`, `tools_missing`), `run-manifest.md`, `context.md`, `attack-surface.md`, `outputs/INFRASTRUCTURE-SECURITY-OVERVIEW.md`, `SCOPE-AND-COVERAGE.md`, Stage B artifacts when present.
Every number in the report is copied from `risk-register-summary.json`. If a number you want isn't there, don't state it.

## Consistency contract (non-negotiable)

1. **Structure** — Deliver `outputs/SECURITY-ASSESSMENT-REPORT.md` by filling `assets/report-template.md`. Keep **all H2 section titles and numbers 1–12 exactly** as in the template. Do not invent alternate outlines.
2. **Grade** — Read `references/release-grade.md`. Select **one** `GRADE_ID`, embed **that** image and **exact** label string. No emoji substitutes, no other artwork.
3. **Machine-readable grade** — Also write `outputs/release-grade.json` matching section 12 of the template.
4. **Commit identity** — Always set `commit_sha` to the git HEAD that was analysed. For internal audits (`sec-internal-audit`), also set `previous_reviewed_commit`, `audit_mode: internal-delta`, and `commit_range`; fill template §2.1. After a successful **full** first review, ensure baseline is written (`diff_since_last.py --write-baseline`) so the next re-check can diff.
5. **Executive scorecard** — Prefer the **deterministic** generator (do not free-hand P1–P7 ratings):

```bash
eval "$(python3 <suite-root>/tools/infosec_review_setup.py export-env)"
SHA="$(git -C "$INFOSEC_REVIEW_SOURCE" rev-parse HEAD 2>/dev/null || echo NOT-A-GIT-REPO)"
PREV="$(python3 -c "import json,pathlib;p=pathlib.Path('$INFOSEC_REVIEW_REPORT')/'audit-baseline.json';
print(json.load(open(p)).get('last_reviewed_commit','') if p.exists() else '')" 2>/dev/null || true)"
python3 <suite-root>/tools/compute_release_grade.py \
  --report "$INFOSEC_REVIEW_REPORT" \
  --commit "$SHA" \
  --previous "${PREV:-n/a — full review}" \
  --audit-mode full \
  --write
# add --include-p8 if Phase 15 ran; --llm-na if Phase 9 is N/A; --audit-mode internal-delta for re-audits
```

Paste `outputs/executive-scorecard-table.md` into §1.1 and use `outputs/release-grade.json` for the hero grade/label/image. You may tighten rationale sentences for clarity but **must not** change `grade_id` or pointer `rating` values without re-running the script. Keep §1.2 to five bullets and §1.3 to ≤5 leadership actions.

6. **Badge files** — Copy skill/suite grade images into the report tree before linking them:

```bash
mkdir -p <report_path>/outputs/grades
cp <this-skill-dir>/assets/grades/*.jpg <report_path>/outputs/grades/
# fallback: cp <suite-root>/assets/grades/*.jpg <report_path>/outputs/grades/
```

7. **Live secret hard stop** — If any live secret was found, copy `assets/SECRET-HARD-STOP.md` into `outputs/SECRET-HARD-STOP.md` and include it as a report appendix; gate remains NO-GO until rotation + re-scan evidence exists.

8. **Auto-baseline after PASS** — When the report auditor returns PASS on a full or internal-audit run:

```bash
python3 <suite-root>/tools/compute_release_grade.py \
  --report "$INFOSEC_REVIEW_REPORT" --commit "$SHA" --write --write-baseline
```

This advances `audit-baseline.json` so the next `sec-internal-audit` can diff commits.

## Release gate (default — the owner may tighten, never silently loosen)
**NO-GO** if any of:
- Open Critical or High with confidence Confirmed/Likely (`release_blockers` in the summary is non-empty)
- Any live secret found in repo/history not yet rotated
- Any phase BLOCKED, or Phase 7 (auth) or Phase 4 (secrets) not run
- Any open Critical/High without a Phase 12 verdict (`unverified_critical_high` non-empty)
- No backups, or backups never restore-tested (attested), for a system holding customer data

**CONDITIONAL GO** if: no blockers, but Phase 11 (DAST) was BLOCKED or not authorised, or ASVS has `Not assessed` requirements in V6 Authentication / V8 Authorization, or open Mediums on internet-facing assets, or Needs-verification items touching auth/data access — list each with owner and date.

**GO** if: none of the above. Wording: "meets the release gate as of commit <sha> on <date>", never "secure".

### Grade badge mapping (summary)

| Gate outcome | Grade ID | Label | Image |
|---|---|---|---|
| NO-GO | `NO_GO` | `NO-GO — cracked iron` | `grades/nogo-cracked-iron.jpg` |
| CONDITIONAL GO | `CONDITIONAL_GO` | `CONDITIONAL GO — reinforced steel & gold` | `grades/conditional-reinforced-gold.jpg` |
| GO (default) | `GO` | `GO — titanium` | `grades/go-titanium.jpg` |
| GO + strong bar* | `STRONG` | `STRONG — titanium aegis` | `grades/strong-aegis.jpg` |

\*Strong bar: zero open Medium on internet-facing assets; Phase 11 executed; ASVS V6/V8 have no Not assessed/Fail; no Needs-verification on auth/data-access. Full rules in `references/release-grade.md`.

`ASSESSING` / `grades/assessing-crosshair.jpg` is **not** a final Phase 14 grade (README / interim only).

The owner (and a CISO if one exists) signs off — the report includes a sign-off block. If a blocker is risk-accepted, the acceptance (name, date, rationale, review date) is printed in the report.

## Report sections (locked — match template)

1. Executive summary (**1.1 scorecard 7–8 pointers**, 1.2 snapshot, 1.3 top actions)  
2. Scope & methodology  
3. System overview (3.1 flow, 3.2 data classification)  
4. Risk posture (4.1–4.3)  
5. Release blockers  
6. Key findings by area (+ 6.1 verification, 6.2 DAST, 6.3 ASVS)  
7. Third-party dependencies & CVEs  
8. Infrastructure & operations  
9. Limitations & assumptions  
10. Recommendations (30 / 60 / 90 days)  
11. Sign-off (+ accepted risks)  
12. Grade appendix (JSON) + `outputs/release-grade.json`

Tone: calm, factual, no alarmism and no reassurance beyond the evidence. Business-language first sentence for each risk ("A logged-in customer can download another customer's invoices") then the technical detail. The scorecard is for **management clarity** — do not add radar charts, extra KPIs, or more than 8 pointers.

## Audit before delivery
Spawn the **`sec-report-auditor`** subagent (or, without subagents, apply its checklist yourself from `agents/sec-report-auditor.md` in the suite). Fix every item it lists and re-run until it returns PASS. Only then present the report.

Auditor **must** also confirm: locked H2 structure present; grade ID/label/image consistent with `references/release-grade.md`; `release-grade.json` matches the hero block; image file exists under `outputs/grades/`; §1.1 has 7 pointers (8 only if P8 allowed) with valid ratings; `executive-scorecard.json` matches the table.

## Optional formats
If the owner wants a Word/PDF or slides version for leadership, generate it from this Markdown — do not re-derive numbers; reuse the same grade image and label.
