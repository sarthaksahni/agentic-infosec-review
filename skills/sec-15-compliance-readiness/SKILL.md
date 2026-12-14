---
name: sec-15-compliance-readiness
description: Phase 15 of the security review — audit readiness for SOC 2 (Type I and Type II), ISO/IEC 27001:2022, internal audits and customer security questionnaires. Maps code findings and owner attestations to controls, identifies gaps in policy and operating evidence, and produces a readiness CSV, a gap-closure roadmap and an evidence checklist. Use when asked whether the company is ready for SOC 2, ISO 27001, an internal or external audit, or a CISO/customer security review.
---

# Phase 15 — Compliance & Audit Readiness

## Be honest about what a code review can prove
- A code review can evidence **design** of some technical controls (mostly SOC 2 CC6, CC7, CC8; ISO Annex A theme 8).
- SOC 2 **Type I** = controls designed and in place at a point in time. **Type II** = controls *operated effectively over an observation period* (commonly 3–12 months) — it needs dated, recurring evidence (access reviews, tickets, alerts handled, restore tests, training records). No codebase review can produce Type II evidence; the output here is a **readiness gap assessment**, not an audit opinion.
- Only a licensed CPA firm issues a SOC 2 report; only an accredited certification body certifies ISO 27001.

## Inputs
`outputs/risk-register.csv`, `findings/*.json` (soc2_tsc / iso27001_annex_a mappings), `infra-answers.md` (Phase 10 questionnaire — sections 3–9 matter most), `context.md`, Stage A/B artifacts when present: `SCOPE-AND-COVERAGE.md`, `engagement/RACI.md`, `engagement/attestations.md`, `interviews/GAPS.md`, `outputs/POLICY-EVIDENCE-CHECKLIST.md`, `outputs/ACCESS-INVENTORY.md`, `outputs/VENDOR-INVENTORY.md`, `outputs/ORGANIZATIONAL-SECURITY-OVERVIEW.md`.

Vacant/unknown roles from the RACI force related controls to **Unknown** unless other evidence exists. Never treat interview text as Type II operating evidence without dated recurring artifacts.

## Step 1 — Scope the target
Ask (if not in context.md): which framework(s) and when; which Trust Services Categories beyond Security (Availability, Confidentiality, Processing Integrity, Privacy) — most first-time SaaS reports choose Security + Availability + Confidentiality; whether a compliance-automation platform is in use (Vanta, Drata, Secureframe, Sprinto) — if so, its control list becomes the master list.

## Step 2 — Build the control readiness sheet
Use `references/soc2-control-map.md` as the control list. For each control produce one row in `outputs/soc2-readiness.csv`:

`Control ID, Control Area, Requirement (plain language), Evidence Type Needed, Evidence Found, Evidence Source (file/answer), Status, Gap, Remediation, Owner Department, Effort, Type II Evidence Needed (recurring), Related Risk IDs, ISO 27001:2022 Annex A`

Status values (pick by evidence only):
- **In place – verified** — code/config evidence exists
- **In place – attested** — owner says yes and gave an evidence pointer
- **Partially in place** — exists but incomplete (e.g. MFA for some admins)
- **Not in place** — owner says no, or related open High/Critical risk in register
- **Unknown** — question unanswered (never default to in place)

An open Critical/High in the risk register mapped to a control forces that control to **Partially** or **Not in place**.

## Step 3 — Write `outputs/COMPLIANCE-READINESS.md`
1. Target & scope (framework, categories, systems in boundary)
2. Readiness summary — counts by status (computed with a script from the CSV, e.g. `python3 -c` with `csv` + `Counter`), not estimated
3. Technical gaps (link to Risk IDs)
4. Policy & process gaps — use `references/policy-pack.md` for the required policy set
5. Evidence checklist for Type II — what must be generated *recurringly* starting now (access reviews, vuln scan results, change tickets, on-call/incident records, backup restore tests, training, vendor reviews) with frequency
6. Roadmap — Phase A: fix release blockers + technical gaps; Phase B: write & approve policies; Phase C: Type I readiness; Phase D: start Type II observation window. No dates or costs unless the owner provides them.
7. Customer questionnaire pack — reuse INFRASTRUCTURE-SECURITY-OVERVIEW.md + this doc to answer common questionnaires (CAIQ / SIG Lite style) — answers only from verified/attested facts.

## Regional note (ask, don't assume applicability)
If the business operates in India: DPDP Act 2023 obligations and CERT-In incident-reporting directions may apply; if EU users: GDPR; if US healthcare/payments: HIPAA / PCI DSS (card data should ideally never touch your servers — use the payment provider's hosted fields/checkout to keep PCI scope at SAQ A). Record applicability as owner-confirmed.
