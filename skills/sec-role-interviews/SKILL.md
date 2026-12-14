---
name: sec-role-interviews
description: Engagement Stage B — from the RACI, generate role-specific interview question packs, interview each named person (or record vacant/unknown gaps), and assemble Stage-1 attestation docs plus reusable IT/security report artifacts (infra overview seeds, policy evidence checklist, access & vendor inventories, compliance interview workbook). Use after sec-engagement-intake acknowledgement, or when asked to interview security stakeholders by role.
---

# Role Interviews — Question Packs, Collection & Doc Assembly

**Prerequisites:** `security-review/SCOPE-AND-COVERAGE.md` acknowledged; `engagement/RACI.md` and `engagement/stakeholders.json` present. If missing, run `sec-engagement-intake` first.

**Goal:** turn organisational knowledge into dated, attributable attestations that Stage 1 / Phase 10 / Phase 14 / Phase 15 can cite — without pretending interview answers are code evidence.

## References
- `references/question-bank.md` — base questions by Role ID
- `references/doc-pack.md` — which artifacts to generate from answers
- `../sec-engagement-intake/references/roles-catalog.md`
- `../sec-10-infra-ops/references/infra-questionnaire.md` (reuse; do not duplicate blindly)
- `../sec-15-compliance-readiness/references/policy-pack.md` and `soc2-control-map.md`

## Step 1 — Build the interview plan
Read RACI. Produce `security-review/interviews/plan.md`:

| Interview # | Role ID(s) | Person | Pack file | Priority | Status |
|---|---|---|---|---|---|
| 1 | engineering-lead | … | packs/engineering-lead.md | P0 | pending |

Rules:
- One pack per **person** (merge their roles into one sitting; tag each question with Role ID).
- Vacant / unknown roles → pack still generated as `gaps/<role-id>.md` with status `NO RESPONDENT`; questions become compliance **Unknown** / gaps, not assumed yes.
- Outsourced roles → interview the internal owner of the vendor relationship + request vendor evidence pointers.
- Cap each sitting at ~8–12 questions; schedule follow-ups rather than exhausting people.

Priority: P0 = engagement-sponsor, security-owner, engineering-lead, devops-sre; P1 = cloud-admin, it-admin, legal-privacy, on-call-owner; P2 = others named in RACI.

## Step 2 — Generate question packs
For each person/gap, write `security-review/interviews/packs/<slug>.md` using `references/question-bank.md`:

1. Select questions for that person’s Role IDs.
2. **Tailor** to product shape from `engagement/intake-brief.md` and any known stack (e.g. CRM → tenant isolation, support break-glass, data export).
3. For each question include: plain-language ask, why it matters (SOC/ISO/OWASP tag), evidence pointer requested, maps-to artifact field.
4. Prefer questions whose answers fill `doc-pack.md` outputs — avoid trivia.

Also write `security-review/interviews/packs/INDEX.md` listing all packs.

## Step 3 — Conduct interviews
For each P0 (then P1/P2) pack with a named person:

1. Tell the facilitator who to bring into the chat (or paste the pack for async answers).
2. Ask in batches of ≤ 8 questions.
3. Record **verbatim** answers in `security-review/interviews/responses/<slug>.md` with:
   - Respondent name, roles, date (UTC)
   - Q / A pairs
   - Evidence pointer or `NONE`
   - Confidence: `attested` | `attested+pointer` | `refused` | `unknown`
4. Never coach them into “the right” compliance answer. `I don't know` → `UNKNOWN`.
5. Secrets, passwords, personal HR data: do not store; store process facts only (“background checks via Vendor X for prod-access roles — yes/no”).

If the same human holds many roles, one response file is fine; keep Role ID tags on each Q.

## Step 4 — Assemble Stage-1 and IT report documents
After P0 interviews (minimum) — or when sponsor accepts proceeding with recorded gaps — generate/update artifacts per `references/doc-pack.md`:

| Artifact | Path |
|---|---|
| Business & scope context | `security-review/context.md` |
| Consolidated attestations | `security-review/engagement/attestations.md` |
| Interview coverage matrix | `security-review/interviews/coverage-matrix.md` |
| Access inventory (people/systems) | `security-review/outputs/ACCESS-INVENTORY.md` |
| Vendor / sub-processor draft | `security-review/outputs/VENDOR-INVENTORY.md` |
| Policy & evidence checklist seed | `security-review/outputs/POLICY-EVIDENCE-CHECKLIST.md` |
| Infra questionnaire seed | `security-review/infra-answers.md` (merge; mark source interview) |
| Org security overview (IT report) | `security-review/outputs/ORGANIZATIONAL-SECURITY-OVERVIEW.md` |

Tag every factual sentence **[Attested: name, role, date]** or **[UNANSWERED — role]**. Never upgrade attestation to verified here.

`context.md` must include at least: product purpose/users/tenancy, scale, sensitive/regulated data, hosting summary, prod access picture, target attestations, top business impact, environments in scope / runtime permission — pulling from interviews when Phase 1’s old single-person interview would have asked these.

## Step 5 — Gap report & hand-off
Write `security-review/interviews/GAPS.md`: vacant roles, unanswered P0 questions, missing evidence pointers, and which Phase 10/15 controls will stay **Unknown**.

## Step 6 — Customer questionnaire pack (sales / security reviews)
```bash
python3 <suite-root>/tools/export_questionnaire_pack.py --report <report_path>
```
Writes `outputs/customer-security-questionnaire-answers.md` from attestations/overviews (Unknown stays Unknown).

Hand off:
- Technical Phase 1 (`sec-01-recon`) may start once `context.md` has the business fields above (even if some interviews remain PARTIAL).
- Phase 10 should **reuse** `infra-answers.md` / interview responses — ask only unanswered infra questions.
- Phase 15 consumes `POLICY-EVIDENCE-CHECKLIST.md`, inventories, and `attestations.md`.
- Sales/security questionnaires can attach the questionnaire pack + organisational overview.

Update `run-manifest.md`: `role-interviews` → DONE / PARTIAL (list missing roles).

## Output checklist
- `interviews/plan.md`, `packs/**`, `responses/**`, `coverage-matrix.md`, `GAPS.md`
- `context.md`, `engagement/attestations.md`
- `outputs/ACCESS-INVENTORY.md`, `VENDOR-INVENTORY.md`, `POLICY-EVIDENCE-CHECKLIST.md`, `ORGANIZATIONAL-SECURITY-OVERVIEW.md`
- Seeded/merged `infra-answers.md`

## Forbidden
- Filling Unknowns with optimistic defaults
- Stating “physical controls in place” without an attestation row (and still never mark Verified)
- Generating fake policy documents as if approved — checklists and drafts only unless the org supplies real policy text
- Blocking forever on P2 interviews when sponsor accepts PARTIAL with documented gaps
