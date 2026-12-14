---
name: sec-engagement-intake
description: Engagement Stage A — map who plays which security/IT roles, disclose what this review can and cannot cover for the target system, and obtain acknowledgement before technical phases. Use when starting an infosec review, scoping an engagement, building a RACI, or when the user asks what the review will and will not assess (e.g. code RBAC vs physical controls).
---

# Engagement Intake — Roles, Coverage Charter & Gate

**Hard gates:**
1. Stage 0 setup must pass (`python3 …/tools/infosec_review_setup.py check`) — disclaimer accepted and paths stored in `~/.infosec-review/`.
2. Do not start technical Phase 1 (`sec-01-recon`) or later until `SCOPE-AND-COVERAGE.md` (under the **report path**) exists and the engagement contact has **acknowledged** the in-scope / attestation-only / out-of-scope split (recorded with name, role, and UTC date).

This skill is **host-agnostic**: run it in any LLM chat that can write files and interview a human. Prefer the person who can name owners across Engineering, IT, Security, HR, Legal, and Leadership — or start with whoever is present and walk the RACI until gaps are named.

## Inputs / references
- `references/roles-catalog.md` — standard roles → control domains
- `references/coverage-domains.md` — verifiable vs attestation vs cannot-know
- `../../tools/DISCLAIMER.txt` + `infosec_review_setup.py` — liability disclaimer and path setup
- Downstream: `sec-role-interviews` builds per-role question packs from the RACI

## Step 0 — Paths & disclaimer (interactive; if not already done)
If `python3 <suite-root>/tools/infosec_review_setup.py check` fails, run **setup** in a terminal the user can answer (do not skip):

```bash
python3 <suite-root>/tools/infosec_review_setup.py setup
```

Confirm with the user (or re-run setup) that these are correct:
1. **Source code path** — project under review (`settings.json` → `source_path`).
2. **Report path** — where engagement artifacts and reports are written (`report_path`).

Read `~/.infosec-review/settings.json` and `engagement/paths.md` after `init_workspace.sh`. All Stage A outputs go under **report_path** (not necessarily inside the skill repo). Remind the user that acceptance of the disclaimer means they use the suite **AS IS** from **Sarthak Sawhney** and accept full responsibility for impact on their project.

## Step 1 — Product shape (one short ask)
In ONE message, ask only enough to tailor the coverage charter (do not deep-dive tech yet):

1. What is the system under review (one sentence)? Product type examples: SaaS app, CRM, internal admin, mobile API, marketplace, data platform, etc.
2. Primary evidence available today: source repo? IaC? CI? staging URL? cloud console access for the agent? none of the above?
3. Target frameworks (if any): SOC 2 / ISO 27001 / customer questionnaires / internal audit / none yet.

Write answers to `security-review/engagement/intake-brief.md`.

## Step 2 — Role discovery (start with the person in the chat)
Ask the current respondent:

1. Which of these roles do **you** personally hold or act as for this system? (multi-select from catalog; free-text OK)
2. For every catalog role you do **not** hold: who does (name + email/handle if known), or `VACANT` / `UNKNOWN` / `OUTSOURCED:<vendor>`?
3. Who is the **engagement sponsor** (can acknowledge scope and accept residual risk)?
4. Who can authorise non-prod runtime checks / DAST if requested later?

Organise answers into `security-review/engagement/RACI.md`:

| Role ID | Role name | Person / vendor | Contact | R/A/C/I for this review | Status (named / vacant / unknown / outsourced) | Domains they own (from catalog) |

Rules:
- One person may hold many roles — list each row.
- Vacant or unknown roles stay visible; they drive interview gaps and compliance Unknowns.
- Do not invent names. If they say “we’ll find out”, record `UNKNOWN` and a follow-up owner.

Also write `security-review/engagement/stakeholders.json` as a machine-readable list:

```json
{
  "engagement_sponsor": {"name": "", "roles": []},
  "respondents": [
    {"name": "", "roles": ["engineering-lead"], "contact": "", "status": "named"}
  ],
  "vacant_roles": [],
  "unknown_roles": []
}
```

## Step 3 — Coverage charter (mandatory artifact)
Using `references/coverage-domains.md` and the product shape from Step 1, write `security-review/SCOPE-AND-COVERAGE.md` with these exact sections:

### 1. Engagement identity
System under review, date, commit/workspace if known, sponsor, primary contact.

### 2. What this review **can verify** (agent + repo / approved runtime)
Tailor with concrete examples for *this* product. E.g. for a CRM:
- Application AuthN/AuthZ, role models, tenant isolation in code
- API input validation, injection classes, secrets in repo, dependency/CVE posture
- Frontend security controls present in code
- IaC/CI security **if present in the workspace**
- Authorised non-prod DAST **only if** written approval + target provided later

### 3. What this review can collect only by **interview / attestation**
Examples: live cloud IAM not in IaC, backup restore tests, IR tabletops, access reviews, MDM/endpoint, vendor SOC reports, policy approval dates, joiner/leaver SLAs.

Map each attestation area to the **role** expected to answer (from RACI).

### 4. What this review **cannot know** (out of scope unless separate engagement)
Always include unless sponsor explicitly brings evidence packs for them:
- Physical / environmental controls (badges, cages, visitor logs, media destruction witnessed on site)
- Effectiveness of HR background checks and training (beyond “exists / doesn’t”)
- Social engineering / phishing campaigns against staff
- Continuous SOC detection efficacy and threat-hunting quality
- Full live production cloud posture without granted read-only access
- SOC 2 Type II / ISO certification **opinions** (readiness gaps only)
- Red team, load testing, destructive testing without separate written authorisation

### 5. Standards framing (honesty)
- Technical work aligns to OWASP ASVS / Top 10 style appsec evidence.
- Organisational controls map toward SOC 2 TSC / ISO 27001 Annex A for **readiness**, not an audit opinion.
- Only a CPA firm issues SOC 2; only an accredited body certifies ISO 27001.

### 6. Acknowledgement
Blank block for:

```text
I have read sections 2–4. I understand which controls will be verified from systems/code,
which depend on interviews, and which remain out of scope for this engagement.
Name:
Role:
Date (UTC):
```

**Gate:** stop after presenting the charter. Do not continue to `sec-role-interviews` or Phase 1 until acknowledgement is filled (paste into the same file or `engagement/acknowledgement.md`).

## Step 4 — Hand-off
Tell the user in ≤ 5 lines:
- RACI summary (named vs vacant/unknown counts)
- Path to `SCOPE-AND-COVERAGE.md`
- Next skill: `sec-role-interviews` (generates per-role questions and runs interviews)
- Technical phases remain blocked until acknowledgement

## Output checklist
- `security-review/engagement/intake-brief.md`
- `security-review/engagement/RACI.md`
- `security-review/engagement/stakeholders.json`
- `security-review/SCOPE-AND-COVERAGE.md` (+ acknowledgement)
- Update `run-manifest.md`: phase `engagement-intake` → DONE / BLOCKED (awaiting ack)

## Forbidden
- Claiming physical, HR, or Type II operating effectiveness was “reviewed”
- Skipping the charter because the user is “in a hurry”
- Starting recon, scanners, or DAST before acknowledgement
