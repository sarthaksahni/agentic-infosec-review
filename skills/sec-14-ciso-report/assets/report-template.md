# Security Assessment Report — {{PRODUCT_NAME}}

<!--
LOCKED STRUCTURE — Phase 14 skill contract:
- Keep every heading below with the same numbering and wording.
- Do not add/remove/rename H2 sections.
- Fill {{placeholders}}; delete HTML comments in the delivered file.
- Grade badge: follow references/release-grade.md exactly (one grade, one image).
-->

<p align="center">
  <img src="grades/{{GRADE_IMAGE_FILE}}" alt="{{GRADE_LABEL}}" width="160" />
</p>

**Release grade:** {{GRADE_LABEL}}  
**Grade ID:** `{{GRADE_ID}}`  
**Gate decision:** **{{GATE_DECISION}}** (as of commit `{{COMMIT_SHA}}`)

| Field | Value |
|---|---|
| Product / system | {{PRODUCT_NAME}} |
| **Commit checked (this run)** | `{{COMMIT_SHA}}` ({{DATE}}) |
| **Previously reviewed commit** | `{{PREVIOUS_COMMIT_SHA}}` _(use `n/a — full review` if first run)_ |
| Audit mode | {{full \| internal-delta}} |
| Commit range (delta) | `{{PREVIOUS_COMMIT_SHA}}..{{COMMIT_SHA}}` _(or n/a)_ |
| Assessment type | AI-assisted source, dependency and configuration review with owner attestations |
| Prepared for | {{AUDIENCE}} |
| Prepared by | Infosec Review framework (Sarthak Sawhney) — AI-assisted; human sign-off required |
| Repository under review | {{SOURCE_PATH}} |
| Report path | {{REPORT_PATH}} |
| Coverage charter | {{link to SCOPE-AND-COVERAGE.md}} |
| Delta evidence | {{link to internal-audit/DIFF-SUMMARY.md or n/a}} |
| Summary source | `outputs/risk-register-summary.json` ({{SUMMARY_DATE}}) |

> Every figure in this report is taken from `risk-register-summary.json`. Statements tagged **[Attested]** rely on owner answers and were not independently verified. Wording never claims the system is “secure”.

---

## 1. Executive summary

### 1.1 Management scorecard

Rate **only** the pointers defined in `references/executive-scorecard.md` (default **7**, max **8** if Phase 15 in scope). Use exact rating words: `Critical` | `Weak` | `Watch` | `OK` | `Strong` | `N/A`.

| # | Pointer | Rating | One-line rationale (business language) |
|---|---|---|---|
| P1 | Release readiness | {{Critical\|Weak\|Watch\|OK\|Strong}} | {{≤25 words; cite blocker count or gate}} |
| P2 | Identity & access | {{…}} | {{…}} |
| P3 | Application & data protection | {{…}} | {{…}} |
| P4 | Secrets & cryptography | {{…}} | {{…}} |
| P5 | Supply chain & dependencies | {{…}} | {{…}} |
| P6 | AI / LLM features | {{… or N/A}} | {{…}} |
| P7 | Infrastructure & operations | {{…}} | {{…}} |
| P8 | Compliance readiness _(include row only if Phase 15 ran)_ | {{…}} | {{…}} |

Also write the same rows to `outputs/executive-scorecard.json`.

### 1.2 Snapshot

{{Exactly 5 short bullets: (1) what was assessed + commit checked, (2) release grade + gate decision, (3) blocker count, (4) top 3 risks in business language, (5) what must happen before launch / next review.}}

### 1.3 Top actions for leadership

| Priority | Action | Owner | When |
|---|---|---|---|
| 1 | {{…}} | {{role/name}} | {{immediate / 30d}} |
| 2 | {{…}} | {{…}} | {{…}} |
| 3 | {{…}} | {{…}} | {{…}} |

_(Maximum 5 rows. Prefer items that move P1–P4 out of Critical/Weak.)_

---

## 2. Scope & methodology

| Item | Detail |
|---|---|
| Components in scope | {{from inventory.md}} |
| Coverage charter | {{summarise SCOPE-AND-COVERAGE.md §§2–4}} |
| Stakeholders interviewed | {{from RACI / interviews/coverage-matrix.md}} |
| Phases executed | {{table from run-manifest.md}} |
| Tools & versions | {{from run-manifest.md}} |
| Standards | OWASP Top 10:2025; OWASP API Security Top 10:2023; OWASP Risk Rating Methodology; OWASP ASVS 5.0 (checklist); SOC 2 / ISO 27001 readiness mapping only |
| Out of scope / not performed | {{from SCOPE-AND-COVERAGE §4}} |

### 2.1 Internal audit delta _(required when audit_mode = internal-delta; otherwise write "n/a — full review")_

| Item | Detail |
|---|---|
| Previously reviewed commit | `{{PREVIOUS_COMMIT_SHA}}` |
| Commit checked this run | `{{COMMIT_SHA}}` |
| Range | `{{PREVIOUS_COMMIT_SHA}}..{{COMMIT_SHA}}` |
| Commits / files changed | {{from internal-audit/diff-summary.json}} |
| Folders most changed | {{from DIFF-SUMMARY folder table}} |
| Phases re-run | {{from internal-audit/RECHECK-PLAN.md}} |
| Diff artifacts | `internal-audit/DIFF-SUMMARY.md`, `changed-files.txt`, `commits.txt` |

---

## 3. System overview

### 3.1 Trust boundaries & data flow

{{Mermaid flowchart from attack-surface.md}}

### 3.2 Data classification

| Class | Data types | Stores / processors |
|---|---|---|
| Restricted | {{…}} | {{…}} |
| Confidential | {{…}} | {{…}} |
| Internal | {{…}} | {{…}} |
| Public | {{…}} | {{…}} |

---

## 4. Risk posture

### 4.1 Open risks by severity

| Critical | High | Medium | Low | Note |
|---|---|---|---|---|
| {{n}} | {{n}} | {{n}} | {{n}} | {{n}} |

### 4.2 Open risks by department

{{table from open_by_department}}

### 4.3 Risks by OWASP Top 10:2025 category

{{table from by_owasp_category}}

---

## 5. Release blockers

| Risk ID | Business impact | Fix | Owner | ETA |
|---|---|---|---|---|
| {{…}} | {{…}} | {{…}} | {{…}} | {{…}} |

{{If none: "None — no open Critical/High Confirmed/Likely blockers per summary."}}

---

## 6. Key findings by area

{{Per phase 01–11: 2–5 most important items; each line = Risk ID + one business sentence + evidence ref. Skip N/A phases with one line "N/A — …".}}

### 6.1 Verification

| Verdict | Count |
|---|---|
| TRUE POSITIVE | {{n}} |
| FALSE POSITIVE | {{n}} |
| INCONCLUSIVE | {{n}} |

Method: {{fp-check or built-in verifier}}.

### 6.2 Dynamic testing (DAST)

{{What Phase 11 tested, authorisation reference, outcomes — or why BLOCKED / not authorised.}}

### 6.3 OWASP ASVS 5.0 coverage

| Status | Count |
|---|---|
| Pass | {{n}} |
| Fail | {{n}} |
| Not assessed | {{n}} |

Level targeted: {{L1/L2/L3}}. Chapters with Fail: {{list}}.

---

## 7. Third-party dependencies & CVEs

{{Advisory counts by severity; reachable vs not; tools that ran; link to dependency-fix-plan.md}}

---

## 8. Infrastructure & operations

{{Verified vs attested statements from INFRASTRUCTURE-SECURITY-OVERVIEW.md — keep tags.}}

---

## 9. Limitations & assumptions

- Missing tools: {{…}}
- Unanswered questionnaire / interview items: {{…}}
- Attested-only controls: {{…}}
- Needs verification: {{…}}

---

## 10. Recommendations (30 / 60 / 90 days)

### 30 days
{{…}}

### 60 days
{{…}}

### 90 days
{{…}}

Also see `outputs/TODO.md` and `outputs/advice/by-person/` for owner-specific actions.

---

## 11. Sign-off

| Role | Name | Decision | Date | Signature |
|---|---|---|---|---|
| Product owner | | | | |
| CISO / Security lead | | | | |
| Engineering lead | | | | |

### Accepted risks

| Risk ID | Accepted by | Date | Rationale | Review date |
|---|---|---|---|---|
| | | | | |

---

## 12. Grade appendix (machine-readable)

```json
{
  "grade_id": "{{GRADE_ID}}",
  "label": "{{GRADE_LABEL}}",
  "gate_decision": "{{GATE_DECISION}}",
  "image": "grades/{{GRADE_IMAGE_FILE}}",
  "commit_sha": "{{COMMIT_SHA}}",
  "previous_reviewed_commit": "{{PREVIOUS_COMMIT_SHA}}",
  "audit_mode": "{{full|internal-delta}}",
  "commit_range": "{{PREVIOUS_COMMIT_SHA}}..{{COMMIT_SHA}}",
  "executive_scorecard_path": "outputs/executive-scorecard.json",
  "generated_at": "{{DATE}}"
}
```

Write the same JSON to `outputs/release-grade.json` so tooling can read the grade and **commit hashes checked** without parsing Markdown. Write the management scorecard separately to `outputs/executive-scorecard.json` per `references/executive-scorecard.md`.
