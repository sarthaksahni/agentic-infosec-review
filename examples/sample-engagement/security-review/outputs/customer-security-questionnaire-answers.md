# Customer security questionnaire pack (draft)

Generated: 2026-12-14T13:05:50Z

Answers are derived only from engagement attestations and overview docs in this workspace.
They are **not** an audit opinion. Prefer linking Verified evidence when Phase work upgraded a claim.

| ID | Topic | Question | Answer | Evidence excerpt |
|---|---|---|---|---|
| Q01 | Governance | Is there an assigned security owner? | Unknown | `No matching attestation found in Stage B / infra artifacts` |
| Q02 | Access | Is MFA enforced on production and admin access? | Unknown / No (see source excerpt) | ` # attestations (sample) - [attested: demo owner, engineering-lead, 2026-01-01] mfa enforced on cloud console. - [attested: demo owner, devops-sre, 2026-01-01] ` |
| Q03 | Access | Is access reviewed periodically? | Unknown | `No matching attestation found in Stage B / infra artifacts` |
| Q04 | Encryption | Is data encrypted in transit (TLS)? | Unknown | `No matching attestation found in Stage B / infra artifacts` |
| Q05 | Encryption | Is data encrypted at rest? | Unknown | `No matching attestation found in Stage B / infra artifacts` |
| Q06 | Ops | Are backups taken and restore-tested? | Unknown / No (see source excerpt) | `mfa enforced on cloud console. - [attested: demo owner, devops-sre, 2026-01-01] backups daily; restore test not yet run (unanswered).   --- file run-manifest.md` |
| Q07 | Ops | Is there a written incident response plan? | Unknown | `No matching attestation found in Stage B / infra artifacts` |
| Q08 | SDLC | Are changes reviewed before production deploy? | Unknown | `No matching attestation found in Stage B / infra artifacts` |
| Q09 | Vuln | Are dependencies scanned for known vulnerabilities? | Unknown | `No matching attestation found in Stage B / infra artifacts` |
| Q10 | Privacy | Is there a process for data subject / deletion requests? | Unknown | `No matching attestation found in Stage B / infra artifacts` |
| Q11 | Vendor | Are critical subprocessors inventoried with DPAs? | Unknown | `No matching attestation found in Stage B / infra artifacts` |
| Q12 | Network | Is the production database not publicly reachable? | Unknown | `No matching attestation found in Stage B / infra artifacts` |

## Attachments to send with this pack

- `SCOPE-AND-COVERAGE.md`
- `outputs/ORGANIZATIONAL-SECURITY-OVERVIEW.md`
- `outputs/SECURITY-ASSESSMENT-REPORT.md` (after Phase 14)
- `outputs/COMPLIANCE-READINESS.md` (if produced)
