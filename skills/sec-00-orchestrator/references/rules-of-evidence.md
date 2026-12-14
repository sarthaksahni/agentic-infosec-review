# Rules of Evidence (all phases)

## 1. Evidence types (every finding must have at least one)
| Type | Format | Example |
|---|---|---|
| code | `path/to/file.ts:L42-L58` + 1–5 line excerpt (secrets redacted) | `src/routes/user.ts:L88` `db.query("SELECT * FROM users WHERE id=" + req.params.id)` |
| config | `path:line` of config | `next.config.js:L12` |
| tool | path to raw output + the record key | `raw/osv-scanner.json → results[0].packages[3]` |
| runtime | command run + output file (only against environments the user owns and approved) | `raw/headers-prod.txt` |
| attestation | user's written answer in `context.md` / `infra-answers.md` | "SSL via Cloudflare Universal SSL — user, 2026-10-08" |

Attestation is weaker than code/tool evidence. Mark it `evidence_strength: attested`.

## 2. Confidence levels
- **Confirmed** — exploit path traced source→sink in code, or tool output with a matching installed version.
- **Likely** — pattern present, but a path segment is not fully traced (e.g. middleware order unclear).
- **Needs verification** — suspicion only. Goes into the register as a *question*, never as a confirmed risk.

## 3. Forbidden
- CVE IDs, GHSA IDs, CVSS scores, CWE IDs, or fixed versions written from memory. CWE may be suggested only from the CWE list in the phase skill and must be marked `cwe_source: analyst`.
- Counts in reports that were not computed from `findings/*.json` by a script.
- Placeholder rows ("CVE-2024-XXXX") in any output delivered to the user.
- Calling a control "in place" without a code/config reference or attestation.
- Pasting full secret values anywhere. Redact to first 4 chars + `…` + length.

## 4. Severity ≠ CVSS
CVSS describes the vulnerability in general. The register's severity comes from the OWASP Risk Rating of *this* finding in *this* system (Phase 13). Keep both; never substitute one for the other.

## 5. Reconciliation
Phase 13 must reconcile: (number of findings across all findings/*.json) = (rows in risk-register.csv) + (rows marked duplicate, with `duplicate_of`). If it does not reconcile, output `RECONCILIATION FAILED` and stop.
