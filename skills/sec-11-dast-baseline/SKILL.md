---
name: sec-11-dast-baseline
description: Phase 11 of the security review — dynamic testing of the running application on staging with OWASP ZAP (baseline passive scan, and authenticated API scan when an OpenAPI/GraphQL schema exists), plus targeted re-tests of code-review findings against the live app. Requires written authorisation and a non-production target. Use when asked for DAST, a ZAP scan, dynamic testing, or to confirm findings against a running environment.
---

# Phase 11 — DAST Baseline (dynamic testing)

Static review reads code; this phase checks what the running system actually does. A CISO will ask whether the deployed app was tested.

## Gate — authorisation (hard stop)
Before any request is sent, write `security-review/dast-authorisation.md` with: target base URL(s), environment (must be **staging/preview**, never production unless the owner explicitly writes "production approved" with a time window), owner name, date, time window, scan types allowed, and accounts to use. If any field is missing, stop and ask. Do not scan third-party domains (payment providers, auth providers, CDNs) even if linked from the app.

## Step 1 — Baseline passive scan (low risk)
```bash
docker run --rm -v "$(pwd)/security-review/raw/zap:/zap/wrk:rw" -t ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t https://<staging-url> -J zap-baseline.json -r zap-baseline.html -m 5
```
Passive only: spiders for up to 5 minutes and reports headers, cookies, information leakage, mixed content, CSP issues. Safe for staging.

## Step 2 — API scan (active — needs the authorisation to say "active allowed")
If Phase 1 found an OpenAPI/Swagger or GraphQL schema:
```bash
# STAGING_TEST_TOKEN is exported in the shell, never written to a file
docker run --rm -v "$(pwd)/security-review/raw/zap:/zap/wrk:rw" \
  -e ZAP_AUTH_HEADER=Authorization -e ZAP_AUTH_HEADER_VALUE="Bearer $STAGING_TEST_TOKEN" \
  -t ghcr.io/zaproxy/zaproxy:stable \
  zap-api-scan.py -t https://<staging-url>/openapi.json -f openapi -J zap-api.json -r zap-api.html
```
(Confirm the authentication options against the current ZAP packaged-scan docs before the first run; save the docs page you used to `raw/zap/zap-docs-ref.txt`.)
Use a dedicated low-privilege **test account** on staging. Never put the token in files under `security-review/` — pass it via environment variable and redact from saved logs.

## Step 3 — Targeted re-tests of static findings
For each High/Critical static finding with confidence `Likely`, design one minimal request that would prove or disprove it on staging (e.g. user A's token requesting user B's object for an IDOR). Record request, response status and a redacted response excerpt in `raw/dast-retests/<risk-id>.txt`. A reproduced issue upgrades the finding to `Confirmed` (evidence type `runtime`); a clean result is evidence for Phase 12, not automatic closure.
Use two test accounts in different tenants for authorization re-tests. Never use real customer accounts or data.

## Step 4 — Triage
ZAP alerts are candidates. For each alert at Medium or above: confirm it, map to an existing finding (add `runtime` evidence) or create a new one, or mark False Positive with reason. Informational alerts are summarised, not registered.

## Output
`findings/11-dast.json`, `raw/zap/*`, `raw/dast-retests/*`, `dast-authorisation.md`.
If Docker or ZAP is unavailable, record `BLOCKED` with the reason and list this as a limitation in Phase 14; do not skip silently.
SOC 2: CC4.1, CC7.1. ISO 27001:2022: A.8.8, A.8.29 (security testing in development and acceptance).
