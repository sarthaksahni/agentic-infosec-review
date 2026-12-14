---
name: sec-10-infra-ops
description: Phase 10 of the security review — infrastructure and operations — Docker/IaC/CI-CD config scanning, cloud and database exposure, TLS certificates and their procurement/renewal, live security headers, logging/monitoring/alerting, backups and DR, access management. Combines config scanning with a structured questionnaire to the owner. Use when asked about infrastructure security, SSL/TLS, CI/CD security, backups, or to document the security of the hosting setup.
---

# Phase 10 — Infrastructure, Pipeline & Operations
(OWASP A02, A03, A08, A09:2025)

Two evidence streams: **(A) what the repo proves**, **(B) what the owner attests**. Keep them separate — auditors weigh them differently.

## Part A — Scan what is in the repo
```bash
trivy config --format json --output security-review/raw/trivy-config.json .      # Dockerfile, k8s, Terraform, CloudFormation, Helm
trivy fs --scanners misconfig,secret --format json --output security-review/raw/trivy-fs-misconfig.json .
# Optional: checkov -d . -o json > security-review/raw/checkov.json
# Suite gap-fill (CORS/debug/Dockerfile USER/IAM * / compose exposure):
python3 <suite-root>/tools/scanners/config_exposure.py
python3 <suite-root>/tools/scanners/ci_workflow_risks.py
```
Manual checks:
| Area | Finding if |
|---|---|
| Dockerfile | Runs as root (no `USER`); `latest` tags; secrets in `ENV`/`ARG`/`COPY .env`; no multi-stage build (dev deps/source shipped); no `.dockerignore` excluding `.env`, `.git` |
| docker-compose / k8s | DB/Redis ports published to `0.0.0.0`; privileged containers; host mounts; default passwords |
| CI/CD (`.github/workflows/*`) | `pull_request_target` checking out PR code; secrets available to fork PRs; third-party actions not pinned to a commit SHA; `permissions:` not restricted (default write); long-lived cloud keys instead of OIDC; no dependency/secret scan step; deploy without required review/branch protection (ask) |
| IaC | Public buckets; security groups `0.0.0.0/0` on DB/SSH; unencrypted storage/DB; no deletion protection/backups; overly broad IAM (`*:*`) |
| App config | Debug mode/verbose errors on in prod config; CORS/env differences between staging and prod; health/metrics endpoints public |
| Logging (A09) | No structured logs; auth/admin events not logged (cross-ref Phase 7); no alerting path; logs contain PII/tokens; retention undefined |

## Part B — Live, non-intrusive checks (ONLY on domains the user owns and approved in Phase 1)
```bash
curl -sSI https://<domain> > security-review/raw/headers-prod.txt
# TLS: testssl.sh --jsonfile security-review/raw/testssl.json https://<domain>   (or SSL Labs API)
# DNS email security: dig TXT <domain> (SPF), dig TXT _dmarc.<domain>, check DKIM selector if known
```
Check: TLS 1.2+ only, no weak ciphers, certificate chain valid, expiry date, HSTS present; headers match Phase 8 expectations; SPF/DMARC present (`p=quarantine|reject`) so your domain can't be spoofed in phishing. No scanning, fuzzing or load testing — that requires a separate written authorisation.

## Part C — Owner questionnaire
Use `references/infra-questionnaire.md`. **First** read `security-review/infra-answers.md` and `interviews/responses/` if Stage B (`sec-role-interviews`) already ran — do not re-ask answered items; cite `(from interview …)`. Ask only remaining gaps, in batches of ≤ 8, grouped by section. Save answers verbatim to `security-review/infra-answers.md` with date. Unanswered → `UNANSWERED` (becomes a gap in Phase 15, never an assumed "yes"). Ask for evidence links where they exist (screenshot, policy doc, console page). Prefer the RACI role that owns each section (devops-sre, cloud-admin, on-call-owner, etc.).

## Delegation (agentic mode)
- **`gha-security-review`** (Sentry) — run on `.github/workflows/` for pwn-request, expression injection, credential theft and supply-chain attacks. Replaces the CI/CD row of the manual table when it runs.
- **`agentic-actions-auditor`** (Trail of Bits) — run if any workflow invokes an AI agent (Claude Code Action, Codex, Gemini CLI). Prompt injection into CI agents is a live attack class.
- Insecure-defaults corpus: `../sec-library/tob-insecure-defaults/*.md` — sweep config files, env loaders and IaC for default credentials, debug features left on, fallback secrets and permissive access.
- Reference library: `../sec-library/sentry-security-review/infrastructure/docker.md`, `references/{misconfiguration,logging}.md`.

## Output
- `findings/10-infra.json` (code/config/runtime findings + attested gaps, with `evidence_strength`)
- `infra-answers.md`
- `outputs/INFRASTRUCTURE-SECURITY-OVERVIEW.md` — a factual description of hosting, network, TLS/certificate management, secrets management, CI/CD, logging, backups and access control, each statement tagged **[Verified: file/command]** or **[Attested: owner, date]**. This document is reused by Phase 14 and 12 and in customer security questionnaires.

Departments: DevOps / Infrastructure; Security / IT for access & monitoring; Leadership for policy gaps.
SOC 2: CC6.6, CC6.7, CC6.8, CC7.1–CC7.5, CC8.1, A1.2, A1.3. ISO 27001:2022: A.8.9 (configuration management), A.8.13 (backup), A.8.15–A.8.16 (logging, monitoring), A.8.20–A.8.22 (network security), A.8.32 (change management).
