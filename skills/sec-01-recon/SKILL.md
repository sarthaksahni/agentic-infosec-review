---
name: sec-01-recon
description: Phase 1 of the security review — inventory the codebase, map the attack surface (routes, inputs, data stores, third parties, trust boundaries) and ensure business context is complete. Use after sec-engagement-intake acknowledgement (and preferably after sec-role-interviews), or when asked to map the attack surface or threat-model the app.
---

# Phase 1 — Recon, Attack Surface & Context

Goal: every later phase works from the same map. Nothing here is a finding unless it is self-evidently a risk (e.g. `.env` committed) — record those in `findings/01-recon.json`.

## Prerequisite
- `security-review/SCOPE-AND-COVERAGE.md` must be **acknowledged** (Stage A). If not, stop and run `sec-engagement-intake`.
- Prefer `context.md` already seeded by `sec-role-interviews`. If missing or incomplete, ask only the **gaps** below — do not re-ask questions already answered in `interviews/responses/` or `engagement/attestations.md`.

## Step 1 — Stack inventory (from files, not assumptions)
Read and record, citing the file each fact came from:
- Languages/frameworks: `package.json` (dependencies, `engines`, `scripts`), `tsconfig.json`, framework configs (`next.config.*`, `nest-cli.json`, `vite.config.*`, `server.*`).
- Package manager and lockfile(s) present. **Flag** if no lockfile, or more than one lockfile type.
- Monorepo layout (`workspaces`, `turbo.json`, `pnpm-workspace.yaml`).
- Runtime/deploy artifacts: `Dockerfile*`, `docker-compose*`, `*.tf`, `serverless.yml`, `vercel.json`, `netlify.toml`, `.github/workflows/*`, `Procfile`, k8s manifests.
- Data stores and ORMs: Prisma schema, Sequelize/TypeORM/Drizzle/Mongoose models, Supabase/Firebase clients, Redis, queues.
- Third-party services: grep for SDK imports (payment processors, cloud SDKs, email/SMS, LLM providers, analytics, error tracking). List each with what data is sent to it.

## Step 2 — Attack surface map
Produce `security-review/attack-surface.md` with a table of **every entry point**:

| # | Entry point | Method | Auth required? (cite middleware file:line) | Role/tenant check? | Input sources (params/query/body/headers/files/cookies) | Validation (schema file:line or NONE FOUND) | Data touched |

How to find them (adapt to framework): Express/Fastify route registrations, Next.js `app/**/route.ts`, `pages/api/**`, server actions (`'use server'`), NestJS controllers, GraphQL resolvers, tRPC routers, webhooks, cron jobs, queue consumers, WebSocket handlers, CLI scripts that touch prod data.

Also list: admin panels, debug/health/metrics endpoints, file upload/download endpoints, and any endpoint reachable without auth.

Cross-check product hints from Stage B (impersonation, exports, AI features) so those entry points are not missed.

## Step 3 — Data classification
List each data type stored or processed and classify: **Restricted** (credentials, tokens, payment data, government IDs, health), **Confidential** (PII: name/email/phone/address, customer business data), **Internal**, **Public**. Cite the model/table where it lives. Align labels with Stage B regulated-data answers; flag mismatches as findings or questions.

## Step 4 — Trust boundaries
Draw (as a Mermaid flowchart in `attack-surface.md`) browser → CDN/edge → app → DB/cache/queue → third parties. Mark every boundary where untrusted data crosses.

## Step 5 — Context gaps only
Ensure `security-review/context.md` has answers (from Stage B or a short ask). Unanswered = `UNANSWERED`.
1. What does the product do, who are the users (B2B / B2C / internal), and is it multi-tenant?
2. Expected user count at launch and in 12 months (orders of magnitude are fine).
3. Most sensitive data you hold, and any regulated data (payments, health, children's data, EU/US/India residents → GDPR / CCPA / DPDP Act).
4. Hosting: cloud provider, region, managed services used.
5. Who has production access today (count + roles)? — prefer `outputs/ACCESS-INVENTORY.md`
6. Target attestations: SOC 2 Type I / Type II, ISO 27001, customer security questionnaires, none yet?
7. What would hurt most: data leak, downtime, fraud, or integrity of data?
8. Environments in scope (local/staging/prod), and may Phase 10 run non-intrusive checks (TLS/headers) against your live domain? Which domain?

The answers to 2, 3 and 7 drive the business-impact factors in Phase 13.

## Output
- `security-review/inventory.md`, `security-review/attack-surface.md`, `security-review/context.md`
- `security-review/findings/01-recon.json` (schema in `_schema/`), usually 0–5 findings
- Update `run-manifest.md`
