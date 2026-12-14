---
name: sec-06-api-input-validation
description: Phase 6 of the security review — API request handling — POST/PUT/PATCH body and parameter validation, mass assignment, type confusion, file uploads, body size limits, rate limiting, CORS, CSRF, webhooks, error handling and information leakage. Use when asked about POST parameters, request validation, API hardening or rate limiting.
---

# Phase 6 — API Input, Request Handling & Error Handling
(OWASP A02:2025, A06:2025, A10:2025; OWASP API Top 10 2023: API3, API4, API6, API8)

Work route by route from `attack-surface.md`. For each state-changing route (POST/PUT/PATCH/DELETE, server actions, GraphQL mutations, webhooks) fill a row in `security-review/api-route-review.md`:

| Route | Schema validation (lib + file:line) | Unknown keys rejected? | Mass-assignment safe? | Size/type limits | Rate limit | CSRF/Origin | Error leakage | Verdict |

## Checks
**Validation**
- Every body/query/param validated by a schema (zod, Joi, yup, class-validator with `whitelist: true, forbidNonWhitelisted: true`, ajv) **before** use. No validation → finding.
- Unknown properties stripped or rejected (`.strict()` / `.strip()`); otherwise prototype-pollution and mass-assignment risk.
- Types enforced (no `"1"` vs `1` vs `["1"]` vs `{ "$ne": null }` confusion). Express `qs` parses nested objects from query strings — check `query parser` setting.
- String length, numeric ranges, enum allowlists, array max length, email/URL formats.
- IDs: format-validated (UUID/cuid) — ownership is Phase 7.

**Mass assignment (API3:2023 Broken Object Property Level Authorization)**
- `prisma.user.update({ data: req.body })`, `Model.create(req.body)`, `Object.assign(entity, req.body)`, spreading `...req.body` into ORM calls → finding unless the schema allowlists fields. Look especially for `role`, `isAdmin`, `tenantId`, `orgId`, `price`, `balance`, `verified`, `ownerId`.
- Response side: are responses serialising whole DB rows (password hashes, tokens, internal flags)? Require explicit DTO/select.

**Resource limits (API4:2023) / DoS**
- Body limits on JSON/urlencoded/multipart parsers; pagination max `limit`; GraphQL depth/complexity limits and introspection off in prod; timeouts on outbound calls; batch endpoints capped.
- Rate limiting on: login, signup, password reset, OTP verify, any email/SMS-sending endpoint, search, export, expensive AI calls. Note store (memory store doesn't work across instances).
- Run gap scanners and triage into findings:
```bash
python3 <suite-root>/tools/scanners/rate_limit_ddos.py
python3 <suite-root>/tools/scanners/security_docs_gaps.py
```
- Confirm reverse-proxy / CDN limits (packet/body size, connection caps) in Stage B / Phase 10 if not in code. Missing docs for how to configure nginx/Caddy/envoy limits → finding department **DevOps** (documentation gap), not “secure by default”.

**File uploads**
- Size limit, MIME + magic-byte check (not extension only), filename regenerated server-side, stored outside web root or in object storage with private ACL, served with `Content-Disposition: attachment` for non-images, no SVG/HTML served inline from app origin, malware scanning if users share files.

**Cross-origin & CSRF**
- CORS: no `origin: '*'` with `credentials: true`; no reflecting arbitrary `Origin`; explicit allowlist.
- Cookie-authenticated state-changing routes: CSRF token or strict `SameSite` + Origin/Referer check. Bearer-token APIs: confirm tokens are not auto-sent cookies.

**Webhooks (inbound)**
- Signature verified with the provider's secret using the **raw body** and `timingSafeEqual`; timestamp tolerance to stop replay; idempotency on event id.

**Business-flow abuse (API6:2023)**
- Coupon/discount reuse, negative quantities, price taken from client, race conditions on balance/stock (no transaction/row lock), unlimited trial signups.

**Error handling (A10:2025 Mishandling of Exceptional Conditions)**
- Global error handler returns generic messages in prod; no stack traces, SQL errors, file paths or framework versions in responses (`X-Powered-By` disabled).
- Fail closed: an exception in auth/permission/payment checks must deny, not allow. Grep for `catch` blocks that swallow errors and continue (`catch {}` / `catch(e){ return next() }`) in security paths.
- Unhandled promise rejections / `process.on('uncaughtException')` behaviour.

## Delegation (agentic mode)
- Reference library (read the files matching what the routes do): `../sec-library/sentry-security-review/references/{api-security,csrf,business-logic,error-handling,file-security}.md`.
- Fail-open patterns: `../sec-library/tob-insecure-defaults/fail-open-security.md` and `permissive-access.md` — check every `catch` in auth/permission/payment paths against them.
- **`sharp-edges`** (Trail of Bits): use on any internal API/library your team wrote that other code calls with security-relevant parameters (e.g. `checkAccess(user, resource, opts)`), to judge misuse resistance.

## Output
`findings/06-api.json` + `api-route-review.md`. Department: Backend; Product for business-logic abuse decisions.
SOC 2: CC6.1, CC6.6, CC7.1. ISO 27001:2022: A.8.28, A.8.26 (application security requirements).
