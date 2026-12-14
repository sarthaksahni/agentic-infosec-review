---
name: sec-07-authn-authz
description: Phase 7 of the security review — authentication (login, sessions, MFA, password reset, OAuth/SSO) and authorization (object-level/IDOR, function-level/admin, multi-tenant isolation, database row-level security). Use when asked about IDOR, broken access control, auth review, tenant isolation, RBAC or session security.
---

# Phase 7 — Authentication & Authorization
(OWASP A01:2025, A07:2025; API Top 10 2023: API1 BOLA, API2 Broken Authentication, API5 BFLA)

Broken access control is the most common serious finding in custom apps. Spend the most time here.

## Part A — Authorization (do this first)

**1. Build the permission matrix.** In `security-review/authz-matrix.md`, list every route from `attack-surface.md` × every role (anonymous, user, org-admin, super-admin, service). For each cell: intended access (ask the user if unclear — product decision) vs. enforced access (cite file:line of the check).

**2. Object-level (BOLA/IDOR)** — for every route taking an object id (path, query, body, GraphQL arg):
- Is the lookup scoped to the caller? Good: `where: { id, userId: session.user.id }` or `where: { id, orgId: session.orgId }`. Bad: `findUnique({ where: { id } })` followed by no ownership check.
- Is ownership checked on **every verb** (read, update, delete, export, share), and on nested resources (`/projects/:pid/files/:fid` must verify fid belongs to pid AND pid to caller)?
- Are ids guessable (sequential ints)? Unguessable ids are not a control — note only as a likelihood factor.

**3. Function-level (BFLA)** — admin/internal routes: role check present server-side (not only hidden in UI)? Same check in server actions and GraphQL resolvers? Look for routes registered before auth middleware (middleware order).

**4. Multi-tenant isolation** — if multi-tenant: is tenant id taken from the session, never from the request body/header? Any query path that can omit the tenant filter (raw SQL, reports, exports, background jobs, search indexes, caches keyed without tenant)?

**5. Database-level controls (if Supabase/Postgres RLS or Firebase rules)**
- RLS enabled on every table exposed to the client key; policies use `auth.uid()`; no `USING (true)` on sensitive tables; service-role key never in client bundles or edge code reachable by users. (If a Supabase connection is available, run its security advisors and save to `raw/`.)
- Firebase/Firestore rules not `allow read, write: if true`.

**6. Default deny** — is there a global auth middleware with explicit public allowlist, or must every route remember to add auth? The latter is a design finding (A06).

## Part B — Authentication
| Area | Check |
|---|---|
| Login | Generic error for wrong user vs wrong password; rate limit + lockout/backoff per account and per IP; credential-stuffing protection (CAPTCHA/risk signals after N failures) |
| Passwords | Min length ≥ 8 (prefer ≥ 12 for admins), breached-password check, no forced composition rules, hashing (cross-ref Phase 4) |
| MFA | Available for users; **enforced for admin/super-admin and internal staff** (SOC 2 auditors will ask) |
| Sessions | Regenerated on login and privilege change; server-side invalidation on logout and password change; idle + absolute timeouts; cookie flags (Phase 4) |
| JWT | Short-lived access token; refresh rotation with reuse detection; revocation path; not stored in localStorage (Phase 8) |
| Password reset | Token: random, single-use, short expiry (≤ 1h), hashed at rest; response doesn't reveal if email exists; all sessions revoked after reset |
| Email change / account recovery | Re-authentication required; notify old email |
| OAuth/SSO | `state` parameter validated; PKCE for public clients; redirect URI exact-match allowlist; email from IdP trusted only if `email_verified`; account-linking can't be hijacked |
| Magic links / OTP | Expiry, single use, attempt limits, bound to the requesting session/device where possible |
| Service-to-service / API keys | Scoped, revocable, hashed at rest, per-customer, rotatable |
| Logging (A09:2025) | Logins, failures, MFA changes, role changes, password resets and admin actions are logged with user id, IP, timestamp — and not logging secrets |

## Delegation (agentic mode)
- **Supabase projects** (detected in Phase 1): load **`supabase`** and **`supabase-postgres-best-practices`** (Supabase, vendored) for RLS policy review, `getUser` vs `getSession` server-side checks, service-role key exposure and SSR cookie handling. If the Supabase MCP connector is available, run its security advisors and save the output to `raw/supabase-advisors.json`.
- **`variant-analysis`** (Trail of Bits): after the first confirmed IDOR/missing-ownership check, run it across every route — IDOR is almost never a single instance.
- Reference library: `../sec-library/sentry-security-review/references/{authorization,authentication}.md`.

## Output
`findings/07-auth.json`, `authz-matrix.md`. Department: Backend; Product for unclear intended-access decisions (record as `Needs verification` + question).
SOC 2: CC6.1, CC6.2, CC6.3 (access provisioning/removal, least privilege), CC7.2. ISO 27001:2022: A.5.15, A.5.18, A.8.2, A.8.5.
