---
name: sec-04-secrets-crypto
description: Phase 4 of the security review — hardcoded secrets (including git history), secret management, encryption of stored access tokens and API keys, password hashing, JWT/session crypto, randomness and TLS settings in code. Use when asked whether tokens are stored safely, about secrets in the repo, encryption at rest, or cryptography review.
---

# Phase 4 — Secrets & Cryptography (OWASP A04:2025, A02:2025)

## Step 1 — Secret scanning (tools first)
```bash
# Working tree + full git history
gitleaks git --report-format json --report-path security-review/raw/gitleaks-history.json --redact .
gitleaks dir --report-format json --report-path security-review/raw/gitleaks-dir.json --redact .
# Optional second opinion (verifies whether keys are live — only with user approval, it calls provider APIs)
trufflehog git file://. --json --only-verified > security-review/raw/trufflehog.json
```
If gitleaks is missing, record it and fall back to `grep -rEn` for: `AKIA[0-9A-Z]{16}`, `-----BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY`, `sk_live_`, `rk_live_`, `xox[baprs]-`, `ghp_`, `github_pat_`, `AIza[0-9A-Za-z_-]{35}`, `eyJ[A-Za-z0-9_-]{10,}\.` (JWTs), `(password|secret|token|api[_-]?key)\s*[:=]\s*['"][^'"]{8,}`. Mark confidence `Likely` for grep-only hits.

Also run suite gap-fillers (tracked `.env`, PEM material, hardcoded credential hints, insecure-defaults corpus):
```bash
python3 <suite-root>/tools/scanners/git_hygiene.py
python3 <suite-root>/tools/scanners/insecure_defaults.py
python3 <suite-root>/tools/scanners/dangerous_code.py   # SECRET-HARDCODE / JWT-NONE / weak crypto rules
```

**GATE:** any credential that looks real (not a test fixture) → stop, tell the user immediately: which file/commit, which provider, and that the fix is *rotate first, then remove* (removing from history does not un-leak it). Do not print the value.

Copy the hard-stop playbook into the report tree and point Engineering/Security at it:

```bash
cp <suite-root>/skills/sec-14-ciso-report/assets/SECRET-HARD-STOP.md \
  <report_path>/outputs/SECRET-HARD-STOP.md
```

Follow that checklist; release grade stays **NO-GO** until rotation and re-scan are evidenced.

## Step 2 — Secret handling review
| Check | Finding if |
|---|---|
| `.env*` files tracked in git (`git ls-files | grep -E '\.env'`) excluding `.env.example` | Tracked |
| `.env.example` contains real values | Real-looking values |
| Client-exposed env vars (`NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `EXPO_PUBLIC_*`) | Any secret-bearing name or value shipped to the browser |
| Secrets in Dockerfile `ENV`/`ARG`, CI YAML, `docker-compose` | Plaintext secrets |
| Secrets logged | `console.log`/logger calls printing env, headers, tokens, request bodies of auth routes |
| Secret source in prod | Read from env only, no secrets manager — note as Medium design gap; ask in Phase 10 how prod env is populated |
| Same secret across environments | Ask user — attestation |

## Step 3 — Stored access tokens / third-party credentials (the user's explicit concern)
Find every place the app **stores** tokens or keys it must later reuse (OAuth refresh tokens, third-party API keys customers paste in, webhook secrets, integration credentials). Search models/migrations for columns like `token`, `access_token`, `refresh_token`, `api_key`, `secret`, `credentials`.
For each, determine and cite:
1. **Encrypted at rest at the application layer?** (DB/disk encryption alone does not protect against SQL injection, backups or DB-console access.)
2. Algorithm/mode: required = AES-256-GCM or ChaCha20-Poly1305 (authenticated encryption) via a vetted library (Node `crypto` with GCM, libsodium, AWS/GCP KMS envelope encryption). **Finding** for: AES-ECB, AES-CBC without MAC, static/reused IV/nonce, home-made crypto, base64 "encryption", reversible XOR.
3. Key management: where is the data-encryption key? Same DB as the ciphertext = finding. Key in source = Critical. KMS/secrets manager = good. Is there a key-rotation path (key version stored with ciphertext)?
4. Can the token be hashed instead of encrypted? (API keys *you issue* to users only need verification → store SHA-256/HMAC of the key plus a short prefix for lookup, never the key itself.)
5. Least privilege: are stored third-party tokens scoped to the minimum OAuth scopes?

## Step 4 — Passwords & auth crypto
- Password hashing: argon2id (preferred), scrypt or bcrypt (cost ≥ 10). **Finding** for MD5/SHA-1/SHA-256 plain or salted, PBKDF2 with low iterations, or plaintext.
- JWT: algorithm pinned on verify (`algorithms: ['RS256']` or `['HS256']`), `none` rejected, secret length ≥ 256 bits for HS*, `exp` set and short for access tokens, `aud`/`iss` checked, refresh-token rotation and revocation.
- Randomness: tokens/IDs/OTPs/reset links from `crypto.randomBytes`/`crypto.randomUUID`/`crypto.getRandomValues` — **finding** for `Math.random()` in any security context.
- Comparison of secrets/HMACs: `crypto.timingSafeEqual`, not `===`.
- TLS in code: `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `strictSSL false`, DB connections without `sslmode=require` → findings.
- Cookies carrying sessions/tokens: `HttpOnly`, `Secure`, `SameSite=Lax|Strict`, scoped `Path`/`Domain`.

## Delegation (agentic mode)
- **`secret-serialization`** (Sentry, vendored): run it over models, DTOs, config objects, loggers, error reporters and tracing setup. It finds tokens leaking via `JSON.stringify`, `util.inspect`, structured logs, Sentry/OTel spans and error reports — the most common way stored access tokens escape even when they are encrypted at rest. Convert each confirmed hit into a finding (A09:2025 or A04:2025, department Backend).
- Reference: `../sec-library/sentry-security-review/references/cryptography.md`, `data-protection.md`; `../sec-library/tob-insecure-defaults/fallback-secrets.md`, `weak-crypto.md` (patterns like `process.env.JWT_SECRET || 'changeme'`).

## Output
`findings/04-secrets.json`. Departments: Backend for code, DevOps for CI/Docker/env, Security/IT for rotation process.
SOC 2 mapping hints: CC6.1 (logical access/encryption), CC6.7 (data in transit). ISO 27001:2022 hints: A.8.24 (use of cryptography), A.5.17 (authentication information).
