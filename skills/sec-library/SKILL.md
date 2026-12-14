---
name: sec-library
description: Reference library for the sec-* security review phases — OWASP ASVS 5.0.0 requirements (CSV), vulnerability-class reference notes (injection, SSRF, XSS, authz, crypto, API, business logic, Docker, JavaScript) and the insecure-defaults pattern corpus. Read-only; load when a sec-* phase points here or when asked for ASVS requirements.
---

# Security Reference Library (read-only)

Phases reference these files by relative path (`../sec-library/...`). Nothing here runs; it is material to check code against.

| Folder | Contents | Source & licence |
|---|---|---|
| `asvs/asvs-5.0.0.csv` | All 345 OWASP ASVS 5.0.0 requirements: `chapter_id, chapter_name, section_id, section_name, req_id, req_description, L` (level 1–3) | OWASP ASVS, CC BY-SA 4.0 — `asvs/LICENSE.md` |
| `sentry-security-review/references/*.md` | Per-class review notes: api-security, authentication, authorization, business-logic, cryptography, csrf, data-protection, deserialization, error-handling, file-security, injection, logging, misconfiguration, modern-threats, ssrf, supply-chain, xss | Sentry `security-review` skill (Apache-2.0), derived from the OWASP Cheat Sheet Series — `sentry-security-review/LICENSE`, `SOURCE-NOTICE` |
| `sentry-security-review/languages/javascript.md`, `python.md` | Language-specific sinks and safe patterns | same |
| `sentry-security-review/infrastructure/docker.md` | Container hardening checks | same |
| `tob-insecure-defaults/*.md|.json` | Pattern corpus: fallback secrets, default credentials, fail-open security, weak crypto, permissive access, debug features | Trail of Bits `insecure-defaults` plugin, CC BY-SA 4.0 — `tob-insecure-defaults/LICENSE` |

Project-wide attribution (vendored corpora, external CLIs, standards): repository root **`NOTICE.md`**. Preserve per-folder `LICENSE` / `SOURCE-NOTICE` files when redistributing.

## Rules
- These notes are **checklists, not evidence**. A finding still needs `file:line` or tool output from the project under review.
- ASVS requirement IDs must be copied from `asvs/asvs-5.0.0.csv`, never recalled from memory. Phase 12 builds the coverage matrix from this file with a script.
- Do not edit vendored files. To update them, re-run `tools/update_vendor.sh` from the suite and re-verify checksums.
- When adding a new corpus or tool dependency, update `NOTICE.md` and the README acknowledgements section.
