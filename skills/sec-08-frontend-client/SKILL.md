---
name: sec-08-frontend-client
description: Phase 8 of the security review — browser and client-side security — DOM XSS sinks, token storage, secrets in bundles, source maps, security headers and CSP, third-party scripts, postMessage, and mobile/desktop client storage. Use when asked about frontend security, CSP, security headers, XSS or what is exposed in the JS bundle.
---

# Phase 8 — Frontend & Client Security (OWASP A05, A02, A08:2025)

## Step 1 — Build and inspect what actually ships
```bash
npm run build   # or the project's build command, with production env (no real secrets needed)
# Search the built output, not just source
grep -rEn "(sk_live|sk_test|service_role|AKIA|BEGIN PRIVATE|secret|password)" <build-dir> > security-review/raw/bundle-grep.txt
find <build-dir> -name "*.map" > security-review/raw/sourcemaps.txt
```
Findings: secrets in bundle (Critical), Supabase **service_role** or admin keys client-side (Critical), source maps publicly served in prod (Low–Medium, depends on what source reveals), internal API URLs/feature flags revealing admin endpoints (Low).

## Step 2 — DOM XSS sinks
`dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `v-html`, `[innerHTML]`, `href`/`src` bound to user data (`javascript:` URLs), `eval`/`new Function`, `location = <user data>`, `window.open(<user data>)`, markdown/rich-text renderers. Confirm source → sink; check sanitiser (DOMPurify) config and that URLs are scheme-allowlisted (`https:`, `mailto:`).

## Step 3 — Token & data storage in the client
- Auth tokens in `localStorage`/`sessionStorage` → finding (XSS = account takeover); prefer HttpOnly cookies. If unavoidable, note compensating controls (strict CSP, short expiry).
- PII cached in IndexedDB/localStorage, or left in Redux persist, service-worker caches.
- Mobile (if present): tokens in AsyncStorage/SharedPreferences instead of Keychain/Keystore (`expo-secure-store`, `react-native-keychain`); `android:debuggable`, `allowBackup`, cleartext traffic allowed, missing certificate pinning for high-risk apps.

## Step 4 — Security headers & CSP (read config: `next.config.js` headers, `helmet()` options, `vercel.json`, nginx, CDN rules)
Record what is set in code; Phase 10 verifies the live response.
| Header | Expected |
|---|---|
| Content-Security-Policy | No `unsafe-inline`/`unsafe-eval` in `script-src` (nonces/hashes instead); `object-src 'none'`; `base-uri 'self'`; `frame-ancestors` set |
| Strict-Transport-Security | `max-age` ≥ 1 year, `includeSubDomains` |
| X-Content-Type-Options | `nosniff` |
| Referrer-Policy | `strict-origin-when-cross-origin` or stricter |
| Permissions-Policy | Disable unused features (camera, microphone, geolocation) |
| X-Frame-Options / frame-ancestors | `DENY`/`'none'` unless embedding is a feature |
| Cross-Origin-Opener-Policy | `same-origin` where compatible |

## Step 5 — Third-party scripts & integrity (A08:2025)
- List every external `<script>` / tag manager / analytics / chat widget / payment iframe. Each one can read the page. Note who controls it.
- CDN scripts pinned with Subresource Integrity (`integrity=` + `crossorigin`)?
- Tag managers on pages with sensitive input (login, checkout, settings) → finding (Medium).
- `postMessage` listeners check `event.origin`; `postMessage(data, '*')` with sensitive data → finding.

## Step 6 — Client-side authorization illusions
Any security decision made only in the client (hidden buttons, route guards, price calculation, feature gating) without server enforcement → cross-reference Phase 7; log here only if Phase 7 didn't.

## Delegation (agentic mode)
- Reference library: `../sec-library/sentry-security-review/references/xss.md`, `languages/javascript.md`.
- **`sharp-edges`** (Trail of Bits) `references/lang-javascript.md` for DOM and framework footguns.

## Output
`findings/08-frontend.json`. Department: Frontend (Mobile for app findings; Marketing-owned tags → Product).
SOC 2: CC6.1, CC6.7, CC8.1. ISO 27001:2022: A.8.26, A.8.28.
