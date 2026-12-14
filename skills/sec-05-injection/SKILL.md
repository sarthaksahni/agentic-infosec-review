---
name: sec-05-injection
description: Phase 5 of the security review — trace untrusted input to dangerous sinks — SQL/NoSQL/ORM raw queries, command injection, path traversal, SSRF, template/code injection, unsafe deserialization, XSS, header/log injection, LLM prompt injection. Use when asked to review database queries, raw SQL, injection risks or SSRF.
---

# Phase 5 — Injection & Dangerous Sinks (OWASP A05:2025, SSRF under A01:2025)

Method: **source → sink tracing.** Sources = every input in `attack-surface.md` (params, query, body, headers, cookies, file contents, webhook payloads, third-party API responses, DB values written earlier by users). A finding needs the path traced (or marked `Likely` with the gap stated).

## Step 1 — Run SAST for candidates
```bash
semgrep scan --config p/javascript --config p/typescript --config p/nodejsscan --config p/owasp-top-ten \
  --config p/secrets --json --output security-review/raw/semgrep.json .
```
Semgrep output = candidates, not findings. Every hit must be manually confirmed or marked `False Positive` with a reason. If semgrep is unavailable, use the grep sinks below.

Always also run the suite’s defensive pattern scanners (complement semgrep; do not replace it):
```bash
python3 <suite-root>/tools/scanners/dangerous_code.py
python3 <suite-root>/tools/scanners/injection_surface.py
```
Triage `raw/custom-scanners/dangerous_code.json` and `injection_surface.json` the same way — candidates until source→sink is confirmed.

## Step 2 — Sink checklist
| Sink class | Patterns to grep | Safe pattern | CWE (analyst) |
|---|---|---|---|
| SQL | `.query(`, `.execute(`, `$queryRawUnsafe`, `$executeRawUnsafe`, `sequelize.query`, `knex.raw`, `.raw(`, `sql\``, template literals containing `SELECT|INSERT|UPDATE|DELETE`, string concat into queries, dynamic `ORDER BY`/column names | Parameterised queries; Prisma `$queryRaw` tagged template (not `Unsafe`); allowlist for identifiers | CWE-89 |
| Supabase/PostgREST | `.rpc(` with dynamic function names, `.or(`/`.filter(` built from user strings; service-role key used in request path | Fixed filters; RLS on; anon key client-side only | CWE-943 |
| NoSQL | `find(req.body`, `$where`, `$regex` from input, operator injection (`{ "$gt": "" }`) | Cast to expected primitive types; `mongo-sanitize`/schema strip `$` keys | CWE-943 |
| OS command | `child_process.exec`, `execSync`, `spawn(..., {shell:true})`, `shelljs` | `execFile`/`spawn` with arg array, no shell, allowlisted args | CWE-78 |
| Path traversal | `fs.*(` / `res.sendFile` / `path.join` with input; zip extraction | `path.resolve` + check `startsWith(baseDir)`; reject `..` | CWE-22 |
| SSRF | `fetch(`, `axios(`, `got(`, `http.request(` with user-influenced URL or host; webhook URL configs; image/PDF/URL preview fetchers | Allowlist hosts; resolve DNS and block private, loopback, link-local (169.254.169.254) and IPv6 equivalents; disable redirects or re-validate each hop | CWE-918 |
| Code injection | `eval(`, `new Function(`, `vm.runIn*`, `setTimeout(string)`, dynamic `require(`/`import(` with input | None — remove | CWE-94 |
| Template injection | server templates rendering user-provided templates (Handlebars/EJS/Pug compile of input) | Never compile user input | CWE-1336 |
| Deserialization | `node-serialize`, `serialize-javascript` unsafe mode, YAML `load` (unsafe schema), `JSON.parse` result merged deep into objects (prototype pollution) | Safe parsers; schema validation; `Object.create(null)` | CWE-502 / CWE-1321 |
| XSS (server/SSR) | `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `res.send(` with unescaped input, markdown rendering without sanitiser | Framework auto-escaping; DOMPurify with strict config | CWE-79 |
| Header/response splitting & open redirect | `res.redirect(req.query.*)`, `res.setHeader(` with input | Allowlist redirect targets; relative paths only | CWE-601 / CWE-113 |
| Log injection | logging raw user input with newlines into text logs | Structured JSON logging | CWE-117 |
| LLM prompt injection (if the app calls an LLM) | user/third-party content concatenated into system prompts; LLM output used in SQL/shell/HTML/tool calls | Treat LLM output as untrusted input; tool allowlists; output encoding | (OWASP LLM Top 10) |
| Regex DoS | user-controlled regex, nested quantifiers on user input | `re2`, input length caps | CWE-1333 |

## Step 3 — For each confirmed finding record
Source (file:line), each hop, sink (file:line), whether auth is required to reach it (from Phase 1 map), and the fix as a concrete code change description (e.g. "replace `$queryRawUnsafe(`SELECT … ${id}`)` with `$queryRaw\`SELECT … ${id}\``").

## Delegation (agentic mode)
Run these in order when installed; fall back to Steps 1–2 when not:
1. **`semgrep`** (Trail of Bits) — replaces the single `semgrep scan` command: language detection, ruleset selection and SARIF merge. Point its output at `security-review/raw/semgrep/`. Its plan-approval step counts as the user's scan approval.
2. **`codeql`** (Trail of Bits) — interprocedural taint tracking for JavaScript/TypeScript. Use when the CodeQL CLI is installed; it catches multi-file source→sink flows grep cannot. Output SARIF to `raw/codeql/`.
3. **`sarif-parsing`** (Trail of Bits) — dedupe and merge both SARIF files into one candidate list. Candidates are not findings until traced (Step 3).
4. **`sharp-edges`** (Trail of Bits) — read its `references/lang-javascript.md` and `crypto-apis.md` for footgun APIs specific to Node/TS.
5. **`variant-analysis`** (Trail of Bits) — after every *Confirmed* finding, run it to find other instances of the same root cause. Each variant becomes its own finding (or a duplicate with `duplicate_of`).
Reference library: `../sec-library/sentry-security-review/references/{injection,ssrf,xss,deserialization}.md`, `languages/javascript.md`.

## Output
`findings/05-injection.json`. Department: Backend (or Frontend for client-side sinks found here — Phase 8 owns those).
SOC 2: CC8.1 (secure development/change), CC7.1. ISO 27001:2022: A.8.28 (secure coding).
