---
name: sec-02-dependency-hygiene
description: Phase 2 of the security review — package and supply-chain hygiene. Runs npm/pnpm/yarn audit, osv-scanner, lockfile integrity, outdated/deprecated/unmaintained packages, install scripts, typosquat signals, licence risk, and produces a safe fix plan. Use when asked about npm audit, vulnerable packages, outdated dependencies or supply-chain risk.
---

# Phase 2 — Dependency & Supply-Chain Hygiene (OWASP A03:2025)

## Step 1 — Run the scanners (evidence first)
```bash
bash <this-skill-dir>/scripts/run_dependency_scans.sh
# Gap-fill (lifecycle scripts, HTTP registries, curl|bash in package scripts):
python3 <suite-root>/tools/scanners/dependency_scripts.py
python3 <suite-root>/tools/scanners/ci_workflow_risks.py
```
The dependency script detects the package manager and writes raw output to the report `raw/`:
`npm-audit.json` (or pnpm/yarn equivalent), `npm-outdated.json`, `npm-ls.json`, `osv-scanner.json` (if installed), `npm-audit-signatures.txt`, `install-scripts.txt`, `lockfile-check.txt`.
Custom scanners write `raw/custom-scanners/dependency_scripts.json` and `ci_workflow_risks.json`.
If a tool is missing, record it in `tools_missing` and tell the user the install command. Do not substitute memory for a missing scanner.

## Step 2 — Checks (each item → finding if it fails)
| Check | How | Finding if |
|---|---|---|
| Lockfile present & committed | `git ls-files` for lockfile | Missing / gitignored / multiple types |
| Lockfile matches manifest | `npm ci --dry-run` / `pnpm install --frozen-lockfile --lockfile-only` result in `lockfile-check.txt` | Drift |
| Registry integrity | `lockfile-check.txt` lists any `resolved` URL not on registry.npmjs.org (or the user's declared private registry); git/http/tarball deps | Non-registry or `http://` source |
| Known vulns | `npm-audit.json`, `osv-scanner.json` | Any advisory — **pass to Phase 3 for verification; do not score here** |
| Signatures/provenance | `npm-audit-signatures.txt` | Invalid signatures |
| Install-time scripts | `install-scripts.txt` (packages with preinstall/install/postinstall) | Unexpected scripts in packages that shouldn't build native code |
| Deprecated | `npm-ls.json` / `npm view <pkg> deprecated` for direct deps | Direct dependency deprecated |
| Unmaintained | last publish date via `npm view <pkg> time.modified` for direct deps | No release in >24 months AND security-relevant (auth, crypto, parsing, HTTP, templating) |
| Major-version lag | `npm-outdated.json` | Direct security-relevant dep ≥1 major behind |
| Typosquat signals | Direct deps whose names are 1–2 edits from a popular package, very low downloads, or new publisher | Any — confidence `Needs verification` |
| Unused deps | `npx depcheck --json` if available | Unused runtime deps (attack surface for no value) |
| Dev deps in prod | Dockerfile / build installs without `--omit=dev` | Dev deps shipped |
| Licence | `npx license-checker --json --production` if available | GPL/AGPL/SSPL/unknown in a commercial closed-source product → department **Legal / Compliance** |
| Runtime version | `engines.node`, `.nvmrc`, Dockerfile `FROM node:` | EOL Node major (verify EOL status from nodejs.org release schedule — fetch it, do not recall) |

## Step 3 — Fix plan (do not execute without approval)
Write `security-review/outputs/dependency-fix-plan.md`:
1. **Safe**: `npm audit fix` (no `--force`) — list exactly which packages change (from `npm audit fix --dry-run --json`).
2. **Breaking**: major bumps — per package: current → target, changelog link, files that import it (`grep`), test command to run.
3. **Transitive with no upstream fix**: `overrides` (npm) / `resolutions` (yarn) / `pnpm.overrides` entry, with the risk that the override breaks the parent.
4. **Remove**: unused or replaceable packages.
5. Rollback: commit lockfile before changes; revert = `git checkout <sha> -- package.json <lockfile> && npm ci`.

Never run `npm audit fix --force` automatically — it installs breaking majors.

## Delegation (agentic mode)
- **`supply-chain-risk-auditor`** (Trail of Bits, vendored): if installed, run it after Step 1 on the same lockfile(s). It adds publisher concentration, abandoned/archived upstreams (GitHub + OpenSSF Scorecard) and install-script analysis. Save its report to `raw/tob-supply-chain/`. Every item you convert into our schema must cite that saved file as `tool` evidence; advisory IDs it reports still go to Phase 3 for reachability.
- If not installed, the checks in Step 2 are the fallback. Record which path ran in `tools_run`.

## Output
`findings/02-deps.json` — for vuln advisories, create ONE placeholder finding per package with `confidence: Needs verification` and `status: Open`, referencing the raw record; Phase 3 replaces it with the verified record (same id).
