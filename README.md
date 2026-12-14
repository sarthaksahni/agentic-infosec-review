# Agentic Infosec Review

**LLM security audit & infosec engagement framework** for Cursor, Claude, Copilot, and other AI agents — an evidence-gated **OWASP ASVS / Top 10** review that runs end-to-end against any application repo and ships **CISO-ready** artifacts (risk register, release grade, SOC 2 readiness), not chat advice.

Keywords people search for: *infosec review*, *security audit*, *OWASP ASVS*, *SAST*, *secret scanning*, *CVE*, *SOC 2 readiness*, *CISO report*, *LLM agent security skills*.

Packaged as Agent Skills (+ optional subagents). The durable core is playbooks, schemas, scanners, and a reference library — host-agnostic, product-agnostic.

## Author

| | |
|---|---|
| Name | **Sarthak Sawhney** |
| Email | [sarthaksahni@gmail.com](mailto:sarthaksahni@gmail.com) |
| GitHub | [@sarthaksahni](https://github.com/sarthaksahni) |
| Repository | [https://github.com/sarthaksahni/agentic-infosec-review](https://github.com/sarthaksahni/agentic-infosec-review) |

See also `AUTHORS.md`, `CITATION.cff`, and **[`docs/hosts.md`](docs/hosts.md)** (Cursor / Claude / ChatGPT / Copilot).

**Example fixture:** [`examples/sample-engagement/`](examples/sample-engagement/) — synthetic app + report workspace for demos/CI.

<p align="center">
  <img src="assets/grades/assessing-crosshair.jpg" alt="ASSESSING — engagement in progress" width="120" />
</p>

<p align="center"><strong>ASSESSING</strong> — engagement in progress (crosshair)</p>

Nothing in this package hardcodes a product name, company, hosting layout, or business model. **Stage A** maps roles and discloses what can vs cannot be assessed; **Stage B** interviews the right people; technical phases then review the **target** workspace with evidence rules.

### Release grade badges (final report)

Phase 14 picks **exactly one** grade from the gate rules and embeds the matching badge + label (see `skills/sec-14-ciso-report/references/release-grade.md`). Report structure is locked to `assets/report-template.md` (sections 1–12). The executive summary opens with a **7-pointer management scorecard** (optional 8th for compliance) — see `references/executive-scorecard.md` — so leadership is not flooded with detail.

| Badge | Grade | Meaning |
|:---:|---|---|
| <img src="assets/grades/nogo-cracked-iron.jpg" width="72" alt="NO-GO" /> | **NO-GO — cracked iron** | Release gate failed |
| <img src="assets/grades/conditional-reinforced-gold.jpg" width="72" alt="CONDITIONAL GO" /> | **CONDITIONAL GO — reinforced steel & gold** | Ship only with listed conditions |
| <img src="assets/grades/go-titanium.jpg" width="72" alt="GO" /> | **GO — titanium** | Meets release gate |
| <img src="assets/grades/strong-aegis.jpg" width="72" alt="STRONG" /> | **STRONG — titanium aegis** | Meets GO plus the strong bar |

Assets live in [`assets/grades/`](assets/grades/) (copied into each engagement’s `outputs/grades/` when the report is written).

## What you get

| Path | Contents |
|------|----------|
| `skills/sec-engagement-intake` | Stage A — RACI / roles + **SCOPE-AND-COVERAGE** gate |
| `skills/sec-role-interviews` | Stage B — per-role question packs, interviews, IT/security docs |
| `skills/sec-internal-audit` | Re-audit / delta since last reviewed **commit** (git diff + scoped phases) |
| `skills/sec-00-orchestrator` … `sec-15-*` | Orchestrator + technical/compliance phases |
| `skills/sec-library` | OWASP ASVS 5.0 CSV, vulnerability-class notes, insecure-defaults corpus |
| `agents/` | Optional subagents (phase fan-out, verification, report audit, interviews) |

### Engagement then pipeline

**Stage A — Intake (gate)**  
Discover who holds which security/IT roles; publish what this run can verify (e.g. CRM RBAC in code), what is attestation-only, and what it cannot know (e.g. physical controls). Stop until acknowledged.

**Stage B — Role interviews**  
Generate questions per role/person; interview them; assemble Stage-1 context plus reusable IT docs (access/vendor inventories, policy evidence checklist, organisational security overview).

**Technical & compliance phases**

1. Recon & attack surface  
2. Dependency hygiene  
3. CVE intel  
4. Secrets & crypto  
5. Injection  
6. API / input validation  
7. AuthN / AuthZ  
8. Frontend / client  
9. LLM app security *(conditional)*  
10. Infra & ops *(asks only gaps left after Stage B)*  
11. DAST baseline *(authorised non-prod only)*  
12. Independent verification  
13. Risk register  
14. CISO / leadership report  
15. Compliance readiness (SOC 2 / ISO-oriented)

Orchestrator supports **full**, **intake-only**, **internal-audit / delta** (since last reviewed commit), and **single-phase** modes.

### Internal audit (re-check)

```bash
# After a full review has written audit-baseline.json / release-grade.json:
# Ask the agent: "Run an internal audit / delta review since the last check."
python3 skills/sec-internal-audit/scripts/diff_since_last.py \
  --source "$INFOSEC_REVIEW_SOURCE" --report "$INFOSEC_REVIEW_REPORT" --patch
```

The report always records the **commit hash checked**; delta reports also record the **previous reviewed commit** and link `internal-audit/DIFF-SUMMARY.md`.

## Install (Cursor-compatible paths)

From this repo root:

```bash
./install.sh
# or manually:
cp -R skills/sec-* ~/.cursor/skills/
cp -R agents/sec-*.md ~/.cursor/agents/   # optional
mkdir -p ~/.infosec-review/tools && cp tools/* ~/.infosec-review/tools/
```

For Claude Code–style layouts, copy the same `skills/sec-*` folders and `agents/*.md` into that host’s skills/agents directories. Any other agent host: point it at these folders or paste/load the `SKILL.md` playbooks.

### First-run setup (required)

```bash
python3 ~/.infosec-review/tools/infosec_review_setup.py setup
# or from this repo:
python3 tools/infosec_review_setup.py setup
```

You must:

1. Read the full disclaimer and type **`I AGREE`** (Software AS IS from Sarthak Sawhney; you accept all responsibility for use/impact; author is not liable for leaks, third-party packages, agent hosts, or modifications).
2. Enter the **source code path** of the project under review.
3. Enter the **report path** where artifacts should be written (default `<source>/security-review`).

Settings are stored under **`~/.infosec-review/`** (`settings.json`, `disclaimer-acceptance.json`). Override with `INFOSEC_REVIEW_HOME`.

```bash
python3 tools/infosec_review_setup.py show
python3 tools/infosec_review_setup.py check
```

Reload / start a new chat, then ask e.g.:

> Run a full infosec review.

The orchestrator initialises the configured **report path** (engagement/, interviews/, findings, raw tool output, risk register, report) and analyses the configured **source path**. Raw scanner output is gitignored via a line the init script may append when the report tree lives inside the source repo.

### Optional companion skills

Phases *delegate* to these if you also install them (not bundled here):

`supply-chain-risk-auditor`, `secret-serialization`, `semgrep`, `codeql`, `sarif-parsing`, `sharp-edges`, `variant-analysis`, `fp-check`, `differential-review`, `gha-security-review`, `agentic-actions-auditor`, and similar.

Without them, each phase still runs its built-in checks. The run manifest records what was available.

## Rules of evidence (non-negotiable)

- No finding without evidence (`file:line`, saved tool output, runtime capture, or labelled owner attestation)
- No invented CVE / GHSA / CWE / ASVS IDs or CVSS scores
- Review ≠ fix — no code changes until the owner approves remediation
- Never claim the system is “secure”; Phase 14 states whether a defined release gate is met
- Coverage charter is mandatory before technical work — attestation ≠ verification; out-of-scope stays out-of-scope

## Custom scanners (bundled)

Under `tools/scanners/` — defensive heuristics for gaps outside osv/gitleaks/semgrep/trivy/ZAP:

- dangerous code sinks, insecure-defaults corpus, config exposure, CI workflow risks, git hygiene, dependency lifecycle scripts

```bash
python3 tools/scanners/run_all.py
python3 tools/organize_evidence.py
python3 tools/build_todo_pack.py   # → outputs/TODO.md + per-person advice
python3 tools/compute_release_grade.py --report "$INFOSEC_REVIEW_REPORT" --commit "$(git rev-parse HEAD)" --write --write-baseline
python3 tools/export_questionnaire_pack.py --report "$INFOSEC_REVIEW_REPORT"
```

See `tools/scanners/README.md`. These are **pattern detectors**, not exploit/VAPT attack tools. Authorised dynamic testing stays Phase 11 (ZAP).

## Requirements

- An agent that can load these skill playbooks (and optionally subagents)
- Python 3.10+ for setup + custom scanners
- Node / package manager appropriate to the **target** repo for dependency scans
- Optional CLIs: `osv-scanner`, `gitleaks`, `semgrep`, `codeql`, `trivy`, Docker (for OWASP ZAP)
- Named stakeholders for Stage B (vacant roles are recorded as gaps, not invented answers)

## Acknowledgements & third-party components

This project **vendors** reference corpora and **invokes** optional external scanners. Full citations, licence paths, and upstream links are in **[`NOTICE.md`](NOTICE.md)**.

### Vendored in-repo (`skills/sec-library/`)

| Component | Upstream | Licence (in tree) |
|-----------|----------|-------------------|
| OWASP ASVS 5.0 CSV | [OWASP/ASVS](https://github.com/OWASP/ASVS) | CC BY-SA 4.0 — `skills/sec-library/asvs/LICENSE.md` |
| Sentry security-review notes (from [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)) | Sentry skill packaging | Apache-2.0 + CC BY-SA 4.0 — `sentry-security-review/LICENSE`, `SOURCE-NOTICE` |
| Trail of Bits insecure-defaults corpus | Trail of Bits insecure-defaults | CC BY-SA 4.0 — `skills/sec-library/tob-insecure-defaults/LICENSE` |

### External tools skills call when installed (not redistributed here)

[OSV-Scanner](https://github.com/google/osv-scanner) · npm/pnpm/yarn audit · [Gitleaks](https://github.com/gitleaks/gitleaks) · [TruffleHog](https://github.com/trufflesecurity/trufflehog) (optional) · [Semgrep](https://github.com/semgrep/semgrep) · [CodeQL](https://codeql.github.com/) (optional) · [Trivy](https://github.com/aquasecurity/trivy) · [Checkov](https://github.com/bridgecrewio/checkov) (optional) · [testssl.sh](https://github.com/drwetter/testssl.sh) (optional) · [OWASP ZAP](https://www.zaproxy.org/) · Docker

### Methodologies we cite

[OWASP Top 10](https://owasp.org/www-project-top-ten/) · [OWASP API Security Top 10](https://owasp.org/www-project-api-security/) · [OWASP Risk Rating](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology) · [OWASP LLM Top 10](https://genai.owasp.org/) · [CWE](https://cwe.mitre.org/) · SOC 2 TSC / ISO 27001:2022 (readiness mapping only)

Bundled Python under `tools/` uses the **stdlib only**. Optional companion skills (Trail of Bits / Sentry / others) are listed in [`NOTICE.md` §3](NOTICE.md) and are **not** bundled.

## Licence & disclaimer

- Suite scaffolding: MIT — Copyright (c) 2026 Sarthak Sawhney \<sarthaksahni@gmail.com\> (@sarthaksahni) — see `LICENSE`
- Third-party notices: **`NOTICE.md`** (keep when redistributing)
- **Use is AS IS.** Full responsibility disclaimer: `tools/DISCLAIMER.txt` (accepted interactively into `~/.infosec-review/` before guided runs)
- Vendored material under `skills/sec-library/` keeps **upstream** licences — do not strip those folders’ `LICENSE` / `SOURCE-NOTICE` files

## Privacy for distributors

Do **not** commit:

- Target company names, product descriptions, or customer data
- Hostnames, tokens, or filled `security-review/` artifacts from a real engagement
- Org-specific control inventories that identify a private product

Those belong in the engagement’s private workspace, not this public skill pack.
