# Third-party notices, citations & tool attributions

**Agentic Infosec Review** is authored by Sarthak Sawhney ([@sarthaksahni](https://github.com/sarthaksahni)).  
This document lists (1) **vendored** materials shipped in this repository, (2) **external CLIs / packages** the skills invoke when installed on the operator’s machine, (3) **optional companion skills** we may delegate to, and (4) **standards / methodologies** we cite. Upstream licences remain binding for their respective components.

---

## 1. Vendored in this repository (`skills/sec-library/`)

### 1.1 OWASP Application Security Verification Standard (ASVS) 5.0

| | |
|---|---|
| What we ship | `skills/sec-library/asvs/asvs-5.0.0.csv` |
| Upstream | [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) · [github.com/OWASP/ASVS](https://github.com/OWASP/ASVS) |
| Licence | **CC BY-SA 4.0** — see `skills/sec-library/asvs/LICENSE.md` |
| How we use it | Phase 12 coverage matrix; requirement IDs must be copied from the CSV, never invented |

### 1.2 Sentry `security-review` reference notes (derived from OWASP Cheat Sheet Series)

| | |
|---|---|
| What we ship | `skills/sec-library/sentry-security-review/` (references, language notes, Docker hardening) |
| Upstream packaging | Sentry **security-review** skill (Apache-2.0) |
| Underlying content | [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) · [OWASP Foundation](https://owasp.org/) |
| Licences | Skill packaging: **Apache-2.0** — `skills/sec-library/sentry-security-review/LICENSE` · Cheat-sheet content: **CC BY-SA 4.0** — `skills/sec-library/sentry-security-review/SOURCE-NOTICE` |
| How we use it | Read-only checklists for phase reviews; not evidence by themselves |

### 1.3 Trail of Bits insecure-defaults corpus

| | |
|---|---|
| What we ship | `skills/sec-library/tob-insecure-defaults/` (`*.md` + `*.json` pattern seeds) |
| Upstream | Trail of Bits **insecure-defaults** plugin / corpus |
| Licence | **CC BY-SA 4.0** — `skills/sec-library/tob-insecure-defaults/LICENSE` |
| How we use it | Loaded by phases and by `tools/scanners/insecure_defaults.py` |

---

## 2. External scanners & CLIs (not bundled — optional, operator-installed)

These are **not** redistributed in this repo. Skills call them when present; absence is recorded in `run-manifest.md` / `tools_missing`. Each has its own licence on its project site.

| Tool | Typical use in this suite | Project |
|------|---------------------------|---------|
| **OSV-Scanner** | Dependency / advisory inventory (Phases 2–3) | [google/osv-scanner](https://github.com/google/osv-scanner) · [osv.dev](https://osv.dev/) |
| **npm / pnpm / yarn audit** | Lockfile audits (Phase 2) | Node.js package managers |
| **Gitleaks** | Secrets in tree + git history (Phase 4) | [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) |
| **TruffleHog** (optional) | Verified secret detection (Phase 4) | [trufflesecurity/trufflehog](https://github.com/trufflesecurity/trufflehog) |
| **Semgrep** | SAST candidates (Phase 5+) | [semgrep/semgrep](https://github.com/semgrep/semgrep) · [semgrep.dev](https://semgrep.dev/) |
| **CodeQL** (optional) | Interprocedural taint (Phase 5) | [github/codeql](https://github.com/github/codeql) · [CodeQL docs](https://codeql.github.com/) |
| **Trivy** | IaC / FS misconfig & secrets (Phase 10) | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) |
| **Checkov** (optional) | IaC policy-as-code (Phase 10) | [bridgecrewio/checkov](https://github.com/bridgecrewio/checkov) |
| **testssl.sh** / SSL Labs (optional) | TLS posture on approved hosts (Phase 10) | [drwetter/testssl.sh](https://github.com/drwetter/testssl.sh) |
| **OWASP ZAP** | Authorised non-prod DAST (Phase 11) | [zaproxy/zaproxy](https://github.com/zaproxy/zaproxy) · [owasp.org ZAP](https://www.owasp.org/index.php/ZAP) |
| **Docker** | Often required to run ZAP / some scanners | [docker.com](https://www.docker.com/) |

Python **stdlib only** is required for bundled tools under `tools/` (`infosec_review_setup.py`, `scanners/*`, `organize_evidence.py`, `build_todo_pack.py`).

---

## 3. Optional companion skills (delegated when installed; not bundled)

Phases may load these if the operator has them installed (Cursor/Claude skill folders). We do **not** ship them; we do not claim their analysis as ours without conversion into our finding schema.

Examples referenced in phase skills: `supply-chain-risk-auditor`, `secret-serialization`, `semgrep`, `codeql`, `sarif-parsing`, `sharp-edges`, `variant-analysis`, `fp-check`, `differential-review`, `gha-security-review`, `agentic-actions-auditor`, `supabase` / related guides — commonly associated with Trail of Bits, Sentry, and other public skill packs.

---

## 4. Standards & methodologies cited (not owned by this project)

| Standard / method | How we cite it |
|-------------------|----------------|
| [OWASP Top 10](https://owasp.org/www-project-top-ten/) | Finding categorisation |
| [OWASP API Security Top 10](https://owasp.org/www-project-api-security/) | API phase categorisation |
| [OWASP Risk Rating Methodology](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology) | Phase 13 scoring (`build_risk_register.py`) |
| [OWASP Top 10 for LLM Applications](https://genai.owasp.org/) | Phase 9 (fetch current edition at run time) |
| [CWE](https://cwe.mitre.org/) | Analyst-suggested weakness IDs (must be marked as such unless from tool output) |
| [SOC 2 Trust Services Criteria](https://www.aicpa-cima.com/) (AICPA) | Phase 15 **readiness mapping only** — not an audit opinion |
| [ISO/IEC 27001:2022](https://www.iso.org/standard/27001) Annex A | Phase 15 indicative control mapping — not certification |
| GDPR / CCPA / DPDP / HIPAA / PCI DSS | Jurisdictional notes when owner confirms applicability |

---

## 5. Agent hosts & LLM providers

Cursor, Claude, Copilot, ChatGPT, Gemini, and other agent hosts or model providers are **not** part of this distribution. Operators choose them independently; see `tools/DISCLAIMER.txt`.

---

## 6. Correct attribution when you redistribute

1. Keep this `NOTICE.md` and the per-folder licence files under `skills/sec-library/`.
2. Preserve MIT copyright for Sarthak Sawhney on suite scaffolding (`LICENSE`).
3. For CC BY-SA material (ASVS CSV, ToB corpus, OWASP cheat-sheet–derived notes): retain attribution, licence link, and ShareAlike obligations.
4. For Apache-2.0 Sentry packaging: retain `sentry-security-review/LICENSE` and NOTICE/SOURCE-NOTICE.
5. Do **not** imply OWASP, Sentry, Trail of Bits, Google, GitHub, Aqua, or Semgrep endorse this project.

Questions: sarthaksahni@gmail.com · https://github.com/sarthaksahni/agentic-infosec-review
