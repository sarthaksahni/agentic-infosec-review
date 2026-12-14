# Custom defensive scanners

Python heuristics that fill gaps **not** covered well by osv-scanner, gitleaks, semgrep/CodeQL, trivy, or ZAP alone.

These tools **detect patterns and misconfigurations**. They do **not** exploit systems, craft payloads, or run offensive VAPT attacks. Authorised DAST remains Phase 11 (OWASP ZAP) with written approval.

## Scanners

| Module | Purpose |
|--------|---------|
| `dangerous_code.py` | pickle/yaml.load, eval/exec, shell=True, weak JWT/TLS, SQLi/SSRF/XSS hints |
| `injection_surface.py` | DB/NoSQL/command/template injection sinks |
| `prompt_injection.py` | LLM prompt concat, tool agency, RAG, unsafe model-output sinks |
| `rate_limit_ddos.py` | Missing rate limits, body size limits, timeouts, auth/expensive routes |
| `security_docs_gaps.py` | Missing hardening / proxy / packet-size / rate-limit / IR documentation |
| `insecure_defaults.py` | Trail of Bits insecure-defaults corpus from `sec-library` |
| `config_exposure.py` | Debug flags, CORS `*`, cookie flags, Dockerfile USER, broad IAM |
| `ci_workflow_risks.py` | `pull_request_target`, unpinned actions, curl\|bash, missing permissions |
| `git_hygiene.py` | Sensitive filenames, private key material, missing `.gitignore` |
| `dependency_scripts.py` | npm lifecycle scripts, `.npmrc` tokens/HTTP registry, pip trusted-host |
| `run_all.py` | Runs all of the above |

Companion report builders (repo `tools/`):

| Script | Purpose |
|--------|---------|
| `organize_evidence.py` | `evidence/by-phase|by-tool|by-severity` + `EVIDENCE-INDEX.md` |
| `build_todo_pack.py` | `outputs/TODO.md`, per-person advice, per-dept action lists |

## Usage

After Stage 0 setup (`~/.infosec-review` paths):

```bash
python3 tools/scanners/run_all.py
# or
python3 tools/scanners/run_all.py --root /path/to/source --out-dir /path/to/report/raw/custom-scanners
```

Outputs JSON under `<report_path>/raw/custom-scanners/` plus `SUMMARY.json`.

Agents must convert hits into phase finding schema only after evidence review (many are `needs_verification`).
