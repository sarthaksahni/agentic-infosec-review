#!/usr/bin/env python3
"""Export a customer security questionnaire pack from Stage B / Phase 10 artifacts.

Maps common CAIQ/SIG-lite style questions to attested/verified answers found in
the report workspace. Unknowns stay Unknown — never invent Yes.

Usage:
  python3 tools/export_questionnaire_pack.py --report /path/to/security-review
"""

from __future__ import annotations

import argparse
import re
from datetime import datetime, timezone
from pathlib import Path

# question_id, topic, question, source_globs (filenames to search), keywords
BANK = [
    ("Q01", "Governance", "Is there an assigned security owner?", ["RACI.md", "ORGANIZATIONAL-SECURITY-OVERVIEW.md", "attestations.md"], ["security-owner", "security owner", "ciso"]),
    ("Q02", "Access", "Is MFA enforced on production and admin access?", ["infra-answers.md", "attestations.md", "ACCESS-INVENTORY.md"], ["mfa", "2fa", "multi-factor"]),
    ("Q03", "Access", "Is access reviewed periodically?", ["infra-answers.md", "attestations.md"], ["access review", "quarterly access"]),
    ("Q04", "Encryption", "Is data encrypted in transit (TLS)?", ["INFRASTRUCTURE-SECURITY-OVERVIEW.md", "infra-answers.md", "attestations.md"], ["tls", "https", "encryption in transit"]),
    ("Q05", "Encryption", "Is data encrypted at rest?", ["infra-answers.md", "attestations.md", "INFRASTRUCTURE-SECURITY-OVERVIEW.md"], ["at rest", "encrypted storage", "kms"]),
    ("Q06", "Ops", "Are backups taken and restore-tested?", ["infra-answers.md", "attestations.md"], ["backup", "restore test", "rto", "rpo"]),
    ("Q07", "Ops", "Is there a written incident response plan?", ["infra-answers.md", "attestations.md", "POLICY-EVIDENCE-CHECKLIST.md"], ["incident response", "ir plan"]),
    ("Q08", "SDLC", "Are changes reviewed before production deploy?", ["infra-answers.md", "attestations.md"], ["pull request", "code review", "branch protection"]),
    ("Q09", "Vuln", "Are dependencies scanned for known vulnerabilities?", ["dependency-fix-plan.md", "run-manifest.md", "attestations.md"], ["osv", "npm audit", "dependenc", "cve"]),
    ("Q10", "Privacy", "Is there a process for data subject / deletion requests?", ["attestations.md", "ORGANIZATIONAL-SECURITY-OVERVIEW.md", "context.md"], ["deletion", "dsr", "data subject", "retention"]),
    ("Q11", "Vendor", "Are critical subprocessors inventoried with DPAs?", ["VENDOR-INVENTORY.md", "attestations.md"], ["dpa", "sub-processor", "subprocessor", "vendor"]),
    ("Q12", "Network", "Is the production database not publicly reachable?", ["infra-answers.md", "INFRASTRUCTURE-SECURITY-OVERVIEW.md"], ["database", "public", "0.0.0.0", "not publicly"]),
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def gather_corpus(report: Path) -> str:
    chunks: list[str] = []
    candidates = [
        report / "context.md",
        report / "engagement" / "attestations.md",
        report / "engagement" / "RACI.md",
        report / "infra-answers.md",
        report / "SCOPE-AND-COVERAGE.md",
        report / "outputs" / "ORGANIZATIONAL-SECURITY-OVERVIEW.md",
        report / "outputs" / "ACCESS-INVENTORY.md",
        report / "outputs" / "VENDOR-INVENTORY.md",
        report / "outputs" / "POLICY-EVIDENCE-CHECKLIST.md",
        report / "outputs" / "INFRASTRUCTURE-SECURITY-OVERVIEW.md",
        report / "outputs" / "dependency-fix-plan.md",
        report / "run-manifest.md",
    ]
    for path in candidates:
        if path.is_file():
            try:
                chunks.append(f"\n--- FILE {path.name} ---\n" + path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass
    return "\n".join(chunks).lower()


def answer_for(corpus: str, keywords: list[str]) -> tuple[str, str]:
    for kw in keywords:
        if kw.lower() in corpus:
            # crude polarity
            idx = corpus.find(kw.lower())
            window = corpus[max(0, idx - 80): idx + 120]
            if re.search(r"\b(no|not|never|unanswered|unknown)\b", window):
                return "Unknown / No (see source excerpt)", window.replace("\n", " ")[:160]
            return "Yes (attested/mentioned — verify evidence)", window.replace("\n", " ")[:160]
    return "Unknown", "No matching attestation found in Stage B / infra artifacts"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", type=Path, required=True)
    args = ap.parse_args()
    report = args.report.resolve()
    corpus = gather_corpus(report)
    out_dir = report / "outputs"
    out_dir.mkdir(parents=True, exist_ok=True)

    lines = [
        "# Customer security questionnaire pack (draft)",
        "",
        f"Generated: {utc_now()}",
        "",
        "Answers are derived only from engagement attestations and overview docs in this workspace.",
        "They are **not** an audit opinion. Prefer linking Verified evidence when Phase work upgraded a claim.",
        "",
        "| ID | Topic | Question | Answer | Evidence excerpt |",
        "|---|---|---|---|---|",
    ]
    for qid, topic, question, _files, keywords in BANK:
        ans, excerpt = answer_for(corpus, keywords)
        excerpt = excerpt.replace("|", "/")
        lines.append(f"| {qid} | {topic} | {question} | {ans} | `{excerpt}` |")

    lines += [
        "",
        "## Attachments to send with this pack",
        "",
        "- `SCOPE-AND-COVERAGE.md`",
        "- `outputs/ORGANIZATIONAL-SECURITY-OVERVIEW.md`",
        "- `outputs/SECURITY-ASSESSMENT-REPORT.md` (after Phase 14)",
        "- `outputs/COMPLIANCE-READINESS.md` (if produced)",
        "",
    ]
    path = out_dir / "customer-security-questionnaire-answers.md"
    path.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
