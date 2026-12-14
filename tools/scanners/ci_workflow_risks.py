#!/usr/bin/env python3
"""GitHub Actions / CI workflow risk patterns (defensive static checks)."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Hit, read_lines, rel, resolve_source_and_raw, write_report  # noqa: E402


def workflow_files(root: Path) -> list[Path]:
    paths = []
    for base in (root / ".github" / "workflows", root / ".gitlab-ci.yml"):
        if base.is_file():
            paths.append(base)
        elif base.is_dir():
            paths.extend(sorted(base.glob("*.yml")) + sorted(base.glob("*.yaml")))
    return paths


def scan(root: Path) -> list[Hit]:
    hits: list[Hit] = []
    for path in workflow_files(root):
        lines = read_lines(path)
        text = "\n".join(lines)
        rel_path = rel(root, path)

        def add(rule_id: str, title: str, line_no: int, excerpt: str, severity: str, rem: str, cwe: str):
            hits.append(
                Hit(
                    scanner="ci_workflow_risks",
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    confidence="likely",
                    path=rel_path,
                    line=line_no,
                    excerpt=excerpt.strip()[:240],
                    remediation=rem,
                    cwe=cwe,
                    owasp="A08:2021",
                    tags=["ci", "supply-chain"],
                )
            )

        uses_re = re.compile(r"uses:\s*\S+@(\S+)")
        for i, line in enumerate(lines, start=1):
            if "pull_request_target" in line:
                add(
                    "GHA-PR-TARGET",
                    "pull_request_target used (pwn-request risk)",
                    i,
                    line,
                    "high",
                    "Avoid checkout of PR code with secrets; prefer pull_request with least privilege.",
                    "CWE-250",
                )
            m = uses_re.search(line)
            if m:
                ref = m.group(1).strip()
                if not re.fullmatch(r"[0-9a-fA-F]{40}", ref):
                    add(
                        "GHA-UNPINNED",
                        "GitHub Action not pinned to a full commit SHA",
                        i,
                        line,
                        "medium",
                        "Pin third-party actions to a commit SHA and monitor updates.",
                        "CWE-829",
                    )
            if "curl " in line.lower() and "| bash" in line.lower():
                add(
                    "CI-CURL-BASH",
                    "Pipeline downloads and pipes script to shell",
                    i,
                    line,
                    "high",
                    "Vendor scripts, verify checksums/signatures, avoid curl|bash in CI.",
                    "CWE-494",
                )

        if "permissions:" not in text:
            add(
                "GHA-PERMS-MISSING",
                "Workflow may rely on default wide GITHUB_TOKEN permissions",
                1,
                "(no top-level permissions: key found)",
                "medium",
                "Set permissions: contents: read (and least privilege) at workflow/job level.",
                "CWE-250",
            )

        if "pull_request_target" in text and "checkout" in text.lower():
            # already flagged lines; add summary-style if secrets also present
            if "secrets." in text:
                add(
                    "GHA-PR-TARGET-SECRETS",
                    "pull_request_target workflow references secrets",
                    1,
                    "(workflow contains pull_request_target and secrets.*)",
                    "critical",
                    "Do not expose secrets to workflows that execute untrusted PR code.",
                    "CWE-200",
                )
    return hits


def main() -> int:
    p = argparse.ArgumentParser(description="CI workflow risk scanner")
    p.add_argument("--root", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args()
    root, raw = resolve_source_and_raw()
    root = (args.root or root).resolve()
    out = args.out or (raw / "ci_workflow_risks.json")
    hits = scan(root)
    write_report(out, "ci_workflow_risks", root, hits)
    print(f"ci_workflow_risks: {len(hits)} hits → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
