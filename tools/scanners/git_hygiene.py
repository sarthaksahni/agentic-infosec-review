#!/usr/bin/env python3
"""Repo hygiene checks: sensitive filenames present, .env examples vs real, private keys."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Hit, iter_files, read_lines, rel, resolve_source_and_raw, write_report  # noqa: E402

SENSITIVE_NAMES = {
    ".env",
    ".env.local",
    ".env.production",
    ".env.staging",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    "service-account.json",
    "kubeconfig",
    ".aws/credentials",
}


def tracked_files(root: Path) -> set[str] | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files"],
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        return None
    if out.returncode != 0:
        return None
    return {line.strip() for line in out.stdout.splitlines() if line.strip()}


def scan(root: Path) -> list[Hit]:
    hits: list[Hit] = []
    tracked = tracked_files(root)

    for path in iter_files(root, max_bytes=500_000):
        name = path.name
        rel_path = rel(root, path)
        if name in SENSITIVE_NAMES or any(rel_path.endswith(s) for s in SENSITIVE_NAMES):
            in_git = tracked is not None and rel_path in tracked
            hits.append(
                Hit(
                    scanner="git_hygiene",
                    rule_id="SENSITIVE-FILE",
                    title=f"Sensitive filename present{': tracked by git' if in_git else ''}",
                    severity="critical" if in_git else "medium",
                    confidence="confirmed" if in_git else "likely",
                    path=rel_path,
                    line=1,
                    excerpt=name,
                    remediation="Remove from git history if committed; use secret manager; keep only *.example templates.",
                    cwe="CWE-200",
                    owasp="A07:2021",
                    tags=["secrets", "git"],
                )
            )

        # PEM private key content
        for i, line in enumerate(read_lines(path), start=1):
            if "BEGIN PRIVATE KEY" in line or "BEGIN RSA PRIVATE KEY" in line or "BEGIN OPENSSH PRIVATE KEY" in line:
                hits.append(
                    Hit(
                        scanner="git_hygiene",
                        rule_id="PRIVATE-KEY-MATERIAL",
                        title="Private key material in repository file",
                        severity="critical",
                        confidence="confirmed",
                        path=rel_path,
                        line=i,
                        excerpt="[REDACTED private key header]",
                        remediation="Revoke/rotate key; purge from history; never store private keys in the app repo.",
                        cwe="CWE-321",
                        owasp="A07:2021",
                        tags=["secrets", "crypto"],
                    )
                )
                break

    if tracked is not None and not (root / ".gitignore").exists():
        hits.append(
            Hit(
                scanner="git_hygiene",
                rule_id="NO-GITIGNORE",
                title="No .gitignore at repository root",
                severity="low",
                confidence="confirmed",
                path=".gitignore",
                line=1,
                excerpt="(missing)",
                remediation="Add a .gitignore covering .env, keys, IDE files, and build artifacts.",
                cwe="CWE-200",
                owasp="A05:2021",
                tags=["git"],
            )
        )
    return hits


def main() -> int:
    p = argparse.ArgumentParser(description="Git / sensitive file hygiene scanner")
    p.add_argument("--root", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args()
    root, raw = resolve_source_and_raw()
    root = (args.root or root).resolve()
    out = args.out or (raw / "git_hygiene.json")
    hits = scan(root)
    write_report(out, "git_hygiene", root, hits)
    print(f"git_hygiene: {len(hits)} hits → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
