#!/usr/bin/env python3
"""Misconfiguration / exposure heuristics (compose, debug, CORS, cookies)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Hit, resolve_source_and_raw, search_regex, write_report  # noqa: E402


def scan(root: Path) -> list[Hit]:
    hits: list[Hit] = []
    hits += search_regex(
        root,
        "config_exposure",
        "COMPOSE-PUBLIC-PORT",
        "Container port published on all interfaces",
        r"ports:\s*$|-\s*[\"']?\d+:\d+[\"']?|-\s*[\"']?0\.0\.0\.0:\d+",
        severity="medium",
        confidence="needs_verification",
        remediation="Bind admin/DB ports to 127.0.0.1 or remove host publishing; use internal networks.",
        cwe="CWE-668",
        owasp="A05:2021",
        tags=["docker"],
        path_filter=lambda p: "compose" in p.name.lower() or p.suffix in {".yml", ".yaml"},
    )
    hits += search_regex(
        root,
        "config_exposure",
        "DEBUG-ON",
        "Debug mode enabled in config",
        r"(DEBUG\s*=\s*True|debug\s*:\s*true|NODE_ENV\s*=\s*['\"]development['\"].*listen|app\.debug\s*=\s*true)",
        severity="medium",
        remediation="Ensure debug/verbose errors are off in production configs.",
        cwe="CWE-489",
        owasp="A05:2021",
        tags=["misconfig"],
    )
    hits += search_regex(
        root,
        "config_exposure",
        "CORS-STAR",
        "Overly permissive CORS origin",
        r"(Access-Control-Allow-Origin[\"'\s:]*\*|cors\(\s*\{[^}]*origin\s*:\s*[\"']?\*)",
        severity="medium",
        confidence="likely",
        remediation="Allowlist exact origins; avoid Reflect-any and credentials with *.",
        cwe="CWE-942",
        owasp="A05:2021",
        tags=["cors"],
    )
    hits += search_regex(
        root,
        "config_exposure",
        "COOKIE-INSECURE",
        "Cookie missing Secure/HttpOnly hints",
        r"(Set-Cookie:[^\n]*\b(?!.*HttpOnly)|cookie\([^\)]*secure\s*:\s*false|httpOnly\s*:\s*false)",
        severity="medium",
        confidence="needs_verification",
        remediation="Set HttpOnly, Secure, SameSite=Strict/Lax on session cookies.",
        cwe="CWE-614",
        owasp="A07:2021",
        tags=["cookies"],
    )
    hits += search_regex(
        root,
        "config_exposure",
        "DOCKER-ROOT",
        "Dockerfile may run as root (no USER)",
        r"^FROM\s+",
        severity="low",
        confidence="needs_verification",
        remediation="Add a non-root USER after installing packages.",
        cwe="CWE-250",
        owasp="A05:2021",
        tags=["docker"],
        path_filter=lambda p: p.name.lower().startswith("dockerfile"),
    )
    # Special-case Dockerfile without USER
    dockerfile_hits = []
    for path in root.rglob("Dockerfile*"):
        if any(part in {".git", "node_modules"} for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "USER " not in text and "USER\t" not in text:
            dockerfile_hits.append(
                Hit(
                    scanner="config_exposure",
                    rule_id="DOCKER-NO-USER",
                    title="Dockerfile has no USER directive",
                    severity="medium",
                    confidence="likely",
                    path=str(path.relative_to(root)) if path.is_relative_to(root) else str(path),
                    line=1,
                    excerpt="(no USER instruction found)",
                    remediation="Run the container as a non-root user.",
                    cwe="CWE-250",
                    owasp="A05:2021",
                    tags=["docker"],
                )
            )
    hits.extend(dockerfile_hits)
    hits += search_regex(
        root,
        "config_exposure",
        "IAM-STAR",
        "Overly broad IAM Action/Resource *",
        r"(\"Action\"\s*:\s*\"\*\"|\"Resource\"\s*:\s*\"\*\"|Action\s*=\s*\[?\"?\*\"?)",
        severity="high",
        confidence="needs_verification",
        remediation="Scope IAM to least privilege actions and resources.",
        cwe="CWE-269",
        owasp="A01:2021",
        tags=["iam", "iac"],
        path_filter=lambda p: p.suffix in {".json", ".yml", ".yaml", ".tf", ".hcl"},
    )
    return hits


def main() -> int:
    p = argparse.ArgumentParser(description="Config exposure scanner")
    p.add_argument("--root", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args()
    root, raw = resolve_source_and_raw()
    root = (args.root or root).resolve()
    out = args.out or (raw / "config_exposure.json")
    hits = scan(root)
    write_report(out, "config_exposure", root, hits, notes="Heuristic misconfig detector.")
    print(f"config_exposure: {len(hits)} hits → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
