#!/usr/bin/env python3
"""Detect missing operational security documentation (hardening, limits, runbooks)."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Hit, resolve_source_and_raw, write_report  # noqa: E402

# Topics that secure ops docs should cover
REQUIRED_TOPICS = [
    {
        "id": "DOC-WEB-SERVER-HARDENING",
        "title": "Missing web server / reverse-proxy hardening docs",
        "keywords": [
            r"nginx",
            r"caddy",
            r"apache",
            r"traefik",
            r"reverse.?proxy",
            r"tls\s*termination",
            r"ssl_certificate",
            r"security headers",
            r"hsts",
        ],
        "severity": "medium",
        "remediation": "Document TLS settings, cipher suites, security headers, HTTP→HTTPS redirect, and proxy trust (X-Forwarded-*).",
    },
    {
        "id": "DOC-BODY-PACKET-LIMITS",
        "title": "Missing request/body/packet size limit documentation",
        "keywords": [
            r"client_max_body_size",
            r"body\s*size",
            r"max\s*request\s*size",
            r"upload\s*limit",
            r"payload\s*limit",
            r"packet\s*size",
            r"request\s*size\s*limit",
        ],
        "severity": "medium",
        "remediation": "Document app + proxy body/upload limits and how to tune them safely.",
    },
    {
        "id": "DOC-RATE-LIMIT",
        "title": "Missing rate-limiting / DoS mitigation documentation",
        "keywords": [
            r"rate\s*limit",
            r"throttl",
            r"ddos",
            r"waf",
            r"cloudflare",
            r"slowloris",
            r"bruteforce",
        ],
        "severity": "medium",
        "remediation": "Document per-route limits, CDN/WAF rules, and auth lockout policy.",
    },
    {
        "id": "DOC-SERVICE-SETUP",
        "title": "Missing secure service setup / deployment guide",
        "keywords": [
            r"runbook",
            r"deployment",
            r"hardening",
            r"production\s*checklist",
            r"secure\s*setup",
            r"ops\s*guide",
            r"sre\s*playbook",
        ],
        "severity": "low",
        "remediation": "Add a production hardening/setup guide covering services, secrets injection, and least privilege.",
    },
    {
        "id": "DOC-TIMEOUTS",
        "title": "Missing timeout / connection limit documentation",
        "keywords": [
            r"timeout",
            r"keep-?alive",
            r"worker_connections",
            r"max\s*connections",
            r"ulimit",
        ],
        "severity": "low",
        "remediation": "Document request/upstream/idle timeouts and connection caps.",
    },
    {
        "id": "DOC-INCIDENT",
        "title": "Missing incident response / security contact docs",
        "keywords": [
            r"incident\s*response",
            r"security\.md",
            r"security@...",
            r"vulnerability\s*disclosure",
            r"SECURITY\.md",
        ],
        "severity": "medium",
        "remediation": "Add SECURITY.md / IR runbook with severity levels and contacts.",
    },
]


DOC_GLOBS = [
    "README*",
    "SECURITY*",
    "CONTRIBUTING*",
    "docs/**/*",
    "doc/**/*",
    "runbooks/**/*",
    "ops/**/*",
    "deploy/**/*",
    "infrastructure/**/*",
    ".github/**/*.md",
]


def collect_doc_text(root: Path) -> tuple[str, list[str]]:
    files: list[Path] = []
    for pattern in DOC_GLOBS:
        files.extend(root.glob(pattern))
    # Deduplicate
    seen = set()
    texts = []
    paths = []
    for path in files:
        if not path.is_file():
            continue
        key = str(path.resolve())
        if key in seen:
            continue
        seen.add(key)
        if path.suffix.lower() not in {".md", ".txt", ".rst", ".adoc", ""} and "README" not in path.name:
            if path.suffix.lower() not in {".md", ".txt", ".rst", ".adoc"}:
                continue
        try:
            if path.stat().st_size > 2_000_000:
                continue
            texts.append(path.read_text(encoding="utf-8", errors="replace"))
            paths.append(str(path.relative_to(root)))
        except OSError:
            continue
    return "\n".join(texts).lower(), paths


def scan(root: Path) -> list[Hit]:
    blob, doc_paths = collect_doc_text(root)
    hits: list[Hit] = []
    index_path = "docs/" if any(p.startswith("docs/") for p in doc_paths) else "README.md"

    if not doc_paths:
        hits.append(
            Hit(
                scanner="security_docs_gaps",
                rule_id="DOC-NONE",
                title="No operational documentation files found",
                severity="medium",
                confidence="likely",
                path="(repository)",
                line=1,
                excerpt="No README/docs/runbooks matched",
                remediation="Create docs covering secure setup, limits, TLS, rate limits, and IR.",
                cwe="CWE-1059",
                owasp="A05:2021",
                tags=["documentation", "gap"],
            )
        )
        return hits

    for topic in REQUIRED_TOPICS:
        found = any(re.search(k, blob, re.I) for k in topic["keywords"])
        if not found:
            hits.append(
                Hit(
                    scanner="security_docs_gaps",
                    rule_id=topic["id"],
                    title=topic["title"],
                    severity=topic["severity"],
                    confidence="likely",
                    path=index_path,
                    line=1,
                    excerpt=f"Searched {len(doc_paths)} doc files; topic keywords not found",
                    remediation=topic["remediation"],
                    cwe="CWE-1059",
                    owasp="A05:2021",
                    tags=["documentation", "gap", "hardening"],
                )
            )
    return hits


def main() -> int:
    p = argparse.ArgumentParser(description="Security documentation gap scanner")
    p.add_argument("--root", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args()
    root, raw = resolve_source_and_raw()
    root = (args.root or root).resolve()
    out = args.out or (raw / "security_docs_gaps.json")
    hits = scan(root)
    write_report(
        out,
        "security_docs_gaps",
        root,
        hits,
        notes="Documentation absence is an organisational control gap — assign to DevOps/Security docs owners via TODO.md.",
    )
    print(f"security_docs_gaps: {len(hits)} hits → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
