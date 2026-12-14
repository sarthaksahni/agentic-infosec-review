#!/usr/bin/env python3
"""Flag risky package manager lifecycle scripts and registry config gaps."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Hit, resolve_source_and_raw, write_report  # noqa: E402

RISKY_SCRIPT_KEYS = {
    "preinstall",
    "install",
    "postinstall",
    "preuninstall",
    "postuninstall",
    "prepare",
}


def scan_package_json(root: Path, path: Path, hits: list[Hit]) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    scripts = data.get("scripts") or {}
    for key, val in scripts.items():
        if key in RISKY_SCRIPT_KEYS:
            hits.append(
                Hit(
                    scanner="dependency_scripts",
                    rule_id="NPM-LIFECYCLE",
                    title=f"package.json lifecycle script: {key}",
                    severity="medium",
                    confidence="likely",
                    path=rel,
                    line=1,
                    excerpt=f"{key}: {str(val)[:200]}",
                    remediation="Review lifecycle scripts; prefer --ignore-scripts in CI unless required and reviewed.",
                    cwe="CWE-506",
                    owasp="A08:2021",
                    tags=["supply-chain"],
                )
            )
        if isinstance(val, str) and ("curl " in val or "wget " in val) and "|" in val:
            hits.append(
                Hit(
                    scanner="dependency_scripts",
                    rule_id="NPM-SCRIPT-DOWNLOAD",
                    title=f"Script downloads remote content ({key})",
                    severity="high",
                    confidence="likely",
                    path=rel,
                    line=1,
                    excerpt=f"{key}: {val[:200]}",
                    remediation="Remove remote install pipes; vendor and verify artifacts.",
                    cwe="CWE-494",
                    owasp="A08:2021",
                    tags=["supply-chain"],
                )
            )


def scan_npmrc(root: Path, path: Path, hits: list[Hit]) -> None:
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    if "//" not in text and "@" in "".join(p.name for p in root.glob("package.json")):
        pass
    if "always-auth=true" in text and "_authToken" in text:
        hits.append(
            Hit(
                scanner="dependency_scripts",
                rule_id="NPMRC-TOKEN",
                title=".npmrc appears to embed auth token material",
                severity="critical",
                confidence="likely",
                path=rel,
                line=1,
                excerpt="[REDACTED — auth-related npmrc keys present]",
                remediation="Remove tokens from the repo; use CI secrets / short-lived tokens.",
                cwe="CWE-798",
                owasp="A07:2021",
                tags=["secrets", "supply-chain"],
            )
        )
    if "registry=" in text and "http://" in text:
        hits.append(
            Hit(
                scanner="dependency_scripts",
                rule_id="NPMRC-HTTP",
                title="npm registry over cleartext HTTP",
                severity="high",
                confidence="confirmed",
                path=rel,
                line=1,
                excerpt="registry uses http://",
                remediation="Use https registries only.",
                cwe="CWE-319",
                owasp="A02:2021",
                tags=["supply-chain"],
            )
        )


def scan(root: Path) -> list[Hit]:
    hits: list[Hit] = []
    for path in root.rglob("package.json"):
        if "node_modules" in path.parts:
            continue
        scan_package_json(root, path, hits)
    for path in root.rglob(".npmrc"):
        if "node_modules" in path.parts:
            continue
        scan_npmrc(root, path, hits)
    # requirements.txt with --trusted-host / http index
    for path in list(root.glob("requirements*.txt")) + list(root.rglob("requirements*.txt")):
        if ".venv" in path.parts or "venv" in path.parts:
            continue
        rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, start=1):
            if "--trusted-host" in line or "http://" in line:
                hits.append(
                    Hit(
                        scanner="dependency_scripts",
                        rule_id="PIP-INSECURE-INDEX",
                        title="pip requirements reference insecure index/trusted-host",
                        severity="high",
                        confidence="likely",
                        path=rel,
                        line=i,
                        excerpt=line.strip()[:240],
                        remediation="Use HTTPS indexes; avoid broad --trusted-host.",
                        cwe="CWE-494",
                        owasp="A08:2021",
                        tags=["supply-chain", "python"],
                    )
                )
    return hits


def main() -> int:
    p = argparse.ArgumentParser(description="Dependency lifecycle / registry scanner")
    p.add_argument("--root", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args()
    root, raw = resolve_source_and_raw()
    root = (args.root or root).resolve()
    out = args.out or (raw / "dependency_scripts.json")
    hits = scan(root)
    write_report(out, "dependency_scripts", root, hits)
    print(f"dependency_scripts: {len(hits)} hits → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
