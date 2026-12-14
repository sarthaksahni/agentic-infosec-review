#!/usr/bin/env python3
"""Organise security-review evidence into a navigable tree + EVIDENCE-INDEX.md."""

from __future__ import annotations

import argparse
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_report(path: Path | None) -> Path:
    if path:
        return path.resolve()
    import os

    env = os.environ.get("INFOSEC_REVIEW_REPORT")
    if env:
        return Path(env).expanduser().resolve()
    home = Path(os.environ.get("INFOSEC_REVIEW_HOME", Path.home() / ".infosec-review"))
    settings = home / "settings.json"
    if settings.is_file():
        data = json.loads(settings.read_text(encoding="utf-8"))
        if data.get("report_path"):
            return Path(data["report_path"]).expanduser().resolve()
    return (Path.cwd() / "security-review").resolve()


def link_or_copy(src: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() or dest.is_symlink():
        dest.unlink()
    try:
        dest.symlink_to(src.resolve())
    except OSError:
        shutil.copy2(src, dest)


def main() -> int:
    p = argparse.ArgumentParser(description="Organise evidence folders for a security-review workspace")
    p.add_argument("--report", type=Path, default=None, help="Report root (security-review/)")
    args = p.parse_args()
    report = resolve_report(args.report)

    evidence = report / "evidence"
    by_phase = evidence / "by-phase"
    by_tool = evidence / "by-tool"
    by_severity = evidence / "by-severity"
    for d in (by_phase, by_tool, by_severity, evidence / "indexes"):
        d.mkdir(parents=True, exist_ok=True)

    index_rows: list[str] = [
        "# Evidence index",
        "",
        f"Generated: {utc_now()}",
        f"Report root: `{report}`",
        "",
        "| Kind | Path | Notes |",
        "|---|---|---|",
    ]

    # Findings by phase
    findings_dir = report / "findings"
    if findings_dir.is_dir():
        for f in sorted(findings_dir.glob("*.json")):
            dest = by_phase / f.name
            link_or_copy(f, dest)
            index_rows.append(f"| finding | `{dest.relative_to(report)}` | phase file |")

            try:
                data = json.loads(f.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            for finding in data.get("findings") or []:
                sev = (finding.get("severity") or finding.get("inherent_severity") or "unscored").lower()
                fid = finding.get("id") or "unknown"
                bucket = by_severity / sev
                bucket.mkdir(parents=True, exist_ok=True)
                stub = bucket / f"{fid}.json"
                stub.write_text(json.dumps(finding, indent=2) + "\n", encoding="utf-8")

    # Raw tool outputs
    raw = report / "raw"
    if raw.is_dir():
        for f in sorted(raw.rglob("*")):
            if not f.is_file():
                continue
            rel = f.relative_to(raw)
            dest = by_tool / rel
            link_or_copy(f, dest)
            index_rows.append(f"| raw | `evidence/by-tool/{rel}` | tool output |")

    # Interviews / attestations
    for name in (
        "engagement/attestations.md",
        "engagement/RACI.md",
        "SCOPE-AND-COVERAGE.md",
        "context.md",
        "interviews/GAPS.md",
        "outputs/risk-register.csv",
        "outputs/risk-register-summary.json",
    ):
        src = report / name
        if src.is_file():
            dest = evidence / "indexes" / Path(name).name
            link_or_copy(src, dest)
            index_rows.append(f"| index | `{dest.relative_to(report)}` | {name} |")

    index_path = report / "outputs" / "EVIDENCE-INDEX.md"
    index_path.parent.mkdir(parents=True, exist_ok=True)
    index_path.write_text("\n".join(index_rows) + "\n", encoding="utf-8")
    (evidence / "README.md").write_text(
        "\n".join(
            [
                "# Evidence layout",
                "",
                "- `by-phase/` — findings JSON per phase",
                "- `by-tool/` — raw scanner/tool outputs",
                "- `by-severity/` — individual finding stubs after scoring (when present)",
                "- `indexes/` — RACI, scope, attestations, risk register pointers",
                "",
                "Canonical narrative index: `outputs/EVIDENCE-INDEX.md`.",
                "",
            ]
        ),
        encoding="utf-8",
    )
    print(f"Organised evidence under {evidence}")
    print(f"Index → {index_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
