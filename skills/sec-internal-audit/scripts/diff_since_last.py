#!/usr/bin/env python3
"""Compute git changes since the last Infosec Review baseline commit.

Writes:
  <report>/internal-audit/DIFF-SUMMARY.md
  <report>/internal-audit/changed-files.txt
  <report>/internal-audit/commits.txt
  <report>/internal-audit/diff.patch   (optional, --patch)
  updates/creates <report>/audit-baseline.json (with --write-baseline after a completed run)

Usage:
  python3 diff_since_last.py --source /path/to/repo --report /path/to/security-review
  python3 diff_since_last.py --source ... --report ... --since abc123
  python3 diff_since_last.py --source ... --report ... --write-baseline
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

PHASE_HINTS = [
    (tuple("package.json package-lock.json pnpm-lock.yaml yarn.lock requirements.txt poetry.lock go.mod Cargo.lock".split()), "02-deps,03-cve"),
    (tuple(".github/workflows Dockerfile docker-compose.yml terraform .tf".split()), "10-infra"),
    (tuple(".env secrets crypto jwt password bcrypt".split()), "04-secrets"),
    (tuple("auth session rbac permission middleware guard".split()), "07-auth"),
    (tuple("sql query prisma sequelize knex mongoose".split()), "05-injection"),
    (tuple("route controller api graphql trpc".split()), "06-api"),
    (tuple("tsx jsx vue svelte html css".split()), "08-frontend"),
    (tuple("openai anthropic langchain llm prompt embedding".split()), "09-llm"),
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_git(source: Path, *args: str) -> tuple[int, str]:
    proc = subprocess.run(
        ["git", "-C", str(source), *args],
        capture_output=True,
        text=True,
    )
    out = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode, out.strip()


def load_baseline(report: Path) -> dict:
    path = report / "audit-baseline.json"
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return {}
    # Fallbacks from prior full runs
    for candidate in (
        report / "outputs" / "release-grade.json",
        report / "engagement" / "paths.md",
    ):
        if not candidate.is_file():
            continue
        if candidate.suffix == ".json":
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
                sha = data.get("commit_sha")
                if sha:
                    return {"last_reviewed_commit": sha, "source": "release-grade.json"}
            except (json.JSONDecodeError, OSError):
                pass
    manifest = report / "run-manifest.md"
    if manifest.is_file():
        for line in manifest.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("- commit:"):
                # "- Commit: abc (uncommitted..."
                part = line.split(":", 1)[1].strip().split()[0]
                if part and part not in ("NOT-A-GIT-REPO",):
                    return {"last_reviewed_commit": part, "source": "run-manifest.md"}
    return {}


def suggest_phases(files: list[str]) -> list[str]:
    suggested = {"02-deps", "03-cve", "04-secrets"}  # always cheap re-check on delta
    for path in files:
        lower = path.lower()
        for needles, phases in PHASE_HINTS:
            if any(n in lower for n in needles):
                for p in phases.split(","):
                    suggested.add(p)
        # extension based
        if lower.endswith((".ts", ".tsx", ".js", ".jsx", ".py", ".go", ".rb", ".java")):
            suggested.update({"05-injection", "06-api", "07-auth"})
        if lower.endswith((".yml", ".yaml", ".tf", ".hcl")):
            suggested.add("10-infra")
    # Always finish with verification + register + report for audit closure
    ordered = [
        "01-recon",
        "02-deps",
        "03-cve",
        "04-secrets",
        "05-injection",
        "06-api",
        "07-auth",
        "08-frontend",
        "09-llm",
        "10-infra",
        "11-dast",
        "12-verification",
        "13-risk-register",
        "14-ciso-report",
        "15-compliance",
    ]
    core = [p for p in ordered if p in suggested or p.startswith(("12", "13", "14"))]
    # recon only if many files or attack-surface likely changed
    if any(
        x in " ".join(files).lower()
        for x in ("route", "controller", "api/", "app/", "server")
    ):
        if "01-recon" not in core:
            core.insert(0, "01-recon")
    return core


def folder_rollup(files: list[str]) -> list[tuple[str, int]]:
    counts: dict[str, int] = defaultdict(int)
    for f in files:
        parts = Path(f).parts
        key = parts[0] if parts else "(root)"
        if len(parts) > 1:
            key = "/".join(parts[:2]) if parts[0] in {"src", "apps", "packages", "services"} else parts[0]
        counts[key] += 1
    return sorted(counts.items(), key=lambda x: (-x[1], x[0]))


def main() -> int:
    p = argparse.ArgumentParser(description="Diff source repo since last infosec review baseline")
    p.add_argument("--source", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--since", default=None, help="Override baseline commit SHA")
    p.add_argument("--patch", action="store_true", help="Also write unified diff patch")
    p.add_argument(
        "--write-baseline",
        action="store_true",
        help="After a completed audit, set baseline to current HEAD",
    )
    args = p.parse_args()
    source = args.source.resolve()
    report = args.report.resolve()
    out_dir = report / "internal-audit"
    out_dir.mkdir(parents=True, exist_ok=True)

    code, head = run_git(source, "rev-parse", "HEAD")
    if code != 0:
        print("Not a git repository (or git missing).", file=sys.stderr)
        (out_dir / "DIFF-SUMMARY.md").write_text(
            "# Internal audit diff\n\nERROR: source path is not a git repo.\n",
            encoding="utf-8",
        )
        return 1

    head = head.splitlines()[0].strip()
    code, dirty = run_git(source, "status", "--porcelain")
    dirty_lines = [ln for ln in dirty.splitlines() if ln.strip()] if code == 0 else []

    baseline = load_baseline(report)
    since = args.since or baseline.get("last_reviewed_commit")

    if args.write_baseline:
        record = {
            "last_reviewed_commit": head,
            "last_reviewed_at_utc": utc_now(),
            "source_path": str(source),
            "report_path": str(report),
            "uncommitted_files_at_baseline": len(dirty_lines),
            "prior_baseline_commit": since,
        }
        (report / "audit-baseline.json").write_text(
            json.dumps(record, indent=2) + "\n", encoding="utf-8"
        )
        # append history
        hist = report / "outputs" / "audit-history"
        hist.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        (hist / f"baseline-{stamp}.json").write_text(
            json.dumps(record, indent=2) + "\n", encoding="utf-8"
        )
        print(f"Baseline written: {head} → {report / 'audit-baseline.json'}")
        return 0

    if not since:
        summary = [
            "# Internal audit diff",
            "",
            f"- Generated: {utc_now()}",
            f"- Source: `{source}`",
            f"- Current HEAD: `{head}`",
            f"- Uncommitted changes: {len(dirty_lines)} paths",
            "",
            "## Baseline",
            "",
            "**No prior baseline found.** Treat this as a full review, then run with `--write-baseline`.",
            "Looked for `audit-baseline.json`, `outputs/release-grade.json`, and `run-manifest.md`.",
            "",
        ]
        (out_dir / "DIFF-SUMMARY.md").write_text("\n".join(summary), encoding="utf-8")
        print("No baseline — full review required.")
        return 2

    # Validate since exists
    code, _ = run_git(source, "cat-file", "-e", f"{since}^{{commit}}")
    if code != 0:
        print(f"Baseline commit not found in repo: {since}", file=sys.stderr)
        return 1

    code, name_status = run_git(source, "diff", "--name-status", f"{since}..{head}")
    files: list[str] = []
    status_rows: list[str] = []
    for line in name_status.splitlines():
        if not line.strip():
            continue
        status_rows.append(line)
        parts = line.split("\t")
        files.append(parts[-1])

    code, log = run_git(
        source,
        "log",
        "--oneline",
        f"{since}..{head}",
    )
    commits = [ln for ln in log.splitlines() if ln.strip()]

    (out_dir / "changed-files.txt").write_text("\n".join(files) + ("\n" if files else ""), encoding="utf-8")
    (out_dir / "commits.txt").write_text("\n".join(commits) + ("\n" if commits else ""), encoding="utf-8")
    (out_dir / "name-status.txt").write_text("\n".join(status_rows) + ("\n" if status_rows else ""), encoding="utf-8")

    if args.patch:
        code, patch = run_git(source, "diff", f"{since}..{head}")
        (out_dir / "diff.patch").write_text(patch + ("\n" if patch else ""), encoding="utf-8")

    phases = suggest_phases(files)
    rollup = folder_rollup(files)

    machine = {
        "generated_at": utc_now(),
        "source_path": str(source),
        "report_path": str(report),
        "baseline_commit": since,
        "baseline_source": baseline.get("source", "audit-baseline.json"),
        "current_commit": head,
        "commit_range": f"{since}..{head}",
        "commits_since": len(commits),
        "files_changed": len(files),
        "uncommitted_paths": len(dirty_lines),
        "suggested_phases": phases,
        "folder_rollup": [{"folder": f, "files": n} for f, n in rollup],
    }
    (out_dir / "diff-summary.json").write_text(json.dumps(machine, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# Internal audit diff",
        "",
        f"- Generated: {utc_now()}",
        f"- Source: `{source}`",
        f"- **Last reviewed commit (baseline):** `{since}`",
        f"- **Current commit (this check):** `{head}`",
        f"- Range: `{since}..{head}`",
        f"- Commits since baseline: **{len(commits)}**",
        f"- Files changed: **{len(files)}**",
        f"- Uncommitted paths now: **{len(dirty_lines)}**",
        "",
        "## Folder changes",
        "",
        "| Folder | Files changed |",
        "|---|---:|",
    ]
    for folder, n in rollup[:40]:
        lines.append(f"| `{folder}` | {n} |")
    if not rollup:
        lines.append("| _(none)_ | 0 |")

    lines += [
        "",
        "## Suggested phases to re-run",
        "",
        ", ".join(f"`{p}`" for p in phases) or "_(none)_",
        "",
        "## Commits",
        "",
        "```",
        *commits[:100],
        ("…" if len(commits) > 100 else ""),
        "```",
        "",
        "## Changed files",
        "",
        "See `changed-files.txt` and `name-status.txt`.",
        "",
        "## Next steps",
        "",
        "1. Run `sec-internal-audit` phase plan (orchestrator delta / this skill).",
        "2. Re-verify new Critical/High; rebuild register + Phase 14 report.",
        "3. Report must state **both** baseline and current commit hashes.",
        "4. On completion: `python3 …/diff_since_last.py --source … --report … --write-baseline`",
        "",
    ]
    if dirty_lines:
        lines += [
            "## Warning: dirty working tree",
            "",
            "Uncommitted changes are **not** in the commit hash. Either commit/stash them or note them as out-of-scope in the report.",
            "",
        ]

    (out_dir / "DIFF-SUMMARY.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"baseline": since, "current": head, "files": len(files), "commits": len(commits)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
