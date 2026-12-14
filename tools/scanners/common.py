"""Shared helpers for defensive codebase scanners."""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".next",
    "coverage",
    "__pycache__",
    ".venv",
    "venv",
    "target",
    ".turbo",
    ".cache",
    "security-review",
    ".infosec-review",
}

TEXT_SUFFIXES = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rb",
    ".php",
    ".java",
    ".kt",
    ".cs",
    ".rs",
    ".scala",
    ".swift",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".env",
    ".sh",
    ".bash",
    ".zsh",
    ".tf",
    ".hcl",
    ".dockerfile",
    ".md",
    ".sql",
    ".graphql",
    ".vue",
    ".svelte",
}

SPECIAL_NAMES = {
    "dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "makefile",
    ".env",
    ".env.local",
    ".env.production",
    ".npmrc",
    "procfile",
}


@dataclass
class Hit:
    scanner: str
    rule_id: str
    title: str
    severity: str  # critical|high|medium|low|info
    confidence: str  # confirmed|likely|needs_verification
    path: str
    line: int
    excerpt: str
    remediation: str
    cwe: str | None = None
    owasp: str | None = None
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iter_files(root: Path, max_bytes: int = 1_500_000) -> Iterator[Path]:
    root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".git")]
        for name in filenames:
            path = Path(dirpath) / name
            lower = name.lower()
            if lower in SPECIAL_NAMES or path.suffix.lower() in TEXT_SUFFIXES:
                try:
                    if path.is_symlink():
                        continue
                    if path.stat().st_size > max_bytes:
                        continue
                except OSError:
                    continue
                yield path


def rel(root: Path, path: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def read_lines(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return text.splitlines()


def search_regex(
    root: Path,
    scanner: str,
    rule_id: str,
    title: str,
    pattern: str | re.Pattern[str],
    *,
    severity: str = "medium",
    confidence: str = "likely",
    remediation: str,
    cwe: str | None = None,
    owasp: str | None = None,
    tags: Iterable[str] | None = None,
    flags: int = re.IGNORECASE,
    path_filter=None,
) -> list[Hit]:
    rx = re.compile(pattern, flags) if isinstance(pattern, str) else pattern
    hits: list[Hit] = []
    tag_list = list(tags or [])
    for path in iter_files(root):
        if path_filter and not path_filter(path):
            continue
        for i, line in enumerate(read_lines(path), start=1):
            if rx.search(line):
                excerpt = line.strip()
                if len(excerpt) > 240:
                    excerpt = excerpt[:237] + "..."
                hits.append(
                    Hit(
                        scanner=scanner,
                        rule_id=rule_id,
                        title=title,
                        severity=severity,
                        confidence=confidence,
                        path=rel(root, path),
                        line=i,
                        excerpt=excerpt,
                        remediation=remediation,
                        cwe=cwe,
                        owasp=owasp,
                        tags=tag_list,
                    )
                )
    return hits


def write_report(out_path: Path, scanner: str, root: Path, hits: list[Hit], notes: str = "") -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "scanner": scanner,
        "version": "0.1.0",
        "generated_at": utc_now(),
        "source_path": str(root),
        "hit_count": len(hits),
        "notes": notes,
        "hits": [h.to_dict() for h in hits],
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def resolve_source_and_raw() -> tuple[Path, Path]:
    """Prefer ~/.infosec-review settings, else cwd."""
    home = Path(os.environ.get("INFOSEC_REVIEW_HOME", Path.home() / ".infosec-review"))
    settings_file = home / "settings.json"
    source = Path(os.environ.get("INFOSEC_REVIEW_SOURCE", "")).expanduser() if os.environ.get("INFOSEC_REVIEW_SOURCE") else None
    report = Path(os.environ.get("INFOSEC_REVIEW_REPORT", "")).expanduser() if os.environ.get("INFOSEC_REVIEW_REPORT") else None
    if settings_file.is_file():
        try:
            data = json.loads(settings_file.read_text(encoding="utf-8"))
            source = source or Path(data.get("source_path", "")).expanduser()
            report = report or Path(data.get("report_path", "")).expanduser()
        except (json.JSONDecodeError, OSError):
            pass
    source = (source or Path.cwd()).resolve()
    report = (report or (source / "security-review")).resolve()
    raw = report / "raw" / "custom-scanners"
    raw.mkdir(parents=True, exist_ok=True)
    return source, raw
