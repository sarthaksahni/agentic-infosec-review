#!/usr/bin/env python3
"""Scan using Trail of Bits insecure-defaults corpus shipped in sec-library."""

from __future__ import annotations

import argparse
import json
import re
import sys
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Hit, iter_files, read_lines, rel, resolve_source_and_raw, write_report  # noqa: E402


def find_corpus() -> Path | None:
    here = Path(__file__).resolve()
    candidates = [
        here.parents[2] / "skills" / "sec-library" / "tob-insecure-defaults",
        Path.home() / ".cursor" / "skills" / "sec-library" / "tob-insecure-defaults",
    ]
    for c in candidates:
        if c.is_dir():
            return c
    return None


def load_rules(corpus: Path) -> list[dict]:
    rules = []
    for path in sorted(corpus.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        seeds = data.get("seeds") or []
        if not seeds:
            continue
        rules.append(
            {
                "id": data.get("id") or path.stem,
                "title": data.get("title") or path.stem,
                "seeds": seeds,
            }
        )
    return rules


def scan(root: Path, corpus: Path) -> list[Hit]:
    hits: list[Hit] = []
    for rule in load_rules(corpus):
        compiled = []
        for seed in rule["seeds"]:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", FutureWarning)
                    compiled.append(re.compile(seed))
            except re.error:
                continue
        for path in iter_files(root):
            if path.suffix.lower() in {".md", ".txt", ".rst"}:
                continue
            if path.name.endswith(".json") and "tob-insecure-defaults" in path.parts:
                continue
            for i, line in enumerate(read_lines(path), start=1):
                for rx in compiled:
                    if rx.search(line):
                        excerpt = line.strip()
                        if len(excerpt) > 240:
                            excerpt = excerpt[:237] + "..."
                        hits.append(
                            Hit(
                                scanner="insecure_defaults",
                                rule_id=f"TOB-{rule['id']}",
                                title=f"Insecure default pattern: {rule['title']}",
                                severity="medium",
                                confidence="likely",
                                path=rel(root, path),
                                line=i,
                                excerpt=excerpt,
                                remediation=(
                                    "Remove fallback/default secrets and fail-open security settings; "
                                    "require explicit secure configuration."
                                ),
                                cwe="CWE-1188",
                                owasp="A05:2021",
                                tags=["tob-insecure-defaults", rule["id"]],
                            )
                        )
                        break
    return hits


def main() -> int:
    p = argparse.ArgumentParser(description="Insecure-defaults corpus scanner")
    p.add_argument("--root", type=Path, default=None)
    p.add_argument("--corpus", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args()
    root, raw = resolve_source_and_raw()
    root = (args.root or root).resolve()
    corpus = args.corpus or find_corpus()
    out = args.out or (raw / "insecure_defaults.json")
    if not corpus or not corpus.is_dir():
        write_report(out, "insecure_defaults", root, [], notes="Corpus not found — skipped")
        print(f"insecure_defaults: corpus missing → {out}", file=sys.stderr)
        return 0
    hits = scan(root, corpus)
    write_report(
        out,
        "insecure_defaults",
        root,
        hits,
        notes=f"Corpus: {corpus}. Patterns from Trail of Bits insecure-defaults (CC BY-SA 4.0).",
    )
    print(f"insecure_defaults: {len(hits)} hits → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
