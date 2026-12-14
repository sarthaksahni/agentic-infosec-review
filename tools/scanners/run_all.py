#!/usr/bin/env python3
"""Run all defensive custom scanners; write JSON under report raw/custom-scanners/."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from common import resolve_source_and_raw, utc_now  # noqa: E402
import ci_workflow_risks  # noqa: E402
import config_exposure  # noqa: E402
import dangerous_code  # noqa: E402
import dependency_scripts  # noqa: E402
import git_hygiene  # noqa: E402
import injection_surface  # noqa: E402
import insecure_defaults  # noqa: E402
import prompt_injection  # noqa: E402
import rate_limit_ddos  # noqa: E402
import security_docs_gaps  # noqa: E402

SCANNERS = [
    ("dangerous_code", dangerous_code.scan, "dangerous_code.json"),
    ("injection_surface", injection_surface.scan, "injection_surface.json"),
    ("prompt_injection", prompt_injection.scan, "prompt_injection.json"),
    ("rate_limit_ddos", rate_limit_ddos.scan, "rate_limit_ddos.json"),
    ("security_docs_gaps", security_docs_gaps.scan, "security_docs_gaps.json"),
    ("insecure_defaults", None, "insecure_defaults.json"),  # special
    ("config_exposure", config_exposure.scan, "config_exposure.json"),
    ("ci_workflow_risks", ci_workflow_risks.scan, "ci_workflow_risks.json"),
    ("git_hygiene", git_hygiene.scan, "git_hygiene.json"),
    ("dependency_scripts", dependency_scripts.scan, "dependency_scripts.json"),
]


def main() -> int:
    p = argparse.ArgumentParser(
        description="Run Infosec Review custom defensive scanners (not a substitute for semgrep/CodeQL/ZAP)"
    )
    p.add_argument("--root", type=Path, default=None, help="Source path override")
    p.add_argument("--out-dir", type=Path, default=None, help="Output directory override")
    args = p.parse_args()

    root, raw = resolve_source_and_raw()
    root = (args.root or root).resolve()
    out_dir = (args.out_dir or raw).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    summary = {
        "generated_at": utc_now(),
        "source_path": str(root),
        "out_dir": str(out_dir),
        "scanners": [],
        "total_hits": 0,
    }

    # insecure_defaults via its main scan + corpus
    from common import write_report

    for name, scan_fn, filename in SCANNERS:
        out = out_dir / filename
        if name == "insecure_defaults":
            corpus = insecure_defaults.find_corpus()
            if corpus:
                hits = insecure_defaults.scan(root, corpus)
                write_report(
                    out,
                    name,
                    root,
                    hits,
                    notes=f"Corpus: {corpus}",
                )
            else:
                hits = []
                write_report(out, name, root, hits, notes="Corpus not found")
        else:
            hits = scan_fn(root)
            write_report(out, name, root, hits)

        summary["scanners"].append({"name": name, "hits": len(hits), "output": str(out)})
        summary["total_hits"] += len(hits)
        print(f"{name}: {len(hits)} hits → {out}")

    summary_path = out_dir / "SUMMARY.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"SUMMARY: {summary['total_hits']} total hits → {summary_path}")
    print(
        "Note: these are heuristic defensive findings. Convert to phase finding schema "
        "only with evidence review; not exploit PoCs."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
