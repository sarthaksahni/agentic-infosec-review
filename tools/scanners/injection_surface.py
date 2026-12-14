#!/usr/bin/env python3
"""DB / NoSQL / command / template injection surface heuristics (defensive)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import resolve_source_and_raw, search_regex, write_report  # noqa: E402


def _code(path: Path) -> bool:
    return path.suffix.lower() not in {".md", ".txt", ".rst", ".csv"}


RULES = [
    dict(
        rule_id="SQL-RAW-UNSAFE",
        title="Raw/unsafe SQL API usage",
        pattern=r"(\$queryRawUnsafe|\$executeRawUnsafe|sequelize\.query\s*\(|knex\.raw\s*\(|\.query\s*\(\s*[`'\"]|createNativeQuery|Statement\.executeQuery\s*\(\s*[\"'].*\+)",
        severity="high",
        cwe="CWE-89",
        owasp="A03:2021",
        remediation="Use parameterized queries / tagged templates; never concatenate user input into SQL.",
    ),
    dict(
        rule_id="SQL-STRING-BUILD",
        title="SQL built via string concatenation / f-string",
        pattern=r"(f[\"']\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\b|[\"']\s*(SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*\+|\.format\s*\([^\)]*(SELECT|INSERT))",
        severity="high",
        confidence="needs_verification",
        cwe="CWE-89",
        owasp="A03:2021",
        remediation="Replace with bound parameters; allowlist identifiers for ORDER BY/columns.",
    ),
    dict(
        rule_id="NOSQL-OPERATOR",
        title="Possible NoSQL operator injection",
        pattern=r"(findOne\s*\(\s*req\.(body|query|params)|find\s*\(\s*req\.(body|query)|\$where\s*:|where\s*:\s*req\.body)",
        severity="high",
        confidence="needs_verification",
        cwe="CWE-943",
        owasp="A03:2021",
        remediation="Cast inputs to expected types; strip $-operators; use schema validation.",
    ),
    dict(
        rule_id="ORM-RAW",
        title="ORM raw SQL helper",
        pattern=r"(\.raw\s*\(|executeRaw|text\s*\(\s*[f\"'].*\{|sql\s*`[^`]*\$\{)",
        severity="medium",
        confidence="needs_verification",
        cwe="CWE-89",
        owasp="A03:2021",
        remediation="Ensure raw helpers only receive trusted constants or bound params.",
    ),
    dict(
        rule_id="CMD-INJECT",
        title="OS command execution sink",
        pattern=r"(child_process\.exec|execSync|os\.system|subprocess\.(run|Popen|call)\s*\([^)]*shell\s*=\s*True|Runtime\.getRuntime\(\)\.exec)",
        severity="high",
        cwe="CWE-78",
        owasp="A03:2021",
        remediation="Use execFile/spawn with argv arrays; never shell-interpolate untrusted input.",
    ),
    dict(
        rule_id="TEMPLATE-INJECT",
        title="Server-side template compilation of dynamic input",
        pattern=r"(Handlebars\.compile\s*\(\s*req\.|ejs\.render\s*\(\s*req\.|jinja2\.Template\s*\(\s*req\.|Template\s*\(\s*request\.)",
        severity="high",
        cwe="CWE-1336",
        owasp="A03:2021",
        remediation="Never compile user-supplied templates; use fixed templates + escaped data.",
    ),
    dict(
        rule_id="LDAP-INJECT",
        title="LDAP filter built from input hint",
        pattern=r"(ldap.*search\s*\([^)]*req\.|filter\s*=\s*[f\"'].*\{.*user)",
        severity="medium",
        confidence="needs_verification",
        cwe="CWE-90",
        owasp="A03:2021",
        remediation="Escape LDAP filter metacharacters; use parameterized directory APIs.",
    ),
]


def scan(root: Path):
    hits = []
    for rule in RULES:
        hits.extend(
            search_regex(
                root,
                scanner="injection_surface",
                rule_id=rule["rule_id"],
                title=rule["title"],
                pattern=rule["pattern"],
                severity=rule.get("severity", "medium"),
                confidence=rule.get("confidence", "likely"),
                remediation=rule["remediation"],
                cwe=rule.get("cwe"),
                owasp=rule.get("owasp"),
                tags=["injection", "db"],
                path_filter=_code,
            )
        )
    return hits


def main() -> int:
    p = argparse.ArgumentParser(description="Injection surface scanner")
    p.add_argument("--root", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args()
    root, raw = resolve_source_and_raw()
    root = (args.root or root).resolve()
    out = args.out or (raw / "injection_surface.json")
    hits = scan(root)
    write_report(out, "injection_surface", root, hits, notes="Heuristic DB/command/template injection candidates.")
    print(f"injection_surface: {len(hits)} hits → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
