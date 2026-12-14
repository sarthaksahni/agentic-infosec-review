#!/usr/bin/env python3
"""Detect dangerous code patterns often missed by dependency scanners (defensive)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Hit, resolve_source_and_raw, search_regex, write_report  # noqa: E402

RULES: list[dict] = [
    {
        "rule_id": "DESER-PICKLE",
        "title": "Unsafe pickle deserialization",
        "pattern": r"\bpickle\.(loads?|Unpickler)\s*\(",
        "severity": "high",
        "cwe": "CWE-502",
        "owasp": "A08:2021",
        "remediation": "Avoid pickle on untrusted data; use JSON or a safe schema format.",
    },
    {
        "rule_id": "DESER-YAML",
        "title": "Unsafe yaml.load without SafeLoader",
        "pattern": r"\byaml\.load\s*\([^)]*\)(?!.*Loader\s*=\s*yaml\.SafeLoader)",
        "severity": "high",
        "cwe": "CWE-502",
        "owasp": "A08:2021",
        "remediation": "Use yaml.safe_load() or Loader=yaml.SafeLoader.",
    },
    {
        "rule_id": "CODE-EVAL",
        "title": "Dynamic code execution (eval/exec)",
        "pattern": r"(?<![\w.])(eval|exec|Function)\s*\(",
        "severity": "high",
        "cwe": "CWE-95",
        "owasp": "A03:2021",
        "remediation": "Remove eval/exec on user-controlled input; use parsed configs or allowlists.",
    },
    {
        "rule_id": "CMD-SHELL",
        "title": "Shell invocation with potential injection",
        "pattern": r"(subprocess\.(call|run|Popen)\([^)]*shell\s*=\s*True)|(os\.system\s*\()|(child_process\.exec\s*\()",
        "severity": "high",
        "cwe": "CWE-78",
        "owasp": "A03:2021",
        "remediation": "Prefer argv lists with shell=False; never concatenate untrusted input into shell strings.",
    },
    {
        "rule_id": "CRYPTO-MD5-SHA1",
        "title": "Weak hash used in security-sensitive context hint",
        "pattern": r"(hashlib\.(md5|sha1)\s*\(|createHash\(\s*['\"]md5['\"]|createHash\(\s*['\"]sha1['\"]|MessageDigest\.getInstance\(\s*\"MD5\")",
        "severity": "medium",
        "confidence": "needs_verification",
        "cwe": "CWE-328",
        "owasp": "A02:2021",
        "remediation": "For passwords use argon2/bcrypt/scrypt; for integrity prefer SHA-256+.",
    },
    {
        "rule_id": "JWT-NONE",
        "title": "JWT algorithm none / verify disabled hint",
        "pattern": r"(algorithms?\s*=\s*\[[^\]]*['\"]none['\"]|verify\s*=\s*False|jwt\.decode\([^)]*verify\s*=\s*False)",
        "severity": "critical",
        "cwe": "CWE-347",
        "owasp": "A07:2021",
        "remediation": "Never accept alg=none; always verify signatures with an explicit allowlist.",
    },
    {
        "rule_id": "TLS-INSECURE",
        "title": "TLS verification disabled",
        "pattern": r"(verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|InsecureSkipVerify\s*:\s*true|curl\s+[^\n]*-k\b)",
        "severity": "high",
        "cwe": "CWE-295",
        "owasp": "A07:2021",
        "remediation": "Enable certificate verification in production; use proper CA bundles.",
    },
    {
        "rule_id": "SQL-CONCAT",
        "title": "Possible SQL string concatenation",
        "pattern": r"(execute\s*\(\s*[f\"'].*\+|query\s*\(\s*[`\"'].*\$\{|\.query\s*\(\s*[\"'].*\+|f[\"']\s*SELECT\s+.\{)",
        "severity": "high",
        "confidence": "needs_verification",
        "cwe": "CWE-89",
        "owasp": "A03:2021",
        "remediation": "Use parameterized queries / ORM bind parameters.",
    },
    {
        "rule_id": "PATH-TRAVERSAL",
        "title": "Path join with user-controlled segment hint",
        "pattern": r"(open\s*\(\s*(os\.path\.join|pathlib).*req\.|sendFile\s*\([^)]*req\.|readFile\s*\([^)]*req\.)",
        "severity": "medium",
        "confidence": "needs_verification",
        "cwe": "CWE-22",
        "owasp": "A01:2021",
        "remediation": "Resolve paths, enforce a root directory allowlist, reject .. segments.",
    },
    {
        "rule_id": "SSRF-URL",
        "title": "Server-side fetch of user-supplied URL hint",
        "pattern": r"(requests\.(get|post)\s*\(\s*req\.|axios\.(get|post)\s*\(\s*req\.|fetch\s*\(\s*req\.|urllib\.request\.urlopen\s*\(\s*req\.)",
        "severity": "high",
        "confidence": "needs_verification",
        "cwe": "CWE-918",
        "owasp": "A10:2021",
        "remediation": "Allowlist schemes/hosts; block link-local/metadata IPs; do not pass raw client URLs to fetchers.",
    },
    {
        "rule_id": "XSS-INNERHTML",
        "title": "DOM XSS sink (innerHTML / dangerouslySetInnerHTML)",
        "pattern": r"(innerHTML\s*=|dangerouslySetInnerHTML\s*=|document\.write\s*\()",
        "severity": "medium",
        "confidence": "needs_verification",
        "cwe": "CWE-79",
        "owasp": "A03:2021",
        "remediation": "Use textContent/safe templating; sanitize with a maintained library if HTML is required.",
    },
    {
        "rule_id": "SECRET-HARDCODE",
        "title": "Hardcoded credential assignment hint",
        "pattern": r"(api[_-]?key|secret|password|passwd|token)\s*=\s*['\"][^'\"]{8,}['\"]",
        "severity": "high",
        "confidence": "needs_verification",
        "cwe": "CWE-798",
        "owasp": "A07:2021",
        "remediation": "Move secrets to a secret manager / env; rotate if committed.",
        "tags": ["secrets"],
    },
]


def _code_file(path: Path) -> bool:
    # Skip docs that often quote unsafe examples (skills, READMEs).
    if path.suffix.lower() in {".md", ".txt", ".rst"}:
        return False
    if "sec-library" in path.parts and path.suffix.lower() == ".json":
        return False
    return True


def scan(root: Path) -> list[Hit]:
    hits: list[Hit] = []
    for rule in RULES:
        hits.extend(
            search_regex(
                root,
                scanner="dangerous_code",
                rule_id=rule["rule_id"],
                title=rule["title"],
                pattern=rule["pattern"],
                severity=rule.get("severity", "medium"),
                confidence=rule.get("confidence", "likely"),
                remediation=rule["remediation"],
                cwe=rule.get("cwe"),
                owasp=rule.get("owasp"),
                tags=rule.get("tags", ["sast-extra"]),
                path_filter=_code_file,
            )
        )
    return hits


def main() -> int:
    p = argparse.ArgumentParser(description="Dangerous code pattern scanner (defensive)")
    p.add_argument("--root", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args()
    root, raw = resolve_source_and_raw()
    root = (args.root or root).resolve()
    out = args.out or (raw / "dangerous_code.json")
    hits = scan(root)
    write_report(
        out,
        "dangerous_code",
        root,
        hits,
        notes="Heuristic static matches — verify exploitability before raising severity in the register.",
    )
    print(f"dangerous_code: {len(hits)} hits → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
