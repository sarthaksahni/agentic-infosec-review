#!/usr/bin/env python3
"""Build outputs/TODO.md, per-person advice, and dept action lists from register + RACI."""

from __future__ import annotations

import argparse
import csv
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Note": 4, "": 5}

DEPT_ALIASES = {
    "engineering": "Engineering",
    "backend": "Engineering",
    "frontend": "Engineering",
    "devops": "DevOps / Infrastructure",
    "infrastructure": "DevOps / Infrastructure",
    "sre": "DevOps / Infrastructure",
    "security": "Security",
    "it": "IT",
    "hr": "HR / People",
    "people": "HR / People",
    "legal": "Legal / Privacy",
    "privacy": "Legal / Privacy",
    "compliance": "Compliance / GRC",
    "product": "Product",
    "support": "Support / Ops",
    "leadership": "Leadership",
    "vendor": "Vendor Management",
}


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


def norm_dept(raw: str) -> str:
    if not raw:
        return "Unassigned"
    key = raw.strip().lower()
    for needle, label in DEPT_ALIASES.items():
        if needle in key:
            return label
    return raw.strip()


def slug(name: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", name.strip().lower()).strip("-")
    return s or "unknown"


def load_stakeholders(report: Path) -> list[dict]:
    path = report / "engagement" / "stakeholders.json"
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    people = []
    for row in data.get("respondents") or []:
        if row.get("status") and row["status"] not in ("named", "outsourced"):
            continue
        people.append(row)
    sponsor = data.get("engagement_sponsor") or {}
    if sponsor.get("name"):
        people.append(
            {
                "name": sponsor["name"],
                "roles": sponsor.get("roles") or ["engagement-sponsor"],
                "contact": sponsor.get("contact", ""),
                "status": "named",
            }
        )
    # dedupe by name
    by_name = {}
    for p in people:
        n = (p.get("name") or "").strip()
        if not n:
            continue
        if n not in by_name:
            by_name[n] = p
        else:
            roles = set(by_name[n].get("roles") or []) | set(p.get("roles") or [])
            by_name[n]["roles"] = sorted(roles)
    return list(by_name.values())


def role_to_depts(roles: list[str]) -> set[str]:
    mapping = {
        "engagement-sponsor": "Leadership",
        "security-owner": "Security",
        "engineering-lead": "Engineering",
        "backend-owner": "Engineering",
        "frontend-owner": "Engineering",
        "devops-sre": "DevOps / Infrastructure",
        "cloud-admin": "DevOps / Infrastructure",
        "dba-data": "DevOps / Infrastructure",
        "it-admin": "IT",
        "hr-people": "HR / People",
        "legal-privacy": "Legal / Privacy",
        "vendor-owner": "Vendor Management",
        "support-ops": "Support / Ops",
        "compliance-owner": "Compliance / GRC",
        "on-call-owner": "DevOps / Infrastructure",
        "product-owner": "Product",
    }
    out = set()
    for r in roles or []:
        if r in mapping:
            out.add(mapping[r])
    return out


def load_register_rows(report: Path) -> list[dict]:
    path = report / "outputs" / "risk-register.csv"
    if not path.is_file():
        return []
    with path.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def load_findings_fallback(report: Path) -> list[dict]:
    """If register missing, synthesise lightweight rows from findings JSON."""
    rows = []
    findings_dir = report / "findings"
    if not findings_dir.is_dir():
        return rows
    for path in sorted(findings_dir.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        for f in data.get("findings") or []:
            if f.get("status") in ("False Positive",):
                continue
            rows.append(
                {
                    "Risk ID": f.get("id", ""),
                    "Title": f.get("title", ""),
                    "Department": f.get("department", "Unassigned"),
                    "Owner": f.get("owner", ""),
                    "Inherent Risk Severity": f.get("severity", "Medium"),
                    "Recommended Action": f.get("recommended_fix", ""),
                    "Mitigation Status": f.get("status", "Open"),
                    "Confidence": f.get("confidence", ""),
                    "Evidence": "; ".join(
                        e.get("ref", "") for e in (f.get("evidence") or []) if e.get("ref")
                    ),
                    "Source Phase": f.get("phase", path.stem),
                }
            )
    return rows


def load_doc_gaps(report: Path) -> list[dict]:
    path = report / "raw" / "custom-scanners" / "security_docs_gaps.json"
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    rows = []
    for hit in data.get("hits") or []:
        rows.append(
            {
                "Risk ID": hit.get("rule_id", "DOC-GAP"),
                "Title": hit.get("title", "Documentation gap"),
                "Department": "DevOps / Infrastructure",
                "Owner": "",
                "Inherent Risk Severity": (hit.get("severity") or "medium").title(),
                "Recommended Action": hit.get("remediation", ""),
                "Mitigation Status": "Open",
                "Confidence": hit.get("confidence", ""),
                "Evidence": f"{hit.get('path')}:{hit.get('line')}",
                "Source Phase": "docs-gaps",
            }
        )
    return rows


def assign_owner(row: dict, people: list[dict]) -> str:
    explicit = (row.get("Owner") or "").strip()
    if explicit:
        return explicit
    dept = norm_dept(row.get("Department", ""))
    for person in people:
        if dept in role_to_depts(person.get("roles") or []):
            return person.get("name") or ""
    return ""


def personal_advice(person: dict, items: list[dict]) -> str:
    name = person.get("name", "Colleague")
    roles = ", ".join(person.get("roles") or []) or "stakeholder"
    lines = [
        f"# Next actions for {name}",
        "",
        f"- Roles in this engagement: {roles}",
        f"- Generated: {utc_now()}",
        "",
        "## Your priorities",
        "",
    ]
    if not items:
        lines += [
            "No open register items are currently mapped to your departments.",
            "Please still complete any unanswered interview packs and confirm attestations.",
            "",
        ]
        return "\n".join(lines)

    by_sev = sorted(
        items,
        key=lambda r: SEV_ORDER.get(r.get("Inherent Risk Severity", ""), 5),
    )
    for r in by_sev:
        rid = r.get("Risk ID", "")
        title = r.get("Title", "")
        sev = r.get("Inherent Risk Severity", "")
        action = (r.get("Recommended Action") or "").strip() or "Review evidence and propose a fix plan."
        evidence = (r.get("Evidence") or "").strip()
        lines.append(f"### {rid} — {title} ({sev})")
        lines.append(f"- **Do next:** {action}")
        if evidence:
            lines.append(f"- **Evidence:** {evidence}")
        lines.append(f"- **Status:** {r.get('Mitigation Status', 'Open')}")
        lines.append("")
    lines += [
        "## How to work this",
        "1. Confirm or correct ownership if an item is mis-assigned.",
        "2. Attach evidence of the fix (PR link, config screenshot, policy doc).",
        "3. Ask the engagement lead to re-verify Critical/High items.",
        "",
    ]
    return "\n".join(lines)


def build_todo_md(
    rows: list[dict],
    people: list[dict],
    report: Path,
) -> str:
    open_rows = [
        r
        for r in rows
        if (r.get("Mitigation Status") or "Open")
        not in ("False Positive", "N/A - false positive", "Mitigated - verified", "Risk Accepted")
    ]
    by_dept: dict[str, list[dict]] = defaultdict(list)
    for r in open_rows:
        dept = norm_dept(r.get("Department", "Unassigned"))
        r = dict(r)
        r["_owner"] = assign_owner(r, people)
        by_dept[dept].append(r)

    lines = [
        "# Security engagement TODO",
        "",
        f"Generated: {utc_now()}",
        f"Report root: `{report}`",
        f"Open items: **{len(open_rows)}**",
        "",
        "## How to use",
        "- Work Critical → High → Medium.",
        "- Each item lists suggested owner (from RACI when available).",
        "- Person-specific packs: `outputs/advice/by-person/`.",
        "- Evidence map: `outputs/EVIDENCE-INDEX.md` and `evidence/`.",
        "",
        "## Summary by department",
        "",
        "| Department | Open | Critical | High | Suggested people |",
        "|---|---:|---:|---:|---|",
    ]

    for dept in sorted(by_dept.keys()):
        items = by_dept[dept]
        crit = sum(1 for i in items if i.get("Inherent Risk Severity") == "Critical")
        high = sum(1 for i in items if i.get("Inherent Risk Severity") == "High")
        people_names = sorted(
            {
                p.get("name")
                for p in people
                if dept in role_to_depts(p.get("roles") or []) and p.get("name")
            }
        )
        lines.append(
            f"| {dept} | {len(items)} | {crit} | {high} | {', '.join(people_names) or '—'} |"
        )

    lines += ["", "## Department backlogs", ""]
    for dept in sorted(by_dept.keys()):
        items = sorted(
            by_dept[dept],
            key=lambda r: SEV_ORDER.get(r.get("Inherent Risk Severity", ""), 5),
        )
        lines.append(f"### {dept}")
        lines.append("")
        for r in items:
            owner = r.get("_owner") or "TBD"
            lines.append(
                f"- [ ] **{r.get('Risk ID')}** ({r.get('Inherent Risk Severity')}) "
                f"{r.get('Title')} — owner: **{owner}**"
            )
            action = (r.get("Recommended Action") or "").strip()
            if action:
                lines.append(f"  - Next: {action}")
            if r.get("Evidence"):
                lines.append(f"  - Evidence: {r.get('Evidence')}")
        lines.append("")

    # Cross-cutting doc / process todos
    lines += [
        "## Cross-cutting process TODOs",
        "",
        "- [ ] Confirm `SCOPE-AND-COVERAGE.md` acknowledgement is on file",
        "- [ ] Close vacant/unknown RACI roles or accept residual Unknowns",
        "- [ ] Complete unanswered Stage B interview packs",
        "- [ ] Organise evidence (`python3 tools/organize_evidence.py`)",
        "- [ ] Rebuild risk register after mitigations and re-verify Critical/High",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    p = argparse.ArgumentParser(description="Build TODO.md + per-person advice packs")
    p.add_argument("--report", type=Path, default=None)
    args = p.parse_args()
    report = resolve_report(args.report)
    outputs = report / "outputs"
    advice_dir = outputs / "advice" / "by-person"
    advice_dir.mkdir(parents=True, exist_ok=True)

    people = load_stakeholders(report)
    rows = load_register_rows(report)
    if not rows:
        rows = load_findings_fallback(report)
    rows.extend(load_doc_gaps(report))

    todo = build_todo_md(rows, people, report)
    todo_path = outputs / "TODO.md"
    todo_path.write_text(todo, encoding="utf-8")

    # Per person
    open_rows = [
        r
        for r in rows
        if (r.get("Mitigation Status") or "Open")
        not in ("False Positive", "N/A - false positive", "Mitigated - verified", "Risk Accepted")
    ]
    for person in people:
        name = person.get("name") or ""
        if not name:
            continue
        depts = role_to_depts(person.get("roles") or [])
        items = []
        for r in open_rows:
            dept = norm_dept(r.get("Department", ""))
            owner = assign_owner(r, people)
            if owner == name or dept in depts:
                items.append(r)
        path = advice_dir / f"{slug(name)}.md"
        path.write_text(personal_advice(person, items), encoding="utf-8")

    # Dept files
    dept_dir = outputs / "advice" / "by-department"
    dept_dir.mkdir(parents=True, exist_ok=True)
    by_dept: dict[str, list[dict]] = defaultdict(list)
    for r in open_rows:
        by_dept[norm_dept(r.get("Department", "Unassigned"))].append(r)
    for dept, items in by_dept.items():
        path = dept_dir / f"{slug(dept)}.md"
        lines = [f"# {dept} — action list", "", f"Generated: {utc_now()}", ""]
        for r in sorted(items, key=lambda x: SEV_ORDER.get(x.get("Inherent Risk Severity", ""), 5)):
            lines.append(
                f"- [ ] {r.get('Risk ID')} ({r.get('Inherent Risk Severity')}) {r.get('Title')}"
            )
            if r.get("Recommended Action"):
                lines.append(f"  - {r.get('Recommended Action')}")
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"Wrote {todo_path}")
    print(f"Person advice → {advice_dir}")
    print(f"Department lists → {dept_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
