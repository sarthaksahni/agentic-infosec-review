#!/usr/bin/env python3
"""Deterministically compute release grade + executive scorecard from summary JSON.

Does not invent findings — only maps risk-register-summary (+ optional CSV / ASVS /
run-manifest hints) to grade_id and P1–P8 ratings.

Usage:
  python3 tools/compute_release_grade.py --report /path/to/security-review
  python3 tools/compute_release_grade.py --report ... --commit abc --previous def \\
      --audit-mode internal-delta --write
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

GRADES = {
    "NO_GO": {
        "label": "NO-GO — cracked iron",
        "gate": "NO-GO",
        "image": "grades/nogo-cracked-iron.jpg",
    },
    "CONDITIONAL_GO": {
        "label": "CONDITIONAL GO — reinforced steel & gold",
        "gate": "CONDITIONAL GO",
        "image": "grades/conditional-reinforced-gold.jpg",
    },
    "GO": {
        "label": "GO — titanium",
        "gate": "GO",
        "image": "grades/go-titanium.jpg",
    },
    "STRONG": {
        "label": "STRONG — titanium aegis",
        "gate": "GO",
        "image": "grades/strong-aegis.jpg",
    },
}

POINTER_LABELS = {
    "P1": "Release readiness",
    "P2": "Identity & access",
    "P3": "Application & data protection",
    "P4": "Secrets & cryptography",
    "P5": "Supply chain & dependencies",
    "P6": "AI / LLM features",
    "P7": "Infrastructure & operations",
    "P8": "Compliance readiness",
}

# Heuristic phase / keyword → pointer
PHASE_TO_P = {
    "01-recon": "P7",
    "02-deps": "P5",
    "03-cve": "P5",
    "04-secrets": "P4",
    "05-injection": "P3",
    "06-api": "P3",
    "07-auth": "P2",
    "08-frontend": "P3",
    "09-llm": "P6",
    "10-infra": "P7",
    "11-dast": "P3",
}

AUTH_HINT = re.compile(r"auth|session|rbac|permission|iam|access.?control|mfa|login", re.I)
SECRET_HINT = re.compile(r"secret|credential|token|crypto|password|key.?material|jwt", re.I)
DEPS_HINT = re.compile(r"depend|cve|ghsa|advisory|supply|package|lockfile", re.I)
LLM_HINT = re.compile(r"llm|prompt|openai|model|rag|agent", re.I)
INJECT_HINT = re.compile(r"inject|xss|sqli|ssrf|path.?trav|api|input|upload", re.I)
INFRA_HINT = re.compile(r"infra|docker|ci|backup|tls|waf|network|logging|monitor", re.I)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_json(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def parse_manifest_phases(manifest: Path) -> dict[str, str]:
    """Return {phase_key: status} from run-manifest.md table if present."""
    if not manifest.is_file():
        return {}
    out: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 2:
            continue
        phase, status = cells[0], cells[1]
        if phase.lower() in ("phase", "---") or not phase:
            continue
        out[phase.lower()] = status.upper()
    return out


def open_rows_from_csv(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    with path.open(encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    closed = {"Mitigated - verified", "False Positive", "Risk Accepted"}
    return [r for r in rows if (r.get("Mitigation Status") or "Open") not in closed]


def map_row_pointer(row: dict) -> str:
    phase = (row.get("Source Phase") or "").lower()
    for key, ptr in PHASE_TO_P.items():
        if key in phase:
            return ptr
    blob = " ".join(
        [
            row.get("Title") or "",
            row.get("Description") or "",
            row.get("OWASP Top 10 (2025)") or "",
            row.get("Department") or "",
        ]
    )
    if SECRET_HINT.search(blob):
        return "P4"
    if AUTH_HINT.search(blob):
        return "P2"
    if DEPS_HINT.search(blob):
        return "P5"
    if LLM_HINT.search(blob):
        return "P6"
    if INFRA_HINT.search(blob):
        return "P7"
    if INJECT_HINT.search(blob):
        return "P3"
    return "P3"


def conf_ok(row: dict) -> bool:
    c = (row.get("Confidence") or "").lower()
    return c in ("confirmed", "likely", "")


def rate_pointer(
    ptr: str,
    rows: list[dict],
    *,
    gate: str,
    grade_id: str,
    needs_ver_sensitive: bool,
    phase_na_llm: bool,
) -> tuple[str, str, list[str]]:
    if ptr == "P6" and phase_na_llm:
        return "N/A", "No LLM / AI features in scope for this engagement.", []

    related = [r for r in rows if map_row_pointer(r) == ptr and conf_ok(r)]
    ids = [r.get("Risk ID", "") for r in related if r.get("Risk ID")]

    crit = [r for r in related if r.get("Inherent Risk Severity") == "Critical"]
    high = [r for r in related if r.get("Inherent Risk Severity") == "High"]
    med_inet = [
        r
        for r in related
        if r.get("Inherent Risk Severity") == "Medium"
        and "internet" in ((r.get("Asset / Component") or "") + (r.get("Reachability") or "")).lower()
    ]
    # Also treat empty reachability + Medium as watch-ish for app pointers
    med = [r for r in related if r.get("Inherent Risk Severity") == "Medium"]

    if ptr == "P1":
        if gate == "NO-GO":
            return "Critical", f"Release gate is NO-GO ({len(crit)+len(high)} blocking-class signals).", ids[:5]
        if gate == "CONDITIONAL GO":
            return "Watch", "CONDITIONAL GO — ship only with listed conditions.", ids[:5]
        if grade_id == "STRONG":
            return "Strong", "Meets release gate and strong bar.", ids[:5]
        return "OK", "Meets release gate as of the assessed commit.", ids[:5]

    if crit:
        return "Critical", f"{len(crit)} open Critical risk(s) in this area (e.g. {crit[0].get('Risk ID')}).", ids[:8]
    if high:
        return "Weak", f"{len(high)} open High risk(s) in this area (e.g. {high[0].get('Risk ID')}).", ids[:8]
    if needs_ver_sensitive and ptr in ("P2", "P3", "P4"):
        return "Watch", "Needs-verification items remain on sensitive auth/data/secrets paths.", ids[:8]
    if med_inet or (med and ptr in ("P2", "P3", "P4", "P7")):
        n = len(med_inet) or len(med)
        return "Watch", f"{n} open Medium risk(s) remain in this area.", ids[:8]
    if related or True:
        # Strong if no mediums and GO/STRONG
        if grade_id in ("GO", "STRONG") and not med:
            return "Strong", "No open High/Critical; residual posture acceptable for this area.", ids[:8]
        return "OK", "No open High/Critical Confirmed/Likely in this area.", ids[:8]
    return "OK", "No open findings mapped to this pointer.", []


def decide_gate(
    summary: dict,
    phases: dict[str, str],
    rows: list[dict],
    *,
    force_conditional: bool,
) -> tuple[str, str, list[str]]:
    """Return grade_id, gate_decision, reasons."""
    reasons: list[str] = []
    blockers = list(summary.get("release_blockers") or [])
    unverified = list(summary.get("unverified_critical_high") or [])
    open_sev = summary.get("by_severity_open") or {}

    # Infer blockers from open Critical/High if summary omitted release_blockers
    if not blockers:
        for r in rows:
            if r.get("Inherent Risk Severity") in ("Critical", "High") and conf_ok(r):
                if (r.get("Confidence") or "Likely") in ("Confirmed", "Likely", "confirmed", "likely", ""):
                    blockers.append(r.get("Risk ID", ""))
        blockers = [b for b in blockers if b]

    live_secret = any(
        SECRET_HINT.search((r.get("Title") or "") + (r.get("Description") or ""))
        and r.get("Inherent Risk Severity") in ("Critical", "High")
        and "live" in ((r.get("Title") or "") + (r.get("Description") or "")).lower()
        for r in rows
    )

    phase_blocked = any("BLOCKED" in (s or "") for s in phases.values())
    auth_missing = not any("07" in p or "auth" in p for p in phases) and phases
    # Only treat missing auth if manifest explicitly lists phases and 07 absent with DONE others
    secrets_missing = phases and not any("04" in p or "secret" in p for p in phases)

    if blockers or unverified or live_secret or phase_blocked:
        if blockers:
            reasons.append(f"release_blockers={blockers[:10]}")
        if unverified:
            reasons.append(f"unverified_critical_high={unverified[:10]}")
        if live_secret:
            reasons.append("live_secret_signal")
        if phase_blocked:
            reasons.append("phase_BLOCKED")
        return "NO_GO", "NO-GO", reasons

    if secrets_missing or auth_missing:
        # soft — only if we have a rich phase table
        doneish = [s for s in phases.values() if "DONE" in s or "PARTIAL" in s]
        if len(doneish) >= 3:
            reasons.append("auth_or_secrets_phase_absent")
            return "NO_GO", "NO-GO", reasons

    needs = list(summary.get("needs_verification") or [])
    open_med = int(open_sev.get("Medium") or 0)
    dast_blocked = any(
        "11" in p and "BLOCKED" in (s or "") or "dast" in p and "BLOCKED" in (s or "")
        for p, s in phases.items()
    )
    conditional = force_conditional or dast_blocked or open_med > 0 or bool(needs)
    # Needs-verification alone → conditional only if touching sensitive — approximate: any needs
    if conditional:
        reasons.append(
            "conditional:"
            + ",".join(
                x
                for x, cond in (
                    ("dast_blocked", dast_blocked),
                    ("open_mediums", open_med > 0),
                    ("needs_verification", bool(needs)),
                    ("forced", force_conditional),
                )
                if cond
            )
        )
        return "CONDITIONAL_GO", "CONDITIONAL GO", reasons

    # Strong bar
    strong_ok = (
        open_med == 0
        and not needs
        and not dast_blocked
        and any("11" in p and "DONE" in (s or "") for p, s in phases.items())
    )
    # If no phase table, cannot claim DAST done → GO not STRONG
    if strong_ok and phases:
        reasons.append("strong_bar_met")
        return "STRONG", "GO", reasons

    reasons.append("meets_gate")
    return "GO", "GO", reasons


def build_scorecard(
    grade_id: str,
    gate: str,
    rows: list[dict],
    summary: dict,
    *,
    include_p8: bool,
    phase_na_llm: bool,
) -> list[dict]:
    needs = list(summary.get("needs_verification") or [])
    needs_sensitive = bool(needs)  # conservative
    pointers = ["P1", "P2", "P3", "P4", "P5", "P6", "P7"]
    if include_p8:
        pointers.append("P8")

    out = []
    for ptr in pointers:
        if ptr == "P8":
            # Compliance: Watch if any Unknown-like; else OK
            rating, rationale, ids = "Watch", "Compliance readiness included — confirm Unknowns in Phase 15 outputs.", []
            # Prefer mapping compliance-ish rows
            comp = [r for r in rows if "compliance" in (r.get("Department") or "").lower() or "15" in (r.get("Source Phase") or "")]
            if any(r.get("Inherent Risk Severity") in ("Critical", "High") for r in comp):
                rating, rationale = "Weak", "Open High/Critical compliance-mapped risks remain."
                ids = [r.get("Risk ID", "") for r in comp][:8]
            elif not comp:
                rating, rationale = "Watch", "Phase 15 present but few compliance-mapped open risks — verify Unknown controls."
            else:
                rating, rationale = "OK", "No High/Critical compliance-mapped open risks."
                ids = [r.get("Risk ID", "") for r in comp][:8]
        else:
            rating, rationale, ids = rate_pointer(
                ptr,
                rows,
                gate=gate,
                grade_id=grade_id,
                needs_ver_sensitive=needs_sensitive,
                phase_na_llm=phase_na_llm,
            )
        out.append(
            {
                "id": ptr,
                "label": POINTER_LABELS[ptr],
                "rating": rating,
                "rationale": rationale,
                "related_risk_ids": [i for i in ids if i],
            }
        )
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Compute release grade + executive scorecard")
    ap.add_argument("--report", type=Path, required=True, help="security-review report root")
    ap.add_argument("--commit", default="", help="Current commit SHA checked")
    ap.add_argument("--previous", default="", help="Previously reviewed commit")
    ap.add_argument("--audit-mode", default="full", choices=["full", "internal-delta"])
    ap.add_argument("--force-conditional", action="store_true")
    ap.add_argument("--include-p8", action="store_true", help="Include compliance pointer")
    ap.add_argument("--llm-na", action="store_true", help="Force P6 = N/A")
    ap.add_argument("--write", action="store_true", help="Write JSON outputs under report/outputs/")
    ap.add_argument("--write-baseline", action="store_true", help="Also advance audit-baseline.json to --commit")
    args = ap.parse_args()

    report = args.report.resolve()
    summary = load_json(report / "outputs" / "risk-register-summary.json")
    if not summary:
        print("Missing outputs/risk-register-summary.json", file=sys.stderr)
        return 1

    rows = open_rows_from_csv(report / "outputs" / "risk-register.csv")
    phases = parse_manifest_phases(report / "run-manifest.md")
    phase_na_llm = args.llm_na or any(
        "09" in p and ("N/A" in (s or "") or "NA" in (s or "")) for p, s in phases.items()
    )
    include_p8 = args.include_p8 or (report / "outputs" / "COMPLIANCE-READINESS.md").is_file()

    grade_id, gate, reasons = decide_gate(
        summary, phases, rows, force_conditional=args.force_conditional
    )
    meta = GRADES[grade_id]
    commit = args.commit or summary.get("commit_sha") or ""
    previous = args.previous or ""
    if not previous:
        baseline = load_json(report / "audit-baseline.json")
        previous = baseline.get("last_reviewed_commit") or ""
        if args.audit_mode == "full":
            previous = previous or "n/a — full review"

    scorecard = build_scorecard(
        grade_id,
        gate,
        rows,
        summary,
        include_p8=include_p8,
        phase_na_llm=phase_na_llm,
    )

    release = {
        "grade_id": grade_id,
        "label": meta["label"],
        "gate_decision": gate,
        "image": meta["image"],
        "commit_sha": commit,
        "previous_reviewed_commit": previous,
        "audit_mode": args.audit_mode,
        "commit_range": f"{previous}..{commit}" if previous and not previous.startswith("n/a") else "n/a",
        "executive_scorecard_path": "outputs/executive-scorecard.json",
        "reasons": reasons,
        "generated_at": utc_now(),
        "generator": "tools/compute_release_grade.py",
    }
    scorecard_doc = {
        "generated_at": utc_now(),
        "commit_sha": commit,
        "grade_id": grade_id,
        "gate_decision": gate,
        "pointers": scorecard,
        "generator": "tools/compute_release_grade.py",
    }

    print(json.dumps({"release_grade": release, "executive_scorecard": scorecard_doc}, indent=2))

    if args.write:
        out = report / "outputs"
        out.mkdir(parents=True, exist_ok=True)
        (out / "release-grade.json").write_text(json.dumps(release, indent=2) + "\n", encoding="utf-8")
        (out / "executive-scorecard.json").write_text(
            json.dumps(scorecard_doc, indent=2) + "\n", encoding="utf-8"
        )
        # Markdown fragment for LLM to paste into §1.1
        lines = [
            "| # | Pointer | Rating | One-line rationale (business language) |",
            "|---|---|---|---|",
        ]
        for p in scorecard:
            lines.append(f"| {p['id']} | {p['label']} | {p['rating']} | {p['rationale']} |")
        (out / "executive-scorecard-table.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"Wrote {out / 'release-grade.json'}", file=sys.stderr)
        print(f"Wrote {out / 'executive-scorecard.json'}", file=sys.stderr)

    if args.write_baseline and commit and not commit.startswith("n/a"):
        # Prefer internal-audit script if present
        suite_script = Path(__file__).resolve().parent.parent / "skills" / "sec-internal-audit" / "scripts" / "diff_since_last.py"
        # Read source from settings or engagement/paths.md text
        source_path = None
        paths_md = report / "engagement" / "paths.md"
        if paths_md.is_file():
            for line in paths_md.read_text(encoding="utf-8", errors="replace").splitlines():
                if "source_path:" in line:
                    source_path = line.split("`", 2)[1] if "`" in line else line.split(":", 1)[1].strip()
        if not source_path:
            home = Path.home() / ".infosec-review" / "settings.json"
            source_path = load_json(home).get("source_path")
        if suite_script.is_file() and source_path:
            import subprocess

            subprocess.run(
                [
                    sys.executable,
                    str(suite_script),
                    "--source",
                    source_path,
                    "--report",
                    str(report),
                    "--write-baseline",
                ],
                check=False,
            )
        else:
            record = {
                "last_reviewed_commit": commit,
                "last_reviewed_at_utc": utc_now(),
                "report_path": str(report),
                "source_path": source_path,
                "via": "compute_release_grade.py",
            }
            (report / "audit-baseline.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
            hist = report / "outputs" / "audit-history"
            hist.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            (hist / f"baseline-{stamp}.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
            print(f"Baseline → {commit}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
