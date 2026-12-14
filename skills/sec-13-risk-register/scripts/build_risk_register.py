#!/usr/bin/env python3
"""Build the OWASP-scored risk register CSV from security-review/findings/*.json.

Deterministic: all scores and counts are computed here, never by the model.

Usage:
  python3 build_risk_register.py --findings security-review/findings \
      --out security-review/outputs/risk-register.csv [--validate] [--owner-map owners.json]
Exit code 1 on validation or reconciliation failure.
"""
import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

ALLOWED = {
    "skill_level": {1, 3, 5, 6, 9}, "motive": {1, 4, 9}, "opportunity": {0, 4, 7, 9}, "size": {2, 4, 5, 6, 9},
    "ease_of_discovery": {1, 3, 7, 9}, "ease_of_exploit": {1, 3, 5, 9}, "awareness": {1, 4, 6, 9},
    "intrusion_detection": {1, 3, 8, 9},
    "confidentiality": {2, 6, 7, 9}, "integrity": {1, 3, 5, 7, 9}, "availability": {1, 5, 7, 9},
    "accountability": {1, 7, 9},
    "financial_damage": {1, 3, 7, 9}, "reputation_damage": {1, 4, 5, 9}, "non_compliance": {2, 5, 7},
    "privacy_violation": {3, 5, 7, 9},
}
LIKELIHOOD = ["skill_level", "motive", "opportunity", "size",
              "ease_of_discovery", "ease_of_exploit", "awareness", "intrusion_detection"]
TECH = ["confidentiality", "integrity", "availability", "accountability"]
BIZ = ["financial_damage", "reputation_damage", "non_compliance", "privacy_violation"]
REQUIRED = ["id", "title", "phase", "category_owasp", "department", "asset", "description",
            "evidence", "confidence", "likelihood_factors", "impact_factors", "existing_controls",
            "recommended_fix", "status"]
MATRIX = {
    ("HIGH", "LOW"): "Medium", ("HIGH", "MEDIUM"): "High", ("HIGH", "HIGH"): "Critical",
    ("MEDIUM", "LOW"): "Low", ("MEDIUM", "MEDIUM"): "Medium", ("MEDIUM", "HIGH"): "High",
    ("LOW", "LOW"): "Note", ("LOW", "MEDIUM"): "Low", ("LOW", "HIGH"): "Medium",
}
SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Note": 4}
STATUS_TREATMENT = {"Risk Accepted": "Accept", "False Positive": "N/A - false positive"}
HEADER = ["Risk ID", "Title", "Department", "Owner", "Asset / Component", "OWASP Top 10 (2025)",
          "OWASP API Top 10 (2023)", "CWE", "Description", "Attack Scenario", "Evidence", "Evidence Strength",
          "Confidence", "Advisory IDs", "Installed Version", "Fixed Version", "Reachability",
          "Threat Agent Factors (SL/M/O/S)", "Vulnerability Factors (ED/EE/A/ID)", "Likelihood Score (0-9)",
          "Likelihood Level", "Technical Impact (C/I/A/Acc)", "Business Impact (FD/RD/NC/PV)",
          "Impact Score (0-9)", "Impact Basis", "Impact Level", "Inherent Risk Severity", "Existing Controls",
          "Control Evidence", "Treatment", "Mitigation Status", "Recommended Action", "Fix Effort",
          "Residual Risk Severity", "Target Date", "Verification Method", "Verification Verdict", "SOC 2 TSC",
          "ISO 27001:2022 Annex A", "ASVS 5.0", "Delegated From", "Source Phase", "Last Updated"]


def level(score):
    return "LOW" if score < 3 else ("MEDIUM" if score < 6 else "HIGH")


def validate(f, errors):
    fid = f.get("id", "<missing id>")
    for k in REQUIRED:
        if k not in f or f[k] in (None, "", []) and k not in ("existing_controls",):
            errors.append(f"{fid}: missing required field '{k}'")
    for k in LIKELIHOOD:
        v = f.get("likelihood_factors", {}).get(k)
        if v not in ALLOWED[k]:
            errors.append(f"{fid}: likelihood factor {k}={v!r} not an allowed OWASP value {sorted(ALLOWED[k])}")
    imp = f.get("impact_factors", {})
    for k in TECH:
        if imp.get(k) not in ALLOWED[k]:
            errors.append(f"{fid}: impact factor {k}={imp.get(k)!r} not allowed {sorted(ALLOWED[k])}")
    for k in BIZ:
        v = imp.get(k)
        if v is not None and v not in ALLOWED[k]:
            errors.append(f"{fid}: business factor {k}={v!r} not allowed {sorted(ALLOWED[k])} (use null if unknown)")
    for ev in f.get("evidence", []):
        if not ev.get("ref"):
            errors.append(f"{fid}: evidence item without 'ref'")
    adv = f.get("advisory") or {}
    if adv.get("ids") and not adv.get("source_file"):
        errors.append(f"{fid}: advisory IDs present without source_file (raw tool output) — not traceable")
    for ids in adv.get("ids", []):
        if "XXXX" in ids.upper():
            errors.append(f"{fid}: placeholder advisory id {ids!r}")


def score(f):
    lf, imp = f["likelihood_factors"], f["impact_factors"]
    lik = sum(lf[k] for k in LIKELIHOOD) / len(LIKELIHOOD)
    tech = sum(imp[k] for k in TECH) / len(TECH)
    biz_vals = [imp.get(k) for k in BIZ]
    if all(v is not None for v in biz_vals):
        impact, basis = sum(biz_vals) / len(BIZ), "Business"
    else:
        impact, basis = tech, "Technical (business context not provided)"
    return round(lik, 3), round(tech, 3), round(impact, 3), basis


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--validate", action="store_true")
    ap.add_argument("--owner-map", help="JSON {department: owner name}")
    a = ap.parse_args()

    owners = json.loads(Path(a.owner_map).read_text()) if a.owner_map else {}
    files = sorted(Path(a.findings).glob("*.json"))
    if not files:
        print("No findings files found.", file=sys.stderr)
        sys.exit(1)

    findings, errors, seen = [], [], set()
    for p in files:
        doc = json.loads(p.read_text())
        for f in doc.get("findings", []):
            f["_file"] = p.name
            if f.get("id") in seen:
                errors.append(f"{f.get('id')}: duplicate id across findings files ({p.name})")
            seen.add(f.get("id"))
            findings.append(f)

    for f in findings:
        validate(f, errors)
    if errors:
        print("VALIDATION FAILED:", *errors, sep="\n  ", file=sys.stderr)
        sys.exit(1)

    rows, dupes = [], 0
    today = date.today().isoformat()
    for f in findings:
        if f["status"] == "Duplicate":
            if not f.get("duplicate_of") or f["duplicate_of"] not in seen:
                print(f"VALIDATION FAILED: {f['id']} is Duplicate but duplicate_of is missing/unknown", file=sys.stderr)
                sys.exit(1)
            dupes += 1
            continue
        lik, tech, imp, basis = score(f)
        sev = MATRIX[(level(imp), level(lik))]
        lf, im = f["likelihood_factors"], f["impact_factors"]
        adv = f.get("advisory") or {}
        controls = f.get("existing_controls", [])
        rows.append({
            "Risk ID": f["id"], "Title": f["title"], "Department": f["department"],
            "Owner": owners.get(f["department"], "UNASSIGNED"), "Asset / Component": f["asset"],
            "OWASP Top 10 (2025)": f["category_owasp"], "OWASP API Top 10 (2023)": f.get("category_api", ""),
            "CWE": f.get("cwe", "") + (f" ({f['cwe_source']})" if f.get("cwe_source") else ""),
            "Description": f["description"], "Attack Scenario": f.get("attack_scenario", ""),
            "Evidence": " | ".join(f"{e['type']}: {e['ref']}" for e in f["evidence"]),
            "Evidence Strength": f.get("evidence_strength", "verified"), "Confidence": f["confidence"],
            "Advisory IDs": ", ".join(adv.get("ids", [])), "Installed Version": adv.get("installed_version", ""),
            "Fixed Version": adv.get("fixed_version", ""), "Reachability": adv.get("reachability", ""),
            "Threat Agent Factors (SL/M/O/S)": "/".join(str(lf[k]) for k in LIKELIHOOD[:4]),
            "Vulnerability Factors (ED/EE/A/ID)": "/".join(str(lf[k]) for k in LIKELIHOOD[4:]),
            "Likelihood Score (0-9)": lik, "Likelihood Level": level(lik),
            "Technical Impact (C/I/A/Acc)": "/".join(str(im[k]) for k in TECH),
            "Business Impact (FD/RD/NC/PV)": "/".join("-" if im.get(k) is None else str(im[k]) for k in BIZ),
            "Impact Score (0-9)": imp, "Impact Basis": basis, "Impact Level": level(imp),
            "Inherent Risk Severity": sev,
            "Existing Controls": "; ".join(c["control"] for c in controls) or "None identified",
            "Control Evidence": "; ".join(c["ref"] for c in controls),
            "Treatment": f.get("treatment") or STATUS_TREATMENT.get(f["status"], "Mitigate"),
            "Mitigation Status": f["status"], "Recommended Action": f["recommended_fix"],
            "Fix Effort": f.get("fix_effort", ""), "Residual Risk Severity": f.get("residual_severity", "Not assessed"),
            "Target Date": f.get("target_date", ""), "Verification Method": f.get("verification_method_for_fix", ""), "Verification Verdict": (f.get("verification") or {}).get("verdict", "Not verified"),
            "SOC 2 TSC": ", ".join(f.get("soc2_tsc", [])), "ISO 27001:2022 Annex A": ", ".join(f.get("iso27001_annex_a", [])),
            "ASVS 5.0": ", ".join(f.get("asvs", [])), "Delegated From": f.get("delegated_from", ""),
            "Source Phase": f["phase"], "Last Updated": today,
        })

    # Reconciliation: every finding is either a row or a recorded duplicate
    if len(rows) + dupes != len(findings):
        print(f"RECONCILIATION FAILED — RESULTS NOT RELIABLE: {len(findings)} findings vs {len(rows)} rows + {dupes} duplicates",
              file=sys.stderr)
        sys.exit(1)

    rows.sort(key=lambda r: (SEV_ORDER[r["Inherent Risk Severity"]], -r["Likelihood Score (0-9)"], r["Risk ID"]))
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8-sig") as fh:  # utf-8-sig: opens cleanly in Excel
        w = csv.DictWriter(fh, fieldnames=HEADER)
        w.writeheader()
        w.writerows(rows)

    open_rows = [r for r in rows if r["Mitigation Status"] not in ("Mitigated - verified", "False Positive", "Risk Accepted")]
    by_dept = defaultdict(Counter)
    for r in open_rows:
        by_dept[r["Department"]][r["Inherent Risk Severity"]] += 1
    summary = {
        "generated": today,
        "findings_total": len(findings), "register_rows": len(rows), "duplicates": dupes,
        "by_severity_all": dict(Counter(r["Inherent Risk Severity"] for r in rows)),
        "by_severity_open": dict(Counter(r["Inherent Risk Severity"] for r in open_rows)),
        "by_status": dict(Counter(r["Mitigation Status"] for r in rows)),
        "by_owasp_category": dict(Counter(r["OWASP Top 10 (2025)"] for r in rows)),
        "open_by_department": {d: dict(c) for d, c in by_dept.items()},
        "impact_basis": dict(Counter(r["Impact Basis"] for r in rows)),
        "needs_verification": [r["Risk ID"] for r in rows if r["Confidence"] == "Needs verification"],
        "verification": dict(Counter(r["Verification Verdict"] for r in rows)),
        "unverified_critical_high": [r["Risk ID"] for r in open_rows
                                     if r["Inherent Risk Severity"] in ("Critical", "High") and r["Verification Verdict"] == "Not verified"],
        "release_blockers": [r["Risk ID"] for r in open_rows
                             if r["Inherent Risk Severity"] in ("Critical", "High") and r["Confidence"] != "Needs verification"],
    }
    (out.parent / "risk-register-summary.json").write_text(json.dumps(summary, indent=2))
    print(f"OK: {len(rows)} risks written to {out} (duplicates: {dupes}). Reconciliation passed.")
    print(json.dumps(summary["by_severity_open"]))


if __name__ == "__main__":
    main()
