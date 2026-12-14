#!/usr/bin/env python3
"""Build or summarise an OWASP ASVS 5.0 coverage matrix from the official CSV.

Build:     asvs_matrix.py --asvs asvs-5.0.0.csv --level 2 --findings security-review/findings --out asvs-coverage.csv
Summarise: asvs_matrix.py --asvs asvs-5.0.0.csv --level 2 --out asvs-coverage.csv --summarise

On build, an existing output file's Status/Evidence/Notes are preserved (re-runnable).
Exit 1 if a finding references an ASVS id that does not exist in the CSV.
"""
import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

STATUSES = {"Pass", "Fail", "N/A", "Not assessed"}
CLOSED = {"Mitigated - verified", "False Positive", "Risk Accepted", "Duplicate"}
COLS = ["Req ID", "Level", "Chapter", "Section", "Requirement", "Status", "Evidence", "Linked Risk IDs", "Notes"]


def load_asvs(path, level):
    rows = list(csv.DictReader(open(path, encoding="utf-8")))
    return [r for r in rows if int(r["L"]) <= level], {r["req_id"] for r in rows}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--asvs", required=True)
    ap.add_argument("--level", type=int, choices=[1, 2, 3], default=2)
    ap.add_argument("--findings")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summarise", action="store_true")
    a = ap.parse_args()

    reqs, all_ids = load_asvs(a.asvs, a.level)
    out = Path(a.out)

    if a.summarise:
        rows = list(csv.DictReader(open(out, encoding="utf-8-sig")))
        bad = [r["Req ID"] for r in rows if r["Status"] not in STATUSES]
        if bad:
            print(f"Invalid Status values for: {bad[:10]}", file=sys.stderr)
            sys.exit(1)
        no_ev = [r["Req ID"] for r in rows if r["Status"] == "Pass" and not r["Evidence"].strip()]
        by_ch = defaultdict(Counter)
        for r in rows:
            by_ch[r["Chapter"]][r["Status"]] += 1
        summary = {"level": a.level, "requirements": len(rows),
                   "by_status": dict(Counter(r["Status"] for r in rows)),
                   "by_chapter": {k: dict(v) for k, v in by_ch.items()},
                   "pass_without_evidence": no_ev}
        (out.parent / "asvs-summary.json").write_text(json.dumps(summary, indent=2))
        print(json.dumps(summary["by_status"]))
        if no_ev:
            print(f"WARNING: {len(no_ev)} requirements marked Pass without evidence: {no_ev[:10]}", file=sys.stderr)
            sys.exit(1)
        return

    links, errors = defaultdict(list), []
    if a.findings:
        for p in sorted(Path(a.findings).glob("*.json")):
            for f in json.loads(p.read_text()).get("findings", []):
                for rid in f.get("asvs", []):
                    if rid not in all_ids:
                        errors.append(f"{f.get('id')}: unknown ASVS id {rid!r}")
                    else:
                        links[rid].append((f["id"], f.get("status", "Open")))
    if errors:
        print("VALIDATION FAILED:", *errors, sep="\n  ", file=sys.stderr)
        sys.exit(1)

    prev = {}
    if out.exists():
        prev = {r["Req ID"]: r for r in csv.DictReader(open(out, encoding="utf-8-sig"))}

    rows = []
    for r in reqs:
        rid = r["req_id"]
        linked = links.get(rid, [])
        old = prev.get(rid, {})
        status = old.get("Status") or "Not assessed"
        if any(s not in CLOSED for _, s in linked):
            status = "Fail"
        rows.append({"Req ID": rid, "Level": r["L"], "Chapter": f'{r["chapter_id"]} {r["chapter_name"]}',
                     "Section": f'{r["section_id"]} {r["section_name"]}', "Requirement": r["req_description"],
                     "Status": status, "Evidence": old.get("Evidence", ""),
                     "Linked Risk IDs": ", ".join(i for i, _ in linked), "Notes": old.get("Notes", "")})
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8-sig") as fh:
        w = csv.DictWriter(fh, fieldnames=COLS)
        w.writeheader()
        w.writerows(rows)
    print(f"OK: {len(rows)} ASVS 5.0 requirements (L1–L{a.level}) -> {out}; "
          f"{sum(1 for r in rows if r['Status'] == 'Fail')} marked Fail from linked open findings")


if __name__ == "__main__":
    main()
