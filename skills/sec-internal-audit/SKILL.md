---
name: sec-internal-audit
description: Re-run an infosec engagement as an internal / delta audit — detect commits and file/folder changes since the last reviewed commit, scope which phases to re-check, update findings only for the delta, and produce a report that states both the previous and current commit hashes. Use when the user asks for an internal audit, follow-up review, re-audit, delta review, "what changed since last security check", or CI/release gate re-check.
---

# Internal / Delta Audit

Use this when a prior Infosec Review exists for the same source + report paths and the team wants to know **what changed since the last check**.

## Preconditions
1. Stage 0 setup OK (`infosec_review_setup.py check`).
2. Report workspace exists (`INFOSEC_REVIEW_REPORT` / `security-review/`).
3. Prefer an existing `SCOPE-AND-COVERAGE.md` acknowledgement — re-confirm only if org/scope changed.
4. Source path must be a **git** repository.

## Step 1 — Establish baseline vs current commit
```bash
eval "$(python3 <suite-root>/tools/infosec_review_setup.py export-env)"
python3 <this-skill-dir>/scripts/diff_since_last.py \
  --source "$INFOSEC_REVIEW_SOURCE" \
  --report "$INFOSEC_REVIEW_REPORT" \
  --patch
```

| Exit | Meaning |
|---|---|
| 0 | Diff written under `internal-audit/` |
| 2 | **No baseline** — run a full review first (or pass `--since <sha>`), then `--write-baseline` |
| 1 | Error (not git / bad SHA) |

Baseline resolution order: `audit-baseline.json` → `outputs/release-grade.json` `commit_sha` → `run-manifest.md` Commit line → user `--since`.

Read:
- `internal-audit/DIFF-SUMMARY.md`
- `internal-audit/diff-summary.json`
- `internal-audit/commits.txt`
- `internal-audit/changed-files.txt`

**Always tell the user in chat:**
- Last reviewed commit: `…`
- Current commit being checked: `…`
- File/commit counts + top changed folders

If the working tree is dirty, warn that uncommitted paths are **outside** the current commit hash.

## Step 2 — Scope the re-check
From `diff-summary.json` → `suggested_phases`, plus:
- Always re-run **04-secrets** if any file changed (history may still need a quick gitleaks on range).
- Always re-run **02-deps / 03-cve** if lockfiles or manifests changed.
- Re-run code phases (**05–09**) only for areas touched by changed files (use attack-surface map; don’t claim coverage of untouched code).
- Re-run **10-infra** if workflows/IaC/Docker changed.
- **11-dast** only if authorised and relevant surfaces changed (or sponsor requests).
- Always close with **12 → 13 → 14** (and **15** if compliance artifacts must refresh).

Optional: if `differential-review` (Trail of Bits) is installed, run it on `git diff <baseline>..<current>` and save under `raw/differential-review/`.

Write the plan to `internal-audit/RECHECK-PLAN.md` (phases, rationale, files in scope).

## Step 3 — Execute scoped phases
Follow each phase skill, but:
- Limit analysis to **changed files + directly related sinks/callers** (cite why a file was in scope).
- For secrets: prefer scanning the commit range / changed paths; still flag if baseline tools missing.
- Merge findings: update or add rows; do **not** delete prior open risks unless re-verified false or mitigated with evidence.
- Tag new delta findings in description or `tags` with `internal-audit` and `since:<baseline_sha>`.

Update `run-manifest.md` with a new section:

```markdown
## Internal audit run
- Baseline commit: `<sha>`
- Current commit checked: `<sha>`
- Range: `<baseline>..<current>`
- Files changed: N
- Started: <utc>
```

## Step 4 — Report (must state both hashes)
Run Phase 14 using the locked template. Additionally ensure:

1. Hero / metadata states **Current commit checked** and **Previously reviewed commit**.
2. Section **2. Scope & methodology** includes an **Internal audit delta** subsection (or fill template fields) with range, file count, link to `internal-audit/DIFF-SUMMARY.md`.
3. `outputs/release-grade.json` includes:

```json
{
  "commit_sha": "<current>",
  "previous_reviewed_commit": "<baseline>",
  "audit_mode": "internal-delta",
  "commit_range": "<baseline>..<current>"
}
```

4. Copy grade badges as usual.

## Step 5 — Advance baseline (only after audit completes)
When Phase 14 passes auditor checks and the sponsor accepts the run:

```bash
python3 <this-skill-dir>/scripts/diff_since_last.py \
  --source "$INFOSEC_REVIEW_SOURCE" \
  --report "$INFOSEC_REVIEW_REPORT" \
  --write-baseline
```

This sets `audit-baseline.json` to the **current** HEAD and appends `outputs/audit-history/baseline-*.json`.

**Do not** write the baseline if the audit aborted or the gate report was not produced.

## Outputs checklist
- `internal-audit/DIFF-SUMMARY.md`, `diff-summary.json`, `commits.txt`, `changed-files.txt`, `RECHECK-PLAN.md`
- Updated findings / register / `SECURITY-ASSESSMENT-REPORT.md`
- `outputs/release-grade.json` with both SHAs
- `audit-baseline.json` updated only after successful completion

## Forbidden
- Claiming the whole codebase was re-reviewed when only a delta ran
- Using HEAD as “reviewed” without recording it in the report
- Silently skipping secrets/deps when their files changed
- Inventing a baseline SHA
