#!/usr/bin/env bash
# Initialise the security-review workspace using ~/.infosec-review settings when present.
set -euo pipefail
SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SKILLS_ROOT="$(cd "$SKILL_DIR/.." && pwd)"
REPO_ROOT="$(cd "$SKILLS_ROOT/.." && pwd)"
SETUP_PY="$REPO_ROOT/tools/infosec_review_setup.py"
# When installed as ~/.cursor/skills/sec-00-orchestrator, suite root may differ — also try sibling tools
if [ ! -f "$SETUP_PY" ]; then
  for candidate in \
    "$SKILLS_ROOT/../tools/infosec_review_setup.py" \
    "$(cd "$SKILL_DIR/../../.." && pwd)/tools/infosec_review_setup.py" \
    "$HOME/.infosec-review/tools/infosec_review_setup.py"; do
    if [ -f "$candidate" ]; then SETUP_PY="$candidate"; break; fi
  done
fi

# Load paths from user settings if env not already set
if [ -z "${INFOSEC_REVIEW_SOURCE:-}" ] || [ -z "${INFOSEC_REVIEW_REPORT:-}" ]; then
  if [ -f "$SETUP_PY" ] && command -v python3 >/dev/null 2>&1; then
    # shellcheck disable=SC1090
    eval "$(python3 "$SETUP_PY" export-env 2>/dev/null)" || true
  fi
fi

if [ -n "${INFOSEC_REVIEW_SOURCE:-}" ]; then
  ROOT="$(cd "$INFOSEC_REVIEW_SOURCE" && pwd)"
else
  ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
fi

if [ -n "${INFOSEC_REVIEW_REPORT:-}" ]; then
  WS="$INFOSEC_REVIEW_REPORT"
else
  WS="$ROOT/security-review"
fi

mkdir -p "$WS"/{raw/custom-scanners,findings,verification,outputs/advice/{by-person,by-department},outputs/audit-history,internal-audit,evidence/{by-phase,by-tool,by-severity,indexes},engagement,interviews/{packs,responses,gaps},_schema,_templates}
cp "$SKILL_DIR/assets/finding.schema.json" "$WS/_schema/"
cp "$SKILL_DIR/assets/risk-register-template.csv" "$WS/_templates/"

SHA="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo 'NOT-A-GIT-REPO')"
DIRTY="$(git -C "$ROOT" status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
tool_ver() { command -v "$1" >/dev/null 2>&1 && ("$@" 2>/dev/null | head -1) || echo "NOT INSTALLED"; }
has_skill() { [ -f "$SKILLS_ROOT/$1/SKILL.md" ] && echo "installed" || echo "not installed"; }
has_agent() {
  for d in "$ROOT/.cursor/agents" "$ROOT/.claude/agents" "$HOME/.cursor/agents" "$HOME/.claude/agents"; do
    [ -f "$d/$1.md" ] && { echo "installed ($d)"; return; }
  done; echo "not installed"; }

SETTINGS_HOME="${INFOSEC_REVIEW_HOME:-$HOME/.infosec-review}"
DISCLAIMER_STATUS="unknown"
if [ -f "$SETUP_PY" ] && command -v python3 >/dev/null 2>&1; then
  if python3 "$SETUP_PY" check >/dev/null 2>&1; then
    DISCLAIMER_STATUS="accepted+paths-ok"
  elif [ -f "$SETTINGS_HOME/disclaimer-acceptance.json" ]; then
    DISCLAIMER_STATUS="accepted-or-partial (run: python3 tools/infosec_review_setup.py check)"
  else
    DISCLAIMER_STATUS="NOT ACCEPTED — run setup before technical phases"
  fi
fi

if [ ! -f "$WS/run-manifest.md" ]; then
{
echo "# Security Review — Run Manifest"
echo "- Started: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "- Source path: $ROOT"
echo "- Report path: $WS"
echo "- User settings: $SETTINGS_HOME"
echo "- Disclaimer: $DISCLAIMER_STATUS"
echo "- Commit: $SHA (uncommitted changes: $DIRTY files)"
echo "- Skills root: $SKILLS_ROOT"
echo "- Reviewer: AI-assisted review, owner sign-off required"
echo "- Provided by: Sarthak Sawhney <sarthaksahni@gmail.com> (@sarthaksahni)"
echo "- Repository: https://github.com/sarthaksahni/agentic-infosec-review"
echo "- Licence: AS IS — see tools/DISCLAIMER.txt / LICENSE"
echo
echo "## Tool versions"
echo "- node: $(tool_ver node --version)"
echo "- npm: $(tool_ver npm --version)"
echo "- osv-scanner: $(tool_ver osv-scanner --version)"
echo "- gitleaks: $(tool_ver gitleaks version)"
echo "- semgrep: $(tool_ver semgrep --version)"
echo "- codeql: $(tool_ver codeql version)"
echo "- trivy: $(tool_ver trivy --version)"
echo "- docker (for ZAP): $(tool_ver docker --version)"
echo "- uv (for supply-chain-risk-auditor): $(tool_ver uv --version)"
echo
echo "## Specialist skills (delegation targets)"
for s in supply-chain-risk-auditor secret-serialization semgrep codeql sarif-parsing sharp-edges variant-analysis \
         fp-check differential-review gha-security-review agentic-actions-auditor supabase supabase-postgres-best-practices \
         skill-scanner sec-library sec-engagement-intake sec-role-interviews sec-internal-audit; do
  echo "- $s: $(has_skill "$s")"
done
echo
echo "## Subagents"
for a in sec-phase-auditor sec-verifier sec-report-auditor sec-interview-facilitator data-flow-analyzer exploitability-verifier poc-builder \
         sharp-edges-analyzer adversarial-modeler; do
  echo "- $a: $(has_agent "$a")"
done
echo
echo "## Engagement status"
echo "| Stage | Skill | Status | Blockers |"
echo "|---|---|---|---|"
echo "| 0 | infosec_review_setup.py | PENDING/check | Disclaimer + source/report paths in ~/.infosec-review |"
echo "| A | sec-engagement-intake | PENDING | SCOPE-AND-COVERAGE acknowledgement |"
echo "| B | sec-role-interviews | PENDING | Stage A ack |"
echo
echo "## Phase status"
echo "| Phase | Status | Critical | High | Medium | Low | Delegates used | Blockers |"
echo "|---|---|---|---|---|---|---|---|"
} > "$WS/run-manifest.md"
fi

[ -f "$WS/context.md" ] || echo "# Business & Scope Context (filled by Stage B interviews / Phase 1)" > "$WS/context.md"
[ -f "$WS/SCOPE-AND-COVERAGE.md" ] || echo "# Scope & Coverage Charter (filled by sec-engagement-intake — gate before technical phases)" > "$WS/SCOPE-AND-COVERAGE.md"

# Record resolved paths into the report tree for agents
{
  echo "# Engagement paths"
  echo "- source_path: \`$ROOT\`"
  echo "- report_path: \`$WS\`"
  echo "- settings_home: \`$SETTINGS_HOME\`"
  echo "- resolved_at_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$WS/engagement/paths.md"

if [ -d "$ROOT/.git" ]; then
  # Prefer ignoring report raw/ relative to source if report is inside source
  case "$WS" in
    "$ROOT"/*)
      rel="${WS#"$ROOT"/}/raw/"
      grep -qxF "$rel" "$ROOT/.gitignore" 2>/dev/null || echo "$rel" >> "$ROOT/.gitignore"
      ;;
    *)
      grep -qxF 'security-review/raw/' "$ROOT/.gitignore" 2>/dev/null || echo 'security-review/raw/' >> "$ROOT/.gitignore"
      ;;
  esac
fi
echo "Workspace ready. source=$ROOT report=$WS (commit $SHA). Disclaimer: $DISCLAIMER_STATUS"
