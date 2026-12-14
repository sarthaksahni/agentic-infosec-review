#!/usr/bin/env bash
# Run suite-bundled defensive scanners (fills gaps left by osv/gitleaks/semgrep/trivy).
set -euo pipefail
SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SUITE_ROOT="$(cd "$SKILL_DIR/../.." && pwd)"
RUNNER="$SUITE_ROOT/tools/scanners/run_all.py"
if [ ! -f "$RUNNER" ]; then
  RUNNER="${INFOSEC_REVIEW_HOME:-$HOME/.infosec-review}/tools/scanners/run_all.py"
fi
if [ ! -f "$RUNNER" ]; then
  echo "custom scanners not found (expected tools/scanners/run_all.py)" >&2
  exit 0
fi
if [ -f "$SUITE_ROOT/tools/infosec_review_setup.py" ]; then
  eval "$(python3 "$SUITE_ROOT/tools/infosec_review_setup.py" export-env 2>/dev/null)" || true
fi
exec python3 "$RUNNER" "$@"
