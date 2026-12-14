#!/usr/bin/env bash
# Run dependency scanners and save raw output. Never fails hard on scanner exit codes
# (audit tools exit non-zero when they find vulns) — failures are logged instead.
set -uo pipefail
ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
RAW="$ROOT/security-review/raw"
mkdir -p "$RAW"
cd "$ROOT"
LOG="$RAW/dependency-scan.log"
: > "$LOG"
note() { echo "$*" | tee -a "$LOG"; }

if   [ -f pnpm-lock.yaml ]; then PM=pnpm
elif [ -f yarn.lock ];      then PM=yarn
elif [ -f package-lock.json ] || [ -f npm-shrinkwrap.json ]; then PM=npm
elif [ -f package.json ];   then PM=none; note "WARNING: package.json present but NO lockfile"
else note "No package.json at repo root — run per workspace package or for non-Node stacks use osv-scanner only"; PM=none; fi
note "Package manager: $PM"
ls pnpm-lock.yaml yarn.lock package-lock.json npm-shrinkwrap.json 2>/dev/null | tee "$RAW/lockfiles-present.txt" >/dev/null

case "$PM" in
  npm)
    npm audit --json > "$RAW/npm-audit.json" 2>>"$LOG"; note "npm audit exit: $?"
    npm audit fix --dry-run --json > "$RAW/npm-audit-fix-dryrun.json" 2>>"$LOG"
    npm outdated --json > "$RAW/npm-outdated.json" 2>>"$LOG"
    npm ls --all --json > "$RAW/npm-ls.json" 2>>"$LOG"
    npm audit signatures > "$RAW/npm-audit-signatures.txt" 2>&1
    npm ci --dry-run --ignore-scripts > "$RAW/lockfile-check.txt" 2>&1; note "npm ci dry-run exit: $?"
    ;;
  pnpm)
    pnpm audit --json > "$RAW/pnpm-audit.json" 2>>"$LOG"; note "pnpm audit exit: $?"
    pnpm outdated --format json > "$RAW/pnpm-outdated.json" 2>>"$LOG"
    pnpm install --frozen-lockfile --lockfile-only --ignore-scripts > "$RAW/lockfile-check.txt" 2>&1; note "frozen-lockfile exit: $?"
    ;;
  yarn)
    if yarn --version 2>/dev/null | grep -q '^1\.'; then
      yarn audit --json > "$RAW/yarn-audit.jsonl" 2>>"$LOG"
    else
      yarn npm audit --all --recursive --json > "$RAW/yarn-audit.json" 2>>"$LOG"
    fi
    note "yarn audit exit: $?"
    yarn outdated --json > "$RAW/yarn-outdated.json" 2>>"$LOG"
    ;;
esac

# Non-registry sources in lockfile
if [ -f package-lock.json ]; then
  grep -oE '"resolved": "[^"]+"' package-lock.json | grep -v 'https://registry.npmjs.org/' \
    >> "$RAW/lockfile-check.txt" || true
fi

# Packages with install-time lifecycle scripts
if [ -d node_modules ]; then
  find node_modules -name package.json -path '*/node_modules/*/package.json' -not -path '*/node_modules/*/node_modules/*/node_modules/*' 2>/dev/null \
  | xargs grep -lE '"(preinstall|install|postinstall)"\s*:' 2>/dev/null \
  | sed 's#/package.json##' > "$RAW/install-scripts.txt"
  note "Packages with install scripts: $(wc -l < "$RAW/install-scripts.txt")"
else
  note "node_modules absent — install-script check skipped (run npm ci --ignore-scripts first)"
fi

# OSV (covers npm + other ecosystems in one pass)
if command -v osv-scanner >/dev/null 2>&1; then
  osv-scanner scan source -r --format json "$ROOT" > "$RAW/osv-scanner.json" 2>>"$LOG"
  note "osv-scanner exit: $?"
else
  note "osv-scanner NOT INSTALLED — install: https://google.github.io/osv-scanner/ (or: go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest)"
fi

# Optional extras
command -v npx >/dev/null 2>&1 && {
  npx --yes depcheck --json > "$RAW/depcheck.json" 2>>"$LOG" || true
  npx --yes license-checker --production --json > "$RAW/licenses.json" 2>>"$LOG" || true
}

note "Done. Raw output in $RAW"
