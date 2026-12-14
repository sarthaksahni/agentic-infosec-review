#!/usr/bin/env bash
# Install infosec-review skills (and optional agents) into Cursor-compatible user dirs.
# Other hosts: copy skills/sec-* and agents/sec-*.md into that product's skills/agents paths.
# Also copies tools/ into ~/.infosec-review/tools for the interactive setup CLI.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SKILLS_DST="${CURSOR_SKILLS_DIR:-$HOME/.cursor/skills}"
AGENTS_DST="${CURSOR_AGENTS_DIR:-$HOME/.cursor/agents}"
USER_CFG="${INFOSEC_REVIEW_HOME:-$HOME/.infosec-review}"
TOOLS_DST="$USER_CFG/tools"

mkdir -p "$SKILLS_DST" "$AGENTS_DST" "$TOOLS_DST"

echo "Installing skills → $SKILLS_DST"
for d in "$ROOT"/skills/sec-*; do
  name="$(basename "$d")"
  rm -rf "$SKILLS_DST/$name"
  cp -a "$d" "$SKILLS_DST/$name"
  echo "  $name"
done

echo "Installing agents → $AGENTS_DST"
for f in "$ROOT"/agents/sec-*.md; do
  [ -f "$f" ] || continue
  cp -a "$f" "$AGENTS_DST/$(basename "$f")"
  echo "  $(basename "$f")"
done

echo "Installing setup tools → $TOOLS_DST"
cp -a "$ROOT"/tools/infosec_review_setup.py "$ROOT"/tools/DISCLAIMER.txt \
  "$ROOT"/tools/organize_evidence.py "$ROOT"/tools/build_todo_pack.py \
  "$ROOT"/tools/compute_release_grade.py "$ROOT"/tools/export_questionnaire_pack.py "$TOOLS_DST/"
chmod +x "$TOOLS_DST"/infosec_review_setup.py "$TOOLS_DST"/organize_evidence.py \
  "$TOOLS_DST"/build_todo_pack.py "$TOOLS_DST"/compute_release_grade.py \
  "$TOOLS_DST"/export_questionnaire_pack.py
if [ -d "$ROOT/tools/scanners" ]; then
  rm -rf "$TOOLS_DST/scanners"
  cp -a "$ROOT/tools/scanners" "$TOOLS_DST/scanners"
  chmod +x "$TOOLS_DST/scanners/"*.py 2>/dev/null || true
  echo "  scanners → $TOOLS_DST/scanners"
fi

if [ -d "$ROOT/assets/grades" ]; then
  mkdir -p "$USER_CFG/assets/grades"
  cp -a "$ROOT"/assets/grades/*.jpg "$USER_CFG/assets/grades/" 2>/dev/null || true
  echo "Installing grade badges → $USER_CFG/assets/grades"
fi

echo
echo "Next (required once per machine / when paths change):"
echo "  python3 \"$TOOLS_DST/infosec_review_setup.py\" setup"
echo "  # Accept disclaimer with: I AGREE"
echo "  # Enter source code path + report output path"
echo
echo "Done. Start a new agent chat and ask to run a full infosec review."
