# Running Agentic Infosec Review on different agent hosts

The playbooks are **host-agnostic**. Packaging differs by product.

## Common (all hosts)

1. Clone https://github.com/sarthaksahni/agentic-infosec-review  
2. Accept the disclaimer and set paths:

```bash
python3 tools/infosec_review_setup.py setup
python3 tools/infosec_review_setup.py check
```

3. Point the agent at the **source** repo under review (from settings) and ask for a full review or internal audit.  
4. Optional CLIs (osv-scanner, gitleaks, semgrep, trivy, …) stay on the operator machine — see `NOTICE.md`.

## Cursor

```bash
./install.sh
# copies skills → ~/.cursor/skills, agents → ~/.cursor/agents,
# tools + grade badges → ~/.infosec-review/
```

Start a **new** agent chat in the target project (or with paths from setup) and ask:

> Run a full infosec review using the sec-00-orchestrator skill.

## Claude Code / Claude Desktop (skills folders)

Copy skill directories into that product’s skills path (names vary by build), e.g.:

```bash
cp -R skills/sec-* ~/.claude/skills/   # adjust to your Claude skills directory
cp -R agents/sec-*.md ~/.claude/agents/
mkdir -p ~/.infosec-review/tools && cp -R tools/* ~/.infosec-review/tools/
```

Then invoke by asking for an infosec review; the orchestrator skill description should match.

## ChatGPT / Gemini / other chat UIs

There is no universal skills folder. Practical pattern:

1. Paste or attach `skills/sec-00-orchestrator/SKILL.md` as system/developer context for the run.  
2. Run terminal commands yourself (or via the host’s code interpreter) for `infosec_review_setup.py`, scanners, and `compute_release_grade.py`.  
3. Feed the agent `internal-audit/DIFF-SUMMARY.md` / findings JSON as files when continuing phases.

Keep outputs only under the configured **report path**.

## VS Code Copilot Chat / similar

Same as other chat UIs: load the orchestrator + phase `SKILL.md` files into context, run Python/shell tools in the integrated terminal, write artifacts to the report path.

## After Phase 14

```bash
python3 tools/compute_release_grade.py --report "$INFOSEC_REVIEW_REPORT" \
  --commit "$(git -C "$INFOSEC_REVIEW_SOURCE" rev-parse HEAD)" --write --write-baseline
```

The skill instructs the agent to do this automatically after a successful report so the next **internal audit** can diff commits.
