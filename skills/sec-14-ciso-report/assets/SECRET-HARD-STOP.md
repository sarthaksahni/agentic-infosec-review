# Live secret — hard stop playbook

Use this page when Phase 4 (or any phase) finds a **likely live** credential in the repository or git history.  
Paste it into the report appendix and into the chat with Engineering + Security. **Do not print the secret value.**

## Immediate actions (same day)

| # | Action | Owner | Done |
|---|---|---|---|
| 1 | Confirm provider and asset (file path / commit only — value redacted) | Security / Eng | [ ] |
| 2 | **Rotate** the credential at the provider (invalidate old secret) | Eng + provider admin | [ ] |
| 3 | Revoke sessions / tokens issued under the old secret | Eng | [ ] |
| 4 | Search org logs for abuse since first exposure commit date | Security / On-call | [ ] |
| 5 | Remove from working tree; add to secret manager / CI secrets | Eng | [ ] |
| 6 | Purge from git history if committed (`git filter-repo` / BFG) **after** rotation | Eng | [ ] |
| 7 | Re-scan with gitleaks (tree + history) and attach output under `raw/` | Eng / Security | [ ] |
| 8 | Update risk register: status → Mitigated - verified with rotation evidence | Security | [ ] |

## Communication

- Notify: engagement sponsor, engineering lead, security owner.  
- If customer data or payment rails could be affected: follow IR plan / legal.  
- Do **not** share the raw secret in Slack/email tickets — reference `file:line` + provider only.

## Report wording

> A likely live credential was identified at `<path>` (commit `<sha>`). The value is redacted. Release gate remains **NO-GO** until rotation and re-scan evidence are attached.

## Gate

Infosec Review treats unrerotated live secrets as an automatic **NO-GO** (cracked iron grade) until steps 2 and 7 are evidenced.
