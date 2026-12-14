# Contributing

**Maintainer:** Sarthak Sawhney \<sarthaksahni@gmail.com\> ([@sarthaksahni](https://github.com/sarthaksahni))  
**Repository:** https://github.com/sarthaksahni/agentic-infosec-review

When adding a new vendored corpus or an external tool dependency, update **`NOTICE.md`** and the Acknowledgements section in **`README.md`**, and keep the upstream `LICENSE` / `SOURCE-NOTICE` beside the files.

## Belongs in this public repo

- Generic phase skills, engagement intake / role-interview playbooks, schemas, scripts, and report templates
- Reference material that applies to any application (ASVS, OWASP notes, insecure-defaults patterns, role catalogs, question banks)
- Clarifications that keep the suite target-agnostic and host-agnostic
- Accurate third-party attribution (`NOTICE.md`)

## Does not belong

- Names of companies, products, customers, or engagements
- Hardcoded hosts, project ids, cloud account ids, or org charts
- Filled `security-review/` outputs from a real review
- Secrets, tokens, or production architecture diagrams of a private system
- Assumptions that every target is “SaaS”, “multi-tenant”, “B2B”, etc. — Phase 1 must ask

If you need a private playbook for one org, keep it outside this repository.
