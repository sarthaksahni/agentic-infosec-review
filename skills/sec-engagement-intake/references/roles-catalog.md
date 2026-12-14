# Standard roles for infosec engagement intake

Use these Role IDs in `RACI.md` and `stakeholders.json`. Merge titles the org uses into the closest ID; add `custom:<slug>` only when nothing fits.

| Role ID | Common titles | Owns / answers about | Typical SOC 2 / ISO themes |
|---|---|---|---|
| engagement-sponsor | Founder, CEO, GM, CISO sponsor | Scope ack, residual risk acceptance, release gate | CC1, governance |
| security-owner | CISO, Head of Security, Security Lead | Policy set, risk register, IR ownership, audit liaison | CC1–CC5, A.5 |
| engineering-lead | CTO, VP Eng, Tech Lead | App architecture, SDLC, secure coding, code owners | CC8, A.8.25–A.8.29 |
| backend-owner | Backend lead, API owner | AuthZ, data model, server trusts | CC6 app, A.8.2–A.8.3 |
| frontend-owner | Frontend lead | Client storage, XSS/CSRF surface, admin UI | CC6, A.8.28 |
| devops-sre | DevOps, SRE, Platform | Hosting, network, CI/CD, secrets injection, observability | CC6.6–CC7, A.8.9–A.8.22 |
| cloud-admin | Cloud admin, AWS/GCP/Azure owner | Live IAM, org policies, logging sinks | CC6, A.8.2, A.8.15 |
| dba-data | DBA, Data platform | DB access, encryption at rest, backups of data stores | CC6, A1, A.8.13 |
| it-admin | IT / Workspace admin | Endpoints, MDM, SSO, email/DNS accounts | CC6.8, A.8.1, A.7 (device) |
| hr-people | HR / People Ops | Background checks, training, joiner/leaver process | CC1.4, A.6 |
| legal-privacy | Legal, DPO, Privacy | DPA, privacy notice, DSR process, regulatory mapping | P-series, A.5.34 |
| vendor-owner | Procurement, Vendor mgr | Vendor inventory, SOC reports, contracts | CC9.2, A.5.19–A.5.22 |
| support-ops | Support / Success lead | Prod data access for support, break-glass | CC6.3, C1 |
| compliance-owner | Compliance / GRC | Control matrix, evidence calendar, auditor interface | CC4–CC5, A.5.35–A.5.36 |
| on-call-owner | On-call / incident commander | Alerting, IR runbooks, post-mortems | CC7.3–CC7.5, A.5.24–A.5.28 |
| product-owner | Product Manager | Abuse cases, sensitive features, customer commitments | CC2.3, business impact |

## RACI letters for *this engagement*
- **R** — interviewed / answers questions for their domains
- **A** — accountable for accuracy of those attestations
- **C** — consulted (may confirm)
- **I** — informed of findings only
