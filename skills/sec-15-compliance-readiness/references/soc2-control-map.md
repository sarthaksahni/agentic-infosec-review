# SOC 2 readiness control list (2017 Trust Services Criteria, revised points of focus 2022)

Plain-language readiness controls grouped by criterion. These are the controls a typical early-stage SaaS implements; an auditor or compliance platform may phrase them differently. ISO/IEC 27001:2022 Annex A references are indicative mappings.

| Control ID | TSC | Control area | Requirement | Evidence type | Typical source | ISO 27001:2022 |
|---|---|---|---|---|---|---|
| RC-01 | CC1.1 | Governance | Code of conduct / acceptable use acknowledged by all staff | Signed acknowledgements | HR | A.5.10, A.6.2 |
| RC-02 | CC1.3 | Governance | Security roles and responsibilities assigned (security owner named) | Org chart, policy | Leadership | A.5.2 |
| RC-03 | CC1.4 | People | Background checks for staff with prod/customer-data access | HR records | HR | A.6.1 |
| RC-04 | CC1.4 / CC2.2 | People | Security awareness training at onboarding and annually | Training records | HR / Security | A.6.3 |
| RC-05 | CC2.1 / CC5.3 | Policy | Information security policy set written, approved, reviewed annually | Policies with approval dates | Leadership | A.5.1 |
| RC-06 | CC2.3 | Communication | Security commitments communicated to customers (ToS, DPA, security page) | Public docs | Legal | A.5.14 |
| RC-07 | CC3.1–CC3.4 | Risk | Annual risk assessment incl. fraud risk; risk register maintained | Risk register with dates | Security | A.5.7, 6.1 (clause) |
| RC-08 | CC4.1 | Monitoring | Periodic vulnerability scanning and annual third-party pen test | Scan reports, pen test report | Security | A.8.8 |
| RC-09 | CC4.2 | Monitoring | Deficiencies tracked to closure | Ticket history | Engineering | A.5.36 |
| RC-10 | CC5.2 | Control activities | Technology general controls defined (this list) | Control matrix | Security | A.5.1 |
| RC-11 | CC6.1 | Access | Unique accounts, SSO where possible, MFA on all prod/admin/cloud/email/code accounts | IdP settings, screenshots | IT | A.5.16, A.5.17, A.8.5 |
| RC-12 | CC6.1 | Access | Application auth: strong password hashing, session security, admin MFA | Code (Phase 4/7) | Engineering | A.8.5 |
| RC-13 | CC6.1 | Encryption | Data encrypted at rest (DB, backups, stored tokens) with managed keys | Code + cloud config | Engineering / DevOps | A.8.24 |
| RC-14 | CC6.2 | Access | Joiner process: access granted on documented approval | Tickets | IT | A.5.18 |
| RC-15 | CC6.2 / CC6.5 | Access | Leaver process: access revoked within defined time (e.g. 24h) | Offboarding checklist + timestamps | IT / HR | A.5.18, A.6.5 |
| RC-16 | CC6.3 | Access | Least privilege / RBAC in app and infrastructure; quarterly access reviews | Review records | Security | A.5.15, A.8.2 |
| RC-17 | CC6.6 | Network | Prod network restricted: DB not public, firewall/WAF, admin access via secure channel | Cloud config | DevOps | A.8.20, A.8.22 |
| RC-18 | CC6.7 | Transmission | TLS 1.2+ everywhere incl. internal hops; HSTS; certificate management | testssl output, config | DevOps | A.8.24 |
| RC-19 | CC6.8 | Endpoint / malware | Company devices: disk encryption, screen lock, MDM, anti-malware; prod images scanned | MDM report | IT | A.8.1, A.8.7 |
| RC-20 | CC7.1 | Vulnerability mgmt | Dependency, secret and SAST scanning in CI; patch SLAs by severity | CI config, SLA policy | Engineering | A.8.8 |
| RC-21 | CC7.1 | Config mgmt | Hardened baseline configs, IaC, drift detection | IaC repo | DevOps | A.8.9 |
| RC-22 | CC7.2 | Logging | Centralised logs for app, auth, admin and infra events; retention ≥ 1 year (common auditor expectation — confirm with auditor) | Log platform settings | DevOps | A.8.15 |
| RC-23 | CC7.2 | Monitoring | Alerting on security & availability events with on-call owner | Alert rules, on-call schedule | DevOps | A.8.16 |
| RC-24 | CC7.3–CC7.5 | Incident response | Written IR plan, severity levels, notification duties, annual tabletop test, post-mortems | Plan, test record | Security | A.5.24–A.5.28 |
| RC-25 | CC8.1 | Change mgmt | Branch protection, PR review, CI tests, traceable deploys, separate environments, emergency change process | Repo settings, deploy logs | Engineering | A.8.25, A.8.31, A.8.32 |
| RC-26 | CC8.1 | SDLC | Secure development practices; security review before major releases (this pipeline) | This review's outputs | Engineering | A.8.25–A.8.29 |
| RC-27 | CC9.1 | Business continuity | BCP/DR plan; RTO/RPO defined | Plan | Leadership | A.5.29, A.5.30 |
| RC-28 | CC9.2 | Vendors | Vendor inventory; risk review of critical vendors (SOC 2/ISO reports, DPAs) annually | Vendor register | Vendor Mgmt | A.5.19–A.5.22 |
| RC-29 | A1.1 | Availability | Capacity and uptime monitoring | Dashboards | DevOps | A.8.6 |
| RC-30 | A1.2 | Availability | Automated, encrypted backups; offsite/cross-region copy | Backup config | DevOps | A.8.13 |
| RC-31 | A1.3 | Availability | Restore tested at least annually with documented results | Restore test record | DevOps | A.8.13, A.5.30 |
| RC-32 | C1.1 | Confidentiality | Data classification; confidential data identified and protected; no prod data in non-prod | Classification doc | Security | A.5.12, A.8.33 |
| RC-33 | C1.2 | Confidentiality | Data retention and secure disposal (incl. on contract end) | Retention policy, deletion logs | Engineering / Legal | A.8.10 |
| RC-34 | P-series | Privacy (if in scope) | Notice, consent, data subject requests, sub-processor list | Privacy policy, DSR log | Legal | A.5.34 |
