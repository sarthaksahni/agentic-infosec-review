# Minimum policy pack for SOC 2 / ISO 27001 readiness

Each policy needs: owner, approver, approval date, review cycle (annual), version history, and staff acknowledgement where it applies to people. Keep them short and true — auditors test that you do what the policy says, so never write a control you don't operate.

| # | Policy / document | Covers (TSC) | Must state |
|---|---|---|---|
| 1 | Information Security Policy (umbrella) | CC1, CC2, CC5 | Scope, roles, management commitment, policy review cycle |
| 2 | Acceptable Use Policy | CC1.1, CC6.8 | Device use, data handling, reporting incidents |
| 3 | Access Control Policy | CC6.1–CC6.3 | MFA, least privilege, joiner/mover/leaver timings, access review frequency |
| 4 | Password / Authentication Standard | CC6.1 | Length, MFA, password manager, no sharing |
| 5 | Encryption & Key Management Standard | CC6.1, CC6.7 | Algorithms, TLS versions, key storage/rotation, token storage |
| 6 | Secure Development & Change Management Policy | CC8.1 | PR review, branch protection, testing, security review gates (this pipeline), emergency changes |
| 7 | Vulnerability & Patch Management Standard | CC7.1 | Scan frequency, remediation SLAs by severity, exception process |
| 8 | Logging & Monitoring Standard | CC7.2 | What is logged, retention, who reviews, alerting |
| 9 | Incident Response Plan | CC7.3–CC7.5 | Severity levels, roles, comms, regulatory/customer notification timelines, post-mortem, annual test |
| 10 | Business Continuity & Disaster Recovery Plan | CC9.1, A1 | RTO/RPO, backup scope, restore testing |
| 11 | Vendor / Third-party Risk Management Policy | CC9.2 | Inventory, due diligence, annual review, DPAs |
| 12 | Data Classification & Handling Policy | C1.1 | Classes, handling rules per class |
| 13 | Data Retention & Disposal Policy | C1.2 | Retention per data type, deletion process, backups |
| 14 | Risk Management Policy | CC3 | Risk assessment frequency, methodology (OWASP Risk Rating for app risks), acceptance authority |
| 15 | HR Security (onboarding/offboarding, background checks, training) | CC1.4 | Checks, training cadence, disciplinary process |
| 16 | Asset Management (devices, systems inventory) | CC6.1, CC6.8 | Inventory, MDM, disk encryption |
| 17 | Privacy Policy (external) + internal privacy procedures | P-series | If Privacy category in scope or required by law |
