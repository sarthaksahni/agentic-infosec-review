# Question bank by Role ID

Select and tailor. Each item: **Ask** · **Why** · **Evidence pointer** · **Maps to**.

## engagement-sponsor
1. **Ask:** What must this engagement decide (go-live gate, customer questionnaire pack, SOC/ISO readiness, all)? **Why:** scopes deliverables. **Evidence:** none. **Maps to:** context.md, SCOPE ack.
2. **Ask:** What would hurt most — confidentiality breach, downtime, fraud, or integrity loss — and any contractual uptime/security commitments? **Why:** Phase 13 impact. **Evidence:** contract clause if any. **Maps to:** context.md.
3. **Ask:** Who may accept residual risk and sign the eventual release decision? **Why:** governance. **Evidence:** none. **Maps to:** RACI, report.
4. **Ask:** Which environments may be probed (none / staging headers only / authorised DAST on named non-prod URL)? **Why:** runtime ethics. **Evidence:** written approval text. **Maps to:** context.md, Phase 11 gate.

## security-owner
1. **Ask:** Which written policies exist (name + last approval date), and where are they stored? **Why:** CC1–CC5. **Evidence:** link/doc. **Maps to:** POLICY-EVIDENCE-CHECKLIST.
2. **Ask:** Is there a current risk register and when was it last reviewed? **Why:** CC3. **Evidence:** register link. **Maps to:** attestations.
3. **Ask:** Incident response plan — exists? Last tabletop date? Breach notification timelines you follow (e.g. GDPR 72h, CERT-In)? **Why:** CC7.3–CC7.5. **Evidence:** plan + test note. **Maps to:** ORGANIZATIONAL-SECURITY-OVERVIEW, infra-answers.
4. **Ask:** Vulnerability management SLAs by severity and who owns closure? **Why:** CC7.1. **Evidence:** policy/SLA. **Maps to:** checklist.
5. **Ask:** Target frameworks and date (SOC 2 I/II, ISO 27001, none)? Compliance automation tool? **Why:** Phase 15. **Evidence:** none. **Maps to:** context.md.

## engineering-lead
1. **Ask:** One-sentence product purpose, user types (B2B/B2C/internal), multi-tenant? **Why:** threat model. **Evidence:** none. **Maps to:** context.md.
2. **Ask:** Sensitive/regulated data classes (PII, payments, health, kids, regions → GDPR/CCPA/DPDP)? **Why:** classification. **Evidence:** none. **Maps to:** context.md.
3. **Ask:** Branch protection, required review, CI gates for tests/security scans — what is enforced today? **Why:** CC8.1. **Evidence:** repo settings screenshot/URL. **Maps to:** infra-answers, attestations.
4. **Ask:** Who can deploy to production and how (CI-only vs manual)? Emergency hotfix process? **Why:** CC8.1. **Evidence:** none. **Maps to:** ACCESS-INVENTORY, infra-answers.
5. **Ask:** Expected users now and in ~12 months (orders of magnitude)? **Why:** impact. **Evidence:** none. **Maps to:** context.md.

## backend-owner
1. **Ask:** How are roles/permissions modelled (RBAC/ABAC/custom) and where is the source of truth? **Why:** AuthZ. **Evidence:** doc or module name. **Maps to:** context.md (feeds Phase 7).
2. **Ask:** Tenant isolation approach (row-level, schema-per-tenant, separate DB)? Known exceptions? **Why:** IDOR/tenant risk. **Evidence:** none. **Maps to:** attestations.
3. **Ask:** Admin/support break-glass access to customer data — who, how audited? **Why:** CC6.3. **Evidence:** none. **Maps to:** ACCESS-INVENTORY.
4. **Ask:** Encryption of sensitive fields / tokens at rest in app layer beyond disk encryption? **Why:** C1 / crypto. **Evidence:** none. **Maps to:** attestations.

## frontend-owner
1. **Ask:** Where are session/tokens stored in clients (cookie flags, localStorage, mobile secure store)? **Why:** client security. **Evidence:** none. **Maps to:** attestations (Phase 8 verifies code).
2. **Ask:** Any admin UI or impersonation features? **Why:** privilege UX. **Evidence:** none. **Maps to:** attack-surface context.

## devops-sre
1. **Ask:** Hosting provider(s), regions, managed vs self-managed components? **Why:** overview. **Evidence:** none. **Maps to:** context.md, infra-answers §1.
2. **Ask:** Is the database publicly reachable? WAF/CDN? How do admins reach prod? **Why:** CC6.6. **Evidence:** console pointer. **Maps to:** infra-answers.
3. **Ask:** Secrets storage/injection; who can read prod secrets; last rotation? **Why:** CC6.1. **Evidence:** none. **Maps to:** infra-answers §4.
4. **Ask:** Backups — what, where, encrypted, retention; last restore test date and result? **Why:** A1.2–A1.3. **Evidence:** ticket/date. **Maps to:** infra-answers §7, ORGANIZATIONAL-SECURITY-OVERVIEW.
5. **Ask:** Logging destination, retention, who can delete logs; key security alerts and on-call? **Why:** CC7.2. **Evidence:** none. **Maps to:** infra-answers §6.
6. **Ask:** Staging vs prod account separation; is prod data copied to non-prod? **Why:** C1.1. **Evidence:** none. **Maps to:** infra-answers.

## cloud-admin
1. **Ask:** Root/owner account protected (MFA, no daily use)? SSO for cloud? **Why:** CC6.1. **Evidence:** screenshot OK. **Maps to:** ACCESS-INVENTORY, infra-answers.
2. **Ask:** List humans and roles with IAM admin / billing / DNS / registrar access. **Why:** CC6.2–CC6.3. **Evidence:** none. **Maps to:** ACCESS-INVENTORY.
3. **Ask:** Org-level guardrails (SCPs, policies) that restrict public buckets / broad IAM? **Why:** misconfig. **Evidence:** none. **Maps to:** attestations.

## dba-data
1. **Ask:** Who has direct DB access (human + break-glass)? MFA/bastion? **Why:** CC6. **Evidence:** none. **Maps to:** ACCESS-INVENTORY.
2. **Ask:** Encryption at rest and key custody (cloud KMS vs app)? **Why:** CC6.1. **Evidence:** none. **Maps to:** infra-answers.
3. **Ask:** Data retention / deletion from primary and backups for account closure? **Why:** C1.2. **Evidence:** none. **Maps to:** attestations, privacy.

## it-admin
1. **Ask:** Company devices — disk encryption, screen lock, MDM, anti-malware — required and enforced? **Why:** CC6.8. **Evidence:** MDM report if any. **Maps to:** POLICY-EVIDENCE / ORGANIZATIONAL-SECURITY-OVERVIEW.
2. **Ask:** SSO for internal tools; MFA on email and IdP? **Why:** CC6.1. **Evidence:** none. **Maps to:** infra-answers §3.
3. **Ask:** Joiner/leaver checklist and revocation SLA for prod-related accounts? **Why:** CC6.2. **Evidence:** checklist link. **Maps to:** attestations.
4. **Ask:** Physical office / badge / visitor controls for spaces with sensitive access — describe at high level only. **Why:** ISO A.7 attestation. **Evidence:** policy if any. **Maps to:** ORGANIZATIONAL-SECURITY-OVERVIEW as **[Attested]** only; never Verified by this pipeline.

## hr-people
1. **Ask:** Background checks for roles with prod/customer-data access — performed? By whom? **Why:** CC1.4. **Evidence:** process doc (no personal results). **Maps to:** checklist.
2. **Ask:** Security awareness training — onboarding + annual? Completion tracked? **Why:** CC1.4. **Evidence:** LMS report summary. **Maps to:** checklist.
3. **Ask:** NDA/confidentiality for employees/contractors with access? **Why:** CC1.1. **Evidence:** template OK. **Maps to:** checklist.

## legal-privacy
1. **Ask:** Privacy notice / DPA status; sub-processor list published? **Why:** P-series / CC9.2. **Evidence:** URL. **Maps to:** VENDOR-INVENTORY, context.
2. **Ask:** How are data subject / consumer requests handled (intake, SLA, deletion)? **Why:** privacy ops. **Evidence:** procedure. **Maps to:** attestations.
3. **Ask:** Jurisdictions of users/customers and regulations believed in scope? **Why:** Phase 15 regional note. **Evidence:** none. **Maps to:** context.md.

## vendor-owner
1. **Ask:** Critical vendors touching customer data or auth (list). DPAs signed? SOC2/ISO collected? Last review date? **Why:** CC9.2. **Evidence:** register. **Maps to:** VENDOR-INVENTORY.
2. **Ask:** LLM / analytics / support / email / payments processors in use? **Why:** attack surface + privacy. **Evidence:** none. **Maps to:** VENDOR-INVENTORY, context.

## support-ops
1. **Ask:** Can support access customer tenants/data? How authorised and logged? **Why:** least privilege. **Evidence:** none. **Maps to:** ACCESS-INVENTORY.
2. **Ask:** Process for customer security questionnaires — who answers, what source of truth? **Why:** reuse outputs. **Evidence:** none. **Maps to:** ORGANIZATIONAL-SECURITY-OVERVIEW usage.

## compliance-owner
1. **Ask:** Control matrix / GRC tool in use? Evidence calendar for recurring controls? **Why:** Type II readiness. **Evidence:** tool name. **Maps to:** Phase 15.
2. **Ask:** Last external pen test or audit — date, open findings? **Why:** CC4.1. **Evidence:** report meta only. **Maps to:** attestations.

## on-call-owner
1. **Ask:** On-call rotation and escalation for security-relevant alerts? **Why:** CC7.2–CC7.3. **Evidence:** schedule. **Maps to:** infra-answers.
2. **Ask:** Last security or Sev-1 incident post-mortem date (no sensitive detail required)? **Why:** operating evidence. **Evidence:** ticket id. **Maps to:** attestations.

## product-owner
1. **Ask:** Features that change trust (impersonation, bulk export, webhooks, public APIs, AI assistants)? **Why:** threat model. **Evidence:** none. **Maps to:** context.md / attack-surface hints.
2. **Ask:** Customer-facing security commitments (marketing/security page/SLA)? **Why:** CC2.3. **Evidence:** URL. **Maps to:** ORGANIZATIONAL-SECURITY-OVERVIEW.
