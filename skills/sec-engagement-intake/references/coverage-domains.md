# Coverage domains — what an agent-operated review can and cannot establish

Use this to draft `SCOPE-AND-COVERAGE.md`. Evidence classes match `sec-00-orchestrator/references/rules-of-evidence.md`.

## A — Verifiable from workspace / approved runtime (agent can claim “verified”)

| Domain | Examples | Typical phases |
|---|---|---|
| Application attack surface | Routes, inputs, trust boundaries in code | 01 |
| Dependencies & advisories | Lockfiles, OSV/GHSA with saved tool output | 02–03 |
| Secrets & crypto in repo | Hardcoded secrets, weak crypto APIs, key handling in code | 04 |
| Injection & unsafe sinks | SQLi, XSS, command injection paths with evidence | 05 |
| API / input validation | Schema gaps, mass assignment, SSRF patterns | 06 |
| AuthN / AuthZ design in code | Sessions, RBAC/ABAC, tenant checks, admin routes | 07 |
| Frontend / client controls | Token storage, CSRF, dangerous sinks | 08 |
| LLM app patterns | Prompt injection surfaces, tool misuse if LLM code exists | 09 |
| IaC / Dockerfile / CI as code | Misconfig scanners, workflow pinning, exposed ports in compose | 10 |
| Authorised non-prod DAST | Only with written approval + non-prod target | 11 |
| ASVS coverage of *code* controls | Matrix from findings + ASVS CSV | 12 |

## B — Attestation / interview only (agent records answers; never “verified” unless evidence pointer provided)

| Domain | Who usually answers | Feeds |
|---|---|---|
| Live cloud IAM & org policies not in IaC | cloud-admin, devops-sre | Phase 10, 15 |
| Backup schedule, offsite copy, last restore test | devops-sre, dba-data | A1, ISO A.8.13 |
| Incident response plan + last tabletop | security-owner, on-call-owner | CC7.3–CC7.5 |
| Joiner/mover/leaver SLA & access reviews | it-admin, hr-people, security-owner | CC6.2–CC6.3 |
| Endpoint / MDM / disk encryption | it-admin | CC6.8 |
| Policies approved & acknowledged | security-owner, engagement-sponsor | CC1–CC5, policy pack |
| Vendor DPAs & SOC/ISO reports held | vendor-owner, legal-privacy | CC9.2 |
| Privacy/DSR operating process | legal-privacy, support-ops | P-series, DPDP/GDPR |
| Business impact & residual risk appetite | engagement-sponsor, product-owner | Phase 13–14 |
| Physical site claims (if any) | it-admin / facilities — **document as attestation only** | ISO A.7 |

## C — Out of scope for this framework (separate engagement or on-site audit)

| Domain | Why |
|---|---|
| Physical security effectiveness | Requires site visit / CCTV / badge logs |
| Social engineering / phishing simulations | Separate authorised test |
| Destructive / load / chaos testing | Separate authorisation |
| Production exploitation / red team | Separate rules of engagement |
| HR background-check *quality* | Privacy-sensitive; process existence only via HR |
| Continuous detection quality (SOC) | Needs telemetry access & purple-team evidence |
| Formal SOC 2 / ISO certification opinion | Licensed auditor / certification body only |
| Hardware, OT/ICS, mobile binary RE | Not in default phase set unless separately scoped |

## Product-type hint examples (customise in the charter)

**CRM / multi-tenant SaaS:** emphasise AuthZ, tenant isolation, PII retention, support break-glass, integrations; state physical office/datacenter controls as out of scope.

**Internal admin tool:** emphasise SSO, privileged actions, audit logging; VPN/office network physical controls out of scope unless attested.

**API-only backend:** emphasise auth, input validation, rate limits, secrets; thin client phase may be N/A.
