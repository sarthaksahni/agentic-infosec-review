# Infrastructure & Operations Questionnaire

Ask the owner. Record answers verbatim. Request an evidence pointer for each "yes" (console URL, screenshot, doc). Each question lists what it feeds.

## 1. Hosting & network
1. Where is each component hosted (provider, region, managed vs self-managed)? → overview
2. Is the database reachable from the public internet? If yes, is it IP-restricted? → CC6.6
3. Is there a WAF / CDN / DDoS protection in front of the app? Which, and what rules/mode (log vs block)? → CC6.6
4. How do admins reach production (cloud console, SSH, bastion, VPN)? Is SSH key-based only? → CC6.1
5. Are staging and production in separate accounts/projects with separate credentials and data? Is production data ever copied to staging/dev? → CC6.1, C1.1

## 2. TLS / certificates / domains
6. Who issues the TLS certificates (Let's Encrypt, Cloudflare, AWS ACM, purchased from a CA)? Who purchased them and under which account? → overview
7. Is renewal automated? Who is alerted before expiry? Has a certificate ever expired in production? → A1.2
8. Is TLS terminated at the CDN/load balancer? Is traffic CDN→origin also encrypted? → CC6.7
9. Who controls the domain registrar and DNS accounts? Do they have MFA and registrar lock? → CC6.1

## 3. Identity & access
10. List everyone with production access (cloud, DB, CI/CD, DNS, payment provider, email provider) and their role. → CC6.2, CC6.3
11. Is MFA enforced on all of those accounts — including the cloud root/owner account? → CC6.1
12. Is there SSO (Google Workspace / Okta / Entra) for internal tools? → CC6.1
13. How is access granted and removed when someone joins/leaves? Is there a written checklist and is it followed within a defined time? → CC6.2
14. Are access reviews done periodically (e.g. quarterly), and is there a record? → CC6.3 (Type II evidence)
15. Are shared/generic accounts used anywhere? → CC6.1

## 4. Secrets management
16. How are production secrets stored and injected (platform env vars, AWS Secrets Manager, Doppler, Vault, 1Password)? → CC6.1
17. Who can read production secrets? Are secrets rotated, and when were they last rotated? → CC6.1
18. Are customer-facing API keys / OAuth tokens encrypted with keys held in a KMS? → CC6.1, C1.1

## 5. Change management & SDLC
19. Is the main branch protected (PR required, review required, status checks required, no force push)? → CC8.1
20. Who can deploy to production, and how (CI only, or manual)? Is every deploy traceable to a reviewed PR? → CC8.1
21. Are security scans (dependency, secret, SAST) run in CI and do they block merges? → CC7.1, CC8.1
22. Is there a documented emergency-change/hotfix process? → CC8.1

## 6. Logging, monitoring, incident response
23. Where do application, access and audit logs go? Retention period? Who can delete them? → CC7.2
24. What alerts exist (errors, auth failures spikes, uptime, cost anomalies), and who receives them (on-call)? → CC7.2, CC7.3
25. Is there a written incident response plan with roles, severity levels and breach-notification obligations (customers, regulators — e.g. CERT-In 6-hour reporting in India, GDPR 72 hours)? Has it been tested? → CC7.3–CC7.5
26. Uptime monitoring and a status page? → A1.1

## 7. Backups & continuity
27. What is backed up (DB, object storage, config), how often, where, encrypted, and how long kept? → A1.2
28. When was a restore last tested, and how long did it take? (RTO/RPO targets?) → A1.3 (auditors need a dated restore test)
29. Is there a plan if the primary cloud region or a critical vendor fails? → A1.2, CC9.1

## 8. Vendors & data
30. List sub-processors that receive customer data (email, analytics, LLM APIs, payment, support tools). Do you have DPAs and their SOC 2 / ISO reports? → CC9.2
31. Where is customer data stored geographically? Any contractual residency requirements? → C1.1, P-series
32. How are customer data deletion requests and account closure handled, and is data deleted from backups on a schedule? → C1.2, P4.3

## 9. People & policy (Phase 15 reuses these)
33. Do you have written policies: information security, acceptable use, access control, change management, incident response, BCP/DR, vendor management, data retention, encryption? Approved by whom, when? → CC1–CC5
34. Background checks and security awareness training for staff/contractors with access? NDAs/confidentiality clauses? → CC1.4
35. Company-issued laptops: disk encryption, screen lock, MDM, EDR/antivirus? → CC6.8
36. Has any third party pen-tested the application? When, and are findings closed? → CC4.1
