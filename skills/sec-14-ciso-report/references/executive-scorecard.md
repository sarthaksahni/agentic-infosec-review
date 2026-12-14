# Executive scorecard (management view)

Use **exactly these 7 pointers** in §1.1 of the report — no more, no fewer.  
Do not invent extra dimensions. Ratings must follow the rules below using `risk-register-summary.json`, phase statuses, and ASVS/DAST evidence — never gut feel alone.

## Rating scale (exact words)

| Rating | Meaning for management |
|---|---|
| `Critical` | Release-blocking or likely severe customer/regulatory impact now |
| `Weak` | Material gaps; not blockers alone but unsafe to ignore |
| `Watch` | Partial controls, attestation-only, or Needs-verification on sensitive paths |
| `OK` | No open High/Critical in this area; residual Medium/Low acceptable for gate |
| `Strong` | OK **and** verified controls / ASVS pass signals / no internet-facing Mediums in area |

Also allow `N/A` only when the area truly does not apply (e.g. no LLM features → pointer 6).

## The 7 pointers (fixed IDs)

| ID | Pointer (label in table) | Primary evidence |
|---|---|---|
| `P1` | Release readiness | Overall gate + grade; `release_blockers`; unverified Critical/High |
| `P2` | Identity & access | Phases 7 findings; ASVS V6/V8; open authz/authn risks |
| `P3` | Application & data protection | Phases 5–6, 8; injection/API/frontend High/Critical |
| `P4` | Secrets & cryptography | Phase 4; live secrets; weak crypto |
| `P5` | Supply chain & dependencies | Phases 2–3; reachable Critical/High advisories |
| `P6` | AI / LLM features | Phase 9 (or `N/A` if phase N/A) |
| `P7` | Infrastructure & operations | Phase 10; backups/IR attestations; CI/IaC High |

Optional 8th only if compliance is in engagement scope — otherwise **omit** (stay ≤7 for clarity):

| ID | Pointer | Primary evidence |
|---|---|---|
| `P8` | Compliance readiness | Phase 15 Unknown/Not in place on key TSC; only include if Phase 15 ran |

Default for most reports: **7 pointers**. Include `P8` only when `findings` / outputs for Phase 15 exist and the sponsor asked for SOC2/ISO readiness.

## Scoring rules (apply in order per pointer)

For each pointer’s related open risks (Confirmed/Likely only unless noted):

1. Any open **Critical** in that area → `Critical`
2. Else any open **High** → `Weak`
3. Else Needs-verification on auth/data/secrets **or** area is attestation-heavy with gaps → `Watch`
4. Else open **Medium** on internet-facing assets in that area → `Watch` (or `OK` if none internet-facing and gate is GO)
5. Else no open High/Critical and phase completed → `OK`
6. Upgrade `OK` → `Strong` only if verified evidence exists and no internet-facing Medium in that area (and for P1: grade is `GO` or `STRONG`)

`P1` special: if gate is **NO-GO** → `Critical`; **CONDITIONAL GO** → at best `Watch`; **GO** → `OK` or `Strong` per strong bar; **STRONG** grade → `Strong`.

## One-line rationale

Each pointer needs a **single business sentence** (≤25 words) citing counts or Risk IDs — e.g. “2 High access-control risks remain on customer APIs (SEC-07-002, SEC-07-004).”

## Machine-readable output

Also write `outputs/executive-scorecard.json`:

```json
{
  "generated_at": "...",
  "commit_sha": "...",
  "pointers": [
    {
      "id": "P1",
      "label": "Release readiness",
      "rating": "Watch",
      "rationale": "...",
      "related_risk_ids": ["SEC-07-002"]
    }
  ]
}
```
