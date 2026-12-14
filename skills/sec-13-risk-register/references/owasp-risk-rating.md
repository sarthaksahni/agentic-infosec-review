# OWASP Risk Rating Methodology — allowed factor values

Source: OWASP Risk Rating Methodology (owasp.org/www-community/OWASP_Risk_Rating_Methodology). Pick exactly one option per factor. The number is the factor value.

## Likelihood — Threat agent factors
| Factor | Options |
|---|---|
| skill_level | 1 no technical skills · 3 some technical skills · 5 advanced computer user · 6 network and programming skills · 9 security penetration skills |
| motive | 1 low or no reward · 4 possible reward · 9 high reward |
| opportunity | 0 full access or expensive resources required · 4 special access or resources required · 7 some access or resources required · 9 no access or resources required |
| size | 2 developers · 2 system administrators · 4 intranet users · 5 partners · 6 authenticated users · 9 anonymous Internet users |

Note: threat-agent factors describe the most capable realistic group of attackers that can reach this entry point (OWASP: "how technically skilled is this group of threat agents?"). Pick the highest-scoring realistic group and explain it in the rationale.

## Likelihood — Vulnerability factors
| Factor | Options |
|---|---|
| ease_of_discovery | 1 practically impossible · 3 difficult · 7 easy · 9 automated tools available |
| ease_of_exploit | 1 theoretical · 3 difficult · 5 easy · 9 automated tools available |
| awareness | 1 unknown · 4 hidden · 6 obvious · 9 public knowledge |
| intrusion_detection | 1 active detection in application · 3 logged and reviewed · 8 logged without review · 9 not logged |

## Impact — Technical
| Factor | Options |
|---|---|
| confidentiality | 2 minimal non-sensitive data disclosed · 6 minimal critical data disclosed · 6 extensive non-sensitive data disclosed · 7 extensive critical data disclosed · 9 all data disclosed |
| integrity | 1 minimal slightly corrupt data · 3 minimal seriously corrupt data · 5 extensive slightly corrupt data · 7 extensive seriously corrupt data · 9 all data totally corrupt |
| availability | 1 minimal secondary services interrupted · 5 minimal primary services interrupted · 5 extensive secondary services interrupted · 7 extensive primary services interrupted · 9 all services completely lost |
| accountability | 1 fully traceable · 7 possibly traceable · 9 completely anonymous |

## Impact — Business (only from owner-provided context; else null)
| Factor | Options |
|---|---|
| financial_damage | 1 less than the cost to fix the vulnerability · 3 minor effect on annual profit · 7 significant effect on annual profit · 9 bankruptcy |
| reputation_damage | 1 minimal damage · 4 loss of major accounts · 5 loss of goodwill · 9 brand damage |
| non_compliance | 2 minor violation · 5 clear violation · 7 high profile violation |
| privacy_violation | 3 one individual · 5 hundreds of people · 7 thousands of people · 9 millions of people |

## Levels
0 to <3 = LOW · 3 to <6 = MEDIUM · 6 to 9 = HIGH

## Overall severity matrix
| Impact \ Likelihood | LOW | MEDIUM | HIGH |
|---|---|---|---|
| HIGH | Medium | High | Critical |
| MEDIUM | Low | Medium | High |
| LOW | Note | Low | Medium |
