# Release grade badges (mandatory mapping)

The LLM **must not invent** grades. Compute the grade from the release-gate rules in `SKILL.md` and the numbers in `outputs/risk-register-summary.json`, then pick **exactly one** row below.

Image paths are relative to the **report** file `outputs/SECURITY-ASSESSMENT-REPORT.md`.  
Copy badges into the report tree before writing the report:

```bash
mkdir -p <report_path>/outputs/grades
cp <this-skill-dir>/assets/grades/*.jpg <report_path>/outputs/grades/
# or from suite root:
cp assets/grades/*.jpg <report_path>/outputs/grades/
```

Embed with Markdown image syntax and the **exact label** string in the same heading block.

| Grade ID | Label (exact text) | Gate decision | When to use | Image file |
|---|---|---|---|---|
| `ASSESSING` | `ASSESSING — engagement in progress` | _(not a final gate)_ | README / interim status only; **never** as final Phase 14 decision | `grades/assessing-crosshair.jpg` |
| `NO_GO` | `NO-GO — cracked iron` | **NO-GO** | Any release-gate NO-GO condition met | `grades/nogo-cracked-iron.jpg` |
| `CONDITIONAL_GO` | `CONDITIONAL GO — reinforced steel & gold` | **CONDITIONAL GO** | Gate allows ship only with listed conditions | `grades/conditional-reinforced-gold.jpg` |
| `GO` | `GO — titanium` | **GO** | Meets release gate; open Medium/Low may remain | `grades/go-titanium.jpg` |
| `STRONG` | `STRONG — titanium aegis` | **GO** + extra bar | Meets GO **and** all of: zero open Medium on internet-facing assets; Phase 11 DAST executed (not blocked); ASVS V6/V8 have no `Not assessed` / `Fail`; no Needs-verification on auth/data-access | `grades/strong-aegis.jpg` |

## Selection algorithm (do in order)

1. If any NO-GO rule fires → `NO_GO` + cracked iron image. Stop.
2. Else if any CONDITIONAL GO rule fires → `CONDITIONAL_GO` + reinforced gold image. Stop.
3. Else if STRONG extra bar is fully met → `STRONG` + aegis image. Stop.
4. Else → `GO` + titanium image.

## Required hero block (copy exactly, fill braces)

Place this **immediately under the report title**, before the metadata table:

```markdown
<p align="center">
  <img src="grades/{{IMAGE_FILE}}" alt="{{LABEL}}" width="160" />
</p>

**Release grade:** {{LABEL}}  
**Grade ID:** `{{GRADE_ID}}`  
**Gate decision:** **{{GO|CONDITIONAL GO|NO-GO}}** (as of commit `{{SHA}}`)
```

Do not use other icons, emoji grade substitutes, or alternate artwork.
