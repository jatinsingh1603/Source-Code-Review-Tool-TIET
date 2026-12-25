# Risk rating method

Owning epic: E29 (issues #259, #260). Code: `src/codekavach/risk/`. Data: `data/` (sources in
`data/SOURCES.yaml`). This page is the rating method a report refers to.

Every finding produced by the `rate` stage carries:

| Field | Meaning |
|-------|---------|
| `cvss4_vector`, `cvss4_score` | CVSS v4.0 Base vector and score (nomenclature in `risk.cvss4_nomenclature`, normally `CVSS-B`; `CVSS-BT` when a CISA KEV listing sets `E:A`) |
| `cvss31_vector`, `cvss31_score` | CVSS v3.1 Base vector and score, for tools that still expect v3.1; left out when `risk.cvss.emit_v31` is off |
| `severity` | Qualitative severity under the severity policy (below) |
| `likelihood.level`, `impact.level` | Cell on the five-by-five risk matrix, with a rationale and narrative |
| `risk` | How the rating was reached: OWASP factors and bands, matrix label, per-metric rationale, adjustments, weakness family, CWE name, Top 25 rank, knowledge-base version |
| `owasp` | OWASP Top 10 category in the edition of `risk.taxonomy.owasp_edition` (`basis: official` when OWASP lists the CWE, else `derived`) |
| `taxonomy` | ASVS 5.0.0 requirements, CAPEC attack patterns, CWE Top 25 rank in the edition of `risk.taxonomy.cwe_top25_edition`, category of view CWE-1400 and the [lists that apply to the code](../compliance-mapping.md#frameworks-sources-and-citation-level) |
| `compliance` | PCI DSS 4.0.1, ISO/IEC 27001:2022 Annex A, NIST SSDF 1.1, RBI CSF 2016 and IT Governance Master Direction 2023, SEBI CSCRF 2024, CERT-In Directions 2022 (all `basis: derived`) |
| `references`, `remediation` | MITRE CWE page, OWASP cheat sheets; family remediation text when the model gave none |

## CVSS scoring

Scores are computed locally from the FIRST specifications; nothing is fetched at scan time.

- **v4.0** (`risk/cvss/v4.py`): macrovector (EQ1 to EQ6), lookup in the published score table
  (`risk/cvss/_v4_tables.py`, transcribed from the FIRST reference calculator), severity distance
  to the maximal vectors, mean proportional distance, clamp and round half up to one decimal.
- **v3.1** (`risk/cvss/v31.py`): the Base equations with the specification's Roundup.

Both were cross-checked against an independent implementation (the Red Hat `cvss` library) on
100,000 random vectors with no difference; `tests/unit/risk/golden/` holds the regression set.

## Proposing a vector

The vector comes, in order of precedence, from:

1. a vector the reporting engine supplied (SARIF property `cvss4_vector` / `cvss31_vector`);
2. for dependency and misconfiguration findings, whose engines rate each instance, a
   representative vector for the engine's severity (`SEVERITY_LADDER` in `risk/templates.py`);
3. the default vector of the CWE itself, where its family does not describe it (`cvss4`, `cvss31`
   and the reason in `data/cwe/catalogue.yaml`; an open redirect scores 6.1, not the 6.5 of a forged
   request), else that of its weakness family (`data/cwe/families.yaml`), adjusted with
   deterministic code evidence only:
   - untrusted data enters from a local source (argv, environment, files): `AV:L`;
   - the handler sits behind an authentication guard (`login_required`, `Depends(get_current_user)`,
     `@PreAuthorize`, ...): `PR:L`;
   - the code is test code: `AT:P` (v3.1 `AC:H`).

Model answers do not change the vector (`tests/unit/risk/test_rate.py`).

## OWASP Risk Rating

`risk/owasp.py` follows the OWASP Risk Rating Methodology: eight likelihood factors (threat agent
and vulnerability, 0 to 9) pre-filled per weakness family and adjusted for reachability
(anonymous network: opportunity and size 9; authenticated: 7 and 6; local: 4 and 4), four
technical impact factors derived from the CVSS impact metrics, and four business impact factors
from the asset criticality. Means below 3 are LOW, below 6 MEDIUM, otherwise HIGH; the overall
rating (note, low, medium, high, critical) comes from the methodology's 3x3 table. Technical
impact is used unless a rule of the asset profile covers the file; then the business impact
replaces it.

## Five-by-five matrix

`risk/matrix.py`. Impact level from the CVSS v4.0 score (0 → 1, below 4 → 2, below 7 → 3, below
9 → 4, else 5). Likelihood level from the OWASP likelihood score in five equal steps, one step
lower when detection confidence is low (for example after the model answered "not vulnerable").
Cell label from the product: up to 4 low, up to 9 medium, up to 16 high, 20 and 25 critical.

## Severity policy

`risk/severity.py`, `SeverityPolicy`. `risk.severity.source`, `risk.severity.bands` and
`risk.severity.downgrade_test_code` set the first, second and fourth row; the others are set in a
policy file only:

| Setting | Default | Effect |
|---------|---------|--------|
| `source` | `cvss4` | `cvss4`, `owasp` or `strictest` (the higher of the two) |
| `bands` | FIRST: 9.0 critical, 7.0 high, 4.0 medium, 0.1 low, 0.0 info | Score thresholds |
| `engine_authoritative_kinds` | `dependency`, `misconfiguration`, `hotspot`, `secret` | Use the engine's per-instance severity for these kinds (a secret's comes from its type and confidence: private keys and cloud or payment secrets critical, provider tokens high, generic hits medium, public identifiers such as a Razorpay key id low) |
| `downgrade_test_code` / `downgrade_vendored` | true / true | One step lower in test or vendored code |
| `engine_floor` | false | Do not rate below the engine's severity |
| `model_downgrade` | false | Lower one step when the model says "not vulnerable" with at least `model_downgrade_min_confidence` (high) |

By default the model's verdict does not move the severity: it lowers confidence, which ranks the
finding lower and can lower its matrix likelihood. A deployment replaces the whole policy, the
settings included, with a YAML file named by `CODEKAVACH_RISK_POLICY`:

```yaml
severity:
  source: strictest
  engine_floor: true
  model_downgrade: false
```

Every policy step applied is listed in `risk.adjustments` (`policy:test_code_downgrade`,
`policy:engine_severity`, `policy:model_downgrade`, ...).

A band set must give each of the five severities exactly once, start at 0.0 and rise with severity
with no two bands sharing a threshold. A policy file that fails this check is not used: the scan
logs `risk_policy_invalid` and rates with the policy of the settings, so a mistake in the file never
drops a finding. The same mistake in `risk.severity.bands` is refused when the settings are read.
A project configuration may set `risk.severity`, `risk.posture.weights` and
`risk.exploit.snapshot_dir` only when it is trusted, because a repository must not be able to talk
down its own findings.

## Risk posture

`risk/posture.py`, `compute_posture(summary, findings, weights=...)`, method `ckposture1`. It is a
pure function: the same summary and findings always give the same result.

1. Count the findings that are still a risk by severity. Fixed, false-positive and suppressed
   findings do not count; an accepted risk still does.
2. Weigh them: critical 40, high 15, medium 5, low 1, info 0, or `risk.posture.weights` (a weight
   may not rise as severity falls).
3. Divide the sum by `max(1, files_scanned / 100)`, so a large repository is not punished for its
   size.
4. Score = 100 minus that value, floored at 0 and rounded to one decimal place.
5. Grade: A at 90 or above, B at 75, C at 60, D at 40, E below 40.

`drivers` lists, in severity order, the counts that moved the score. The score summarises what
this scan found with the method stated beside it; it is not a measure of the organisation's
security. The HTML, PDF, Word and Markdown reports print it beside the overall risk.

## Severity and confidence are separate

Severity says how bad a weakness would be if it is real. Confidence says how sure the scan is that
it is real. A confirmed low-severity issue and a doubtful critical one are both worth reading, and
the report shows both values side by side rather than folding one into the other.

Severity comes from the CVSS v4.0 Base vector that the rating engine builds from code evidence,
mapped to a band by `risk.severity.bands` (the CVSS v4.0 qualitative bands by default). Findings in
test code drop one step when `risk.severity.downgrade_test_code` is on. The CVSS v3.1 vector and
score are written too while `risk.cvss.emit_v31` is on.

## Confidence (`ckconf2`)

`codekavach.risk.confidence.compute_confidence` gives every finding its confidence. It combines two
parts.

**Deterministic evidence** (between 0 and 1):

| Signal | Weight | Values |
|--------|--------|--------|
| Rule precision (the engine's confidence) | 0.45 | high 1.0, medium 0.6, low 0.3, unknown 0.5 |
| Analysers that agree | 0.25 | one 0.0, two 0.7, three or more 1.0 |
| Taint path | 0.30 | reaches the sink 1.0, sanitised on the way 0.5, no path 0.4 |

A sanitiser that the rating found inadequate does not lower the score.

A secret, a vulnerable dependency and a configuration weakness have no data flow, so a missing path
says nothing about them. Their evidence is the precision of the rule plus 0.25 times the agreement.

**Model consistency.** A "vulnerable" verdict counts high 1.0, medium 0.7, low 0.4; a "not
vulnerable" verdict counts one minus that. When the model answered more than once, the value is
first multiplied by the share of the deciding answers that agree. An abstention, a tie, a
dismissal that cites no line of a finding the engine was sure of and a dismissal whose reason did
not hold when it was checked on this machine add nothing.

The model's share of the score is `risk.confidence.llm_weight` (0.4 by default, at most 0.5, 0 to
ignore the model); the evidence has the rest, or everything when there is no verdict. A "not
vulnerable" verdict caps the score at 0.45. The band is high from 0.8, medium from 0.5 and low
below. Whatever the verdict, the band moves at most one step from what the evidence alone gives.

## Exploit signals (dependency findings only)

EPSS, the CISA Known Exploited Vulnerabilities catalogue and LEV are published for CVE
identifiers only. A first-party code finding therefore shows "not applicable", never a blank.

`codekavach sca update` keeps the KEV catalogue and the EPSS scores in the local advisory mirror, and
the dependency analysis reads them there. A site that maintains its own files names their directory
in `risk.exploit.snapshot_dir`; it adds the date a CVE was listed, the EPSS percentile and LEV, and
the worse signal of the two sources counts. Nothing is downloaded during a scan. The directory holds
dated files:

- `kev-YYYY-MM-DD.json`: the KEV catalogue as CISA publishes it.
- `epss-YYYY-MM-DD.csv`: `cve,epss,percentile` rows as FIRST publishes them.
- `lev-YYYY-MM-DD.csv`: `cve,lev` rows.
- `PROVENANCE.yaml`: for each file, its `source`, `retrieved` date and `licence`.

The newest file of each kind is used. A snapshot without `PROVENANCE.yaml`, or a file it does not
describe, is refused, because a signal of unknown origin should not reach a report. When the oldest
file used is older than `risk.exploit.max_snapshot_age_days` (30 by default), the report lists the
snapshot as stale. That is a limitation of the report, not an error. A directory that cannot be read
is reported as well, and the findings keep the signals of the mirror. A finding that covers several
CVEs shows the worst value of each signal.

The signals are stored on the finding and shown in the HTML, PDF, Word and Markdown reports and in
the `epss`, `kev` and `ssvc_decision` columns of the CSV and XLSX exports.

### SSVC decision (`ckssvc1`)

Exploitation is "active" when the CVE is in KEV, "poc" when its EPSS probability is at least 0.1,
and "none" otherwise. An attack is automatable when the advisory's CVSS v3 vector says it goes over
the network with low complexity, no privileges and no user interaction. There is no decision without
that vector, or when neither KEV nor EPSS data was available. Mission impact comes from the asset profile: low, medium, or high (high and
critical assets). The decision is:

| Exploitation | Automatable | Mission low | Mission medium | Mission high |
|--------------|-------------|-------------|----------------|--------------|
| none | no | track | track | track* |
| none | yes | track | track | attend |
| poc | no | track | track* | attend |
| poc | yes | track | attend | attend |
| active | no | track | attend | act |
| active | yes | attend | act | act |

This table is CodeKavach's own simplification of the CISA SSVC deployer tree, which also weighs
technical impact. It is a triage aid, not CISA's decision.

## Asset profile

`risk.assets` lists rules of `path_glob`, `criticality` (low, medium, high or critical) and
optional `data_classes`. The first rule that matches a file wins; files that match none are
medium for the SSVC decision and keep the technical impact in the OWASP rating. Naming a kind of
protected data in `data_classes` raises the non-compliance and privacy factors of the business
impact to at least 7. The profile is client business context: it is masked in `config show`, snapshots and every
other output of the settings, and it is never sent to a model.

## Where the detail is stored

`Finding` has a fixed set of fields, so the rating detail it has no field for travels as rows of
`Finding.taxonomy` under reserved schemes, read back through
`codekavach.risk.details.RatingDetails.from_finding`:

| Scheme | Holds |
|--------|-------|
| `cvss-v3.1` | the vector in `id`, the score in `title` |
| `cvss-nomenclature` | CVSS-B, CVSS-BT, CVSS-BE or CVSS-BTE |
| `epss`, `epss-percentile`, `lev` | the value with five decimals |
| `kev` | `listed`, with the date added in `title`, or `not_listed` |
| `ssvc` | the decision, with exploitation and automatability in `title` |
| `owasp-risk` | likelihood and impact bands as `likelihood/impact` |
| `risk-matrix` | the matrix cell as `L<likelihood>I<impact>` |
| `severity-downgrade` | one row per downgrade applied |
| `cwe-mapping` | one row per CWE named: the number in `id`; who named it, MITRE's guidance, the CWE used and those MITRE suggests in `title`; the CWE release in `version` |
| `posture` | reserved for the report's posture score; never on a finding |

These schemes never overlap the standards schemes (`owasp-top10`, `owasp-asvs`, `capec`,
`cwe-top25` and the compliance frameworks), and a test checks that.

## Compliance mapping

`data/compliance/controls.yaml` maps control groups to framework clauses; each weakness family
lists its groups, and a `baseline` group (the code review itself: PCI DSS 6.2.3 and 6.3.1, ISO
A.8.28 and A.8.29, SSDF PW.7.2 and RV.2.2, RBI ASLC, SEBI ID.RA) applies to every finding. RBI
Annex 1, the RBI Master Direction and SEBI CSCRF are cited at section, framework or category level
only. All placements are CodeKavach's interpretation (`basis: derived`). A mapped clause is
evidence for an auditor to consider, not a compliance opinion.

## Weaknesses and their families

`data/cwe/mitre.json` holds MITRE's CWE List 5.1 in full, so every CWE an external engine, an
advisory or the model names has its official name, definition, mapping guidance, attack patterns and
OWASP Top 10 category. It is generated from the published XML by `tools/dev/gen_cwe_catalogue.py`,
which also checks the file offline (`--check`).

The lists that change from year to year are kept in every edition that is still in use, and two
settings choose among them:

```toml
[risk.taxonomy]
owasp_edition = "2025"      # or "2021"
cwe_top25_edition = "2026"  # or "2025", "2024"
```

A finding stores the edition with each reference, and a report prints the edition its findings carry,
so the report of an older scan does not change when the default does.

What to advise is CodeKavach's own work. `data/cwe/catalogue.yaml` gives the weaknesses seen most
often their own remediation; `data/cwe/assignments.yaml` places each other branch of the hierarchy
in a weakness family, which supplies the default vectors, the remediation and the control groups. A
weakness that fits no family is `unclassified`: the finding says that there is no specific guidance,
gets a general default rating and is mapped to the baseline controls only.

When a finding names several CWEs, the first one decides, except that a broad entry does not hide a
narrower one: an entry gives way to a listed descendant of its own, CWE-20 and the other validation
entries give way to any weakness with guidance, and an entry without guidance gives way to all. A
finding with "CWE-20, CWE-89" is rated and advised as SQL injection.

### Which CWE a finding names

MITRE marks every entry as allowed, allowed with review, discouraged or prohibited for naming the
weakness behind a vulnerability. The rate stage applies that guidance to what a rule, an engine or the
model named:

- An allowed entry stays. One that is allowed with review stays too.
- A discouraged or prohibited entry is replaced when the answer is certain: MITRE suggests exactly one
  entry instead, or, when it suggests none, the closest ancestor that may be used. An ancestor is true
  of everything below it; a descendant would be a guess.
- A vague entry gives way to a narrower one that was named with it: "CWE-284, CWE-862" becomes CWE-862.
- Otherwise a rule or an engine keeps its number, and the report says that it is vague and which
  entries MITRE suggests. A model's number is dropped, and so is one that the CWE List does not have.

Every number that was named is kept in the finding's `cwe-mapping` rows.
