# Compliance mapping

How a finding of CodeKavach reaches a clause of PCI DSS, ISO/IEC 27001 or another framework, what
stands behind each step, and what the mapping does not say.

## What the mapping is, and is not

> A finding mapped to a clause is evidence for an auditor to consider. It is not an opinion of
> compliance and does not state that anybody complies with a framework, or fails to.

- **A clause with findings** means that the weaknesses listed there bear on it. Whether the clause is
  met depends on controls that a source code review does not see.
- **A clause without findings** means that no finding of this review maps to it in the code that was
  analysed. The control was not tested.
- **Which clause a weakness bears on is CodeKavach's reading** of the cited document, unless the table
  marks a row as official. Reports mark such rows as derived.

The reports carry this wording themselves, from one place in the code
(`codekavach.report.model.annex`), so that every format says the same.

## The way from a finding to a clause

1. A rule, an engine or the model names one or more **CWE** identifiers.
2. The CWE is looked up in the list MITRE publishes (`data/cwe/mitre.json`): its name, definition and
   place in the hierarchy, and whether MITRE lets it name a weakness at all
   ([rating reference](reference/risk-rating.md#which-cwe-a-finding-names)). The **OWASP Top 10**
   category comes from the list too, or from CodeKavach's own catalogue (`data/cwe/catalogue.yaml`),
   and is marked as official or derived. The edition is 2025 unless `risk.taxonomy` says 2021.
3. The CWE belongs to one **weakness family**, such as injection or access control. Each branch of the
   hierarchy is assigned to a family in `data/cwe/assignments.yaml`.
4. The family names **control groups** (`data/cwe/families.yaml`), for example
   `secure-coding-injection`. Every finding also gets the group `baseline`, which stands for the code
   review itself.
5. Each control group lists the **clauses** of every framework (`data/compliance/controls.yaml`).

Lists that name weaknesses themselves skip steps 3 to 5: a finding gets the entry that names its CWE.
Some are about one kind of code, and apply to findings in such code only.

A finding therefore gets the clauses of its family, not of its single CWE. A CWE that no table knows
gets the `baseline` clauses only.

## Frameworks, sources and citation level

| Framework | Key | Cited at | Review |
|---|---|---|---|
| PCI DSS 4.0.1 | `pci-dss` | requirement | reviewed |
| ISO/IEC 27001:2022, Annex A | `iso27001` | control | reviewed |
| NIST SSDF 1.1 (SP 800-218) | `nist-ssdf` | task | reviewed |
| RBI Cyber Security Framework in Banks, 2016 | `rbi` | section of Annex 1 | draft |
| RBI Master Direction on IT Governance, 2023 | `rbi-itgrca` | the framework as a whole | draft |
| SEBI CSCRF, 2024 | `sebi` | category | draft |
| CERT-In Directions, 2022 | `cert-in` | direction | draft |
| DPDP Act, 2023 and Rules, 2025 | `dpdp` | section, rule | draft |
| NIST SP 800-53 Rev. 5 | `nist-800-53` | control | draft |
| SOC 2 Trust Services Criteria, 2017 | `soc2` | series (CC7.1, CC8.1) | draft |
| CIS Controls 8.1 | `cis-controls` | control 16 | draft |
| GDPR | `gdpr` | article | draft |
| DORA | `dora` | article | draft |
| NIS2 | `nis2` | article | draft |
| MAS TRM Guidelines, 2021 | `mas-trm` | section | draft |
| NYDFS 23 NYCRR 500 | `nydfs` | section | draft |
| OWASP Top 10:2025, or 2021 | `owasp-top10` | category | from the CWE list, or derived |
| CWE Top 25 of 2026, 2025 or 2024 | `cwe-top25` | rank | official |
| OWASP ASVS 5.0.0 | `owasp-asvs` | requirement | derived |
| CAPEC | `capec` | attack pattern | from the CWE list |

The lists of weaknesses, and the findings they apply to:

| List | Key | Applies to | Weaknesses named by |
|---|---|---|---|
| OWASP API Security Top 10 2023 | `owasp-api-top10` | code that a network request reaches | OWASP; some derived |
| OWASP WSTG 4.2 | `owasp-wstg` | code that a network request reaches | derived |
| OWASP MASVS 2.1.0 | `owasp-masvs` | Swift, and Java or Kotlin in a project with an Android manifest | OWASP (MASWE 1.0.0) |
| OWASP Mobile Top 10 2024 | `owasp-mobile-top10` | Swift, and Java or Kotlin in a project with an Android manifest | derived |
| OWASP Top 10 CI/CD Security Risks | `owasp-cicd-top10` | workflow files of GitHub, GitLab, Azure, Bitbucket, CircleCI and Jenkins | derived |
| OWASP Top 10 for LLM Applications 2025 | `owasp-llm-top10` | code that calls a language model | derived; LLM10 by OWASP |
| OWASP Top 10 for Business Logic Abuse 2025 | `owasp-bla-top10` | every finding | OWASP; one entry derived |
| OWASP Top 10 Proactive Controls 2024 | `owasp-proactive-controls` | every finding | derived; C1 by OWASP |
| SEI CERT Coding Standards | `sei-cert` | C, C++ and Java, each its own rules | the CWE List; for C++ the SEI |
| CWE Comprehensive Categorization | `cwe-1400` | every finding | the CWE List |
| CWE Top 10 KEV Weaknesses, 2025 | `cwe-kev-top10` | every finding | MITRE |
| OpenCRE | `opencre` | every finding | the editors of OpenCRE |

A request reaches a finding when the rate stage found a network entry point for it, the same fact that
sets its attack vector. Code calls a language model when its file imports the client library of a model
provider or framework, or holds the address of a model service; CWE-1426, CWE-1427 and CWE-1434 exist
in such code only, so a finding with one of them always counts. When no finding is in code that a list is about, the annex marks its entries
as not assessed. `opencre`, `sei-cert` and longer lists are printed there with the entries that have a
finding only.

The full title, publisher, version and address of every document are in
[`data/SOURCES.yaml`](../data/SOURCES.yaml). Only identifiers and short titles of a standard are
reproduced, never its text; [`NOTICE.md`](../NOTICE.md) carries the notices that the publishers ask
for.

**Draft** means that no qualified person has yet read the mapping against the document. Until then a
draft framework is shown by title, marked "(draft mapping)", without a clause number, and must not be
cited as a reviewed mapping. The status is in `controls.yaml`; the reports, the dashboard and this
command read it from there:

```bash
codekavach doctor --category risk
```

## Choosing what a report shows

- `reporting.compliance` selects the frameworks printed with each finding and in the dashboard. By
  default these are OWASP Top 10, CWE Top 25, PCI DSS, ISO/IEC 27001 and NIST SSDF.
- `reporting.annex.frameworks` selects the tables of the compliance annex, when it should differ.

Every other key of the tables above can be added. A framework that was not selected is not shown. The annex is described in the
[auditor guide](guide/auditor-guide.md#11-the-compliance-annex).

## When the tables cannot be read

A scan still completes. Its findings then lack the standards and clauses above, the report says so
under its limitations, and `doctor` reports `risk:mapping-tables` as failed.

## Changing a mapping

Edit the table, not the code, and name the source in `data/SOURCES.yaml`. Loading is strict: an unknown
key, family or control group is an error, and the tests refuse titles long enough to be a standard's
text. A framework leaves `draft` only after a named, qualified person has compared each of its rows
with the document.
