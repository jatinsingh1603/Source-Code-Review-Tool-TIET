# `data/`

Taxonomy, risk and compliance tables used by the `rate` stage (owning epic: E29). Every table
records its sources in [`SOURCES.yaml`](SOURCES.yaml); rows that are CodeKavach's interpretation
rather than a copy of a published document are marked `derived`.

| File | Contents |
|------|----------|
| `cwe/mitre.json` | Every entry of MITRE's CWE List 4.15, and the weaknesses added up to 5.1: name, abstraction, definition, parent, CAPEC ids, OWASP Top 10 2021 category. Generated, with MITRE's copyright notice and licence; never edited by hand |
| `cwe/assignments.yaml` | Which weakness family each branch of the CWE hierarchy belongs to (`derived`) |
| `cwe/catalogue.yaml` | What CodeKavach adds for the weaknesses it reports most: 2024 Top 25 rank, ASVS 4.0.3 requirements, weakness family and remediation of its own |
| `cwe/families.yaml` | Per weakness family: default CVSS v4.0 and v3.1 Base vectors, OWASP Risk Rating threat factors, remediation guidance, references, compliance control groups |
| `cwe/research-view.yaml` | CWE Research View (CWE-1000) abstraction and primary parent for the CWEs the evaluation matcher compares (owning epic E36) |
| `taxonomy/owasp-top10-2021.yaml` | OWASP Top 10 2021 category titles and links |
| `compliance/controls.yaml` | Control groups mapped to PCI DSS 4.0.1, ISO/IEC 27001:2022 Annex A, NIST SSDF 1.1, RBI CSF 2016 and IT Governance Master Direction 2023, SEBI CSCRF 2024 and CERT-In Directions 2022 |
| `llm/providers.yaml` | Per provider kind and preset: retention, training use, zero-retention programme, whether it is an intermediary, the page read and the day (owning epic E22, read by `codekavach.config.provider_terms`) |
| `SOURCES.yaml` | The documents each table draws on, with version, URL and basis |

To move to a new CWE release, download its XML archive from
<https://cwe.mitre.org/data/downloads.html> and run
`python tools/dev/gen_cwe_catalogue.py cwec_vX.Y.xml.zip`, then update `catalogue_version` and
`SOURCES.yaml` and read the diff: `tests/unit/risk/test_cwe_catalogue.py` reports every row of ours
that no longer agrees with the published list.

The loader is `codekavach.risk.taxonomy.loader`. It looks for this directory at
`$CODEKAVACH_DATA_DIR`, then next to the source checkout (also the Docker image layout). A directory
that the variable names replaces this one as a whole. `codekavach doctor` names each file it lacks,
`codekavach serve` does not start without it, and `codekavach scan` is refused, except when only
`llm/providers.yaml` is missing: the report then says that the provider's terms are not verified. A finding
mapped to a framework clause is evidence for an auditor to consider, not a compliance opinion.
