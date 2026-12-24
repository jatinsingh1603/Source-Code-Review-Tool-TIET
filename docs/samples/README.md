# `docs/samples/`

Sample audit reports produced by CodeKavach. Owning epic: E31.

## `kavachbank/`

Every report format from one scan of the KavachBank sample (`fixtures/kavachbank`), a deliberately
vulnerable banking application, at privacy level L3.

**No language model reviewed this code.** The scan used the offline `mock` provider, whose verdicts
are fixed texts without judgement; the reports say so in their executive summary. The findings,
their evidence, the ratings and the privacy attestation come from the engines and the privacy layer
and are what a scan of your own code gives. The ledger the attestation describes shows what would
have been sent to a model. "Example Client" is a made-up name, and the credentials in the sample are
synthetic and appear only as masked values or typed placeholders.

| File | Format |
|------|--------|
| `report.html` | Interactive single-file report: search, filters, sort, dark mode, print styles |
| `report.pdf` | Paginated A4 report with cover, linked contents and classification headers |
| `report.docx` | Word report with the same sections; press F9 in Word to build the contents |
| `report.sarif` | SARIF 2.1.0 for GitHub code scanning and other SARIF consumers |
| `report.json` | Versioned JSON (`codekavach.report/v1`) |
| `report.csv` | One row per finding |
| `report.xlsx` | Tracker workbook: summary, findings with owner and due date, roadmap, compliance, privacy |
| `report.md` | Size-capped Markdown summary for pull requests |
| `report.compliance.html` | Compliance annex: controls against the findings that are evidence for them |
| `report.manifest.json`, `SHA256SUMS` | Integrity manifest over every file above |

Check the files against the manifest with `sha256sum -c SHA256SUMS` in this directory.

The scanned copy is not a git checkout, so the reports say that no revision was recorded.

## Regenerating

```bash
uv run python tools/docs/build_samples.py
```

One command, offline and without a key. It needs the report extras (`uv sync --all-extras`) and the
Pango libraries for the PDF, and it changes nothing when a format could not be written. The answer
key of the sample is left out of the scanned copy (it lists the planted secrets) and is given to
`codekavach report --terms`, so that the zero-leak check of the attestation looks for each planted
term. Dates, ids and stand-in names differ from run to run.

`tests/unit/report/test_samples.py` checks the committed files: the manifest and the checksums, the
planted secrets, the first page of the PDF, and that the provider was `mock`.
