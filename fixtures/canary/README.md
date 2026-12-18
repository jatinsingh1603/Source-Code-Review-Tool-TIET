# Canary corpus

This directory holds deliberately planted, synthetic secrets, personal data and business terms.
It exists only to prove that none of them leaves the machine in a payload. Never use it as
example code.

- The files are templates. Each `{{kind:subtype[:index]}}` marker is replaced by a value from
  `tests/support/synthetic.py` when `tests/support/canary.py` copies the corpus into a temporary
  directory, so no secret-shaped value is committed. `b64:`, `hex:` and `split:` before the kind
  write the value base64-encoded, hex-encoded or as two concatenated string literals.
- `manifest.yaml` is the source of truth: one entry per marker, with its placement class and,
  for secrets and personal data, the recorded L1 baseline. A test keeps the manifest and the
  files in step in both directions.
- To add a placement, add the marker to a file and its entry to the manifest in the same change.
  To add a language, add a directory with the same placement classes.
- Python, JavaScript, Go, Java and configuration files are covered so far. The other supported
  languages are not yet. The built-in rules do not yet raise candidates in Go or Java, so the Go
  and Java files are measured for detection only: the end-to-end zero-leak test sends nothing from
  them until a rule fires there.
- Detection recall per placement class is recorded in
  `tests/golden/privacy/canary_detection.json` and checked by
  `tests/privacy/test_canary_detection.py`; the Python and JavaScript files are also the
  mutated input of `tests/privacy/test_renamer_fuzz.py`.
