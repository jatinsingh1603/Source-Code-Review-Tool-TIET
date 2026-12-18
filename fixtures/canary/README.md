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
- A marker can also stand in a file's path, for the file-name placement. There it is spelt with
  hyphens, `{{snake-term-domain-1}}`, because a colon cannot stand in a Windows file name; the
  manifest lists it at line 0 and the copy renames the file. `snake:` writes a term with
  underscores so that it can stand inside an identifier.
- The built-in rules do not yet raise candidates in Go or Java, so the Go and Java files are
  measured for detection only: the end-to-end zero-leak test sends nothing from them until a rule
  fires there.

## Coverage

Placement classes in the two required languages (`-` means the class has no form there):

| Class | Python | JavaScript |
| --- | --- | --- |
| assignment, comment, concatenation, interpolation, base64, hex, log statement | yes | yes |
| docstring | yes | yes (JSDoc) |
| multi-line string | yes | - (a template literal is the interpolation case) |
| identifier name | yes | yes |
| file name | yes | yes |
| test data | yes (`test_payout_engine.py`) | yes (`settlement.test.js`) |
| annotation or attribute argument | yes (decorator) | - (plain JavaScript has no decorators; Java covers it) |
| heredoc | - | - |
| structured data | `config/settings.yaml` | `config/settings.yaml` |

Languages:

- [x] Python
- [x] JavaScript
- [x] Go (detection only)
- [x] Java (detection only; holds the annotation placement)
- [x] Configuration: YAML (`config/settings.yaml`)
- [ ] TypeScript: not yet covered
- [ ] C#: not yet covered
- [ ] C: not yet covered
- [ ] C++: not yet covered
- [ ] PHP: not yet covered (would hold the heredoc placement)
- [ ] Ruby: not yet covered (would hold the heredoc placement)
- [ ] SQL: not yet covered
- [ ] Configuration: JSON, TOML, properties, XML, Dockerfile and Terraform not yet covered

- Detection recall per placement class is recorded in
  `tests/golden/privacy/canary_detection.json` and checked by
  `tests/privacy/test_canary_detection.py`; the Python and JavaScript files are also the
  mutated input of `tests/privacy/test_renamer_fuzz.py`.
