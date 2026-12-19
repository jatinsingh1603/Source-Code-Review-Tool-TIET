<!-- codekavach-fingerprint: ckfp1:00000000000000000000000000000002 -->
### Summary
Hard-coded GitHub token

### Location
`services/api/m2.py` lines 88 to 96

### Evidence
      88 | GITHUB_TOKEN = "[REDACTED]"

### Remediation
Use a parameterised query.

### Standards
CWE-798 - OWASP A03:2021

### Provenance
CodeKavach scan `scan_01J0000000000000000000000A` - rule `generic.secret` - engine (confidence high). Findings are reported, not fixed; this issue does not change code.

<!-- codekavach-content: c1eeb67037a06ced -->
