<!-- codekavach-fingerprint: ckfp1:00000000000000000000000000000001 -->
### Summary
SQL query built from a request parameter \(1\)

### Location
`services/api/accounts.py` lines 88 to 96 (function `accrue_interest`)

### Evidence
      88 | query = "SELECT * FROM accounts WHERE id = '%s'" % account_id

### Impact
An attacker who controls account\_id can read or modify arbitrary rows.

### Remediation
Use a parameterised query.

### Standards
CWE-89 - OWASP A03:2021 - ASVS V5.3 - CVSS:4.0/AV:N/AC:L \(8.7\)

### Provenance
CodeKavach scan `scan_01J0000000000000000000000A` - rule `py.sql-injection` - semgrep plus model triage (confidence high). Findings are reported, not fixed; this issue does not change code.

<!-- codekavach-content: bd5cc3d59d8a7d4f -->
