### CK-2026-001: SQL injection in AccountRepo.find_by_owner

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-89 · **OWASP:** A03 Injection
- **Location:** `src/bank/accounts.py:88`
- **Remediation:** Use parameterised queries or prepared statements for every value that reaches the query; never format user data into SQL text.
- **Model assessment:** Undecided, needs human review (mock-1, ledger entry #​1)
- **The model still needed:** the callers of load_account: Who may &lt;b&gt;call&lt;/b&gt; it?


</details>
