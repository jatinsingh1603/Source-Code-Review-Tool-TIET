# Secure Source Code Review: KavachBank

**Report** CK-RPT-2026-00000000 · **Classification** Confidential · **Generated** 2026-10-05 04:30 UTC

**Overall risk: Critical** · 12 findings

| Critical | High | Medium | Low | Info |
|---:|---:|---:|---:|---:|
| 1 | 4 | 4 | 2 | 1 |

## Executive summary

Example Bank commissioned a secure source code review of KavachBank. The review was performed on 05 October 2026 with CodeKavach, using deterministic rule and taint analysis. No language model reviewed the code: the run used the offline mock provider, which answers on the machine without a model, so every finding and severity rests on the deterministic evidence. 12 files and 900 lines of Python code were analysed.

The review identified 12 findings (1 critical, 4 high, 4 medium, 2 low, 1 informational). 11 remain open; one was closed by the reviewers (fixed, false positive or accepted risk). The overall security posture is rated critical: at least one weakness can be exploited to compromise the application or its data, and immediate action is required. 10 findings are supported by a complete source-to-sink data-flow trace.


### Most significant findings

- CK-2026-001 (Critical): SQL built from request input. An attacker can read, modify or delete database records outside their authorisation, bypass authentication and, on some engines, execute commands on the database host.
- CK-2026-002 (High): Hard-coded credential. Anyone with access to the repository, a build artefact or a decompiled binary obtains the credential; rotating it requires a code change and redeployment.
- CK-2026-003 (High): Vulnerable dependency requests 2.19.0. Attackers can exploit the known vulnerability, for which public exploit code is often available, without finding a flaw in the application's own code.
- CK-2026-004 (High): -rm -rf / reaches a shell. An attacker can run arbitrary commands with the privileges of the application process, read or alter any data the process can reach, and use the host as a foothold for lateral movement.
- CK-2026-005 (High): Path traversal in download handler. An attacker can read or overwrite files outside the intended directory, including configuration files, credentials and other customers' documents.

### Where the weaknesses concentrate

The most frequent weakness classes are CWE-89 SQL Injection (2); CWE-798 Use of Hard-coded Credentials (1); CWE-1395 Dependency on Vulnerable Third-Party Component (1). By OWASP Top 10 category the largest group is A03 Injection (12 findings). Recurring classes indicate a missing shared control rather than isolated mistakes, so the recommendations below address the control as well as each instance.


### Strategic recommendations

- Immediate (within 7 days): Use parameterised queries or prepared statements for every value that reaches the query; never format user data into SQL text. [CK-2026-001]
- Short term (within 30 days): Upgrade the component to a fixed version, or remove it if it is not needed. [CK-2026-003]
- Short term (within 30 days): Stop passing the command to a shell: call the program with an argument list (shell=False) and validate each argument against a strict allow-list. [CK-2026-004]
- Medium term (within 90 days): Require an anti-CSRF token or SameSite cookies on state-changing requests. [CK-2026-008]
- Medium term (within 90 days): Encode output for its HTML context (or use a template engine with auto-escaping) and never send raw request data with res.send or equivalent. [CK-2026-006]
- Planned (next release cycle): Return generic error messages and log the details server-side. [CK-2026-011]
- Planned (next release cycle): Hash passwords with a slow, salted, memory-hard function such as Argon2id, scrypt or bcrypt, and migrate existing hashes on next login. [CK-2026-010]
- Opportunistic (as part of routine hardening): Disable debug mode and remove debug endpoints from production builds. [CK-2026-012]
- Embed the deterministic rules in CI so that the weakness classes found here are blocked at pull-request time, and schedule a retest once the fixes are deployed.

## Findings

| ID | Severity | Title | CWE | Location | Status |
|---|---|---|---|---|---|
| [CK-2026-001](report.html#CK-2026-001) | critical | SQL built from request input | CWE-89 | `src/bank/accounts.py:88` | open |
| [CK-2026-002](report.html#CK-2026-002) | high | Hard-coded credential | CWE-798 | `config/settings.py:2` | open |
| [CK-2026-003](report.html#CK-2026-003) | high | Vulnerable dependency requests 2.19.0 | CWE-1395 | `requirements.txt:3` | open |
| [CK-2026-004](report.html#CK-2026-004) | high | -rm -rf / reaches a shell | CWE-78 | `src/bank/accounts.py:88` | open |
| [CK-2026-005](report.html#CK-2026-005) | high | Path traversal in download handler | CWE-22 | `src/bank/accounts.py:88` | open |
| [CK-2026-006](report.html#CK-2026-006) | medium | =HYPERLINK title from a crafted rule | CWE-79 | `src/bank/accounts.py:88` | open |
| [CK-2026-007](report.html#CK-2026-007) | medium | Open redirect after login | CWE-601 | `src/bank/accounts.py:88` | open |
| [CK-2026-008](report.html#CK-2026-008) | medium | Ping @​octocat about #​42 \| pipes | CWE-352 | `src/bank/accounts.py:88` | open |
| [CK-2026-009](report.html#CK-2026-009) | medium | Suppressed SQL string | CWE-89 | `src/bank/accounts.py:88` | suppressed |
| [CK-2026-010](report.html#CK-2026-010) | low | Weak hash for session tokens | CWE-327 | `src/bank/accounts.py:88` | open |
| [CK-2026-011](report.html#CK-2026-011) | low | Verbose error page | CWE-209 | `src/bank/accounts.py:88` | open |
| [CK-2026-012](report.html#CK-2026-012) | info | Debug flag left on | CWE-489 | `src/bank/accounts.py:88` | open |

## Remediation roadmap

| Priority | Timeline | Action | Findings |
|---|---|---|---|
| P1 | Immediate (within 7 days) | Use parameterised queries or prepared statements for every value that reaches the query; never format user data into SQL text. | CK-2026-001 |
| P2 | Short term (within 30 days) | Upgrade the component to a fixed version, or remove it if it is not needed. | CK-2026-003 |
| P2 | Short term (within 30 days) | Stop passing the command to a shell: call the program with an argument list (shell=False) and validate each argument against a strict allow-list. | CK-2026-004 |
| P2 | Short term (within 30 days) | Resolve the final path and reject it unless it lies inside an allow-listed base directory; prefer opaque identifiers mapped server-side to file names. | CK-2026-005 |
| P2 | Short term (within 30 days) | Revoke and rotate the exposed credential immediately, then load it at run time from a secret manager or environment. | CK-2026-002 |
| P3 | Medium term (within 90 days) | Require an anti-CSRF token or SameSite cookies on state-changing requests. | CK-2026-008 |
| P3 | Medium term (within 90 days) | Encode output for its HTML context (or use a template engine with auto-escaping) and never send raw request data with res.send or equivalent. | CK-2026-006 |
| P3 | Medium term (within 90 days) | Redirect only to relative paths or allow-listed destinations. | CK-2026-007 |
| P3 | Medium term (within 90 days) | Use parameterised queries or prepared statements for every value that reaches the query; never format user data into SQL text. | CK-2026-009 |
| P4 | Planned (next release cycle) | Return generic error messages and log the details server-side. | CK-2026-011 |
| P4 | Planned (next release cycle) | Hash passwords with a slow, salted, memory-hard function such as Argon2id, scrypt or bcrypt, and migrate existing hashes on next login. | CK-2026-010 |
| P5 | Opportunistic (as part of routine hardening) | Disable debug mode and remove debug endpoints from production builds. | CK-2026-012 |

## Finding details

<details>
<summary>Each finding</summary>

### CK-2026-001: SQL built from request input

- **Severity:** critical · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-89 · **OWASP:** A03 Injection
- **Location:** `src/bank/accounts.py:88`
- **Remediation:** Use parameterised queries or prepared statements for every value that reaches the query; never format user data into SQL text.
- **Model assessment:** Confirmed vulnerable (mock-1)

### CK-2026-002: Hard-coded credential

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-798 · **OWASP:** A03 Injection
- **Location:** `config/settings.py:2`
- **Remediation:** Revoke and rotate the exposed credential immediately, then load it at run time from a secret manager or environment.
- **Model assessment:** Confirmed vulnerable (mock-1)

### CK-2026-003: Vulnerable dependency requests 2.19.0

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-1395 · **OWASP:** A03 Injection
- **Location:** `requirements.txt:3`
- **Remediation:** Upgrade the component to a fixed version, or remove it if it is not needed.
- **Model assessment:** Confirmed vulnerable (mock-1)

### CK-2026-004: -rm -rf / reaches a shell

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-78 · **OWASP:** A03 Injection
- **Location:** `src/bank/accounts.py:88`
- **Remediation:** Stop passing the command to a shell: call the program with an argument list (shell=False) and validate each argument against a strict allow-list.
- **Model assessment:** Confirmed vulnerable (mock-1)

### CK-2026-005: Path traversal in download handler

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-22 · **OWASP:** A03 Injection
- **Location:** `src/bank/accounts.py:88`
- **Remediation:** Resolve the final path and reject it unless it lies inside an allow-listed base directory; prefer opaque identifiers mapped server-side to file names.
- **Model assessment:** Confirmed vulnerable (mock-1)

### CK-2026-006: =HYPERLINK title from a crafted rule

- **Severity:** medium · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-79 · **OWASP:** A03 Injection
- **Location:** `src/bank/accounts.py:88`
- **Remediation:** Encode output for its HTML context (or use a template engine with auto-escaping) and never send raw request data with res.send or equivalent.
- **Model assessment:** Confirmed vulnerable (mock-1)

### CK-2026-007: Open redirect after login

- **Severity:** medium · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-601 · **OWASP:** A03 Injection
- **Location:** `src/bank/accounts.py:88`
- **Remediation:** Redirect only to relative paths or allow-listed destinations.
- **Model assessment:** Confirmed vulnerable (mock-1)

### CK-2026-008: Ping @​octocat about #​42 \| pipes

- **Severity:** medium · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-352 · **OWASP:** A03 Injection
- **Location:** `src/bank/accounts.py:88`
- **Remediation:** Require an anti-CSRF token or SameSite cookies on state-changing requests.
- **Model assessment:** Confirmed vulnerable (mock-1)

### CK-2026-009: Suppressed SQL string

- **Severity:** medium · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-89 · **OWASP:** A03 Injection
- **Location:** `src/bank/accounts.py:88`
- **Remediation:** Use parameterised queries or prepared statements for every value that reaches the query; never format user data into SQL text.
- **Model assessment:** Confirmed vulnerable (mock-1)

### CK-2026-010: Weak hash for session tokens

- **Severity:** low · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-327 · **OWASP:** A03 Injection
- **Location:** `src/bank/accounts.py:88`
- **Remediation:** Hash passwords with a slow, salted, memory-hard function such as Argon2id, scrypt or bcrypt, and migrate existing hashes on next login.
- **Model assessment:** Confirmed vulnerable (mock-1)

### CK-2026-011: Verbose error page

- **Severity:** low · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-209 · **OWASP:** A03 Injection
- **Location:** `src/bank/accounts.py:88`
- **Remediation:** Return generic error messages and log the details server-side.
- **Model assessment:** Confirmed vulnerable (mock-1)

### CK-2026-012: Debug flag left on

- **Severity:** info · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-489 · **OWASP:** A03 Injection
- **Location:** `src/bank/accounts.py:88`
- **Remediation:** Disable debug mode and remove debug endpoints from production builds.
- **Model assessment:** Confirmed vulnerable (mock-1)


</details>

## Privacy attestation

- Privacy level: L3; provider mock / mock-1
- Ledger entries: 0; sent 0, blocked 0
- Ledger head: `none`; chain not verified in this run
- Zero-leak check: not checked in this run
