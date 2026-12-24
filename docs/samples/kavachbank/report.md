# Secure Source Code Review: KavachBank

**Report** CK-RPT-2026-0BKEZ0AC · **Classification** Confidential · **Generated** 2026-12-24 13:12 UTC

**Overall risk: Critical** · 58 findings · posture score 0.0 of 100, grade E (ckposture1)

| Critical | High | Medium | Low | Info |
|---:|---:|---:|---:|---:|
| 11 | 26 | 15 | 6 | 0 |

## Executive summary

Example Client commissioned a secure source code review of KavachBank. The review was performed on 24 December 2026 with CodeKavach, using deterministic rule and taint analysis. No language model reviewed the code: the run used the offline mock provider, which answers on the machine without a model, so every finding and severity rests on the deterministic evidence. 29 files and 936 lines of YAML, Python, JavaScript, Dockerfile, Terraform code were analysed.

The review identified 58 findings (11 critical, 26 high, 15 medium, 6 low). The overall security posture is rated critical: at least one weakness can be exploited to compromise the application or its data, and immediate action is required. 5 findings are supported by a complete source-to-sink data-flow trace.


### Most significant findings

- CK-2026-001 (Critical): A pull_request_target workflow checks out the pull request head, running untrusted code with repository secrets and a write token. An attacker can run code with the pipeline's secrets and write token, tamper with releases and pivot into the supply chain.
- CK-2026-002 (Critical): Container 'api' is privileged. Any other weakness in the component becomes a full host or cluster compromise, because the attacker inherits the excess privileges.
- CK-2026-003 (Critical): Hard-coded credential: connection string (masked preview po****** (51 chars), entropy 4.91 bits per character). Anyone with access to the repository, a build artefact or a decompiled binary obtains the credential; rotating it requires a code change and redeployment.
- CK-2026-004 (Critical): Hard-coded credential: private key (masked preview --****** (313 chars), entropy 5.97 bits per character). Data protected by the key can be decrypted or forged by anyone who obtains the code.
- CK-2026-005 (Critical): Data from the request body reaches a shell command (subprocess.run). An attacker can run arbitrary commands with the privileges of the application process, read or alter any data the process can reach, and use the host as a foothold for lateral movement.

### Where the weaknesses concentrate

The most frequent weakness classes are CWE-798 Use of Hard-coded Credentials (11); CWE-250 Execution with Unnecessary Privileges (8); CWE-1395 Dependency on Vulnerable Third-Party Component (8). By OWASP Top 10 category the largest group is A07:2021 Identification and Authentication Failures (12 findings). Recurring classes indicate a missing shared control rather than isolated mistakes, so the recommendations below address the control as well as each instance.


### Strategic recommendations

- Immediate (within 7 days): Revoke and rotate the exposed credential immediately, then load it at run time from a secret manager or environment. [CK-2026-003, CK-2026-004, CK-2026-007, CK-2026-008 and others]
- Immediate (within 7 days): Upgrade the component to a fixed version, or remove it if it is not needed. [CK-2026-010]
- Short term (within 30 days): Upgrade the component to a fixed version, or remove it if it is not needed. [CK-2026-023, CK-2026-024, CK-2026-032, CK-2026-035 and others]
- Short term (within 30 days): Run the component as a non-root user, drop the privileged flag and grant only the capabilities it needs. [CK-2026-014, CK-2026-015, CK-2026-017, CK-2026-018]
- Medium term (within 90 days): Run the component as a non-root user, drop the privileged flag and grant only the capabilities it needs. [CK-2026-038, CK-2026-039, CK-2026-042]
- Medium term (within 90 days): Verify a pinned checksum or signature before executing downloaded artefacts. [CK-2026-040, CK-2026-047]
- Long term (within 180 days): Adopt a secret manager, add pre-commit and CI secret scanning, and purge the value from version-control history. [CK-2026-003, CK-2026-004, CK-2026-007, CK-2026-008 and others]
- Long term (within 180 days): Run software composition analysis in CI, keep an SBOM, and automate dependency updates. [CK-2026-010, CK-2026-023, CK-2026-024, CK-2026-032 and others]
- Planned (next release cycle): Do not check out untrusted code in privileged workflows; pin third-party actions to a full commit SHA and reduce the token permissions. [CK-2026-057, CK-2026-058]
- Planned (next release cycle): Pin the component to a reviewed version or digest and replace unmaintained components. [CK-2026-053, CK-2026-055]
- Embed the deterministic rules in CI so that the weakness classes found here are blocked at pull-request time, and schedule a retest once the fixes are deployed.

## Findings

| ID | Severity | Title | CWE | Location | Status |
|---|---|---|---|---|---|
| [CK-2026-001](report.html#CK-2026-001) | critical | A pull_request_target workflow checks out the pull request head, running untrusted code with repository secrets and a write token. | CWE-829 | `.github/workflows/ci.yml:12` | open |
| [CK-2026-002](report.html#CK-2026-002) | critical | Container 'api' is privileged. | CWE-250 | `deploy/k8s/api.yaml:24` | open |
| [CK-2026-003](report.html#CK-2026-003) | critical | Hard-coded credential: connection string (masked preview po****** (51 chars), entropy 4.91 bits per character). | CWE-798 | `services/api/config.py:14` | open |
| [CK-2026-004](report.html#CK-2026-004) | critical | Hard-coded credential: private key (masked preview --****** (313 chars), entropy 5.97 bits per character). | CWE-798, CWE-321 | `services/api/config.py:20` | open |
| [CK-2026-005](report.html#CK-2026-005) | critical | Data from the request body reaches a shell command (subprocess.run) | CWE-78 | `services/api/reports.py:9` | open |
| [CK-2026-006](report.html#CK-2026-006) | critical | Data from a request parameter reaches an SQL query (cur.execute) | CWE-89 | `services/api/accounts.py:11` | open |
| [CK-2026-007](report.html#CK-2026-007) | critical | Hard-coded credential: AWS secret key (masked preview wJ****** (40 chars), entropy 4.66 bits per character). | CWE-798 | `services/api/config.py:17` | open |
| [CK-2026-008](report.html#CK-2026-008) | critical | Hard-coded credential: Razorpay key secret (masked preview ab****** (24 chars), entropy 4.58 bits per character). | CWE-798 | `services/api/config.py:18` | open |
| [CK-2026-009](report.html#CK-2026-009) | critical | Hard-coded credential: Razorpay key secret (masked preview ab****** (24 chars), entropy 4.58 bits per character). | CWE-798 | `services/web/config.js:11` | open |
| [CK-2026-010](report.html#CK-2026-010) | critical | Vulnerable dependency: PyYAML 5.3 (CVE-2020-14343) | CWE-1395, CWE-20 | `services/api/requirements.txt:5` | open |
| [CK-2026-011](report.html#CK-2026-011) | critical | Data is deserialised with a loader that can construct arbitrary objects. | CWE-502 | `services/api/serialisation.py:14` | open |
| [CK-2026-012](report.html#CK-2026-012) | high | A run step in job 'build' interpolates attacker-controlled event data into a shell script; pass it through an environment variable instead. | CWE-78 | `.github/workflows/ci.yml:14` | open |
| [CK-2026-013](report.html#CK-2026-013) | high | ENV KB_DB_PASSWORD bakes a credential into the image layers; use a build secret or runtime injection. | CWE-798 | `deploy/Dockerfile:5` | open |
| [CK-2026-014](report.html#CK-2026-014) | high | Service 'api' runs privileged, giving it nearly full host access. | CWE-250 | `deploy/docker-compose.yml:4` | open |
| [CK-2026-015](report.html#CK-2026-015) | high | Service 'api' mounts the Docker socket, which is root on the host. | CWE-250 | `deploy/docker-compose.yml:6` | open |
| [CK-2026-016](report.html#CK-2026-016) | high | Service 'api' sets KB_ADMIN_PASSWORD to a literal in the compose file; use an env file or secret store. | CWE-798 | `deploy/docker-compose.yml:8` | open |
| [CK-2026-017](report.html#CK-2026-017) | high | Pod shares the host network namespace. | CWE-250 | `deploy/k8s/api.yaml:15` | open |
| [CK-2026-018](report.html#CK-2026-018) | high | Pod mounts a hostPath volume, exposing the node filesystem. | CWE-250 | `deploy/k8s/api.yaml:18` | open |
| [CK-2026-019](report.html#CK-2026-019) | high | S3 bucket 'statements' uses a public ACL. | CWE-732 | `infra/main.tf:3` | open |
| [CK-2026-020](report.html#CK-2026-020) | high | Security group 'admin' allows ingress from the whole internet on an administrative or database port. | CWE-284 | `infra/main.tf:11` | open |
| [CK-2026-021](report.html#CK-2026-021) | high | Database 'ledger' is publicly accessible. | CWE-668 | `infra/main.tf:19` | open |
| [CK-2026-022](report.html#CK-2026-022) | high | Hard-coded credential: AWS access key (masked preview AK****** (20 chars), entropy 3.68 bits per character). | CWE-798 | `services/api/config.py:16` | open |
| [CK-2026-023](report.html#CK-2026-023) | high | Vulnerable dependency: Flask 2.2.3 (CVE-2023-30861) | CWE-1395, CWE-539 | `services/api/requirements.txt:2` | open |
| [CK-2026-024](report.html#CK-2026-024) | high | Vulnerable dependency: requests 2.19.1 (CVE-2018-18074, CVE-2023-32681) | CWE-1395, CWE-522, CWE-200 | `services/api/requirements.txt:4` | open |
| [CK-2026-025](report.html#CK-2026-025) | high | TLS certificate verification is disabled, enabling man-in-the-middle attacks. | CWE-295 | `services/api/settings.yaml:4` | open |
| [CK-2026-026](report.html#CK-2026-026) | high | A deprecated protocol version (SSLv2/3, TLS 1.0 or 1.1) is allowed. | CWE-326 | `services/api/settings.yaml:5` | open |
| [CK-2026-027](report.html#CK-2026-027) | high | Data from a request parameter reaches a file path (fs.createReadStream) | CWE-22 | `services/web/exporter.js:9` | open |
| [CK-2026-028](report.html#CK-2026-028) | high | Data from a request parameter reaches an outbound request (fetch) | CWE-918 | `services/web/payments.js:18` | open |
| [CK-2026-029](report.html#CK-2026-029) | high | A record is looked up by an identifier from the request, and nothing compares its owner with the caller. | CWE-639 | `services/api/handlers.py:34` | open |
| [CK-2026-030](report.html#CK-2026-030) | high | Nothing checks who is calling this route, although most routes registered with it have such a check. | CWE-862 | `services/api/handlers.py:39` | open |
| [CK-2026-031](report.html#CK-2026-031) | high | A record is looked up by an identifier from the request, and nothing compares its owner with the caller. | CWE-639 | `services/api/handlers.py:99` | open |
| [CK-2026-032](report.html#CK-2026-032) | high | Vulnerable dependency: Jinja2 2.10 (CVE-2019-10906, CVE-2020-28493, CVE-2024-22195) | CWE-1395, CWE-400, CWE-79 | `services/api/requirements.txt:3` | open |
| [CK-2026-033](report.html#CK-2026-033) | high | A password is hashed with an algorithm that is broken or far too fast. | CWE-327 | `services/api/security.py:15` | open |
| [CK-2026-034](report.html#CK-2026-034) | high | A block cipher is given a fixed initialisation vector instead of a random one. | CWE-329 | `services/api/security.py:27` | open |
| [CK-2026-035](report.html#CK-2026-035) | high | Vulnerable dependency: lodash 4.17.15 (CVE-2021-23337, CVE-2020-8203, CVE-2020-28500) | CWE-1395, CWE-77, CWE-94, CWE-1321, CWE-1333 | `services/web/package.json:8` | open |
| [CK-2026-036](report.html#CK-2026-036) | high | Vulnerable dependency: axios 0.21.0 (CVE-2021-3749, CVE-2020-28168) | CWE-1395, CWE-1333, CWE-918 | `services/web/package.json:9` | open |
| [CK-2026-037](report.html#CK-2026-037) | high | Vulnerable dependency: jsonwebtoken 8.5.1 (CVE-2022-23529) | CWE-1395, CWE-287 | `services/web/package.json:10` | open |
| [CK-2026-038](report.html#CK-2026-038) | medium | The workflow grants write-all permissions to the token. | CWE-250 | `.github/workflows/ci.yml:5` | open |
| [CK-2026-039](report.html#CK-2026-039) | medium | The container runs as root (no non-root USER in the final stage). | CWE-250 | `deploy/Dockerfile:1` | open |
| [CK-2026-040](report.html#CK-2026-040) | medium | ADD fetches a remote URL with no integrity check; use COPY plus a verified download. | CWE-494 | `deploy/Dockerfile:3` | open |
| [CK-2026-041](report.html#CK-2026-041) | medium | Service 'api' shares the host network namespace. | CWE-668 | `deploy/docker-compose.yml:5` | open |
| [CK-2026-042](report.html#CK-2026-042) | medium | Pod security context runs as UID 0. | CWE-250 | `deploy/k8s/api.yaml:25` | open |
| [CK-2026-043](report.html#CK-2026-043) | medium | Database 'ledger' storage is not encrypted. | CWE-311 | `infra/main.tf:18` | open |
| [CK-2026-044](report.html#CK-2026-044) | medium | CORS allows every origin ('*'); any website can call this API from a user's browser. | CWE-942 | `services/api/settings.yaml:3` | open |
| [CK-2026-045](report.html#CK-2026-045) | medium | Vulnerable dependency: express 4.16.0 (CVE-2024-29041, CVE-2024-43796) | CWE-1395, CWE-601, CWE-79 | `services/web/package.json:7` | open |
| [CK-2026-046](report.html#CK-2026-046) | medium | Data from a request parameter reaches HTML output (res.send) | CWE-79 | `services/web/renderer.js:18` | open |
| [CK-2026-047](report.html#CK-2026-047) | medium | RUN pipes a download straight into a shell without integrity verification. | CWE-494 | `deploy/Dockerfile:4` | open |
| [CK-2026-048](report.html#CK-2026-048) | medium | Hard-coded credential (masked preview ad****** (12 chars), entropy 3.08 bits per character). | CWE-798 | `deploy/docker-compose.yml:9` | open |
| [CK-2026-049](report.html#CK-2026-049) | medium | Hard-coded credential (masked preview hu****** (14 chars), entropy 2.81 bits per character). | CWE-798 | `services/api/config.py:19` | open |
| [CK-2026-050](report.html#CK-2026-050) | medium | Debug mode is enabled; it exposes stack traces and interactive consoles in production. | CWE-489 | `services/api/settings.yaml:2` | open |
| [CK-2026-051](report.html#CK-2026-051) | medium | Nothing checks who is calling this route, although most routes registered with it have such a check. | CWE-862 | `services/web/routes.js:13` | open |
| [CK-2026-052](report.html#CK-2026-052) | medium | Nothing checks who is calling this route, although most routes registered with it have such a check. | CWE-862 | `services/web/routes.js:14` | open |
| [CK-2026-053](report.html#CK-2026-053) | low | Base image uses the floating 'latest' tag or no tag, so builds are not reproducible and may pull an unreviewed image. | CWE-1104 | `deploy/Dockerfile:1` | open |
| [CK-2026-054](report.html#CK-2026-054) | low | Container 'api' has no resource limits. | CWE-770 | `deploy/k8s/api.yaml:21` | open |
| [CK-2026-055](report.html#CK-2026-055) | low | Container 'api' uses a floating image tag. | CWE-1104 | `deploy/k8s/api.yaml:22` | open |
| [CK-2026-056](report.html#CK-2026-056) | low | Hard-coded credential: Razorpay key ID (masked preview rz****** (23 chars), entropy 4.26 bits per character). | CWE-798 | `services/web/config.js:10` | open |
| [CK-2026-057](report.html#CK-2026-057) | low | Action reference in job 'build' is not pinned to a commit SHA, so a moved tag changes what runs. | CWE-829 | `.github/workflows/ci.yml:10` | open |
| [CK-2026-058](report.html#CK-2026-058) | low | Action reference in job 'build' is not pinned to a commit SHA, so a moved tag changes what runs. | CWE-829 | `.github/workflows/ci.yml:15` | open |

## Remediation roadmap

| Priority | Timeline | Action | Findings |
|---|---|---|---|
| P1 | Immediate (within 7 days) | Revoke and rotate the exposed credential immediately, then load it at run time from a secret manager or environment. | CK-2026-003, CK-2026-004, CK-2026-007, CK-2026-008, CK-2026-009 |
| P1 | Immediate (within 7 days) | Upgrade the component to a fixed version, or remove it if it is not needed. | CK-2026-010 |
| P1 | Immediate (within 7 days) | Use a safe loader (for example yaml.safe_load or JSON) that builds plain data only; never unpickle data from an untrusted source. | CK-2026-011 |
| P1 | Immediate (within 7 days) | Run the component as a non-root user, drop the privileged flag and grant only the capabilities it needs. | CK-2026-002 |
| P1 | Immediate (within 7 days) | Do not check out untrusted code in privileged workflows; pin third-party actions to a full commit SHA and reduce the token permissions. | CK-2026-001 |
| P1 | Immediate (within 7 days) | Stop passing the command to a shell: call the program with an argument list (shell=False) and validate each argument against a strict allow-list. | CK-2026-005 |
| P1 | Immediate (within 7 days) | Use parameterised queries or prepared statements for every value that reaches the query; never format user data into SQL text. | CK-2026-006 |
| P2 | Short term (within 30 days) | Upgrade the component to a fixed version, or remove it if it is not needed. | CK-2026-023, CK-2026-024, CK-2026-032, CK-2026-035, CK-2026-036, CK-2026-037 |
| P2 | Short term (within 30 days) | Run the component as a non-root user, drop the privileged flag and grant only the capabilities it needs. | CK-2026-014, CK-2026-015, CK-2026-017, CK-2026-018 |
| P2 | Short term (within 30 days) | Revoke and rotate the exposed credential immediately, then load it at run time from a secret manager or environment. | CK-2026-013, CK-2026-016, CK-2026-022 |
| P2 | Short term (within 30 days) | Scope every lookup to the authenticated principal (for example WHERE owner_id = current_user) and return 404 for records the caller does not own. | CK-2026-029, CK-2026-031 |
| P2 | Short term (within 30 days) | Restrict the exposure to the intended network or principals. | CK-2026-021 |
| P2 | Short term (within 30 days) | Re-enable certificate and hostname verification. | CK-2026-025 |
| P2 | Short term (within 30 days) | Use at least 2048-bit RSA or 256-bit elliptic curves and AES-128 or stronger. | CK-2026-026 |
| P2 | Short term (within 30 days) | Tighten the permissions to the owning principal only. | CK-2026-019 |
| P2 | Short term (within 30 days) | Add the authentication and authorisation guard used elsewhere in the service to this route, defaulting to deny. | CK-2026-030 |
| P2 | Short term (within 30 days) | Stop passing the command to a shell: call the program with an argument list (shell=False) and validate each argument against a strict allow-list. | CK-2026-012 |
| P2 | Short term (within 30 days) | Resolve the final path and reject it unless it lies inside an allow-listed base directory; prefer opaque identifiers mapped server-side to file names. | CK-2026-027 |
| P2 | Short term (within 30 days) | Generate a fresh random IV (or nonce) for every encryption with a CSPRNG and store it alongside the ciphertext. | CK-2026-034 |
| P2 | Short term (within 30 days) | Add the missing access check, denying by default. | CK-2026-020 |
| P2 | Short term (within 30 days) | Validate the destination against an allow-list of hosts and schemes and block private, loopback and link-local address ranges after DNS resolution. | CK-2026-028 |
| P2 | Short term (within 30 days) | Hash passwords with a slow, salted, memory-hard function such as Argon2id, scrypt or bcrypt, and migrate existing hashes on next login. | CK-2026-033 |
| P3 | Medium term (within 90 days) | Run the component as a non-root user, drop the privileged flag and grant only the capabilities it needs. | CK-2026-038, CK-2026-039, CK-2026-042 |
| P3 | Medium term (within 90 days) | Verify a pinned checksum or signature before executing downloaded artefacts. | CK-2026-040, CK-2026-047 |
| P3 | Medium term (within 90 days) | Add the authentication and authorisation guard used elsewhere in the service to this route, defaulting to deny. | CK-2026-051, CK-2026-052 |
| P3 | Medium term (within 90 days) | Revoke and rotate the exposed credential immediately, then load it at run time from a secret manager or environment. | CK-2026-048, CK-2026-049 |
| P3 | Medium term (within 90 days) | Disable debug mode and remove debug endpoints from production builds. | CK-2026-050 |
| P3 | Medium term (within 90 days) | Encode output for its HTML context (or use a template engine with auto-escaping) and never send raw request data with res.send or equivalent. | CK-2026-046 |
| P3 | Medium term (within 90 days) | Upgrade the component to a fixed version, or remove it if it is not needed. | CK-2026-045 |
| P3 | Medium term (within 90 days) | Restrict the exposure to the intended network or principals. | CK-2026-041 |
| P3 | Medium term (within 90 days) | Restrict allowed origins to a known list. | CK-2026-044 |
| P3 | Medium term (within 90 days) | Encrypt the data in transit with TLS and at rest with a managed key. | CK-2026-043 |
| P4 | Long term (within 180 days) | Adopt a secret manager, add pre-commit and CI secret scanning, and purge the value from version-control history. | CK-2026-003, CK-2026-004, CK-2026-007, CK-2026-008, CK-2026-009, CK-2026-013, CK-2026-016, CK-2026-022, CK-2026-048, CK-2026-049, CK-2026-056 |
| P4 | Long term (within 180 days) | Run software composition analysis in CI, keep an SBOM, and automate dependency updates. | CK-2026-010, CK-2026-023, CK-2026-024, CK-2026-032, CK-2026-035, CK-2026-036, CK-2026-037, CK-2026-045 |
| P4 | Long term (within 180 days) | Enforce least privilege with admission policies (for example Pod Security Standards) and image linting in CI. | CK-2026-002, CK-2026-014, CK-2026-015, CK-2026-017, CK-2026-018, CK-2026-038, CK-2026-039, CK-2026-042 |
| P4 | Planned (next release cycle) | Do not check out untrusted code in privileged workflows; pin third-party actions to a full commit SHA and reduce the token permissions. | CK-2026-057, CK-2026-058 |
| P4 | Planned (next release cycle) | Pin the component to a reviewed version or digest and replace unmaintained components. | CK-2026-053, CK-2026-055 |
| P4 | Planned (next release cycle) | Set explicit limits (request size, rate, timeouts, container resources). | CK-2026-054 |
| P4 | Planned (next release cycle) | Revoke and rotate the exposed credential immediately, then load it at run time from a secret manager or environment. | CK-2026-056 |

## Finding details

<details>
<summary>Each finding</summary>

### CK-2026-001: A pull_request_target workflow checks out the pull request head, running untrusted code with repository secrets and a write token.

- **Severity:** critical · **Risk:** 20 (critical) · **Confidence:** high
- **CWE:** CWE-829 · **OWASP:** A08:2021 Software and Data Integrity Failures
- **Location:** `.github/workflows/ci.yml:12`
- **Remediation:** Do not check out or run untrusted pull-request code in a privileged workflow (pull_request_target, secrets, a write token). Pin every third-party action to a full commit SHA and give the job token the least permissions it needs.

### CK-2026-002: Container 'api' is privileged.

- **Severity:** critical · **Risk:** 20 (critical) · **Confidence:** high
- **CWE:** CWE-250 · **OWASP:** A05:2021 Security Misconfiguration
- **Location:** `deploy/k8s/api.yaml:24`
- **Remediation:** Run the component as a non-root user, drop the privileged flag and host mounts, and grant only the Linux capabilities it needs. Enforce least privilege with admission policies (for example Pod Security Standards) and image linting in CI.

### CK-2026-003: Hard-coded credential: connection string (masked preview po****** (51 chars), entropy 4.91 bits per character).

- **Severity:** critical · **Risk:** 20 (critical) · **Confidence:** high
- **CWE:** CWE-798 · **OWASP:** A07:2021 Identification and Authentication Failures
- **Location:** `services/api/config.py:14`
- **Remediation:** Remove the credential from source code and version history, rotate it immediately, and load secrets at run time from a secrets manager or the environment. Add secret scanning to the pre-commit hooks and CI so a new secret is caught before it is pushed.

### CK-2026-004: Hard-coded credential: private key (masked preview --****** (313 chars), entropy 5.97 bits per character).

- **Severity:** critical · **Risk:** 20 (critical) · **Confidence:** high
- **CWE:** CWE-798, CWE-321 · **OWASP:** A07:2021 Identification and Authentication Failures, A02:2021 Cryptographic Failures
- **Location:** `services/api/config.py:20`
- **Remediation:** Remove the credential from source code and version history, rotate it immediately, and load secrets at run time from a secrets manager or the environment. Add secret scanning to the pre-commit hooks and CI so a new secret is caught before it is pushed.

### CK-2026-005: Data from the request body reaches a shell command (subprocess.run)

- **Severity:** critical · **Risk:** 25 (critical) · **Confidence:** high
- **CWE:** CWE-78 · **OWASP:** A03:2021 Injection
- **Location:** `services/api/reports.py:9`
- **Remediation:** Stop passing the command to a shell: call the program with an argument list (shell=False) and validate each argument against a strict allow-list.
- **Model assessment:** Undecided, needs human review (mock-1, ledger entry #​1)
- **How the model voted:** 2 of 2 runs: not vulnerable; a second look repeated the dismissal but cited no line that supports it

### CK-2026-006: Data from a request parameter reaches an SQL query (cur.execute)

- **Severity:** critical · **Risk:** 25 (critical) · **Confidence:** medium
- **CWE:** CWE-89 · **OWASP:** A03:2021 Injection
- **Location:** `services/api/accounts.py:11`
- **Remediation:** Use parameterised queries or prepared statements for every value that reaches the query; never format user data into SQL text.
- **Model assessment:** Confirmed vulnerable (mock-1, ledger entry #​9)
- **How the model voted:** 2 of 2 runs: vulnerable; a second look from the other side agreed

### CK-2026-007: Hard-coded credential: AWS secret key (masked preview wJ****** (40 chars), entropy 4.66 bits per character).

- **Severity:** critical · **Risk:** 20 (critical) · **Confidence:** medium
- **CWE:** CWE-798 · **OWASP:** A07:2021 Identification and Authentication Failures
- **Location:** `services/api/config.py:17`
- **Remediation:** Remove the credential from source code and version history, rotate it immediately, and load secrets at run time from a secrets manager or the environment. Add secret scanning to the pre-commit hooks and CI so a new secret is caught before it is pushed.

### CK-2026-008: Hard-coded credential: Razorpay key secret (masked preview ab****** (24 chars), entropy 4.58 bits per character).

- **Severity:** critical · **Risk:** 20 (critical) · **Confidence:** medium
- **CWE:** CWE-798 · **OWASP:** A07:2021 Identification and Authentication Failures
- **Location:** `services/api/config.py:18`
- **Remediation:** Remove the credential from source code and version history, rotate it immediately, and load secrets at run time from a secrets manager or the environment. Add secret scanning to the pre-commit hooks and CI so a new secret is caught before it is pushed.

### CK-2026-009: Hard-coded credential: Razorpay key secret (masked preview ab****** (24 chars), entropy 4.58 bits per character).

- **Severity:** critical · **Risk:** 20 (critical) · **Confidence:** medium
- **CWE:** CWE-798 · **OWASP:** A07:2021 Identification and Authentication Failures
- **Location:** `services/web/config.js:11`
- **Remediation:** Remove the credential from source code and version history, rotate it immediately, and load secrets at run time from a secrets manager or the environment. Add secret scanning to the pre-commit hooks and CI so a new secret is caught before it is pushed.

### CK-2026-010: Vulnerable dependency: PyYAML 5.3 (CVE-2020-14343)

- **Severity:** critical · **Risk:** 15 (high) · **Confidence:** low
- **CWE:** CWE-1395, CWE-20 · **OWASP:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **Location:** `services/api/requirements.txt:5`
- **Remediation:** Upgrade the component to a version that fixes the published vulnerability, or remove it if it is not needed. Run software composition analysis in CI, keep an SBOM and automate dependency updates.

### CK-2026-011: Data is deserialised with a loader that can construct arbitrary objects.

- **Severity:** critical · **Risk:** 15 (high) · **Confidence:** low
- **CWE:** CWE-502 · **OWASP:** A08:2021 Software and Data Integrity Failures
- **Location:** `services/api/serialisation.py:14`
- **Remediation:** Use a safe loader (for example yaml.safe_load or JSON) that builds plain data only; never unpickle data from an untrusted source.
- **Model assessment:** Confirmed vulnerable (mock-1, ledger entry #​5)
- **How the model voted:** 2 of 2 runs: vulnerable; a second look from the other side agreed

### CK-2026-012: A run step in job 'build' interpolates attacker-controlled event data into a shell script; pass it through an environment variable instead.

- **Severity:** high · **Risk:** 20 (critical) · **Confidence:** high
- **CWE:** CWE-78 · **OWASP:** A03:2021 Injection
- **Location:** `.github/workflows/ci.yml:14`
- **Remediation:** Do not build commands, code or templates from untrusted input. Call the program directly with an argument list (for example subprocess.run(\[...\], shell=False)) instead of a shell string, never pass request data to eval/exec or a template compiler, and validate input against a strict allow-list of expected values before it reaches the sink.

### CK-2026-013: ENV KB_DB_PASSWORD bakes a credential into the image layers; use a build secret or runtime injection.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-798 · **OWASP:** A07:2021 Identification and Authentication Failures
- **Location:** `deploy/Dockerfile:5`
- **Remediation:** Remove the credential from source code and version history, rotate it immediately, and load secrets at run time from a secrets manager or the environment. Add secret scanning to the pre-commit hooks and CI so a new secret is caught before it is pushed.

### CK-2026-014: Service 'api' runs privileged, giving it nearly full host access.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-250 · **OWASP:** A05:2021 Security Misconfiguration
- **Location:** `deploy/docker-compose.yml:4`
- **Remediation:** Run the component as a non-root user, drop the privileged flag and host mounts, and grant only the Linux capabilities it needs. Enforce least privilege with admission policies (for example Pod Security Standards) and image linting in CI.

### CK-2026-015: Service 'api' mounts the Docker socket, which is root on the host.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-250 · **OWASP:** A05:2021 Security Misconfiguration
- **Location:** `deploy/docker-compose.yml:6`
- **Remediation:** Run the component as a non-root user, drop the privileged flag and host mounts, and grant only the Linux capabilities it needs. Enforce least privilege with admission policies (for example Pod Security Standards) and image linting in CI.

### CK-2026-016: Service 'api' sets KB_ADMIN_PASSWORD to a literal in the compose file; use an env file or secret store.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-798 · **OWASP:** A07:2021 Identification and Authentication Failures
- **Location:** `deploy/docker-compose.yml:8`
- **Remediation:** Remove the credential from source code and version history, rotate it immediately, and load secrets at run time from a secrets manager or the environment. Add secret scanning to the pre-commit hooks and CI so a new secret is caught before it is pushed.

### CK-2026-017: Pod shares the host network namespace.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-250 · **OWASP:** A05:2021 Security Misconfiguration
- **Location:** `deploy/k8s/api.yaml:15`
- **Remediation:** Run the component as a non-root user, drop the privileged flag and host mounts, and grant only the Linux capabilities it needs. Enforce least privilege with admission policies (for example Pod Security Standards) and image linting in CI.

### CK-2026-018: Pod mounts a hostPath volume, exposing the node filesystem.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-250 · **OWASP:** A05:2021 Security Misconfiguration
- **Location:** `deploy/k8s/api.yaml:18`
- **Remediation:** Run the component as a non-root user, drop the privileged flag and host mounts, and grant only the Linux capabilities it needs. Enforce least privilege with admission policies (for example Pod Security Standards) and image linting in CI.

### CK-2026-019: S3 bucket 'statements' uses a public ACL.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-732 · **OWASP:** A01:2021 Broken Access Control
- **Location:** `infra/main.tf:3`
- **Remediation:** Restrict the permissions to the owning principal: remove public ACLs and grants, block public access at the account level, and audit permissions in CI with least-privilege defaults.

### CK-2026-020: Security group 'admin' allows ingress from the whole internet on an administrative or database port.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-284 · **OWASP:** A01:2021 Broken Access Control
- **Location:** `infra/main.tf:11`
- **Remediation:** Enforce authorisation on the server for every request: check that the authenticated principal owns or may act on the referenced object (deny by default), derive the owner from the session rather than from request parameters, and centralise the check in a decorator or policy layer so no handler can skip it.

### CK-2026-021: Database 'ledger' is publicly accessible.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-668 · **OWASP:** A01:2021 Broken Access Control
- **Location:** `infra/main.tf:19`
- **Remediation:** Restrict the resource to the network and principals that need it: make the database private, deny public access by default, and reach it through private networking or a bastion. Define the exposure in reviewed infrastructure as code.

### CK-2026-022: Hard-coded credential: AWS access key (masked preview AK****** (20 chars), entropy 3.68 bits per character).

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-798 · **OWASP:** A07:2021 Identification and Authentication Failures
- **Location:** `services/api/config.py:16`
- **Remediation:** Remove the credential from source code and version history, rotate it immediately, and load secrets at run time from a secrets manager or the environment. Add secret scanning to the pre-commit hooks and CI so a new secret is caught before it is pushed.

### CK-2026-023: Vulnerable dependency: Flask 2.2.3 (CVE-2023-30861)

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-1395, CWE-539 · **OWASP:** A06:2021 Vulnerable and Outdated Components, A04:2021 Insecure Design
- **Location:** `services/api/requirements.txt:2`
- **Remediation:** Upgrade the component to a version that fixes the published vulnerability, or remove it if it is not needed. Run software composition analysis in CI, keep an SBOM and automate dependency updates.

### CK-2026-024: Vulnerable dependency: requests 2.19.1 (CVE-2018-18074, CVE-2023-32681)

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-1395, CWE-522, CWE-200 · **OWASP:** A06:2021 Vulnerable and Outdated Components, A04:2021 Insecure Design, A01:2021 Broken Access Control
- **Location:** `services/api/requirements.txt:4`
- **Remediation:** Upgrade the component to a version that fixes the published vulnerability, or remove it if it is not needed. Run software composition analysis in CI, keep an SBOM and automate dependency updates.

### CK-2026-025: TLS certificate verification is disabled, enabling man-in-the-middle attacks.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-295 · **OWASP:** A07:2021 Identification and Authentication Failures
- **Location:** `services/api/settings.yaml:4`
- **Remediation:** Re-enable TLS certificate and hostname verification. Trust a private CA by adding it to the trust store instead of turning verification off, and forbid verify=False or rejectUnauthorized: false in CI.

### CK-2026-026: A deprecated protocol version (SSLv2/3, TLS 1.0 or 1.1) is allowed.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-326 · **OWASP:** A02:2021 Cryptographic Failures
- **Location:** `services/api/settings.yaml:5`
- **Remediation:** Allow only TLS 1.2 and 1.3 with modern cipher suites, and use keys of adequate strength (RSA or DH of 2048 bits or more, AES-128 or more). Set the minimum protocol version in one shared configuration and check it in CI.

### CK-2026-027: Data from a request parameter reaches a file path (fs.createReadStream)

- **Severity:** high · **Risk:** 20 (critical) · **Confidence:** high
- **CWE:** CWE-22 · **OWASP:** A01:2021 Broken Access Control
- **Location:** `services/web/exporter.js:9`
- **Remediation:** Resolve the final path and reject it unless it lies inside an allow-listed base directory; prefer opaque identifiers mapped server-side to file names.
- **Model assessment:** Confirmed vulnerable (mock-1, ledger entry #​27)

### CK-2026-028: Data from a request parameter reaches an outbound request (fetch)

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** high
- **CWE:** CWE-918 · **OWASP:** A10:2021 Server-Side Request Forgery (SSRF)
- **Location:** `services/web/payments.js:18`
- **Remediation:** Validate the destination against an allow-list of hosts and schemes and block private, loopback and link-local address ranges after DNS resolution.
- **Model assessment:** Confirmed vulnerable (mock-1, ledger entry #​25)

### CK-2026-029: A record is looked up by an identifier from the request, and nothing compares its owner with the caller.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** medium
- **CWE:** CWE-639 · **OWASP:** A01:2021 Broken Access Control
- **Location:** `services/api/handlers.py:34`
- **Remediation:** Scope every lookup to the authenticated principal (for example WHERE owner_id = current_user) and return 404 for records the caller does not own.
- **Model assessment:** Confirmed vulnerable (mock-1, ledger entry #​19)

### CK-2026-030: Nothing checks who is calling this route, although most routes registered with it have such a check.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** medium
- **CWE:** CWE-862 · **OWASP:** A01:2021 Broken Access Control
- **Location:** `services/api/handlers.py:39`
- **Remediation:** Add the authentication and authorisation guard used elsewhere in the service to this route, defaulting to deny.
- **Model assessment:** Undecided, needs human review (mock-1, ledger entry #​13)
- **How the model voted:** 2 of 2 runs: not vulnerable; a second look repeated the dismissal but cited no line that supports it

### CK-2026-031: A record is looked up by an identifier from the request, and nothing compares its owner with the caller.

- **Severity:** high · **Risk:** 16 (high) · **Confidence:** medium
- **CWE:** CWE-639 · **OWASP:** A01:2021 Broken Access Control
- **Location:** `services/api/handlers.py:99`
- **Remediation:** Scope every lookup to the authenticated principal (for example WHERE owner_id = current_user) and return 404 for records the caller does not own.
- **Model assessment:** Confirmed vulnerable (mock-1, ledger entry #​17)

### CK-2026-032: Vulnerable dependency: Jinja2 2.10 (CVE-2019-10906, CVE-2020-28493, CVE-2024-22195)

- **Severity:** high · **Risk:** 12 (high) · **Confidence:** low
- **CWE:** CWE-1395, CWE-400, CWE-79 · **OWASP:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection
- **Location:** `services/api/requirements.txt:3`
- **Remediation:** Upgrade the component to a version that fixes the published vulnerability, or remove it if it is not needed. Run software composition analysis in CI, keep an SBOM and automate dependency updates.

### CK-2026-033: A password is hashed with an algorithm that is broken or far too fast.

- **Severity:** high · **Risk:** 12 (high) · **Confidence:** low
- **CWE:** CWE-327 · **OWASP:** A02:2021 Cryptographic Failures
- **Location:** `services/api/security.py:15`
- **Remediation:** Hash passwords with a slow, salted, memory-hard function such as Argon2id, scrypt or bcrypt, and migrate existing hashes on next login.
- **Model assessment:** Confirmed vulnerable (mock-1, ledger entry #​21)
- **How the model voted:** 2 of 2 runs: vulnerable; a second look from the other side agreed

### CK-2026-034: A block cipher is given a fixed initialisation vector instead of a random one.

- **Severity:** high · **Risk:** 12 (high) · **Confidence:** low
- **CWE:** CWE-329 · **OWASP:** A02:2021 Cryptographic Failures
- **Location:** `services/api/security.py:27`
- **Remediation:** Generate a fresh random IV (or nonce) for every encryption with a CSPRNG and store it alongside the ciphertext.
- **Model assessment:** Assessed not vulnerable (mock-1, ledger entry #​39)
- **How the model voted:** a second look was wanted, but a limit or a failed request left it out

### CK-2026-035: Vulnerable dependency: lodash 4.17.15 (CVE-2021-23337, CVE-2020-8203, CVE-2020-28500)

- **Severity:** high · **Risk:** 12 (high) · **Confidence:** low
- **CWE:** CWE-1395, CWE-77, CWE-94, CWE-1321, CWE-1333 · **OWASP:** A06:2021 Vulnerable and Outdated Components, A03:2021 Injection, A08:2021 Software and Data Integrity Failures
- **Location:** `services/web/package.json:8`
- **Remediation:** Upgrade the component to a version that fixes the published vulnerability, or remove it if it is not needed. Run software composition analysis in CI, keep an SBOM and automate dependency updates.

### CK-2026-036: Vulnerable dependency: axios 0.21.0 (CVE-2021-3749, CVE-2020-28168)

- **Severity:** high · **Risk:** 12 (high) · **Confidence:** low
- **CWE:** CWE-1395, CWE-1333, CWE-918 · **OWASP:** A06:2021 Vulnerable and Outdated Components, A10:2021 Server-Side Request Forgery (SSRF)
- **Location:** `services/web/package.json:9`
- **Remediation:** Upgrade the component to a version that fixes the published vulnerability, or remove it if it is not needed. Run software composition analysis in CI, keep an SBOM and automate dependency updates.

### CK-2026-037: Vulnerable dependency: jsonwebtoken 8.5.1 (CVE-2022-23529)

- **Severity:** high · **Risk:** 12 (high) · **Confidence:** low
- **CWE:** CWE-1395, CWE-287 · **OWASP:** A06:2021 Vulnerable and Outdated Components, A07:2021 Identification and Authentication Failures
- **Location:** `services/web/package.json:10`
- **Remediation:** Upgrade the component to a version that fixes the published vulnerability, or remove it if it is not needed. Run software composition analysis in CI, keep an SBOM and automate dependency updates.

### CK-2026-038: The workflow grants write-all permissions to the token.

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** high
- **CWE:** CWE-250 · **OWASP:** A05:2021 Security Misconfiguration
- **Location:** `.github/workflows/ci.yml:5`
- **Remediation:** Run the component as a non-root user, drop the privileged flag and host mounts, and grant only the Linux capabilities it needs. Enforce least privilege with admission policies (for example Pod Security Standards) and image linting in CI.

### CK-2026-039: The container runs as root (no non-root USER in the final stage).

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** high
- **CWE:** CWE-250 · **OWASP:** A05:2021 Security Misconfiguration
- **Location:** `deploy/Dockerfile:1`
- **Remediation:** Run the component as a non-root user, drop the privileged flag and host mounts, and grant only the Linux capabilities it needs. Enforce least privilege with admission policies (for example Pod Security Standards) and image linting in CI.

### CK-2026-040: ADD fetches a remote URL with no integrity check; use COPY plus a verified download.

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** high
- **CWE:** CWE-494 · **OWASP:** A08:2021 Software and Data Integrity Failures
- **Location:** `deploy/Dockerfile:3`
- **Remediation:** Verify a pinned checksum or signature before running anything that is downloaded (for example COPY a vendored file, or ADD with --checksum), and fetch build inputs from a controlled internal mirror.

### CK-2026-041: Service 'api' shares the host network namespace.

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** high
- **CWE:** CWE-668 · **OWASP:** A01:2021 Broken Access Control
- **Location:** `deploy/docker-compose.yml:5`
- **Remediation:** Restrict the resource to the network and principals that need it: make the database private, deny public access by default, and reach it through private networking or a bastion. Define the exposure in reviewed infrastructure as code.

### CK-2026-042: Pod security context runs as UID 0.

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** high
- **CWE:** CWE-250 · **OWASP:** A05:2021 Security Misconfiguration
- **Location:** `deploy/k8s/api.yaml:25`
- **Remediation:** Run the component as a non-root user, drop the privileged flag and host mounts, and grant only the Linux capabilities it needs. Enforce least privilege with admission policies (for example Pod Security Standards) and image linting in CI.

### CK-2026-043: Database 'ledger' storage is not encrypted.

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** high
- **CWE:** CWE-311 · **OWASP:** A04:2021 Insecure Design
- **Location:** `infra/main.tf:18`
- **Remediation:** Turn on encryption at rest for the database, bucket or volume with a managed key (for example a KMS key), and use TLS for every connection that carries the data. Make encryption the default in the infrastructure modules so a new resource cannot be created without it.

### CK-2026-044: CORS allows every origin ('*'); any website can call this API from a user's browser.

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** high
- **CWE:** CWE-942 · **OWASP:** A05:2021 Security Misconfiguration
- **Location:** `services/api/settings.yaml:3`
- **Remediation:** Replace the wildcard with an explicit list of the origins that need the API, do not reflect the Origin header back unchecked, and do not combine credentials with a broad origin. Keep the allow-list per environment in configuration.

### CK-2026-045: Vulnerable dependency: express 4.16.0 (CVE-2024-29041, CVE-2024-43796)

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** high
- **CWE:** CWE-1395, CWE-601, CWE-79 · **OWASP:** A06:2021 Vulnerable and Outdated Components, A01:2021 Broken Access Control, A03:2021 Injection
- **Location:** `services/web/package.json:7`
- **Remediation:** Upgrade the component to a version that fixes the published vulnerability, or remove it if it is not needed. Run software composition analysis in CI, keep an SBOM and automate dependency updates.

### CK-2026-046: Data from a request parameter reaches HTML output (res.send)

- **Severity:** medium · **Risk:** 15 (high) · **Confidence:** high
- **CWE:** CWE-79 · **OWASP:** A03:2021 Injection
- **Location:** `services/web/renderer.js:18`
- **Remediation:** Encode output for its HTML context (or use a template engine with auto-escaping) and never send raw request data with res.send or equivalent.
- **Model assessment:** Assessed not vulnerable (mock-1, ledger entry #​37)
- **How the model voted:** a second look was wanted, but a limit or a failed request left it out

### CK-2026-047: RUN pipes a download straight into a shell without integrity verification.

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** medium
- **CWE:** CWE-494 · **OWASP:** A08:2021 Software and Data Integrity Failures
- **Location:** `deploy/Dockerfile:4`
- **Remediation:** Verify a pinned checksum or signature before running anything that is downloaded (for example COPY a vendored file, or ADD with --checksum), and fetch build inputs from a controlled internal mirror.

### CK-2026-048: Hard-coded credential (masked preview ad****** (12 chars), entropy 3.08 bits per character).

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** medium
- **CWE:** CWE-798 · **OWASP:** A07:2021 Identification and Authentication Failures
- **Location:** `deploy/docker-compose.yml:9`
- **Remediation:** Remove the credential from source code and version history, rotate it immediately, and load secrets at run time from a secrets manager or the environment. Add secret scanning to the pre-commit hooks and CI so a new secret is caught before it is pushed.

### CK-2026-049: Hard-coded credential (masked preview hu****** (14 chars), entropy 2.81 bits per character).

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** medium
- **CWE:** CWE-798 · **OWASP:** A07:2021 Identification and Authentication Failures
- **Location:** `services/api/config.py:19`
- **Remediation:** Remove the credential from source code and version history, rotate it immediately, and load secrets at run time from a secrets manager or the environment. Add secret scanning to the pre-commit hooks and CI so a new secret is caught before it is pushed.

### CK-2026-050: Debug mode is enabled; it exposes stack traces and interactive consoles in production.

- **Severity:** medium · **Risk:** 12 (high) · **Confidence:** medium
- **CWE:** CWE-489 · **OWASP:** A05:2021 Security Misconfiguration
- **Location:** `services/api/settings.yaml:2`
- **Remediation:** Turn debug mode off outside development (for example debug: false or FLASK_DEBUG=0), take the setting from the environment rather than the code, and serve generic error pages so stack traces and the interactive console do not reach users.

### CK-2026-051: Nothing checks who is calling this route, although most routes registered with it have such a check.

- **Severity:** medium · **Risk:** 9 (medium) · **Confidence:** low
- **CWE:** CWE-862 · **OWASP:** A01:2021 Broken Access Control
- **Location:** `services/web/routes.js:13`
- **Remediation:** Add the authentication and authorisation guard used elsewhere in the service to this route, defaulting to deny.
- **Model assessment:** Confirmed vulnerable (mock-1, ledger entry #​33)
- **How the model voted:** 2 of 2 runs: vulnerable; a second look from the other side agreed

### CK-2026-052: Nothing checks who is calling this route, although most routes registered with it have such a check.

- **Severity:** medium · **Risk:** 9 (medium) · **Confidence:** low
- **CWE:** CWE-862 · **OWASP:** A01:2021 Broken Access Control
- **Location:** `services/web/routes.js:14`
- **Remediation:** Add the authentication and authorisation guard used elsewhere in the service to this route, defaulting to deny.
- **Model assessment:** Undecided, needs human review (mock-1, ledger entry #​29)
- **How the model voted:** 2 of 2 runs: not vulnerable; a second look repeated the dismissal but cited no line that supports it

### CK-2026-053: Base image uses the floating 'latest' tag or no tag, so builds are not reproducible and may pull an unreviewed image.

- **Severity:** low · **Risk:** 8 (medium) · **Confidence:** high
- **CWE:** CWE-1104 · **OWASP:** A06:2021 Vulnerable and Outdated Components
- **Location:** `deploy/Dockerfile:1`
- **Remediation:** Pin the component to a reviewed version or image digest instead of a floating tag such as latest, and replace components that are no longer maintained.

### CK-2026-054: Container 'api' has no resource limits.

- **Severity:** low · **Risk:** 8 (medium) · **Confidence:** high
- **CWE:** CWE-770 · **OWASP:** n/a
- **Location:** `deploy/k8s/api.yaml:21`
- **Remediation:** Bound every resource an attacker can drive: limit request and upload sizes, decompressed archive sizes and entry counts, use regular expressions without nested quantifiers (or a linear-time engine) on untrusted input, and set time-outs and rate limits.

### CK-2026-055: Container 'api' uses a floating image tag.

- **Severity:** low · **Risk:** 8 (medium) · **Confidence:** high
- **CWE:** CWE-1104 · **OWASP:** A06:2021 Vulnerable and Outdated Components
- **Location:** `deploy/k8s/api.yaml:22`
- **Remediation:** Pin the component to a reviewed version or image digest instead of a floating tag such as latest, and replace components that are no longer maintained.

### CK-2026-056: Hard-coded credential: Razorpay key ID (masked preview rz****** (23 chars), entropy 4.26 bits per character).

- **Severity:** low · **Risk:** 8 (medium) · **Confidence:** high
- **CWE:** CWE-798 · **OWASP:** A07:2021 Identification and Authentication Failures
- **Location:** `services/web/config.js:10`
- **Remediation:** Remove the credential from source code and version history, rotate it immediately, and load secrets at run time from a secrets manager or the environment. Add secret scanning to the pre-commit hooks and CI so a new secret is caught before it is pushed.

### CK-2026-057: Action reference in job 'build' is not pinned to a commit SHA, so a moved tag changes what runs.

- **Severity:** low · **Risk:** 8 (medium) · **Confidence:** medium
- **CWE:** CWE-829 · **OWASP:** A08:2021 Software and Data Integrity Failures
- **Location:** `.github/workflows/ci.yml:10`
- **Remediation:** Do not check out or run untrusted pull-request code in a privileged workflow (pull_request_target, secrets, a write token). Pin every third-party action to a full commit SHA and give the job token the least permissions it needs.

### CK-2026-058: Action reference in job 'build' is not pinned to a commit SHA, so a moved tag changes what runs.

- **Severity:** low · **Risk:** 8 (medium) · **Confidence:** medium
- **CWE:** CWE-829 · **OWASP:** A08:2021 Software and Data Integrity Failures
- **Location:** `.github/workflows/ci.yml:15`
- **Remediation:** Do not check out or run untrusted pull-request code in a privileged workflow (pull_request_target, secrets, a write token). Pin every third-party action to a full commit SHA and give the job token the least permissions it needs.


</details>

## Privacy attestation

- Privacy level: L3; provider mock / mock-1
- Ledger entries: 40; sent 20, blocked 0
- Ledger head: `386bc58c69b1fad0f6a76a976efd3d090a20c9d744744f87cf14e6426b89ea59`; chain verified: every entry links to its predecessor and its hash recomputes; checked with the ledger's key
- Zero-leak check: 31 listed terms searched in every ledger payload: no occurrence
