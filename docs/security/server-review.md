# Server review

A self-assessment of the REST API and dashboard server against the [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/) 5.0.0, levels 1 and 2, made for issue #290 on 24 December 2026 by the people who build it. No independent party has reviewed the server, and this page is not a certificate. The items are paraphrased: read the standard for their exact words. The standard is published by the OWASP Foundation under CC BY-SA 4.0.

**How to read a result.** *Pass*: the control is there, and the evidence names a test that fails without it, or says what was read. *Fail*: it is missing, or weaker than the item asks. *Not assessed*: nobody has checked it, or it depends on the way you deploy the server. *Not applicable*: the server has no such function. A test (`tests/unit/repo/test_server_review.py`) checks that each of the 253 items stands here once and that every named test exists; it cannot check the judgement.

Two suites carry most of the weight and grow with the server:

- **Who may do what.** `tests/security/authz_matrix.yaml` lists every route with its permission and scope. `test_server_authz.py` fails when a route is missing from it, and calls every route as every role, without a session, and as administrators of other organisations.
- **What people can point the server at.** `test_server_targets.py` lists every request field that holds an address, a path or a reference, tries hostile values in each, and fails when a new field of that kind has no test.

## What does not pass

| Item | What is missing | What to do until then |
|---|---|---|
| 3.3.1, 3.3.3 | The session cookie has no `__Host-` prefix, because the server also runs over plain HTTP on one machine, where a browser refuses such a cookie. It is `Secure` over HTTPS and names no domain. | Give the server a host name of its own. |
| 3.4.1 | Over HTTPS the server asks browsers for HTTPS for one year, for its own host only, not for the subdomains. | Set the header with `includeSubDomains` at your proxy, if every subdomain has HTTPS. |
| 5.4.3 | Uploaded archives are not scanned for malware. The code in them is read and never run, and no route hands an archive out again. | Scan archives before you upload them if your policy asks for it. |
| 6.1.2, 6.2.4, 6.2.11, 6.2.12 | A new password is checked for its length (10 to 256 characters) and against one published former default, not against lists of common, breached or organisation-specific passwords. | Use single sign-on, or generated passwords. |
| 6.2.8 | Spaces at either end of a password are dropped. | None needed; it costs no strength that counts. |
| 6.3.2 | The first administrator is called `admin` unless you name another. Its password is random or yours, and a random one must be changed at the first sign-in. | Create personal accounts and disable this one. |
| 6.3.3 | A sign-in with a password asks for no second factor. | Sign in through your identity provider, which can ask for one, and keep one local account for emergencies. |
| 7.1.1, 7.3.1 | A session ends after 12 hours, whether it is used or not. There is no shorter limit for an idle one, and no analysis that says why. | Sign out, or leave "Stay signed in when I close the browser" unticked and close the browser. |
| 7.1.2 | The number of sessions of one account is neither limited nor documented as unlimited elsewhere. | An administrator can end all sessions of an account. |
| 7.5.1 | Changing one's own e-mail address does not ask for the password again. The address signs nobody in and recovers no password. | |
| 7.5.2 | People cannot list their open sessions. A password change ends all the others. | Change the password when a session may have been taken. |
| 11.1.1 | There is no key management policy after a published standard. [Secrets at rest](secrets-at-rest.md) says which keys exist and how to keep and replace them. | |
| 11.4.4 | The passphrase of a vault is stretched with a third of the work that today's guidance asks for passwords. | Use a long random passphrase, as the server does when it makes one. |
| 13.3.1 | A server that is given no keys keeps its own beside the data. | Give it keys from your secret store and set `CODEKAVACH_SERVER_REQUIRE_EXTERNAL_KEYS=1` ([guide](../guide/deploy.md#keep-the-keys-away-from-the-data)). |
| 16.1.1 | There is no inventory of what is logged where, in one place. | |
| 16.4.3 | The server does not send its log or audit trail to another system. | Collect the container's output, and export the audit trail through `GET /audit`. |

## Encoding, sanitising and memory (V1)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 1.1.1, 1.1.2 | Decode input once and first; encode output last, for the place it goes to | Pass | FastAPI decodes once, before validation. `test_output_escaping_matrix.py` for reports |
| 1.2.1, 1.2.2, 1.2.3 | Encode for HTML, addresses and JSON; no `javascript:` links | Pass | `test_output_escaping_matrix.py`, `test_server_targets.py::test_a_link_to_terms_is_a_web_page` |
| 1.2.4 | No query built from input | Pass | Read: every query is a SQLAlchemy expression, and `text()` takes constants and bound values only |
| 1.2.5 | No command built from input | Pass | `test_server_targets.py::test_a_ref_is_never_an_option_of_git`; every process is started from a list, without a shell |
| 1.2.6, 1.2.7, 1.2.8 | LDAP, XPath and LaTeX injection | Not applicable | None of the three is used |
| 1.2.9 | Escape input used in a regular expression | Not assessed | |
| 1.3.1 | Sanitise HTML from editors | Not applicable | No field takes HTML |
| 1.3.2 | No `eval` on input | Pass | Read: neither `eval` nor `exec` occurs in the package |
| 1.3.3, 1.3.5, 1.3.7 | Sanitise before a dangerous context; no templates from input | Pass | `test_output_escaping_matrix.py`; the templates ship with the package |
| 1.3.4 | Sanitise SVG from users | Not applicable | No route takes or shows one |
| 1.3.6 | No server-side request forgery | Pass | `test_server_targets.py::test_a_clone_address_that_leads_inside_is_refused`, `test_server_targets.py::test_a_provider_address_inside_is_refused`, `test_server_targets.py::test_the_address_is_judged_again_when_the_scan_clones`. Git resolves a listed host name once more after the check |
| 1.3.8, 1.3.9, 1.3.11 | JNDI, memcache and mail injection | Not applicable | None of the three is used |
| 1.3.10 | No format strings from input | Not assessed | |
| 1.4.1, 1.4.2, 1.4.3 | Memory safety and integer overflow | Not assessed | The server is Python; its native libraries were not examined |
| 1.5.1 | XML parsers resolve no external entities | Pass | `test_hostile_inputs.py` and the parser settings read; no route of the server takes XML except code to scan |
| 1.5.2 | Deserialise safely | Pass | Read: input is JSON or TOML checked by a schema; `pickle` is not used |

## Validation and business logic (V2)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 2.1.1, 2.1.3 | Document the rules and limits of input | Pass | [REST API](../reference/rest-api.md) and the schema at `/api/openapi.json` |
| 2.1.2, 2.2.3 | Document and check values that belong together | Not assessed | |
| 2.2.1, 2.2.2 | Validate on the server, against a list or pattern | Pass | Every body is a pydantic model; `test_server_targets.py::test_every_address_and_path_of_the_api_has_a_test` |
| 2.3.1, 2.3.2, 2.3.4 | Steps in order, limits kept, no double booking | Not assessed | |
| 2.3.3 | A change happens whole or not at all | Pass | `test_server_links_and_vault.py::test_bulk_triage_is_all_or_nothing`; one transaction for each request |
| 2.4.1 | Resist automated misuse | Pass | `test_server_probes_and_limits.py::test_requests_over_the_limit_get_429_with_retry_after`, `test_server_hardening.py::test_one_person_cannot_fill_the_queue_of_reports` |

## Web front end (V3)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 3.2.1 | Content is not shown in the wrong context | Pass | `test_server_static.py::test_the_pages_carry_exactly_this_policy`; a report opens as a download, or sandboxed in the preview |
| 3.2.2 | Text is shown as text | Pass | React escapes; the content policy allows no inline script |
| 3.3.1, 3.3.3 | `Secure`, and the `__Host-` prefix | Fail | Above |
| 3.3.2, 3.3.4 | `SameSite` and `HttpOnly` | Pass | `test_server_cookie_sessions.py::test_a_browser_is_never_told_its_token`, `test_server_cookie_sessions.py::test_cookies_are_secure_when_people_use_https` |
| 3.4.1 | HTTPS remembered for a year, subdomains included | Fail | Above |
| 3.4.2 | No open cross-origin access | Pass | Read: the server sends no `Access-Control-Allow-Origin`, except to the development page of the dashboard on the same machine when `CODEKAVACH_DEV=1` is set |
| 3.4.3, 3.4.4, 3.4.5, 3.4.6 | Content policy, `nosniff`, referrer policy, no framing | Pass | `test_server_static.py::test_the_pages_carry_exactly_this_policy`, `test_api_docs.py::test_every_page_of_the_server_has_a_policy_that_names_only_this_origin` |
| 3.5.1, 3.5.3 | No forged request from another site; changes use POST, PUT, PATCH or DELETE | Pass | `test_server_cookie_sessions.py::test_cookie_session_needs_the_csrf_token_to_change_anything`, `test_server_cookie_sessions.py::test_the_csrf_value_belongs_to_one_session` |
| 3.5.2 | Requests that rely on a CORS preflight | Not applicable | The server relies on its own token |
| 3.5.4 | A host name for each application | Not assessed | Your deployment |
| 3.5.5 | Messages between windows are checked | Pass | Read: the dashboard uses no `postMessage`; its tabs talk over a channel of the same origin |
| 3.7.1 | No outdated client technology | Pass | Read: HTML, CSS and JavaScript only |
| 3.7.2 | Redirects to other hosts only to known ones | Pass | `test_oidc.py::test_discovery_must_name_the_configured_issuer`; the server redirects to the configured identity provider and to itself |

## API (V4)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 4.1.1 | The content type fits the content | Not assessed | |
| 4.1.2 | The API does not redirect from HTTP to HTTPS | Not assessed | The server redirects neither way; your proxy decides |
| 4.1.3 | People cannot set the headers of a proxy | Pass | `test_server_hardening.py::test_only_a_named_proxy_says_whom_a_request_stands_for` |
| 4.2.1 | One view of where a message ends | Not assessed | |
| 4.3.1, 4.3.2, 4.4.1, 4.4.2, 4.4.3, 4.4.4 | GraphQL and WebSocket | Not applicable | Neither is used; progress comes as server-sent events |

## Files (V5)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 5.1.1 | Document the types and sizes of uploads | Pass | [REST API](../reference/rest-api.md); `GET /intake` states them |
| 5.2.1, 5.2.3 | Limit the size, also unpacked, and the number of files | Pass | `test_server_intake.py::test_the_upload_limit_it_states_is_the_one_applied`, `test_intake.py::test_hostile_archives_are_refused` |
| 5.2.2 | Check that the content fits the name | Pass | `test_intake.py::test_a_non_archive_is_refused` |
| 5.3.1, 5.3.2 | Uploads are not run; paths are not taken from their names | Pass | `test_server_targets.py::test_an_upload_writes_only_its_own_file`, `test_server_targets.py::test_a_link_in_a_directory_brings_nothing_from_outside` |
| 5.4.1, 5.4.2 | Downloads carry a name of the server's choice | Pass | Read: names are built from identifiers and a project name cut to letters, digits and dashes |
| 5.4.3 | Scan for malware | Fail | Above |

## Authentication (V6)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 6.1.1, 6.1.3 | Document the limits and the ways to sign in | Pass | [Administrator guide](../guide/admin-guide.md#2-users-and-roles), [deployment guide](../guide/deploy.md) |
| 6.1.2, 6.2.4, 6.2.11, 6.2.12 | Refuse common, breached and context-specific passwords | Fail | Above |
| 6.2.1, 6.2.5, 6.2.9 | At least 8 characters, at least 64 allowed, no composition rules | Pass | Read: 10 to 256 characters, nothing else is asked |
| 6.2.2, 6.2.3 | People change their password, with the current one | Pass | `test_server_accounts.py::test_change_own_password_keeps_this_session_and_ends_the_others` |
| 6.2.6, 6.2.7 | Masked fields that allow pasting | Pass | Read in the dashboard's source |
| 6.2.8 | Check the password as it was typed | Fail | Above |
| 6.2.10 | No forced change at intervals | Pass | Read: there is none |
| 6.3.1 | Resist guessing | Pass | `test_login_throttle.py::test_one_account_is_guessed_a_bounded_number_of_times_from_everywhere`, `test_server_hardening.py::test_wrong_guesses_elsewhere_do_not_block_the_administrator` |
| 6.3.2 | No default accounts | Fail | Above |
| 6.3.3 | A second factor | Fail | Above |
| 6.3.4 | No undocumented way in | Pass | `test_server_authz.py` lists every route |
| 6.4.1 | First passwords are random and do not last | Pass | `test_first_admin.py`: the generated one must be changed at the first sign-in |
| 6.4.2 | No secret questions | Pass | Read: there are none |
| 6.4.3 | A safe way to replace a forgotten password | Pass | An administrator sets a temporary one; `codekavach admin` on the server's own machine does it for the last administrator |
| 6.4.4, 6.5.1, 6.5.2, 6.5.3, 6.5.4, 6.5.5, 6.6.1, 6.6.2, 6.6.3 | Second factors, codes and their recovery | Not applicable | The server has none (6.3.3) |
| 6.8.1 | One identity provider cannot speak for another | Pass | `test_server_oidc.py::test_sign_in_links_the_identity_and_refuses_a_bad_state`: an account is linked by issuer and subject |
| 6.8.2 | Signatures of assertions are checked | Pass | `test_oidc.py::test_each_failed_check_has_its_own_reason` |
| 6.8.3 | SAML assertions are used once | Not applicable | No SAML |
| 6.8.4 | Check the strength of the sign-in at the provider | Not assessed | The server does not read `acr` or `amr`; set the rule at the provider |

## Sessions (V7)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 7.1.1, 7.3.1 | A limit for idle sessions, with reasons | Fail | Above |
| 7.1.2 | A documented number of sessions | Fail | Above |
| 7.1.3, 7.6.1 | Document how sessions here and at the provider end | Not assessed | Signing out here does not sign out there |
| 7.2.1, 7.2.2, 7.2.3 | Random tokens, checked on the server | Pass | `test_auth_and_events.py::test_tokens_store_only_a_hash_and_stop_after_revocation`; 256 random bits |
| 7.2.4 | A new token at each sign-in, and the old one ends | Pass | `test_server_cookie_sessions.py::test_signing_in_again_ends_the_former_session_of_the_browser` |
| 7.3.2 | An absolute lifetime | Pass | `test_auth_and_events.py::test_expired_tokens_fail`; 12 hours |
| 7.4.1, 7.4.2, 7.4.5 | Sessions end at sign-out, with the account, and when an administrator says so | Pass | `test_server_api.py::test_login_me_logout`, `test_server_cookie_sessions.py::test_cookies_of_an_ended_session_are_taken_back` |
| 7.4.3 | A new password ends the other sessions | Pass | `test_server_accounts.py::test_change_own_password_keeps_this_session_and_ends_the_others` |
| 7.4.4 | Sign-out is easy to find | Pass | In the account menu of every page |
| 7.5.1 | Ask for the password before sensitive changes | Fail | Above |
| 7.5.2 | People see and end their sessions | Fail | Above |
| 7.6.2 | No session without an action of the person | Pass | Read: single sign-on starts from a button |

## Authorisation (V8)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 8.1.1 | Document who may do what | Pass | `authz_matrix.yaml`, [REST API](../reference/rest-api.md), [ADR-0014](../adr/0014-server-roles-are-held-per-organisation.md), [ADR-0042](../adr/0042-restricted-projects.md) |
| 8.1.2, 8.2.3 | The same for single fields | Not assessed | |
| 8.2.1, 8.2.2, 8.3.1 | Each function and each row is checked, on the server | Pass | `test_server_authz.py`, every route and role |
| 8.4.1 | One organisation cannot reach another | Pass | `test_server_authz.py::test_another_organisations_rows_are_neither_shown_nor_changed`; on PostgreSQL also row-level security, `test_server_postgres.py` |

## Tokens, OAuth and OpenID Connect (V9, V10)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 9.1.1, 9.1.2, 9.1.3, 9.2.1, 9.2.2, 9.2.3 | Signature, algorithm, key source, time, type and audience of a token | Pass | `test_oidc.py::test_each_failed_check_has_its_own_reason`, `test_oidc.py::test_clock_skew_and_domain_rules`, `test_server_links_and_vault.py::test_a_signed_link_works_once_and_refuses_tampering` |
| 9.2.4 | Tokens for several audiences name theirs | Not applicable | The server issues none |
| 10.1.1, 10.1.2, 10.2.1 | Tokens stay on the server; state and PKCE | Pass | `test_server_oidc.py::test_sign_in_links_the_identity_and_refuses_a_bad_state`; the browser gets the server's own cookie only |
| 10.2.2 | No mix-up between providers | Pass | Each provider has its own callback address and state cookie |
| 10.3.1, 10.3.2, 10.3.3, 10.3.4 | Resource server | Not applicable | The API accepts its own tokens only |
| 10.4.1, 10.4.2, 10.4.3, 10.4.4, 10.4.5, 10.4.6, 10.4.7, 10.4.8, 10.4.9, 10.4.10, 10.4.11 | Authorisation server | Not applicable | The server is a client |
| 10.5.1, 10.5.2, 10.5.3, 10.5.4 | Nonce, subject, issuer and audience | Pass | `test_oidc.py::test_each_failed_check_has_its_own_reason`, `test_oidc.py::test_discovery_must_name_the_configured_issuer` |
| 10.5.5 | Back-channel sign-out | Not applicable | Not offered |
| 10.6.1, 10.6.2, 10.7.1, 10.7.2, 10.7.3 | OpenID provider and consent | Not applicable | The server is neither |

## Cryptography (V11)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 11.1.1 | A key management policy | Fail | Above |
| 11.1.2 | An inventory of cryptography | Not assessed | [Secrets at rest](secrets-at-rest.md) lists the keys; certificates and algorithms are not all listed |
| 11.2.1, 11.2.3, 11.3.1, 11.3.2, 11.3.3 | Known libraries, 128 bits or more, authenticated encryption | Pass | `test_vault.py::test_a_record_is_bound_to_its_associated_data`; AES-256-GCM of the `cryptography` package |
| 11.2.2 | Algorithms can be replaced | Not assessed | Stored forms carry a version |
| 11.4.1, 11.4.3 | Approved hash functions | Pass | Read: the server uses SHA-256 and HMAC-SHA-256. The scanner computes one SHA-1, to recognise the fingerprint another secret scanner reports; nothing is protected by it |
| 11.4.2 | Passwords are stored with a slow hash | Pass | `test_auth_and_events.py::test_a_password_hash_costs_what_the_published_guidance_asks_for` |
| 11.4.4 | Keys from passwords take enough work | Fail | Above |
| 11.5.1 | Random values from a safe source | Pass | Read: `secrets` for every token, key and nonce prefix; `test_vault.py::test_a_restored_older_copy_repeats_no_nonce` |
| 11.6.1 | Approved signatures | Pass | Ed25519; `test_server_dashboard_api.py::test_manifest_and_attestation_verify_with_the_public_key_the_server_hands_out` |

## Communication and configuration (V12, V13)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 12.1.1, 12.1.2, 12.1.3, 12.2.1, 12.2.2 | TLS towards people | Not assessed | The server speaks HTTP behind your proxy, which holds the certificate |
| 12.3.1, 12.3.3, 12.3.4 | TLS between services | Not assessed | [Hosted mode](../deployment/hosted-mode.md#postgresql) says how to ask for it towards PostgreSQL |
| 12.3.2 | Certificates of others are checked | Pass | Read: no client turns the check off |
| 13.1.1 | Document every connection | Pass | [Network behaviour](../reference/cli-network-behaviour.md) |
| 13.2.1, 13.2.2, 13.2.3 | Own accounts with few rights between services | Not assessed | The [deployment guide](../guide/deploy.md) asks for a database role that is no superuser |
| 13.2.4, 13.2.5 | An allow-list of what the server talks to | Pass | `test_server_targets.py::test_only_a_listed_host_over_https_is_cloned`, `test_server_targets.py::test_a_provider_address_inside_is_refused` |
| 13.3.1 | Secrets in a secret store | Fail | Above |
| 13.3.2 | Few can read a secret | Pass | `test_key_refs.py::test_any_other_reference_is_refused`, `test_secrets_at_rest.py::test_every_file_of_the_server_is_closed_to_other_accounts` |
| 13.4.1 | No repository in the deployment | Not assessed | |
| 13.4.2 | No debug mode | Pass | `test_errors.py::test_other_errors_stay_internal`; no setting turns one on |
| 13.4.3 | No directory listing | Pass | `test_server_static.py::test_no_path_leaves_the_dashboard_folder` |
| 13.4.4 | No TRACE | Pass | `test_server_targets.py::test_trace_is_not_answered` |
| 13.4.5 | Documentation and monitoring are not open by accident | Pass | `test_api_docs.py::test_the_schema_is_for_signed_in_people`; the health routes are public on purpose and say no more than ready or not |

## Data, code and dependencies (V14, V15)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 14.1.1, 14.1.2, 14.2.4 | Classify the data and say how each class is protected | Not assessed | [Threat model](../THREAT_MODEL.md) and [secrets at rest](secrets-at-rest.md) cover parts of it |
| 14.2.1 | Nothing sensitive in an address | Pass | `test_server_api.py::test_a_token_in_the_address_opens_nothing_and_stays_out_of_the_access_log`; a download link carries a signature that works once |
| 14.2.2, 14.3.2 | Answers are not cached | Pass | `Cache-Control: no-store` on every answer of the API; `test_server_static.py::test_everything_but_a_hashed_asset_is_checked_with_the_server` |
| 14.2.3 | Nothing goes to third parties | Pass | `test_no_telemetry_deps.py`, `test_api_docs.py::test_the_external_request_scan_covers_the_page_and_the_bundle` |
| 14.3.1 | The browser forgets at sign-out | Pass | Read: the dashboard drops everything it read, also when the server cannot be reached |
| 14.3.3 | Nothing sensitive in the browser's storage | Pass | `ui/tests/session-cookie.test.tsx`; display preferences and the last project's identifier are kept |
| 15.1.1, 15.2.1 | Time limits for updates of dependencies, and keeping them | Not assessed | [Dependency policy](dependency-policy.md) |
| 15.1.2 | A bill of materials | Pass | Built for each release, [dependency policy](dependency-policy.md) |
| 15.1.3, 15.2.2 | Heavy work is known and bounded | Pass | [ADR-0022](../adr/0022-reports-render-away-from-the-request.md), `test_server_hardening.py::test_one_person_cannot_fill_the_queue_of_reports` |
| 15.2.3 | No test or sample functions in production | Not assessed | The sample project is off in the shipped deployments |
| 15.3.1 | Only the fields that are needed | Not assessed | |
| 15.3.2 | Redirects are not followed | Pass | `test_server_targets.py::test_git_follows_no_redirect_and_no_other_protocol` |
| 15.3.3 | No mass assignment | Pass | Every change goes through a model that lists its fields; `test_server_authz.py` |
| 15.3.4 | The caller's address cannot be made up | Pass | `test_server_hardening.py::test_only_a_named_proxy_says_whom_a_request_stands_for` |
| 15.3.5, 15.3.6, 15.3.7 | Strict types, prototype and parameter pollution | Not assessed | |

## Logging and errors (V16), WebRTC (V17)

| Items | What is asked | Result | Evidence |
|---|---|---|---|
| 16.1.1 | An inventory of logs | Fail | Above |
| 16.2.1, 16.2.2 | Who, what, when, in UTC | Pass | Read: each audit entry has the actor, action, resource, outcome, client address and a UTC time |
| 16.2.3, 16.2.4 | Logs go where the inventory says, in one format | Not assessed | |
| 16.2.5 | No secrets in a log | Pass | `test_secrets_at_rest.py::test_no_secret_is_left_in_a_file_a_log_a_report_or_an_answer`, `test_log_redaction.py` |
| 16.3.1, 16.3.2 | Sign-ins and refusals are recorded | Pass | `test_server_hardening.py::test_refusals_are_counted_not_listed_one_by_one` |
| 16.3.3, 16.3.4 | Other security events and failures | Not assessed | |
| 16.4.1 | No forged log lines | Not assessed | |
| 16.4.2 | The audit trail shows when it was changed | Pass | `test_auth_and_events.py::test_audit_chain_detects_an_edit`. Whoever can write the database can also write a whole new chain |
| 16.4.3 | Logs are sent elsewhere | Fail | Above |
| 16.5.1 | Errors say nothing about the inside | Pass | `test_errors.py::test_other_errors_stay_internal` |
| 16.5.2, 16.5.3 | A failure does not open anything | Pass | `test_fail_closed_pipeline.py`, `test_i4_fail_closed.py`: when a check cannot run, nothing is sent |
| 17.1.1, 17.2.1, 17.2.2, 17.2.3, 17.2.4, 17.3.1, 17.3.2 | WebRTC | Not applicable | Not used |
