# ADR-0048: The optional report libraries and how a PDF is signed

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | reporting maintainers |
| Issue | #292 |
| Affects | the extras `report-signing` and `report-docx-template` (new names beside those of ADR-0033), `codekavach.report.render.signing` and `docx`, the server images; I1 |

## Context and problem statement

`reporting.integrity.sign_pdf` and `reporting.docx.template` named two extras that no installation could install, so a client who set them got a report format that always failed. Can we ship what they need, under which licence, and what may signing a report tell a third party?

## Decision drivers

- A client's auditor expects a signature that a common PDF reader checks, and a client's own Word layout.
- The product is MIT; a copyleft library may not be mixed into it.
- Nothing about a review may leave the machine other than through the egress of the privacy layer.

## Considered options

1. Remove both settings. Rejected: the licences do not require it.
2. Sign with a time stamp of a public authority. Rejected as a default and as an option: the request tells a third party when somebody signed a report, and it is a connection outside the egress.
3. Two optional extras, a signature made from local data only. Chosen.

## Decision outcome

**Licences.** pyHanko and pyhanko-certvalidator are MIT, and so are oscrypto, asn1crypto, uritools and tzlocal; cryptography, lxml and aiohttp are BSD or Apache-2.0. docxtpl is LGPL-2.1-only. We import it unmodified through its public interface, it is a package of its own that the user can replace, and no wheel of ours contains it. The exception is recorded in `[tool.codekavach.licences.exceptions]`, like that of pyphen.

**Extras.** `report-signing` and `report-docx-template` are part of `all`, and both server images install them as ordinary packages.

**The signature.** PAdES (`ETSI.CAdES.detached`) with SHA-256, over the whole file, made last. The key and its certificate come from one PKCS#12 file behind a secret reference, its passphrase from another. Both settings are restricted to the operator's configuration, and a file inside the scanned project is refused.

**No connection.** The time in the signature is the clock of the machine. No time stamp, revocation list or certificate of an issuer is fetched. pyHanko brings aiohttp along for these; no code of ours imports it (import contract of I1), and a test signs a report with every connection refused.

**Never unsigned.** The key is tried before the PDF is made, and a PDF whose signature fails is not written. The format then fails with `missing_certificate`, `invalid_certificate`, `missing_optional_extra` or `signing_failed`.

## Consequences

- A signature shows who holds the key and that the file did not change. It does not prove when it was made, and it cannot be checked for revocation without the reader's own connection. Who needs a trusted time adds one to the signed file afterwards.
- A signed PDF differs from run to run, also with `SOURCE_DATE_EPOCH`.
- The Ed25519 signature on the integrity manifest (`signing_key_ref`) stays as it is and covers the signed PDF through its hash.
