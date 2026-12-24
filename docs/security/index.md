# Security

How CodeKavach protects the code it reviews, and how it protects itself.

- [Threat model](../THREAT_MODEL.md): assets, adversaries, trust boundaries and what the tool does
  not defend against.
- [Hostile input review](hostile-input-review.md): how the tool behaves when the code it scans is
  written to attack it.
- [Server review](server-review.md): the server against levels 1 and 2 of the OWASP ASVS, with what
  does not pass.
- [Secrets at rest](secrets-at-rest.md): where each key and token is kept, and what is encrypted.
- [Dependency policy](dependency-policy.md): how what we build from is pinned, audited and renewed.
- [Release sign-off](release-signoff.md): what two people check before a stable release.
- [Known limits](../about/known-limits.md) of the privacy design.

To report a vulnerability in CodeKavach itself, follow the
[security policy](../../SECURITY.md).
