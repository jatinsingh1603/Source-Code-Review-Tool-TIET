# Rule coverage

Generated from the shipped pack by `python -m codekavach.analysis.rules.coverage`;
do not edit by hand.

Pack `default` version 1.0.0: 151 rules. A category or weakness is
covered for a language when at least one rule of that language names it, or a weakness
of the category, in its metadata; the count is rules, not findings, and says nothing
about recall. A scan with
no finding in an uncovered row means the rules did not look, not that the code is safe.
The categories are those of the OWASP Top 10 of 2025, the weaknesses
those of the CWE Top 25 of 2026.

The names of the catalogue sources, sinks and sanitisers are the public names a sanitised payload keeps in clear. A private catalogue adds its names through `privacy.public_allowlist_extra`.

## Rules per language

| Language | Rules | Hotspots |
|---|---|---|
| python | 36 | 0 |
| javascript | 24 | 0 |
| typescript | 24 | 0 |
| java | 21 | 0 |
| go | 15 | 0 |
| php | 14 | 0 |
| csharp | 13 | 0 |
| ruby | 9 | 0 |
| kotlin | 8 | 0 |
| c | 11 | 0 |
| cpp | 11 | 0 |

## python

### OWASP Top 10 (2025)

| Category | Rules | Status |
|---|---|---|
| A01:2025 Broken Access Control | 3 | covered |
| A02:2025 Security Misconfiguration | 4 | covered |
| A03:2025 Software Supply Chain Failures | 0 | not covered |
| A04:2025 Cryptographic Failures | 9 | covered |
| A05:2025 Injection | 11 | covered |
| A06:2025 Insecure Design | 2 | covered |
| A07:2025 Authentication Failures | 2 | covered |
| A08:2025 Software or Data Integrity Failures | 3 | covered |
| A09:2025 Security Logging and Alerting Failures | 1 | covered |
| A10:2025 Mishandling of Exceptional Conditions | 0 | not covered |

### CWE Top 25 (2026)

| CWE | Weakness | Rules | Status |
|---|---|---|---|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 2 | covered |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 2 | covered |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 2 | covered |
| CWE-306 | Missing Authentication for Critical Functionality | 0 | not covered: needs the application's authentication design; a route without a check is CWE-862 |
| CWE-284 | Improper Access Control | 0 | not covered: a category weakness: rules map to CWE-862, CWE-863 and CWE-639 |
| CWE-94 | Improper Control of Generation of Code | 0 | not covered: no rule yet |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 1 | covered |
| CWE-502 | Deserialization of Untrusted Data | 2 | covered |
| CWE-416 | Use After Free | 0 | not applicable: a memory-safe language |
| CWE-862 | Missing Authorization | 0 | covered by the access-control analysis, not by a rule of the pack |
| CWE-20 | Improper Input Validation | 0 | not covered: a generic weakness: rules map to the specific class instead |
| CWE-787 | Out-of-bounds Write | 0 | not applicable: a memory-safe language |
| CWE-918 | Server-Side Request Forgery | 1 | covered |
| CWE-287 | Improper Authentication | 0 | not covered: no rule yet |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 1 | covered |
| CWE-122 | Heap-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | 0 | not covered: no rule yet |
| CWE-269 | Improper Privilege Management | 0 | not covered: no rule yet |
| CWE-121 | Stack-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-125 | Out-of-bounds Read | 0 | not applicable: a memory-safe language |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 0 | not covered: needs data classification; belongs to the redaction layer and the reasoning step |
| CWE-863 | Incorrect Authorization | 0 | not covered: no rule yet |
| CWE-693 | Protection Mechanism Failure | 0 | not covered: a pillar of the CWE hierarchy: rules map to the specific missing protection instead |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 0 | not covered: no rule yet |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | not applicable: a weakness of PHP |

## javascript

### OWASP Top 10 (2025)

| Category | Rules | Status |
|---|---|---|
| A01:2025 Broken Access Control | 3 | covered |
| A02:2025 Security Misconfiguration | 3 | covered |
| A03:2025 Software Supply Chain Failures | 0 | not covered |
| A04:2025 Cryptographic Failures | 5 | covered |
| A05:2025 Injection | 8 | covered |
| A06:2025 Insecure Design | 0 | not covered |
| A07:2025 Authentication Failures | 1 | covered |
| A08:2025 Software or Data Integrity Failures | 3 | covered |
| A09:2025 Security Logging and Alerting Failures | 1 | covered |
| A10:2025 Mishandling of Exceptional Conditions | 0 | not covered |

### CWE Top 25 (2026)

| CWE | Weakness | Rules | Status |
|---|---|---|---|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 3 | covered |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 1 | covered |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 1 | covered |
| CWE-306 | Missing Authentication for Critical Functionality | 0 | not covered: needs the application's authentication design; a route without a check is CWE-862 |
| CWE-284 | Improper Access Control | 0 | not covered: a category weakness: rules map to CWE-862, CWE-863 and CWE-639 |
| CWE-94 | Improper Control of Generation of Code | 0 | not covered: no rule yet |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 1 | covered |
| CWE-502 | Deserialization of Untrusted Data | 1 | covered |
| CWE-416 | Use After Free | 0 | not applicable: a memory-safe language |
| CWE-862 | Missing Authorization | 0 | covered by the access-control analysis, not by a rule of the pack |
| CWE-20 | Improper Input Validation | 0 | not covered: a generic weakness: rules map to the specific class instead |
| CWE-787 | Out-of-bounds Write | 0 | not applicable: a memory-safe language |
| CWE-918 | Server-Side Request Forgery | 1 | covered |
| CWE-287 | Improper Authentication | 0 | not covered: no rule yet |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 0 | not covered: no rule yet |
| CWE-122 | Heap-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | 0 | not covered: no rule yet |
| CWE-269 | Improper Privilege Management | 0 | not covered: no rule yet |
| CWE-121 | Stack-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-125 | Out-of-bounds Read | 0 | not applicable: a memory-safe language |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 0 | not covered: needs data classification; belongs to the redaction layer and the reasoning step |
| CWE-863 | Incorrect Authorization | 0 | not covered: no rule yet |
| CWE-693 | Protection Mechanism Failure | 0 | not covered: a pillar of the CWE hierarchy: rules map to the specific missing protection instead |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 0 | not covered: no rule yet |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | not applicable: a weakness of PHP |

## typescript

### OWASP Top 10 (2025)

| Category | Rules | Status |
|---|---|---|
| A01:2025 Broken Access Control | 3 | covered |
| A02:2025 Security Misconfiguration | 3 | covered |
| A03:2025 Software Supply Chain Failures | 0 | not covered |
| A04:2025 Cryptographic Failures | 5 | covered |
| A05:2025 Injection | 8 | covered |
| A06:2025 Insecure Design | 0 | not covered |
| A07:2025 Authentication Failures | 1 | covered |
| A08:2025 Software or Data Integrity Failures | 3 | covered |
| A09:2025 Security Logging and Alerting Failures | 1 | covered |
| A10:2025 Mishandling of Exceptional Conditions | 0 | not covered |

### CWE Top 25 (2026)

| CWE | Weakness | Rules | Status |
|---|---|---|---|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 3 | covered |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 1 | covered |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 1 | covered |
| CWE-306 | Missing Authentication for Critical Functionality | 0 | not covered: needs the application's authentication design; a route without a check is CWE-862 |
| CWE-284 | Improper Access Control | 0 | not covered: a category weakness: rules map to CWE-862, CWE-863 and CWE-639 |
| CWE-94 | Improper Control of Generation of Code | 0 | not covered: no rule yet |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 1 | covered |
| CWE-502 | Deserialization of Untrusted Data | 1 | covered |
| CWE-416 | Use After Free | 0 | not applicable: a memory-safe language |
| CWE-862 | Missing Authorization | 0 | covered by the access-control analysis, not by a rule of the pack |
| CWE-20 | Improper Input Validation | 0 | not covered: a generic weakness: rules map to the specific class instead |
| CWE-787 | Out-of-bounds Write | 0 | not applicable: a memory-safe language |
| CWE-918 | Server-Side Request Forgery | 1 | covered |
| CWE-287 | Improper Authentication | 0 | not covered: no rule yet |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 0 | not covered: no rule yet |
| CWE-122 | Heap-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | 0 | not covered: no rule yet |
| CWE-269 | Improper Privilege Management | 0 | not covered: no rule yet |
| CWE-121 | Stack-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-125 | Out-of-bounds Read | 0 | not applicable: a memory-safe language |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 0 | not covered: needs data classification; belongs to the redaction layer and the reasoning step |
| CWE-863 | Incorrect Authorization | 0 | not covered: no rule yet |
| CWE-693 | Protection Mechanism Failure | 0 | not covered: a pillar of the CWE hierarchy: rules map to the specific missing protection instead |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 0 | not covered: no rule yet |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | not applicable: a weakness of PHP |

## java

### OWASP Top 10 (2025)

| Category | Rules | Status |
|---|---|---|
| A01:2025 Broken Access Control | 4 | covered |
| A02:2025 Security Misconfiguration | 4 | covered |
| A03:2025 Software Supply Chain Failures | 0 | not covered |
| A04:2025 Cryptographic Failures | 4 | covered |
| A05:2025 Injection | 6 | covered |
| A06:2025 Insecure Design | 0 | not covered |
| A07:2025 Authentication Failures | 2 | covered |
| A08:2025 Software or Data Integrity Failures | 1 | covered |
| A09:2025 Security Logging and Alerting Failures | 0 | not covered |
| A10:2025 Mishandling of Exceptional Conditions | 0 | not covered |

### CWE Top 25 (2026)

| CWE | Weakness | Rules | Status |
|---|---|---|---|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 1 | covered |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 1 | covered |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 1 | covered |
| CWE-306 | Missing Authentication for Critical Functionality | 0 | not covered: needs the application's authentication design; a route without a check is CWE-862 |
| CWE-284 | Improper Access Control | 0 | not covered: a category weakness: rules map to CWE-862, CWE-863 and CWE-639 |
| CWE-94 | Improper Control of Generation of Code | 0 | not covered: no rule yet |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 1 | covered |
| CWE-502 | Deserialization of Untrusted Data | 1 | covered |
| CWE-416 | Use After Free | 0 | not applicable: a memory-safe language |
| CWE-862 | Missing Authorization | 0 | not covered: no rule yet |
| CWE-20 | Improper Input Validation | 0 | not covered: a generic weakness: rules map to the specific class instead |
| CWE-787 | Out-of-bounds Write | 0 | not applicable: a memory-safe language |
| CWE-918 | Server-Side Request Forgery | 1 | covered |
| CWE-287 | Improper Authentication | 0 | not covered: no rule yet |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 0 | not covered: no rule yet |
| CWE-122 | Heap-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | 0 | not covered: no rule yet |
| CWE-269 | Improper Privilege Management | 0 | not covered: no rule yet |
| CWE-121 | Stack-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-125 | Out-of-bounds Read | 0 | not applicable: a memory-safe language |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 0 | not covered: needs data classification; belongs to the redaction layer and the reasoning step |
| CWE-863 | Incorrect Authorization | 0 | not covered: no rule yet |
| CWE-693 | Protection Mechanism Failure | 0 | not covered: a pillar of the CWE hierarchy: rules map to the specific missing protection instead |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 0 | not covered: no rule yet |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | not applicable: a weakness of PHP |

## go

### OWASP Top 10 (2025)

| Category | Rules | Status |
|---|---|---|
| A01:2025 Broken Access Control | 3 | covered |
| A02:2025 Security Misconfiguration | 2 | covered |
| A03:2025 Software Supply Chain Failures | 0 | not covered |
| A04:2025 Cryptographic Failures | 6 | covered |
| A05:2025 Injection | 3 | covered |
| A06:2025 Insecure Design | 0 | not covered |
| A07:2025 Authentication Failures | 1 | covered |
| A08:2025 Software or Data Integrity Failures | 0 | not covered |
| A09:2025 Security Logging and Alerting Failures | 0 | not covered |
| A10:2025 Mishandling of Exceptional Conditions | 0 | not covered |

### CWE Top 25 (2026)

| CWE | Weakness | Rules | Status |
|---|---|---|---|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 1 | covered |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 1 | covered |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 1 | covered |
| CWE-306 | Missing Authentication for Critical Functionality | 0 | not covered: needs the application's authentication design; a route without a check is CWE-862 |
| CWE-284 | Improper Access Control | 0 | not covered: a category weakness: rules map to CWE-862, CWE-863 and CWE-639 |
| CWE-94 | Improper Control of Generation of Code | 0 | not covered: no rule yet |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 1 | covered |
| CWE-502 | Deserialization of Untrusted Data | 0 | not covered: no rule yet |
| CWE-416 | Use After Free | 0 | not applicable: a memory-safe language |
| CWE-862 | Missing Authorization | 0 | not covered: no rule yet |
| CWE-20 | Improper Input Validation | 0 | not covered: a generic weakness: rules map to the specific class instead |
| CWE-787 | Out-of-bounds Write | 0 | not applicable: a memory-safe language |
| CWE-918 | Server-Side Request Forgery | 1 | covered |
| CWE-287 | Improper Authentication | 0 | not covered: no rule yet |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 0 | not covered: no rule yet |
| CWE-122 | Heap-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | 0 | not covered: no rule yet |
| CWE-269 | Improper Privilege Management | 0 | not covered: no rule yet |
| CWE-121 | Stack-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-125 | Out-of-bounds Read | 0 | not applicable: a memory-safe language |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 0 | not covered: needs data classification; belongs to the redaction layer and the reasoning step |
| CWE-863 | Incorrect Authorization | 0 | not covered: no rule yet |
| CWE-693 | Protection Mechanism Failure | 0 | not covered: a pillar of the CWE hierarchy: rules map to the specific missing protection instead |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 0 | not covered: no rule yet |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | not applicable: a weakness of PHP |

## php

### OWASP Top 10 (2025)

| Category | Rules | Status |
|---|---|---|
| A01:2025 Broken Access Control | 4 | covered |
| A02:2025 Security Misconfiguration | 1 | covered |
| A03:2025 Software Supply Chain Failures | 0 | not covered |
| A04:2025 Cryptographic Failures | 2 | covered |
| A05:2025 Injection | 5 | covered |
| A06:2025 Insecure Design | 1 | covered |
| A07:2025 Authentication Failures | 1 | covered |
| A08:2025 Software or Data Integrity Failures | 1 | covered |
| A09:2025 Security Logging and Alerting Failures | 0 | not covered |
| A10:2025 Mishandling of Exceptional Conditions | 0 | not covered |

### CWE Top 25 (2026)

| CWE | Weakness | Rules | Status |
|---|---|---|---|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 1 | covered |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 1 | covered |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 1 | covered |
| CWE-306 | Missing Authentication for Critical Functionality | 0 | not covered: needs the application's authentication design; a route without a check is CWE-862 |
| CWE-284 | Improper Access Control | 0 | not covered: a category weakness: rules map to CWE-862, CWE-863 and CWE-639 |
| CWE-94 | Improper Control of Generation of Code | 0 | not covered: no rule yet |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 2 | covered |
| CWE-502 | Deserialization of Untrusted Data | 1 | covered |
| CWE-416 | Use After Free | 0 | not applicable: a memory-safe language |
| CWE-862 | Missing Authorization | 0 | not covered: no rule yet |
| CWE-20 | Improper Input Validation | 0 | not covered: a generic weakness: rules map to the specific class instead |
| CWE-787 | Out-of-bounds Write | 0 | not applicable: a memory-safe language |
| CWE-918 | Server-Side Request Forgery | 1 | covered |
| CWE-287 | Improper Authentication | 0 | not covered: no rule yet |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 1 | covered |
| CWE-122 | Heap-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | 0 | not covered: no rule yet |
| CWE-269 | Improper Privilege Management | 0 | not covered: no rule yet |
| CWE-121 | Stack-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-125 | Out-of-bounds Read | 0 | not applicable: a memory-safe language |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 0 | not covered: needs data classification; belongs to the redaction layer and the reasoning step |
| CWE-863 | Incorrect Authorization | 0 | not covered: no rule yet |
| CWE-693 | Protection Mechanism Failure | 0 | not covered: a pillar of the CWE hierarchy: rules map to the specific missing protection instead |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 0 | not covered: no rule yet |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program | 1 | covered |

## csharp

### OWASP Top 10 (2025)

| Category | Rules | Status |
|---|---|---|
| A01:2025 Broken Access Control | 3 | covered |
| A02:2025 Security Misconfiguration | 1 | covered |
| A03:2025 Software Supply Chain Failures | 0 | not covered |
| A04:2025 Cryptographic Failures | 3 | covered |
| A05:2025 Injection | 3 | covered |
| A06:2025 Insecure Design | 0 | not covered |
| A07:2025 Authentication Failures | 1 | covered |
| A08:2025 Software or Data Integrity Failures | 2 | covered |
| A09:2025 Security Logging and Alerting Failures | 0 | not covered |
| A10:2025 Mishandling of Exceptional Conditions | 0 | not covered |

### CWE Top 25 (2026)

| CWE | Weakness | Rules | Status |
|---|---|---|---|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 1 | covered |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 1 | covered |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 1 | covered |
| CWE-306 | Missing Authentication for Critical Functionality | 0 | not covered: needs the application's authentication design; a route without a check is CWE-862 |
| CWE-284 | Improper Access Control | 0 | not covered: a category weakness: rules map to CWE-862, CWE-863 and CWE-639 |
| CWE-94 | Improper Control of Generation of Code | 0 | not covered: no rule yet |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 1 | covered |
| CWE-502 | Deserialization of Untrusted Data | 2 | covered |
| CWE-416 | Use After Free | 0 | not applicable: a memory-safe language |
| CWE-862 | Missing Authorization | 0 | not covered: no rule yet |
| CWE-20 | Improper Input Validation | 0 | not covered: a generic weakness: rules map to the specific class instead |
| CWE-787 | Out-of-bounds Write | 0 | not applicable: a memory-safe language |
| CWE-918 | Server-Side Request Forgery | 1 | covered |
| CWE-287 | Improper Authentication | 0 | not covered: no rule yet |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 0 | not covered: no rule yet |
| CWE-122 | Heap-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | 0 | not covered: no rule yet |
| CWE-269 | Improper Privilege Management | 0 | not covered: no rule yet |
| CWE-121 | Stack-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-125 | Out-of-bounds Read | 0 | not applicable: a memory-safe language |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 0 | not covered: needs data classification; belongs to the redaction layer and the reasoning step |
| CWE-863 | Incorrect Authorization | 0 | not covered: no rule yet |
| CWE-693 | Protection Mechanism Failure | 0 | not covered: a pillar of the CWE hierarchy: rules map to the specific missing protection instead |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 0 | not covered: no rule yet |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | not applicable: a weakness of PHP |

## ruby

### OWASP Top 10 (2025)

| Category | Rules | Status |
|---|---|---|
| A01:2025 Broken Access Control | 2 | covered |
| A02:2025 Security Misconfiguration | 1 | covered |
| A03:2025 Software Supply Chain Failures | 0 | not covered |
| A04:2025 Cryptographic Failures | 2 | covered |
| A05:2025 Injection | 3 | covered |
| A06:2025 Insecure Design | 0 | not covered |
| A07:2025 Authentication Failures | 0 | not covered |
| A08:2025 Software or Data Integrity Failures | 1 | covered |
| A09:2025 Security Logging and Alerting Failures | 0 | not covered |
| A10:2025 Mishandling of Exceptional Conditions | 0 | not covered |

### CWE Top 25 (2026)

| CWE | Weakness | Rules | Status |
|---|---|---|---|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 0 | not covered: no rule yet |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 1 | covered |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 1 | covered |
| CWE-306 | Missing Authentication for Critical Functionality | 0 | not covered: needs the application's authentication design; a route without a check is CWE-862 |
| CWE-284 | Improper Access Control | 0 | not covered: a category weakness: rules map to CWE-862, CWE-863 and CWE-639 |
| CWE-94 | Improper Control of Generation of Code | 0 | not covered: no rule yet |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 1 | covered |
| CWE-502 | Deserialization of Untrusted Data | 1 | covered |
| CWE-416 | Use After Free | 0 | not applicable: a memory-safe language |
| CWE-862 | Missing Authorization | 0 | not covered: no rule yet |
| CWE-20 | Improper Input Validation | 0 | not covered: a generic weakness: rules map to the specific class instead |
| CWE-787 | Out-of-bounds Write | 0 | not applicable: a memory-safe language |
| CWE-918 | Server-Side Request Forgery | 1 | covered |
| CWE-287 | Improper Authentication | 0 | not covered: no rule yet |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 0 | not covered: no rule yet |
| CWE-122 | Heap-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | 0 | not covered: no rule yet |
| CWE-269 | Improper Privilege Management | 0 | not covered: no rule yet |
| CWE-121 | Stack-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-125 | Out-of-bounds Read | 0 | not applicable: a memory-safe language |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 0 | not covered: needs data classification; belongs to the redaction layer and the reasoning step |
| CWE-863 | Incorrect Authorization | 0 | not covered: no rule yet |
| CWE-693 | Protection Mechanism Failure | 0 | not covered: a pillar of the CWE hierarchy: rules map to the specific missing protection instead |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 0 | not covered: no rule yet |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | not applicable: a weakness of PHP |

## kotlin

### OWASP Top 10 (2025)

| Category | Rules | Status |
|---|---|---|
| A01:2025 Broken Access Control | 2 | covered |
| A02:2025 Security Misconfiguration | 1 | covered |
| A03:2025 Software Supply Chain Failures | 0 | not covered |
| A04:2025 Cryptographic Failures | 2 | covered |
| A05:2025 Injection | 2 | covered |
| A06:2025 Insecure Design | 0 | not covered |
| A07:2025 Authentication Failures | 0 | not covered |
| A08:2025 Software or Data Integrity Failures | 1 | covered |
| A09:2025 Security Logging and Alerting Failures | 0 | not covered |
| A10:2025 Mishandling of Exceptional Conditions | 0 | not covered |

### CWE Top 25 (2026)

| CWE | Weakness | Rules | Status |
|---|---|---|---|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 0 | not covered: no rule yet |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 1 | covered |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 1 | covered |
| CWE-306 | Missing Authentication for Critical Functionality | 0 | not covered: needs the application's authentication design; a route without a check is CWE-862 |
| CWE-284 | Improper Access Control | 0 | not covered: a category weakness: rules map to CWE-862, CWE-863 and CWE-639 |
| CWE-94 | Improper Control of Generation of Code | 0 | not covered: no rule yet |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 1 | covered |
| CWE-502 | Deserialization of Untrusted Data | 1 | covered |
| CWE-416 | Use After Free | 0 | not applicable: a memory-safe language |
| CWE-862 | Missing Authorization | 0 | not covered: no rule yet |
| CWE-20 | Improper Input Validation | 0 | not covered: a generic weakness: rules map to the specific class instead |
| CWE-787 | Out-of-bounds Write | 0 | not applicable: a memory-safe language |
| CWE-918 | Server-Side Request Forgery | 1 | covered |
| CWE-287 | Improper Authentication | 0 | not covered: no rule yet |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 0 | not covered: no rule yet |
| CWE-122 | Heap-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | 0 | not covered: no rule yet |
| CWE-269 | Improper Privilege Management | 0 | not covered: no rule yet |
| CWE-121 | Stack-based Buffer Overflow | 0 | not applicable: a memory-safe language |
| CWE-125 | Out-of-bounds Read | 0 | not applicable: a memory-safe language |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 0 | not covered: needs data classification; belongs to the redaction layer and the reasoning step |
| CWE-863 | Incorrect Authorization | 0 | not covered: no rule yet |
| CWE-693 | Protection Mechanism Failure | 0 | not covered: a pillar of the CWE hierarchy: rules map to the specific missing protection instead |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 0 | not covered: no rule yet |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | not applicable: a weakness of PHP |

## c

### OWASP Top 10 (2025)

| Category | Rules | Status |
|---|---|---|
| A01:2025 Broken Access Control | 1 | covered |
| A02:2025 Security Misconfiguration | 0 | not covered |
| A03:2025 Software Supply Chain Failures | 0 | not covered |
| A04:2025 Cryptographic Failures | 1 | covered |
| A05:2025 Injection | 1 | covered |
| A06:2025 Insecure Design | 0 | not covered |
| A07:2025 Authentication Failures | 0 | not covered |
| A08:2025 Software or Data Integrity Failures | 0 | not covered |
| A09:2025 Security Logging and Alerting Failures | 0 | not covered |
| A10:2025 Mishandling of Exceptional Conditions | 1 | covered |

### CWE Top 25 (2026)

| CWE | Weakness | Rules | Status |
|---|---|---|---|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 0 | not covered: no rule yet |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 1 | covered |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 0 | not covered: no rule yet |
| CWE-306 | Missing Authentication for Critical Functionality | 0 | not covered: needs the application's authentication design; a route without a check is CWE-862 |
| CWE-284 | Improper Access Control | 0 | not covered: a category weakness: rules map to CWE-862, CWE-863 and CWE-639 |
| CWE-94 | Improper Control of Generation of Code | 0 | not covered: no rule yet |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 0 | not covered: no rule yet |
| CWE-502 | Deserialization of Untrusted Data | 0 | not covered: no rule yet |
| CWE-416 | Use After Free | 1 | covered |
| CWE-862 | Missing Authorization | 0 | not covered: no rule yet |
| CWE-20 | Improper Input Validation | 0 | not covered: a generic weakness: rules map to the specific class instead |
| CWE-787 | Out-of-bounds Write | 2 | covered |
| CWE-918 | Server-Side Request Forgery | 0 | not covered: no rule yet |
| CWE-287 | Improper Authentication | 0 | not covered: no rule yet |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 0 | not covered: no rule yet |
| CWE-122 | Heap-based Buffer Overflow | 0 | not covered: stack versus heap placement is not decided by a pattern; see CWE-120 and CWE-787 |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | 0 | not covered: no rule yet |
| CWE-269 | Improper Privilege Management | 0 | not covered: no rule yet |
| CWE-121 | Stack-based Buffer Overflow | 0 | not covered: stack versus heap placement is not decided by a pattern; see CWE-120 and CWE-787 |
| CWE-125 | Out-of-bounds Read | 0 | not covered: out-of-bounds reads need bounds reasoning that pattern rules do not have |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 0 | not covered: needs data classification; belongs to the redaction layer and the reasoning step |
| CWE-863 | Incorrect Authorization | 0 | not covered: no rule yet |
| CWE-693 | Protection Mechanism Failure | 0 | not covered: a pillar of the CWE hierarchy: rules map to the specific missing protection instead |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 0 | not covered: no rule yet |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | not applicable: a weakness of PHP |

## cpp

### OWASP Top 10 (2025)

| Category | Rules | Status |
|---|---|---|
| A01:2025 Broken Access Control | 1 | covered |
| A02:2025 Security Misconfiguration | 0 | not covered |
| A03:2025 Software Supply Chain Failures | 0 | not covered |
| A04:2025 Cryptographic Failures | 1 | covered |
| A05:2025 Injection | 1 | covered |
| A06:2025 Insecure Design | 0 | not covered |
| A07:2025 Authentication Failures | 0 | not covered |
| A08:2025 Software or Data Integrity Failures | 0 | not covered |
| A09:2025 Security Logging and Alerting Failures | 0 | not covered |
| A10:2025 Mishandling of Exceptional Conditions | 1 | covered |

### CWE Top 25 (2026)

| CWE | Weakness | Rules | Status |
|---|---|---|---|
| CWE-79 | Improper Neutralization of Input During Web Page Generation | 0 | not covered: no rule yet |
| CWE-78 | Improper Neutralization of Special Elements used in an OS Command | 1 | covered |
| CWE-89 | Improper Neutralization of Special Elements used in an SQL Command | 0 | not covered: no rule yet |
| CWE-306 | Missing Authentication for Critical Functionality | 0 | not covered: needs the application's authentication design; a route without a check is CWE-862 |
| CWE-284 | Improper Access Control | 0 | not covered: a category weakness: rules map to CWE-862, CWE-863 and CWE-639 |
| CWE-94 | Improper Control of Generation of Code | 0 | not covered: no rule yet |
| CWE-22 | Improper Limitation of a Pathname to a Restricted Directory | 0 | not covered: no rule yet |
| CWE-502 | Deserialization of Untrusted Data | 0 | not covered: no rule yet |
| CWE-416 | Use After Free | 1 | covered |
| CWE-862 | Missing Authorization | 0 | not covered: no rule yet |
| CWE-20 | Improper Input Validation | 0 | not covered: a generic weakness: rules map to the specific class instead |
| CWE-787 | Out-of-bounds Write | 2 | covered |
| CWE-918 | Server-Side Request Forgery | 0 | not covered: no rule yet |
| CWE-287 | Improper Authentication | 0 | not covered: no rule yet |
| CWE-434 | Unrestricted Upload of File with Dangerous Type | 0 | not covered: no rule yet |
| CWE-122 | Heap-based Buffer Overflow | 0 | not covered: stack versus heap placement is not decided by a pattern; see CWE-120 and CWE-787 |
| CWE-288 | Authentication Bypass Using an Alternate Path or Channel | 0 | not covered: no rule yet |
| CWE-269 | Improper Privilege Management | 0 | not covered: no rule yet |
| CWE-121 | Stack-based Buffer Overflow | 0 | not covered: stack versus heap placement is not decided by a pattern; see CWE-120 and CWE-787 |
| CWE-125 | Out-of-bounds Read | 0 | not covered: out-of-bounds reads need bounds reasoning that pattern rules do not have |
| CWE-200 | Exposure of Sensitive Information to an Unauthorized Actor | 0 | not covered: needs data classification; belongs to the redaction layer and the reasoning step |
| CWE-863 | Incorrect Authorization | 0 | not covered: no rule yet |
| CWE-693 | Protection Mechanism Failure | 0 | not covered: a pillar of the CWE hierarchy: rules map to the specific missing protection instead |
| CWE-77 | Improper Neutralization of Special Elements used in a Command | 0 | not covered: no rule yet |
| CWE-98 | Improper Control of Filename for Include/Require Statement in PHP Program | 0 | not applicable: a weakness of PHP |

## Dangerous calls

What the data-flow analysis reports when outside data reaches it, by catalogue, and the
public documentation that a catalogue was compared with. A library that is not here is
not known: outside data that reaches a dangerous call of it is not reported.

### Calls in python

- **aiohttp**
    - path: `aiohttp.web.FileResponse`
    - compared with: <https://docs.aiohttp.org/en/stable/web_reference.html>
- **databases**
    - nosql: `flask_pymongo.wrappers.Collection.find_one_or_404`, `pymongo.collection.Collection.aggregate`, `pymongo.collection.Collection.count_documents`, `pymongo.collection.Collection.delete_many`, `pymongo.collection.Collection.delete_one`, `pymongo.collection.Collection.distinct`, `pymongo.collection.Collection.find`, `pymongo.collection.Collection.find_one`, `pymongo.collection.Collection.find_one_and_delete`, `pymongo.collection.Collection.find_one_and_replace`, `pymongo.collection.Collection.find_one_and_update`, `pymongo.collection.Collection.find_raw_batches`, `pymongo.collection.Collection.replace_one`, `pymongo.collection.Collection.update_many`, `pymongo.collection.Collection.update_one`
    - sql: `MySQLdb.connections.Connection.query`, `aiosqlite.Connection.execute_fetchall`, `aiosqlite.Connection.execute_insert`, `asyncpg.Connection.copy_from_query`, `asyncpg.Connection.cursor`, `asyncpg.Connection.fetch`, `asyncpg.Connection.fetchrow`, `asyncpg.Connection.fetchval`, `asyncpg.Connection.prepare`, `cassandra.query.SimpleStatement`, `clickhouse_connect.driver.client.Client.command`, `clickhouse_connect.driver.client.Client.query`, `clickhouse_connect.driver.client.Client.raw_query`, `databases.Database.fetch_all`, `databases.Database.fetch_one`, `databases.Database.fetch_val`, `databases.Database.iterate`, `google.cloud.bigquery.Client.query`, `google.cloud.bigquery.Client.query_and_wait`, `oracledb.Cursor.parse`, `oracledb.Cursor.prepare`, `pandas.read_sql`, `pandas.read_sql_query`, `peewee.Database.execute_sql`, `peewee.Model.raw`, `peewee.SQL`, `pony.orm.Entity.get_by_sql`, `pony.orm.Entity.select_by_sql`, `pony.orm.raw_sql`, `psycopg.Cursor.copy`, `psycopg.Cursor.stream`, `psycopg2.extensions.cursor.copy_expert`, `psycopg2.extras.execute_batch`, `psycopg2.extras.execute_values`, `pyspark.sql.SparkSession.sql`, `snowflake.connector.SnowflakeConnection.execute_string`, `snowflake.connector.cursor.SnowflakeCursor.execute_async`, `sqlite3.Cursor.execute`, `sqlite3.Cursor.executemany`, `sqlite3.Cursor.executescript`, `tortoise.backends.base.client.BaseDBAsyncClient.execute_insert`, `tortoise.backends.base.client.BaseDBAsyncClient.execute_query`, `tortoise.backends.base.client.BaseDBAsyncClient.execute_query_dict`, `tortoise.backends.base.client.BaseDBAsyncClient.execute_script`, `tortoise.expressions.RawSQL`, `tortoise.models.Model.raw`
    - compared with: <https://docs.python.org/3/library/sqlite3.html>, <https://peps.python.org/pep-0249/>, <https://www.psycopg.org/docs/cursor.html>, <https://www.psycopg.org/docs/extras.html>, <https://www.psycopg.org/psycopg3/docs/api/cursors.html>, <https://magicstack.github.io/asyncpg/current/api/index.html>, <https://aiosqlite.omnilib.dev/en/stable/api.html>, <https://www.encode.io/databases/database_queries/>, <https://mysqlclient.readthedocs.io/user_guide.html>, <https://python-oracledb.readthedocs.io/en/latest/api_manual/cursor.html>, <https://docs.snowflake.com/en/developer-guide/python-connector/python-connector-api>, <https://clickhouse.com/docs/integrations/language-clients/python/driver-api>, <https://cloud.google.com/python/docs/reference/bigquery/latest/google.cloud.bigquery.client.Client>, <https://spark.apache.org/docs/latest/api/python/reference/pyspark.sql/api/pyspark.sql.SparkSession.sql.html>, <https://pandas.pydata.org/docs/reference/api/pandas.read_sql.html>, <https://docs.datastax.com/en/developer/python-driver/3.29/api/cassandra/query/index.html>, <https://docs.peewee-orm.com/en/latest/peewee/api.html>, <https://tortoise.github.io/connections.html>, <https://docs.ponyorm.org/api_reference.html>, <https://pymongo.readthedocs.io/en/stable/api/pymongo/collection.html>, <https://motor.readthedocs.io/en/stable/api-asyncio/asyncio_motor_collection.html>, <https://flask-pymongo.readthedocs.io/en/latest/>
- **django**
    - html: `django.utils.safestring.mark_safe`
    - redirect: `django.http.HttpResponsePermanentRedirect`, `django.http.HttpResponseRedirect`, `django.shortcuts.redirect`
    - sql: `django.db.models.Manager.raw`, `django.db.models.QuerySet.extra`, `django.db.models.expressions.RawSQL`
    - template: `django.template.Engine.from_string`, `django.template.Template`
    - compared with: <https://docs.djangoproject.com/en/5.2/ref/models/querysets/>, <https://docs.djangoproject.com/en/5.2/ref/models/expressions/>, <https://docs.djangoproject.com/en/5.2/ref/templates/api/>, <https://docs.djangoproject.com/en/5.2/ref/request-response/>
- **fastapi**
    - html: `fastapi.responses.HTMLResponse`, `starlette.responses.HTMLResponse`
    - path: `fastapi.responses.FileResponse`, `starlette.responses.FileResponse`
    - redirect: `fastapi.responses.RedirectResponse`, `starlette.responses.RedirectResponse`
    - compared with: <https://fastapi.tiangolo.com/reference/responses/>, <https://starlette.dev/responses/>
- **flask**
    - html: `flask.Markup`, `flask.make_response`, `markupsafe.Markup`
    - path: `flask.send_file`, `flask.send_from_directory`
    - redirect: `flask.redirect`
    - template: `flask.render_template_string`, `flask.stream_template_string`
    - compared with: <https://flask.palletsprojects.com/en/stable/api/>
- **libraries**
    - code: `numexpr.evaluate`, `pandas.DataFrame.eval`, `pandas.DataFrame.query`, `pandas.eval`
    - deserialisation: `yaml.load`
    - deserialise: `cloudpickle.load`, `cloudpickle.loads`, `dill.load`, `dill.loads`, `joblib.load`, `jsonpickle.decode`, `jsonpickle.unpickler.decode`, `pandas.read_pickle`, `torch.load`, `yaml.load_all`, `yaml.unsafe_load`, `yaml.unsafe_load_all`
    - http: `aiohttp.ClientSession.delete`, `aiohttp.ClientSession.get`, `aiohttp.ClientSession.head`, `aiohttp.ClientSession.options`, `aiohttp.ClientSession.patch`, `aiohttp.ClientSession.post`, `aiohttp.ClientSession.put`, `aiohttp.ClientSession.request`, `aiohttp.ClientSession.ws_connect`, `aiohttp.request`, `httpx.Client.delete`, `httpx.Client.get`, `httpx.Client.head`, `httpx.Client.options`, `httpx.Client.patch`, `httpx.Client.post`, `httpx.Client.put`, `httpx.Client.request`, `httpx.Client.stream`, `httpx.delete`, `httpx.get`, `httpx.head`, `httpx.options`, `httpx.patch`, `httpx.post`, `httpx.put`, `httpx.request`, `httpx.stream`, `playwright.async_api.Page.goto`, `requests.Session.delete`, `requests.Session.get`, `requests.Session.head`, `requests.Session.options`, `requests.Session.patch`, `requests.Session.post`, `requests.Session.put`, `requests.Session.request`, `requests.delete`, `requests.get`, `requests.head`, `requests.options`, `requests.patch`, `requests.post`, `requests.put`, `requests.request`, `selenium.webdriver.remote.webdriver.WebDriver.get`, `urllib3.PoolManager.request`, `urllib3.PoolManager.urlopen`, `urllib3.request`, `websocket.create_connection`, `websockets.asyncio.client.connect`, `websockets.client.connect`, `websockets.connect`, `websockets.sync.client.connect`
    - ldap: `ldap.ldapobject.LDAPObject.search_ext`, `ldap.ldapobject.LDAPObject.search_ext_s`, `ldap.ldapobject.LDAPObject.search_s`, `ldap.ldapobject.LDAPObject.search_st`, `ldap3.Connection.search`
    - path: `aiofiles.open`, `aiofiles.os.listdir`, `aiofiles.os.makedirs`, `aiofiles.os.mkdir`, `aiofiles.os.remove`, `aiofiles.os.rename`, `aiofiles.os.replace`, `aiofiles.os.rmdir`, `aiofiles.os.scandir`, `aiofiles.os.unlink`, `anyio.open_file`
    - shell: `anyio.open_process`, `anyio.run_process`, `fabric.Connection.local`, `fabric.Connection.run`, `fabric.Connection.sudo`, `invoke.Context.run`, `invoke.Context.sudo`, `invoke.run`, `invoke.sudo`, `paramiko.SSHClient.exec_command`, `pexpect.run`, `pexpect.spawn`
    - template: `jinja2.Environment.from_string`, `jinja2.Template`, `mako.template.Template`, `tornado.template.Template`
    - xml: `lxml.etree.XML`, `lxml.etree.fromstring`, `lxml.etree.iterparse`, `lxml.etree.parse`, `lxml.objectify.fromstring`, `lxml.objectify.parse`
    - xpath: `lxml.etree.XPath`, `lxml.etree._Element.xpath`
    - compared with: <https://docs.paramiko.org/en/stable/api/client.html>, <https://docs.fabfile.org/en/latest/api/connection.html>, <https://docs.pyinvoke.org/en/stable/api/__init__.html>, <https://pexpect.readthedocs.io/en/stable/api/pexpect.html>, <https://anyio.readthedocs.io/en/stable/api.html>, <https://numexpr.readthedocs.io/en/latest/api.html>, <https://pandas.pydata.org/docs/reference/api/pandas.DataFrame.query.html>, <https://pandas.pydata.org/docs/reference/api/pandas.read_pickle.html>, <https://dill.readthedocs.io/en/latest/dill.html>, <https://github.com/cloudpipe/cloudpickle>, <https://joblib.readthedocs.io/en/stable/generated/joblib.load.html>, <https://jsonpickle.github.io/api.html>, <https://docs.pytorch.org/docs/stable/generated/torch.load.html>, <https://pyyaml.org/wiki/PyYAMLDocumentation>, <https://jinja.palletsprojects.com/en/stable/api/>, <https://docs.makotemplates.org/en/latest/usage.html>, <https://www.tornadoweb.org/en/stable/template.html>, <https://github.com/Tinche/aiofiles>, <https://requests.readthedocs.io/en/latest/api/>, <https://www.python-httpx.org/api/>, <https://docs.aiohttp.org/en/stable/client_reference.html>, <https://urllib3.readthedocs.io/en/stable/reference/urllib3.poolmanager.html>, <https://websockets.readthedocs.io/en/stable/reference/asyncio/client.html>, <https://websocket-client.readthedocs.io/en/latest/core.html>, <https://playwright.dev/python/docs/api/class-page>, <https://www.selenium.dev/documentation/webdriver/interactions/navigation/>, <https://lxml.de/apidoc/lxml.etree.html>, <https://ldap3.readthedocs.io/en/latest/searches.html>, <https://www.python-ldap.org/en/latest/reference/ldap.html>
- **sqlalchemy**
    - sql: `flask_sqlalchemy.SQLAlchemy.text`, `sqlalchemy.DDL`, `sqlalchemy.engine.Connection.exec_driver_sql`, `sqlalchemy.ext.asyncio.AsyncSession.stream`, `sqlalchemy.ext.asyncio.AsyncSession.stream_scalars`, `sqlalchemy.literal_column`, `sqlalchemy.orm.Session.execute`, `sqlalchemy.orm.Session.scalar`, `sqlalchemy.orm.Session.scalars`, `sqlalchemy.schema.DDL`, `sqlalchemy.sql.expression.HasPrefixes.prefix_with`, `sqlalchemy.sql.expression.HasSuffixes.suffix_with`, `sqlalchemy.sql.expression.Select.with_hint`, `sqlalchemy.sql.expression.Select.with_statement_hint`, `sqlalchemy.sql.expression.text`, `sqlalchemy.sql.text`, `sqlalchemy.text`
    - compared with: <https://docs.sqlalchemy.org/en/20/core/sqlelement.html>, <https://docs.sqlalchemy.org/en/20/core/selectable.html>, <https://docs.sqlalchemy.org/en/20/core/connections.html>, <https://docs.sqlalchemy.org/en/20/core/ddl.html>, <https://docs.sqlalchemy.org/en/20/orm/extensions/asyncio.html>
- **stdlib**
    - code: `builtins.__import__`, `builtins.compile`, `builtins.eval`, `builtins.exec`, `code.InteractiveInterpreter.runsource`, `importlib.import_module`, `runpy.run_module`, `runpy.run_path`, `timeit.repeat`, `timeit.timeit`
    - deserialise: `marshal.load`, `marshal.loads`, `pickle.Unpickler`, `pickle.load`, `pickle.loads`, `shelve.open`
    - http: `ftplib.FTP`, `ftplib.FTP_TLS`, `http.client.HTTPConnection`, `http.client.HTTPSConnection`, `socket.create_connection`, `urllib.request.OpenerDirector.open`, `urllib.request.urlopen`, `urllib.request.urlretrieve`
    - path: `builtins.open`, `codecs.open`, `glob.glob`, `glob.iglob`, `io.open`, `linecache.getline`, `os.chmod`, `os.chown`, `os.link`, `os.listdir`, `os.makedirs`, `os.mkdir`, `os.open`, `os.remove`, `os.removedirs`, `os.rename`, `os.renames`, `os.replace`, `os.rmdir`, `os.scandir`, `os.symlink`, `os.truncate`, `os.unlink`, `os.utime`, `os.walk`, `pathlib.Path.chmod`, `pathlib.Path.glob`, `pathlib.Path.iterdir`, `pathlib.Path.mkdir`, `pathlib.Path.open`, `pathlib.Path.read_bytes`, `pathlib.Path.read_text`, `pathlib.Path.rename`, `pathlib.Path.replace`, `pathlib.Path.rglob`, `pathlib.Path.rmdir`, `pathlib.Path.symlink_to`, `pathlib.Path.touch`, `pathlib.Path.unlink`, `pathlib.Path.write_bytes`, `pathlib.Path.write_text`, `shutil.copy`, `shutil.copy2`, `shutil.copyfile`, `shutil.copytree`, `shutil.make_archive`, `shutil.move`, `shutil.rmtree`, `shutil.unpack_archive`, `tarfile.open`
    - shell: `asyncio.AbstractEventLoop.subprocess_exec`, `asyncio.AbstractEventLoop.subprocess_shell`, `asyncio.create_subprocess_exec`, `asyncio.create_subprocess_shell`, `os.execl`, `os.execle`, `os.execlp`, `os.execlpe`, `os.execv`, `os.execve`, `os.execvp`, `os.execvpe`, `os.popen`, `os.posix_spawn`, `os.posix_spawnp`, `os.spawnl`, `os.spawnle`, `os.spawnlp`, `os.spawnlpe`, `os.spawnv`, `os.spawnve`, `os.spawnvp`, `os.spawnvpe`, `os.startfile`, `os.system`, `pty.spawn`, `subprocess.Popen`, `subprocess.call`, `subprocess.check_call`, `subprocess.check_output`, `subprocess.getoutput`, `subprocess.getstatusoutput`, `subprocess.run`
    - xml: `xml.dom.minidom.parse`, `xml.dom.minidom.parseString`, `xml.dom.pulldom.parse`, `xml.dom.pulldom.parseString`, `xml.etree.ElementTree.XML`, `xml.etree.ElementTree.fromstring`, `xml.etree.ElementTree.iterparse`, `xml.etree.ElementTree.parse`, `xml.sax.parse`, `xml.sax.parseString`
    - compared with: <https://docs.python.org/3/library/subprocess.html>, <https://docs.python.org/3/library/os.html>, <https://docs.python.org/3/library/pty.html>, <https://docs.python.org/3/library/asyncio-subprocess.html>, <https://docs.python.org/3/library/asyncio-eventloop.html>, <https://docs.python.org/3/library/functions.html>, <https://docs.python.org/3/library/importlib.html>, <https://docs.python.org/3/library/runpy.html>, <https://docs.python.org/3/library/timeit.html>, <https://docs.python.org/3/library/code.html>, <https://docs.python.org/3/library/pickle.html>, <https://docs.python.org/3/library/marshal.html>, <https://docs.python.org/3/library/shelve.html>, <https://docs.python.org/3/library/io.html>, <https://docs.python.org/3/library/codecs.html>, <https://docs.python.org/3/library/shutil.html>, <https://docs.python.org/3/library/tarfile.html>, <https://docs.python.org/3/library/glob.html>, <https://docs.python.org/3/library/linecache.html>, <https://docs.python.org/3/library/pathlib.html>, <https://docs.python.org/3/library/urllib.request.html>, <https://docs.python.org/3/library/http.client.html>, <https://docs.python.org/3/library/socket.html>, <https://docs.python.org/3/library/ftplib.html>, <https://docs.python.org/3/library/xml.etree.elementtree.html>, <https://docs.python.org/3/library/xml.dom.minidom.html>, <https://docs.python.org/3/library/xml.dom.pulldom.html>, <https://docs.python.org/3/library/xml.sax.html>

### Calls in javascript and typescript

- **databases**
    - code: `mongoose.Query.$where`
    - nosql: `mongodb.Collection.aggregate`, `mongodb.Collection.count`, `mongodb.Collection.countDocuments`, `mongodb.Collection.deleteMany`, `mongodb.Collection.deleteOne`, `mongodb.Collection.distinct`, `mongodb.Collection.find`, `mongodb.Collection.findOne`, `mongodb.Collection.findOneAndDelete`, `mongodb.Collection.findOneAndReplace`, `mongodb.Collection.findOneAndUpdate`, `mongodb.Collection.replaceOne`, `mongodb.Collection.updateMany`, `mongodb.Collection.updateOne`, `mongoose.Model.exists`
    - sql: `better-sqlite3.Database.pragma`, `knex.Knex.andWhereRaw`, `knex.Knex.fromRaw`, `knex.Knex.groupByRaw`, `knex.Knex.havingRaw`, `knex.Knex.joinRaw`, `knex.Knex.orWhereRaw`, `knex.Knex.orderByRaw`, `knex.Knex.raw`, `knex.Knex.whereRaw`, `mariadb.Connection.query`, `mysql.Connection.query`, `mysql2.Connection.execute`, `pg.Client.query`, `prisma.client.Prisma.raw`, `prisma.client.PrismaClient.$executeRawUnsafe`, `prisma.client.PrismaClient.$queryRawUnsafe`, `sequelize.Sequelize.literal`, `sequelize.Sequelize.query`, `sqlite3.Database.all`, `sqlite3.Database.each`, `sqlite3.Database.exec`, `sqlite3.Database.get`, `sqlite3.Database.prepare`, `sqlite3.Database.run`, `typeorm.DataSource.query`, `typeorm.Raw`, `typeorm.SelectQueryBuilder.addGroupBy`, `typeorm.SelectQueryBuilder.addOrderBy`, `typeorm.SelectQueryBuilder.addSelect`, `typeorm.SelectQueryBuilder.andHaving`, `typeorm.SelectQueryBuilder.andWhere`, `typeorm.SelectQueryBuilder.groupBy`, `typeorm.SelectQueryBuilder.having`, `typeorm.SelectQueryBuilder.innerJoin`, `typeorm.SelectQueryBuilder.innerJoinAndSelect`, `typeorm.SelectQueryBuilder.leftJoin`, `typeorm.SelectQueryBuilder.leftJoinAndSelect`, `typeorm.SelectQueryBuilder.orHaving`, `typeorm.SelectQueryBuilder.orWhere`, `typeorm.SelectQueryBuilder.orderBy`, `typeorm.SelectQueryBuilder.select`, `typeorm.SelectQueryBuilder.where`
- **express**
    - html: `express.Response.end`, `express.Response.send`, `express.Response.write`
    - path: `express.Response.download`, `express.Response.sendFile`
    - redirect: `express.Response.redirect`
- **koa**
    - path: `koa.Context.attachment`
    - redirect: `koa.Context.redirect`
- **node**
    - code: `globalThis.eval`, `vm.runInNewContext`, `vm.runInThisContext`
    - http: `axios.get`, `axios.post`, `axios.request`, `globalThis.fetch`, `http.get`, `http.request`, `https.get`
    - path: `fs.createReadStream`, `fs.readFile`, `fs.readFileSync`, `fs.unlink`, `fs.writeFile`, `fs.writeFileSync`
    - shell: `child_process.exec`, `child_process.execSync`
    - template: `ejs.render`, `handlebars.compile`, `nunjucks.renderString`, `pug.render`

### Calls in java

- **jakarta**
    - http: `jakarta.ws.rs.client.Client.target`, `javax.ws.rs.client.Client.target`
    - sql: `jakarta.persistence.EntityManager.createNativeQuery`, `jakarta.persistence.EntityManager.createQuery`, `javax.persistence.EntityManager.createNativeQuery`, `javax.persistence.EntityManager.createQuery`
- **persistence**
    - nosql: `org.bson.Document.parse`, `org.springframework.data.mongodb.core.query.BasicQuery`
    - sql: `java.sql.Connection.nativeSQL`, `java.sql.Connection.prepareCall`, `java.sql.Connection.prepareStatement`, `java.sql.Statement.addBatch`, `java.sql.Statement.execute`, `java.sql.Statement.executeLargeUpdate`, `java.sql.Statement.executeQuery`, `java.sql.Statement.executeUpdate`, `org.hibernate.Session.createMutationQuery`, `org.hibernate.Session.createNativeQuery`, `org.hibernate.Session.createQuery`, `org.hibernate.Session.createSQLQuery`, `org.hibernate.Session.createSelectionQuery`, `org.jooq.DSLContext.execute`, `org.jooq.DSLContext.fetch`, `org.jooq.impl.DSL.sql`
- **servlet**
    - header: `jakarta.servlet.http.HttpServletResponse.addHeader`, `jakarta.servlet.http.HttpServletResponse.setHeader`, `javax.servlet.http.HttpServletResponse.addHeader`, `javax.servlet.http.HttpServletResponse.setHeader`
    - html: `jakarta.servlet.http.HttpServletResponse.getWriter.append`, `jakarta.servlet.http.HttpServletResponse.getWriter.format`, `jakarta.servlet.http.HttpServletResponse.getWriter.print`, `jakarta.servlet.http.HttpServletResponse.getWriter.printf`, `jakarta.servlet.http.HttpServletResponse.getWriter.println`, `jakarta.servlet.http.HttpServletResponse.getWriter.write`
    - redirect: `jakarta.servlet.http.HttpServletResponse.sendRedirect`, `javax.servlet.http.HttpServletResponse.sendRedirect`
- **spring**
    - code: `org.springframework.expression.ExpressionParser.parseExpression`, `org.springframework.expression.spel.standard.SpelExpressionParser.parseExpression`
    - http: `org.springframework.core.io.UrlResource`, `org.springframework.web.client.RestClient.RequestHeadersUriSpec.uri`, `org.springframework.web.client.RestClient.create`, `org.springframework.web.client.RestTemplate.delete`, `org.springframework.web.client.RestTemplate.exchange`, `org.springframework.web.client.RestTemplate.getForEntity`, `org.springframework.web.client.RestTemplate.getForObject`, `org.springframework.web.client.RestTemplate.headForHeaders`, `org.springframework.web.client.RestTemplate.patchForObject`, `org.springframework.web.client.RestTemplate.postForEntity`, `org.springframework.web.client.RestTemplate.postForLocation`, `org.springframework.web.client.RestTemplate.postForObject`, `org.springframework.web.client.RestTemplate.put`, `org.springframework.web.reactive.function.client.WebClient.RequestHeadersUriSpec.uri`, `org.springframework.web.reactive.function.client.WebClient.create`
    - ldap: `org.springframework.ldap.core.LdapTemplate.search`
    - path: `org.springframework.core.io.FileSystemResource`, `org.springframework.core.io.PathResource`, `org.springframework.web.multipart.MultipartFile.transferTo`
    - redirect: `org.springframework.web.servlet.view.RedirectView`
    - sql: `org.springframework.jdbc.core.JdbcOperations.batchUpdate`, `org.springframework.jdbc.core.JdbcOperations.execute`, `org.springframework.jdbc.core.JdbcOperations.query`, `org.springframework.jdbc.core.JdbcOperations.queryForList`, `org.springframework.jdbc.core.JdbcOperations.queryForMap`, `org.springframework.jdbc.core.JdbcOperations.queryForObject`, `org.springframework.jdbc.core.JdbcOperations.queryForRowSet`, `org.springframework.jdbc.core.JdbcOperations.queryForStream`, `org.springframework.jdbc.core.JdbcOperations.update`, `org.springframework.jdbc.core.JdbcTemplate.batchUpdate`, `org.springframework.jdbc.core.JdbcTemplate.execute`, `org.springframework.jdbc.core.JdbcTemplate.query`, `org.springframework.jdbc.core.JdbcTemplate.queryForList`, `org.springframework.jdbc.core.JdbcTemplate.queryForMap`, `org.springframework.jdbc.core.JdbcTemplate.queryForObject`, `org.springframework.jdbc.core.JdbcTemplate.queryForRowSet`, `org.springframework.jdbc.core.JdbcTemplate.queryForStream`, `org.springframework.jdbc.core.JdbcTemplate.update`, `org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate.batchUpdate`, `org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate.execute`, `org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate.query`, `org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate.queryForList`, `org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate.queryForMap`, `org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate.queryForObject`, `org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate.queryForRowSet`, `org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate.update`, `org.springframework.jdbc.core.simple.JdbcClient.sql`
- **stdlib**
    - code: `groovy.lang.GroovyShell.evaluate`, `groovy.lang.GroovyShell.parse`, `javax.script.ScriptEngine.compile`, `javax.script.ScriptEngine.eval`
    - deserialise: `com.thoughtworks.xstream.XStream.fromXML`, `java.beans.XMLDecoder`, `java.io.ObjectInputStream`, `org.yaml.snakeyaml.Yaml.load`
    - http: `java.net.Socket`, `java.net.URL.getContent`, `java.net.URL.openConnection`, `java.net.URL.openStream`, `java.net.http.HttpClient.send`, `java.net.http.HttpClient.sendAsync`, `okhttp3.Request.Builder.url`, `org.apache.hc.client5.http.classic.methods.HttpDelete`, `org.apache.hc.client5.http.classic.methods.HttpGet`, `org.apache.hc.client5.http.classic.methods.HttpHead`, `org.apache.hc.client5.http.classic.methods.HttpPatch`, `org.apache.hc.client5.http.classic.methods.HttpPost`, `org.apache.hc.client5.http.classic.methods.HttpPut`, `org.apache.http.client.methods.HttpDelete`, `org.apache.http.client.methods.HttpGet`, `org.apache.http.client.methods.HttpHead`, `org.apache.http.client.methods.HttpPatch`, `org.apache.http.client.methods.HttpPost`, `org.apache.http.client.methods.HttpPut`
    - ldap: `javax.naming.directory.DirContext.search`, `javax.naming.directory.InitialDirContext.search`, `javax.naming.ldap.LdapContext.search`
    - path: `java.io.File.createNewFile`, `java.io.File.delete`, `java.io.File.listFiles`, `java.io.File.mkdir`, `java.io.File.mkdirs`, `java.io.FileInputStream`, `java.io.FileOutputStream`, `java.io.FileReader`, `java.io.FileWriter`, `java.io.RandomAccessFile`, `java.nio.file.Files.copy`, `java.nio.file.Files.createDirectories`, `java.nio.file.Files.createDirectory`, `java.nio.file.Files.createFile`, `java.nio.file.Files.delete`, `java.nio.file.Files.deleteIfExists`, `java.nio.file.Files.lines`, `java.nio.file.Files.list`, `java.nio.file.Files.move`, `java.nio.file.Files.newBufferedReader`, `java.nio.file.Files.newBufferedWriter`, `java.nio.file.Files.newInputStream`, `java.nio.file.Files.newOutputStream`, `java.nio.file.Files.readAllBytes`, `java.nio.file.Files.readAllLines`, `java.nio.file.Files.readString`, `java.nio.file.Files.walk`, `java.nio.file.Files.write`, `java.nio.file.Files.writeString`, `java.util.zip.ZipFile`, `org.apache.commons.io.FileUtils.copyInputStreamToFile`, `org.apache.commons.io.FileUtils.deleteDirectory`, `org.apache.commons.io.FileUtils.deleteQuietly`, `org.apache.commons.io.FileUtils.readFileToByteArray`, `org.apache.commons.io.FileUtils.readFileToString`, `org.apache.commons.io.FileUtils.readLines`, `org.apache.commons.io.FileUtils.writeByteArrayToFile`, `org.apache.commons.io.FileUtils.writeStringToFile`
    - shell: `java.lang.ProcessBuilder`, `java.lang.ProcessBuilder.command`, `java.lang.Runtime.exec`
    - template: `freemarker.template.Template`, `org.apache.velocity.app.Velocity.evaluate`, `org.apache.velocity.app.VelocityEngine.evaluate`
    - xml: `javax.xml.parsers.DocumentBuilder.parse`, `javax.xml.parsers.SAXParser.parse`, `javax.xml.stream.XMLInputFactory.createXMLEventReader`, `javax.xml.stream.XMLInputFactory.createXMLStreamReader`, `org.dom4j.io.SAXReader.read`, `org.jdom2.input.SAXBuilder.build`
    - xpath: `javax.xml.xpath.XPath.compile`, `javax.xml.xpath.XPath.evaluate`

### Calls in go

- **databases**
    - sql: `github.com.jackc.pgx.Conn.Exec`, `github.com.jackc.pgx.Conn.Query`, `github.com.jackc.pgx.Conn.QueryRow`, `github.com.jackc.pgx.Tx.Exec`, `github.com.jackc.pgx.Tx.Query`, `github.com.jackc.pgx.Tx.QueryRow`, `github.com.jackc.pgx.pgxpool.Pool.Exec`, `github.com.jackc.pgx.pgxpool.Pool.Query`, `github.com.jackc.pgx.pgxpool.Pool.QueryRow`, `github.com.jmoiron.sqlx.DB.Exec`, `github.com.jmoiron.sqlx.DB.Get`, `github.com.jmoiron.sqlx.DB.MustExec`, `github.com.jmoiron.sqlx.DB.NamedExec`, `github.com.jmoiron.sqlx.DB.NamedQuery`, `github.com.jmoiron.sqlx.DB.Query`, `github.com.jmoiron.sqlx.DB.QueryRow`, `github.com.jmoiron.sqlx.DB.QueryRowx`, `github.com.jmoiron.sqlx.DB.Queryx`, `github.com.jmoiron.sqlx.DB.Select`, `github.com.jmoiron.sqlx.Tx.Exec`, `github.com.jmoiron.sqlx.Tx.Get`, `github.com.jmoiron.sqlx.Tx.MustExec`, `github.com.jmoiron.sqlx.Tx.NamedExec`, `github.com.jmoiron.sqlx.Tx.NamedQuery`, `github.com.jmoiron.sqlx.Tx.Query`, `github.com.jmoiron.sqlx.Tx.QueryRow`, `github.com.jmoiron.sqlx.Tx.QueryRowx`, `github.com.jmoiron.sqlx.Tx.Queryx`, `github.com.jmoiron.sqlx.Tx.Select`, `gorm.io.gorm.DB.Exec`, `gorm.io.gorm.DB.Group`, `gorm.io.gorm.DB.Having`, `gorm.io.gorm.DB.Joins`, `gorm.io.gorm.DB.Not`, `gorm.io.gorm.DB.Or`, `gorm.io.gorm.DB.Order`, `gorm.io.gorm.DB.Raw`, `gorm.io.gorm.DB.Select`, `gorm.io.gorm.DB.Table`, `gorm.io.gorm.DB.Where`, `gorm.io.gorm.Expr`
- **gin**
    - html: `github.com.gin-gonic.gin.Context.Data`
    - path: `github.com.gin-gonic.gin.Context.File`, `github.com.gin-gonic.gin.Context.FileAttachment`
    - redirect: `github.com.gin-gonic.gin.Context.Redirect`
- **stdlib**
    - html: `html.template.HTML`, `html.template.HTMLAttr`, `html.template.JS`, `net.http.ResponseWriter.Write`
    - http: `net.http.Client.Get`, `net.http.Client.Head`, `net.http.Client.Post`, `net.http.Client.PostForm`, `net.http.Get`, `net.http.Head`, `net.http.NewRequest`, `net.http.NewRequestWithContext`, `net.http.Post`, `net.http.PostForm`
    - ldap: `github.com.go-ldap.ldap.NewSearchRequest`
    - path: `io.ioutil.ReadDir`, `io.ioutil.ReadFile`, `io.ioutil.WriteFile`, `net.http.ServeFile`, `os.Create`, `os.Mkdir`, `os.MkdirAll`, `os.Open`, `os.OpenFile`, `os.ReadDir`, `os.ReadFile`, `os.Remove`, `os.RemoveAll`, `os.Rename`, `os.WriteFile`
    - redirect: `net.http.Redirect`
    - shell: `os.exec.Command`
    - sql: `database.sql.Conn.ExecContext`, `database.sql.Conn.PrepareContext`, `database.sql.Conn.QueryContext`, `database.sql.Conn.QueryRowContext`, `database.sql.DB.Exec`, `database.sql.DB.ExecContext`, `database.sql.DB.Prepare`, `database.sql.DB.PrepareContext`, `database.sql.DB.Query`, `database.sql.DB.QueryContext`, `database.sql.DB.QueryRow`, `database.sql.DB.QueryRowContext`, `database.sql.Tx.Exec`, `database.sql.Tx.ExecContext`, `database.sql.Tx.Prepare`, `database.sql.Tx.PrepareContext`, `database.sql.Tx.Query`, `database.sql.Tx.QueryContext`, `database.sql.Tx.QueryRow`, `database.sql.Tx.QueryRowContext`
    - template: `html.template.Template.Parse`, `text.template.Template.Parse`
- **web**
    - html: `github.com.labstack.echo.Context.HTML`
    - path: `github.com.gofiber.fiber.Ctx.SendFile`, `github.com.labstack.echo.Context.Attachment`, `github.com.labstack.echo.Context.File`
    - redirect: `github.com.gofiber.fiber.Ctx.Redirect`, `github.com.labstack.echo.Context.Redirect`

### Calls in php

- **core**
    - code: `assert`, `call_user_func`, `call_user_func_array`, `create_function`, `eval`
    - deserialise: `unserialize`, `yaml_parse`
    - html: `echo`, `exit`, `print`, `printf`, `vprintf`
    - http: `SoapClient`, `curl_init`, `curl_setopt`, `fsockopen`, `get_headers`
    - ldap: `ldap_list`, `ldap_search`
    - path: `SplFileObject`, `ZipArchive.extractTo`, `ZipArchive.open`, `chmod`, `copy`, `file`, `file_get_contents`, `file_put_contents`, `fopen`, `glob`, `highlight_file`, `include`, `mkdir`, `move_uploaded_file`, `opendir`, `parse_ini_file`, `readfile`, `rename`, `rmdir`, `scandir`, `show_source`, `symlink`, `touch`, `unlink`
    - redirect: `header`
    - shell: `exec`, `mail`, `passthru`, `pcntl_exec`, `popen`, `proc_open`, `shell_exec`, `system`
    - sql: `PDO.exec`, `PDO.prepare`, `PDO.query`, `SQLite3.exec`, `SQLite3.prepare`, `SQLite3.query`, `SQLite3.querySingle`, `mysql_query`, `mysqli.multi_query`, `mysqli.prepare`, `mysqli.query`, `mysqli.real_query`, `mysqli_multi_query`, `mysqli_prepare`, `mysqli_query`, `mysqli_real_query`, `oci_parse`, `odbc_exec`, `pg_prepare`, `pg_query`, `pg_query.default`, `pg_query_params`, `pg_send_query`, `sqlsrv_query`
    - xml: `DOMDocument.load`, `DOMDocument.loadXML`, `XMLReader.XML`, `simplexml_load_file`, `simplexml_load_string`
    - xpath: `DOMXPath.evaluate`, `DOMXPath.query`, `SimpleXMLElement.xpath`
- **laravel**
    - html: `Illuminate.Contracts.Routing.ResponseFactory.make`, `Illuminate.Http.Response`, `Illuminate.Support.Facades.Response.make`, `Illuminate.Support.HtmlString`, `response`
    - http: `GuzzleHttp.Client.delete`, `GuzzleHttp.Client.get`, `GuzzleHttp.Client.getAsync`, `GuzzleHttp.Client.head`, `GuzzleHttp.Client.patch`, `GuzzleHttp.Client.post`, `GuzzleHttp.Client.postAsync`, `GuzzleHttp.Client.put`, `GuzzleHttp.Client.request`, `GuzzleHttp.Client.requestAsync`, `GuzzleHttp.Psr7.Request`, `Illuminate.Support.Facades.Http.delete`, `Illuminate.Support.Facades.Http.get`, `Illuminate.Support.Facades.Http.head`, `Illuminate.Support.Facades.Http.patch`, `Illuminate.Support.Facades.Http.post`, `Illuminate.Support.Facades.Http.put`
    - path: `Illuminate.Contracts.Routing.ResponseFactory.download`, `Illuminate.Contracts.Routing.ResponseFactory.file`, `Illuminate.Support.Facades.File.append`, `Illuminate.Support.Facades.File.delete`, `Illuminate.Support.Facades.File.deleteDirectory`, `Illuminate.Support.Facades.File.exists`, `Illuminate.Support.Facades.File.get`, `Illuminate.Support.Facades.File.makeDirectory`, `Illuminate.Support.Facades.File.put`, `Illuminate.Support.Facades.Response.download`
    - redirect: `Illuminate.Http.RedirectResponse`, `Illuminate.Routing.Redirector.away`, `Illuminate.Routing.Redirector.to`, `Illuminate.Support.Facades.Redirect.away`, `Illuminate.Support.Facades.Redirect.to`, `redirect`
    - shell: `Illuminate.Support.Facades.Process.run`, `Illuminate.Support.Facades.Process.start`
    - sql: `Illuminate.Database.Connection.affectingStatement`, `Illuminate.Database.Connection.delete`, `Illuminate.Database.Connection.insert`, `Illuminate.Database.Connection.raw`, `Illuminate.Database.Connection.scalar`, `Illuminate.Database.Connection.select`, `Illuminate.Database.Connection.selectOne`, `Illuminate.Database.Connection.statement`, `Illuminate.Database.Connection.unprepared`, `Illuminate.Database.Connection.update`, `Illuminate.Database.Eloquent.Model.groupByRaw`, `Illuminate.Database.Eloquent.Model.havingRaw`, `Illuminate.Database.Eloquent.Model.orWhereRaw`, `Illuminate.Database.Eloquent.Model.orderByRaw`, `Illuminate.Database.Eloquent.Model.selectRaw`, `Illuminate.Database.Eloquent.Model.whereRaw`, `Illuminate.Database.Query.Builder.groupByRaw`, `Illuminate.Database.Query.Builder.havingRaw`, `Illuminate.Database.Query.Builder.orHavingRaw`, `Illuminate.Database.Query.Builder.orWhereRaw`, `Illuminate.Database.Query.Builder.orderByRaw`, `Illuminate.Database.Query.Builder.selectRaw`, `Illuminate.Database.Query.Builder.whereRaw`, `Illuminate.Database.Query.Expression`, `Illuminate.Support.Facades.DB.affectingStatement`, `Illuminate.Support.Facades.DB.delete`, `Illuminate.Support.Facades.DB.insert`, `Illuminate.Support.Facades.DB.raw`, `Illuminate.Support.Facades.DB.scalar`, `Illuminate.Support.Facades.DB.select`, `Illuminate.Support.Facades.DB.selectOne`, `Illuminate.Support.Facades.DB.statement`, `Illuminate.Support.Facades.DB.unprepared`, `Illuminate.Support.Facades.DB.update`
    - template: `Illuminate.Support.Facades.Blade.render`
- **symfony**
    - html: `Psr.Http.Message.ResponseInterface.getBody.write`, `Symfony.Component.HttpFoundation.Response`, `Symfony.Component.HttpFoundation.Response.setContent`
    - http: `Symfony.Contracts.HttpClient.HttpClientInterface.request`
    - path: `Symfony.Bundle.FrameworkBundle.Controller.AbstractController.file`, `Symfony.Component.Filesystem.Filesystem.appendToFile`, `Symfony.Component.Filesystem.Filesystem.dumpFile`, `Symfony.Component.Filesystem.Filesystem.mkdir`, `Symfony.Component.Filesystem.Filesystem.remove`, `Symfony.Component.Filesystem.Filesystem.touch`, `Symfony.Component.HttpFoundation.BinaryFileResponse`
    - redirect: `Symfony.Bundle.FrameworkBundle.Controller.AbstractController.redirect`, `Symfony.Component.HttpFoundation.RedirectResponse`
    - shell: `Symfony.Component.Process.Process`, `Symfony.Component.Process.Process.fromShellCommandline`
    - sql: `Doctrine.DBAL.Connection.exec`, `Doctrine.DBAL.Connection.executeQuery`, `Doctrine.DBAL.Connection.executeStatement`, `Doctrine.DBAL.Connection.executeUpdate`, `Doctrine.DBAL.Connection.fetchAll`, `Doctrine.DBAL.Connection.fetchAllAssociative`, `Doctrine.DBAL.Connection.fetchAllKeyValue`, `Doctrine.DBAL.Connection.fetchAllNumeric`, `Doctrine.DBAL.Connection.fetchAssoc`, `Doctrine.DBAL.Connection.fetchAssociative`, `Doctrine.DBAL.Connection.fetchColumn`, `Doctrine.DBAL.Connection.fetchFirstColumn`, `Doctrine.DBAL.Connection.fetchNumeric`, `Doctrine.DBAL.Connection.fetchOne`, `Doctrine.DBAL.Connection.iterateAssociative`, `Doctrine.DBAL.Connection.prepare`, `Doctrine.DBAL.Connection.query`, `Doctrine.DBAL.Query.QueryBuilder.addGroupBy`, `Doctrine.DBAL.Query.QueryBuilder.addOrderBy`, `Doctrine.DBAL.Query.QueryBuilder.addSelect`, `Doctrine.DBAL.Query.QueryBuilder.andHaving`, `Doctrine.DBAL.Query.QueryBuilder.andWhere`, `Doctrine.DBAL.Query.QueryBuilder.groupBy`, `Doctrine.DBAL.Query.QueryBuilder.having`, `Doctrine.DBAL.Query.QueryBuilder.orHaving`, `Doctrine.DBAL.Query.QueryBuilder.orWhere`, `Doctrine.DBAL.Query.QueryBuilder.orderBy`, `Doctrine.DBAL.Query.QueryBuilder.select`, `Doctrine.DBAL.Query.QueryBuilder.where`, `Doctrine.ORM.EntityManager.createNativeQuery`, `Doctrine.ORM.EntityManager.createQuery`, `Doctrine.ORM.EntityManagerInterface.createNativeQuery`, `Doctrine.ORM.EntityManagerInterface.createQuery`, `Doctrine.ORM.QueryBuilder.addGroupBy`, `Doctrine.ORM.QueryBuilder.addOrderBy`, `Doctrine.ORM.QueryBuilder.addSelect`, `Doctrine.ORM.QueryBuilder.andHaving`, `Doctrine.ORM.QueryBuilder.andWhere`, `Doctrine.ORM.QueryBuilder.groupBy`, `Doctrine.ORM.QueryBuilder.having`, `Doctrine.ORM.QueryBuilder.orHaving`, `Doctrine.ORM.QueryBuilder.orWhere`, `Doctrine.ORM.QueryBuilder.orderBy`, `Doctrine.ORM.QueryBuilder.select`, `Doctrine.ORM.QueryBuilder.where`
    - template: `Twig.Environment.createTemplate`
- **wordpress**
    - deserialise: `maybe_unserialize`
    - http: `wp_remote_get`, `wp_remote_head`, `wp_remote_post`, `wp_remote_request`
    - redirect: `wp_redirect`
    - sql: `wpdb.get_col`, `wpdb.get_results`, `wpdb.get_row`, `wpdb.get_var`, `wpdb.prepare`, `wpdb.query`

### Calls in csharp

- **aspnet**
    - html: `Microsoft.AspNetCore.Components.MarkupString`, `Microsoft.AspNetCore.Html.HtmlString`, `Microsoft.AspNetCore.Html.IHtmlContentBuilder.AppendHtml`, `Microsoft.AspNetCore.Http.HttpResponse.WriteAsync`, `Microsoft.AspNetCore.Http.HttpResponseWritingExtensions.WriteAsync`, `Microsoft.AspNetCore.Http.Results.Content`, `Microsoft.AspNetCore.Http.TypedResults.Content`, `Microsoft.AspNetCore.Mvc.ContentResult.set_Content`, `Microsoft.AspNetCore.Mvc.ControllerBase.Content`, `Microsoft.AspNetCore.Mvc.RazorPages.PageModel.Content`, `Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper.Raw`, `System.Web.HtmlString`, `System.Web.HttpResponse.Write`, `System.Web.HttpResponseBase.Write`, `System.Web.Mvc.ContentResult.set_Content`, `System.Web.Mvc.Controller.Content`, `System.Web.Mvc.HtmlHelper.Raw`, `System.Web.Mvc.MvcHtmlString`, `System.Web.Mvc.MvcHtmlString.Create`, `System.Web.UI.HtmlControls.HtmlGenericControl.set_InnerHtml`, `System.Web.UI.WebControls.Label.set_Text`, `System.Web.UI.WebControls.Literal.set_Text`
    - path: `Microsoft.AspNetCore.Http.SendFileResponseExtensions.SendFileAsync`, `Microsoft.AspNetCore.Mvc.ControllerBase.PhysicalFile`, `Microsoft.AspNetCore.Mvc.PhysicalFileResult`, `Microsoft.AspNetCore.Mvc.RazorPages.PageModel.PhysicalFile`, `System.Web.HttpPostedFile.SaveAs`, `System.Web.HttpPostedFileBase.SaveAs`, `System.Web.HttpResponse.TransmitFile`, `System.Web.HttpResponse.WriteFile`, `System.Web.HttpResponseBase.TransmitFile`, `System.Web.Mvc.FilePathResult`, `System.Web.UI.WebControls.FileUpload.SaveAs`
    - redirect: `Microsoft.AspNetCore.Http.HttpResponse.Redirect`, `Microsoft.AspNetCore.Http.Results.Redirect`, `Microsoft.AspNetCore.Http.TypedResults.Redirect`, `Microsoft.AspNetCore.Mvc.ControllerBase.Redirect`, `Microsoft.AspNetCore.Mvc.ControllerBase.RedirectPermanent`, `Microsoft.AspNetCore.Mvc.ControllerBase.RedirectPermanentPreserveMethod`, `Microsoft.AspNetCore.Mvc.ControllerBase.RedirectPreserveMethod`, `Microsoft.AspNetCore.Mvc.RazorPages.PageModel.Redirect`, `Microsoft.AspNetCore.Mvc.RazorPages.PageModel.RedirectPermanent`, `Microsoft.AspNetCore.Mvc.RazorPages.PageModel.RedirectPermanentPreserveMethod`, `Microsoft.AspNetCore.Mvc.RazorPages.PageModel.RedirectPreserveMethod`, `Microsoft.AspNetCore.Mvc.RedirectResult`, `System.Web.Http.ApiController.Redirect`, `System.Web.HttpResponse.Redirect`, `System.Web.HttpResponseBase.Redirect`, `System.Web.Mvc.Controller.Redirect`, `System.Web.Mvc.Controller.RedirectPermanent`, `System.Web.Mvc.RedirectResult`
- **data**
    - sql: `Dapper.CommandDefinition`, `Dapper.SqlMapper.Execute`, `Dapper.SqlMapper.ExecuteAsync`, `Dapper.SqlMapper.ExecuteReader`, `Dapper.SqlMapper.ExecuteReaderAsync`, `Dapper.SqlMapper.ExecuteScalar`, `Dapper.SqlMapper.ExecuteScalarAsync`, `Dapper.SqlMapper.Query`, `Dapper.SqlMapper.QueryAsync`, `Dapper.SqlMapper.QueryFirst`, `Dapper.SqlMapper.QueryFirstAsync`, `Dapper.SqlMapper.QueryFirstOrDefault`, `Dapper.SqlMapper.QueryFirstOrDefaultAsync`, `Dapper.SqlMapper.QueryMultiple`, `Dapper.SqlMapper.QueryMultipleAsync`, `Dapper.SqlMapper.QuerySingle`, `Dapper.SqlMapper.QuerySingleAsync`, `Dapper.SqlMapper.QuerySingleOrDefault`, `Dapper.SqlMapper.QuerySingleOrDefaultAsync`, `Dapper.SqlMapper.QueryUnbufferedAsync`, `Microsoft.Data.SqlClient.SqlCommand`, `Microsoft.Data.SqlClient.SqlCommand.set_CommandText`, `Microsoft.Data.SqlClient.SqlDataAdapter`, `Microsoft.Data.Sqlite.SqliteCommand`, `Microsoft.Data.Sqlite.SqliteCommand.set_CommandText`, `Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.ExecuteSqlRaw`, `Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.ExecuteSqlRawAsync`, `Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.SqlQueryRaw`, `Microsoft.EntityFrameworkCore.RelationalQueryableExtensions.FromSql`, `Microsoft.EntityFrameworkCore.RelationalQueryableExtensions.FromSqlRaw`, `Mono.Data.Sqlite.SqliteCommand`, `Mono.Data.Sqlite.SqliteCommand.set_CommandText`, `Mono.Data.Sqlite.SqliteDataAdapter`, `MySql.Data.MySqlClient.MySqlCommand`, `MySql.Data.MySqlClient.MySqlCommand.set_CommandText`, `MySql.Data.MySqlClient.MySqlDataAdapter`, `MySqlConnector.MySqlCommand`, `MySqlConnector.MySqlCommand.set_CommandText`, `MySqlConnector.MySqlDataAdapter`, `NHibernate.ISession.CreateQuery`, `NHibernate.ISession.CreateSQLQuery`, `Npgsql.NpgsqlCommand`, `Npgsql.NpgsqlCommand.set_CommandText`, `Npgsql.NpgsqlDataAdapter`, `Oracle.ManagedDataAccess.Client.OracleCommand`, `Oracle.ManagedDataAccess.Client.OracleCommand.set_CommandText`, `Oracle.ManagedDataAccess.Client.OracleDataAdapter`, `System.Data.Common.DbCommand.set_CommandText`, `System.Data.Entity.Database.ExecuteSqlCommand`, `System.Data.Entity.Database.ExecuteSqlCommandAsync`, `System.Data.Entity.Database.SqlQuery`, `System.Data.Entity.DbSet.SqlQuery`, `System.Data.IDbCommand.set_CommandText`, `System.Data.Odbc.OdbcCommand`, `System.Data.Odbc.OdbcCommand.set_CommandText`, `System.Data.Odbc.OdbcDataAdapter`, `System.Data.OleDb.OleDbCommand`, `System.Data.OleDb.OleDbCommand.set_CommandText`, `System.Data.OleDb.OleDbDataAdapter`, `System.Data.SQLite.SQLiteCommand`, `System.Data.SQLite.SQLiteCommand.set_CommandText`, `System.Data.SQLite.SQLiteDataAdapter`, `System.Data.SqlClient.SqlCommand`, `System.Data.SqlClient.SqlCommand.set_CommandText`, `System.Data.SqlClient.SqlDataAdapter`
- **dotnet**
    - code: `Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.Create`, `Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.EvaluateAsync`, `Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.RunAsync`, `System.Reflection.Assembly.Load`, `System.Reflection.Assembly.LoadFile`, `System.Reflection.Assembly.LoadFrom`, `System.Type.GetType`
    - deserialise: `Newtonsoft.Json.JsonConvert.DeserializeObject`, `System.Runtime.Serialization.Formatters.Binary.BinaryFormatter.Deserialize`, `System.Runtime.Serialization.Formatters.Soap.SoapFormatter.Deserialize`, `System.Runtime.Serialization.NetDataContractSerializer.Deserialize`, `System.Runtime.Serialization.NetDataContractSerializer.ReadObject`, `System.Web.UI.LosFormatter.Deserialize`, `System.Web.UI.ObjectStateFormatter.Deserialize`, `System.Windows.Markup.XamlReader.Load`, `System.Windows.Markup.XamlReader.Parse`
    - http: `RestSharp.RestClient`, `System.Net.Http.HttpClient.DeleteAsync`, `System.Net.Http.HttpClient.GetAsync`, `System.Net.Http.HttpClient.GetByteArrayAsync`, `System.Net.Http.HttpClient.GetFromJsonAsync`, `System.Net.Http.HttpClient.GetStreamAsync`, `System.Net.Http.HttpClient.GetStringAsync`, `System.Net.Http.HttpClient.PatchAsJsonAsync`, `System.Net.Http.HttpClient.PatchAsync`, `System.Net.Http.HttpClient.PostAsJsonAsync`, `System.Net.Http.HttpClient.PostAsync`, `System.Net.Http.HttpClient.PutAsJsonAsync`, `System.Net.Http.HttpClient.PutAsync`, `System.Net.Http.HttpClient.set_BaseAddress`, `System.Net.Http.HttpRequestMessage`, `System.Net.Http.HttpRequestMessage.set_RequestUri`, `System.Net.HttpWebRequest.Create`, `System.Net.Sockets.TcpClient`, `System.Net.WebClient.DownloadData`, `System.Net.WebClient.DownloadDataTaskAsync`, `System.Net.WebClient.DownloadFile`, `System.Net.WebClient.DownloadFileTaskAsync`, `System.Net.WebClient.DownloadString`, `System.Net.WebClient.DownloadStringTaskAsync`, `System.Net.WebClient.OpenRead`, `System.Net.WebClient.OpenReadTaskAsync`, `System.Net.WebClient.UploadData`, `System.Net.WebClient.UploadString`, `System.Net.WebClient.UploadStringTaskAsync`, `System.Net.WebClient.UploadValues`, `System.Net.WebRequest.Create`
    - ldap: `System.DirectoryServices.DirectoryEntry`, `System.DirectoryServices.DirectorySearcher`, `System.DirectoryServices.DirectorySearcher.set_Filter`, `System.DirectoryServices.Protocols.SearchRequest`
    - nosql: `MongoDB.Bson.BsonDocument.Parse`, `MongoDB.Driver.JsonFilterDefinition`
    - path: `System.IO.Compression.ZipArchiveEntry.ExtractToFile`, `System.IO.Compression.ZipFile.ExtractToDirectory`, `System.IO.Compression.ZipFile.OpenRead`, `System.IO.Compression.ZipFileExtensions.ExtractToFile`, `System.IO.Directory.CreateDirectory`, `System.IO.Directory.Delete`, `System.IO.Directory.EnumerateDirectories`, `System.IO.Directory.EnumerateFiles`, `System.IO.Directory.GetDirectories`, `System.IO.Directory.GetFileSystemEntries`, `System.IO.Directory.GetFiles`, `System.IO.File.AppendAllLines`, `System.IO.File.AppendAllLinesAsync`, `System.IO.File.AppendAllText`, `System.IO.File.AppendAllTextAsync`, `System.IO.File.AppendText`, `System.IO.File.Copy`, `System.IO.File.Create`, `System.IO.File.CreateText`, `System.IO.File.Delete`, `System.IO.File.Move`, `System.IO.File.Open`, `System.IO.File.OpenRead`, `System.IO.File.OpenText`, `System.IO.File.OpenWrite`, `System.IO.File.ReadAllBytes`, `System.IO.File.ReadAllBytesAsync`, `System.IO.File.ReadAllLines`, `System.IO.File.ReadAllLinesAsync`, `System.IO.File.ReadAllText`, `System.IO.File.ReadAllTextAsync`, `System.IO.File.ReadLines`, `System.IO.File.ReadLinesAsync`, `System.IO.File.Replace`, `System.IO.File.WriteAllBytes`, `System.IO.File.WriteAllBytesAsync`, `System.IO.File.WriteAllLines`, `System.IO.File.WriteAllLinesAsync`, `System.IO.File.WriteAllText`, `System.IO.File.WriteAllTextAsync`, `System.IO.FileStream`, `System.IO.StreamReader`, `System.IO.StreamWriter`
    - shell: `System.Diagnostics.Process.Start`, `System.Diagnostics.ProcessStartInfo`, `System.Diagnostics.ProcessStartInfo.set_Arguments`, `System.Diagnostics.ProcessStartInfo.set_FileName`
    - template: `RazorEngine.Templating.RazorEngineServiceExtensions.RunCompile`, `Scriban.Template.Parse`
    - xml: `System.Xml.XmlDocument.Load`, `System.Xml.XmlDocument.LoadXml`, `System.Xml.XmlReader.Create`, `System.Xml.XmlTextReader`
    - xpath: `System.Xml.XPath.Extensions.XPathEvaluate`, `System.Xml.XPath.Extensions.XPathSelectElement`, `System.Xml.XPath.Extensions.XPathSelectElements`, `System.Xml.XPath.XPathExpression.Compile`, `System.Xml.XPath.XPathNavigator.Compile`, `System.Xml.XPath.XPathNavigator.Evaluate`, `System.Xml.XPath.XPathNavigator.Select`, `System.Xml.XPath.XPathNavigator.SelectSingleNode`, `System.Xml.XmlDocument.SelectNodes`, `System.Xml.XmlDocument.SelectSingleNode`, `System.Xml.XmlElement.SelectNodes`, `System.Xml.XmlElement.SelectSingleNode`, `System.Xml.XmlNode.SelectNodes`, `System.Xml.XmlNode.SelectSingleNode`
