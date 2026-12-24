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
