"""Issue content for the client's repository: title, body, labels and the hidden markers.

Owning epic: E34.

The body follows the template of E34-02: a hidden fingerprint marker on the first line, then
Summary, Location, Evidence, Impact, Remediation, Standards and Provenance, then a hidden content
hash on the last line. Real identifiers are allowed here, because the destination is the client's
own repository; secret values were masked when the ``FindingView`` was built, and the sync re-checks
each rendered body before it is written. Every piece of free text is inert (``md_text``): a title
taken from attacker-controlled code cannot become a mention, a cross-reference or a remote image.
The evidence is an indented code block, which has no fence for a snippet line to close.

``detail="minimal"`` keeps only the title, severity, CWE, path and a pointer to the internal report.
"""

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Final, Literal
from urllib.parse import urlsplit

from codekavach.integrations.github.findings import FindingView, mask_text

DetailLevel = Literal["full", "minimal"]
Visibility = Literal["public", "private", "internal"]

MARKER_PREFIX: Final = "codekavach-fingerprint"
_FIRST_MARKER: Final = re.compile(r"\A<!--\s*codekavach-fingerprint:\s*(\S+?)\s*-->")
_CONTENT_MARKER: Final = re.compile(r"<!--\s*codekavach-content:\s*([0-9a-f]+)\s*-->")
_LEGACY_MARKER: Final = re.compile(r"<!--\s*codekavach:fp=(\S+?)\s*-->")
_INLINE_MARKUP: Final = re.compile(r"([\\`*_\[\]()!#|~])")
_PLAIN_URL: Final = re.compile(r"https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9._~%?=&#:+,/-]*)?")
NOT_FIXED: Final = "Findings are reported, not fixed; this issue does not change code."


@dataclass(frozen=True)
class IssueContent:
    """What one issue (or advisory) holds."""

    key: str
    title: str
    body: str
    labels: tuple[str, ...]
    content_hash: str
    severity: str = ""
    cwe: tuple[str, ...] = ()
    finding_ids: tuple[str, ...] = field(default=())


def md_text(value: str) -> str:
    """Untrusted free text shown literally: no links, images, HTML, comments, mentions or refs.

    Every Markdown control character is escaped, ``&``, ``<`` and ``>`` become entities (which
    also removes any marker look-alike), and ``@`` and issue references (``#12``, ``GH-12``) are
    broken with a zero-width space.
    """
    value = value.replace("\r", "")
    value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    value = _INLINE_MARKUP.sub(r"\\\1", value)
    value = re.sub(r"@(?=\w)", "@\u200b", value)
    # GitHub links #123, owner/repo#123 and GH-123 even when the # is escaped: break them too,
    # so a model-steered sentence cannot cross-reference (and so notify) another issue.
    return re.sub(r"(#|\bGH-)(?=[0-9])", "\\1\u200b", value)


def md_url(value: str) -> str:
    """A reference address as a link, when it is a plain HTTPS address; else literal text.

    ``md_text`` would escape the underscores of an address, and GitHub makes a link of the escaped
    text, which leads nowhere. An address on GitHub stays text: a link to an issue there would
    notify the people who follow it.
    """
    host = urlsplit(value).hostname or "" if _PLAIN_URL.fullmatch(value) else ""
    if not host or host == "github.com" or host.endswith(".github.com"):
        return md_text(value)
    return f"<{value}>"


def md_code(value: str) -> str:
    """A value for a single-backtick code span: one line, no backtick to break out."""
    return value.replace("`", "'").replace("\r", " ").replace("\n", " ")


def parse_marker(body: str) -> str | None:
    """The fingerprint of an issue body this integration wrote, or ``None``.

    The marker must open the body: a look-alike further down (inside the evidence, say) is never
    read. Bodies written before the template carried the marker at the end as
    ``codekavach:fp=``; those are still recognised, last occurrence wins.
    """
    first = _FIRST_MARKER.match(body or "")
    if first:
        return first.group(1)
    legacy = _LEGACY_MARKER.findall(body or "")
    return str(legacy[-1]) if legacy else None


def parse_content_hash(body: str) -> str | None:
    """The content hash on the last marker line, or ``None``."""
    matches = _CONTENT_MARKER.findall(body or "")
    return str(matches[-1]) if matches else None


def severity_label(prefix: str, severity: str) -> str:
    """``codekavach:severity:high``."""
    return f"{prefix}:severity:{severity}"


def labels_for(finding: FindingView, prefix: str, *, audit: str | None = None) -> tuple[str, ...]:
    """The tool label, the severity, each CWE, the dismissal mark and the audit label."""
    labels = [prefix, severity_label(prefix, finding.severity)]
    labels += [f"{prefix}:{c.lower()}" for c in finding.cwe]
    if finding.llm_dismissed:
        labels.append(f"{prefix}:status:llm-dismissed")
    if audit:
        labels.append(f"{prefix}:audit:{audit}")
    return tuple(dict.fromkeys(labels))


def render_title(finding: FindingView) -> str:
    """``[HIGH] SQL injection in the accounts query``."""
    return f"[{finding.severity.upper()}] {finding.title}"[:240]


def _location(finding: FindingView) -> str:
    lines = (
        f"line {finding.start_line}"
        if finding.end_line <= finding.start_line
        else f"lines {finding.start_line} to {finding.end_line}"
    )
    where = f"`{md_code(finding.path)}` {lines}"
    if finding.function:
        where += f" (function `{md_code(finding.function)}`)"
    return where


def _evidence(finding: FindingView) -> list[str]:
    # An indented code block: no fence that a snippet line could close, and HTML stays literal.
    return [f"    {n:>4} | {mask_text(t).replace(chr(13), '')}" for n, t in finding.snippet]


def standards_line(finding: FindingView) -> str:
    """``CWE-89 - OWASP A03:2021 - ASVS V5.3 - CVSS:4.0/... (8.7)``; empty when none is known."""
    parts = [*finding.cwe, *(f"OWASP {o}" for o in finding.owasp)]
    parts += [f"ASVS {a}" for a in finding.asvs]
    if finding.cvss:
        parts.append(finding.cvss)
    return md_text(" - ".join(parts))


def provenance_line(finding: FindingView, scan_id: str) -> str:
    """Which scan, which rule and whether a model verdict contributed."""
    source = finding.engine or "engine"
    if finding.model_contributed:
        source += " plus model triage"
    confidence = f" (confidence {md_text(finding.confidence)})" if finding.confidence else ""
    scan = f"scan `{md_code(scan_id)}`" if scan_id else "scan"
    rule = f" - rule `{md_code(finding.rule_id)}`" if finding.rule_id else ""
    return f"CodeKavach {scan}{rule} - {md_text(source)}{confidence}. {NOT_FIXED}"


def _finish(key: str, title: str, sections: Sequence[str], labels: Sequence[str]) -> IssueContent:
    body = "\n".join(sections)
    digest = hashlib.sha256(f"{title}\n{body}\n{sorted(labels)}".encode()).hexdigest()[:16]
    marked = f"<!-- {MARKER_PREFIX}: {key} -->\n{body}\n\n<!-- codekavach-content: {digest} -->"
    return IssueContent(
        key=key, title=title, body=marked, labels=tuple(labels), content_hash=digest
    )


def render_issue(
    finding: FindingView,
    *,
    detail: DetailLevel = "full",
    repo_visibility: Visibility = "private",
    prefix: str = "codekavach",
    scan_id: str = "",
    audit: str | None = None,
    report_pointer: str = "",
) -> IssueContent:
    """Title, body and labels of the issue for one finding.

    ``repo_visibility`` does not loosen anything: a public repository is refused upstream unless
    acknowledged, and the visibility is only named in the minimal body's pointer line.
    """
    title = render_title(finding)
    labels = labels_for(finding, prefix, audit=audit)
    sections = ["### Summary", md_text(finding.title), "", "### Location", _location(finding)]
    standards = ["", "### Standards", standards_line(finding)] if finding.cwe else []
    if detail == "minimal":
        sections += standards
        pointer = report_pointer or "the internal CodeKavach report of this scan"
        sections += [
            "",
            "### Details",
            f"Severity {md_text(finding.severity)}. The evidence, impact and remediation are in "
            f"{md_text(pointer)}; they are not written to this {repo_visibility} repository.",
        ]
    else:
        if finding.snippet:
            sections += ["", "### Evidence", *_evidence(finding)]
        impact = finding.impact or finding.description
        if impact:
            sections += ["", "### Impact", md_text(impact)]
        if finding.remediation:
            sections += ["", "### Remediation", md_text(finding.remediation)]
        sections += standards
        refs = [r for r in finding.references if r]
        if refs:
            sections += ["", "### References", *(f"- {md_url(r)}" for r in refs)]
    sections += ["", "### Provenance", provenance_line(finding, scan_id)]
    content = _finish(finding.fingerprint, title, sections, labels)
    return IssueContent(
        key=content.key,
        title=content.title,
        body=content.body,
        labels=content.labels,
        content_hash=content.content_hash,
        severity=finding.severity,
        cwe=finding.cwe,
        finding_ids=(finding.id,),
    )


def group_key(prefix: str, cwe: str) -> str:
    """The scan-independent marker of a grouped issue: ``ckgrp1:codekavach:cwe-79``."""
    return f"ckgrp1:{prefix}:{cwe.lower()}"


def render_group(
    cwe: str,
    findings: Sequence[FindingView],
    *,
    prefix: str = "codekavach",
    scan_id: str = "",
    detail: DetailLevel = "full",
    audit: str | None = None,
) -> IssueContent:
    """One issue for every low-severity finding of one CWE, with a table of locations."""
    ordered = sorted(findings, key=lambda f: (-f.rank, f.path, f.start_line, f.fingerprint))
    worst = ordered[0].severity
    title = f"[{worst.upper()}] {cwe}: {len(ordered)} low-severity findings"[:240]
    labels = [prefix, severity_label(prefix, worst), f"{prefix}:{cwe.lower()}"]
    if audit:
        labels.append(f"{prefix}:audit:{audit}")
    rows = ["| Severity | Location | Rule |", "| --- | --- | --- |"]
    for f in ordered:
        rule = f"`{md_code(f.rule_id)}`" if f.rule_id else "-"
        where = f"`{md_code(f.path)}:{f.start_line}`"
        rows.append(
            f"| {md_text(f.severity)} | {where.replace('|', '/')} | {rule.replace('|', '/')} |"
        )
    sections = [
        "### Summary",
        f"{len(ordered)} findings of {md_text(cwe)} below the grouping threshold, listed together.",
        "",
        "### Locations",
        *rows,
    ]
    if detail == "full":
        remediation = next((f.remediation for f in ordered if f.remediation), "")
        if remediation:
            sections += ["", "### Remediation", md_text(remediation)]
    scan = f"scan `{md_code(scan_id)}`" if scan_id else "scan"
    sections += ["", "### Provenance", f"CodeKavach {scan} - grouped by CWE. {NOT_FIXED}"]
    content = _finish(group_key(prefix, cwe), title, sections, labels)
    return IssueContent(
        key=content.key,
        title=content.title,
        body=content.body,
        labels=content.labels,
        content_hash=content.content_hash,
        severity=worst,
        cwe=(cwe,),
        finding_ids=tuple(f.id for f in ordered),
    )


def audit_key(scan_id: str) -> str:
    """The marker of the parent issue of one audit."""
    return f"ckaudit1:{scan_id}"


def render_parent(
    scan_id: str,
    counts: dict[str, int],
    *,
    prefix: str = "codekavach",
    attestation: str = "",
    children: Sequence[int] = (),
) -> IssueContent:
    """The parent issue of one audit.

    It carries the summary table, the attestation and, when sub-issues are unavailable, a list of
    references to the finding issues.
    """
    title = f"CodeKavach audit {scan_id}"[:240]
    rows = ["| Severity | Findings |", "| --- | --- |"]
    rows += [
        f"| {s} | {counts[s]} |"
        for s in ("critical", "high", "medium", "low", "info")
        if counts.get(s)
    ]
    sections = ["### Summary", *rows]
    if attestation:
        sections += ["", "### Privacy attestation", md_text(attestation)]
    if children:
        # Written by this module from issue numbers GitHub returned, so the references are wanted.
        sections += ["", "### Finding issues", *(f"- #{n}" for n in sorted(children))]
    sections += ["", "### Provenance", f"CodeKavach scan `{md_code(scan_id)}`. {NOT_FIXED}"]
    labels = (prefix, f"{prefix}:audit:{scan_id}")
    return _finish(audit_key(scan_id), title, sections, labels)
