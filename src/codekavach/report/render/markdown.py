"""The Markdown summary for pull-request comments and CI job summaries.

Owning epic: E31 (E31-03).

GitHub-flavoured Markdown is posted where strangers can be notified, so every value written here
goes through :func:`md`: ``@mention`` and ``#123`` patterns get a zero-width break, pipes are
escaped so a title cannot break a table, backticks cannot open a code span and raw HTML is
escaped. The summary is capped at ``reporting.markdown.max_bytes`` (60,000 by default: below
the 65,536-character limit of a pull-request comment body and far below the one-mebibyte limit
of a CI job summary) and ends with :data:`TRUNCATION_MARKER` when it was cut.
"""

import re
from pathlib import Path
from typing import Any, Final

from codekavach.config.models.reporting import ReportingSettings
from codekavach.core.notices import ANSWERS_REUSED
from codekavach.report.model.decisions import SETTLED_TITLE
from codekavach.report.model.document import ReportDocument
from codekavach.report.model.finding_view import DISCOVERY_NOTE, dropped_sentence
from codekavach.report.render.theme import Theme

MARKDOWN_LIMIT: Final = 60_000
REPORT_LINK: Final = "report.html"
MAX_SETTLED: Final = 50
MAX_CELL: Final = 200
# The one raw HTML the summary emits: a collapsed block, so the top table stays in view.
_DETAILS_OPEN: Final = "## Finding details\n\n<details>\n<summary>Each finding</summary>\n\n"
_DETAILS_CLOSE: Final = "\n</details>\n"
TRUNCATION_MARKER: Final = "_Summary truncated to fit the size limit._"


def write_text(out: Path, text: str, *, bom: bool = False) -> Path:
    """Write ``text`` as UTF-8 to ``out`` byte for byte, creating its directory."""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes((b"\xef\xbb\xbf" if bom else b"") + text.encode("utf-8"))
    return out


def md(text: object) -> str:
    """``text`` safe inside Markdown: no mentions or issue references, no HTML, one line."""
    value = "" if text is None else str(text)
    value = value.replace("\r", " ").replace("\n", " ")
    value = (
        value.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    )
    value = value.replace("`", "'")
    value = re.sub(r"@(?=\w)", "@\u200b", value)
    return re.sub(r"(#|\bGH-)(?=[0-9])", "\\1\u200b", value)


def md_prose(text: object) -> str:
    """:func:`md` for prose outside code spans: also no Markdown links or images.

    Remediation text can carry model output that scanned code steers; escaping ``[``, ``]``
    and ``!`` keeps ``[fix](https://evil)`` and ``![](beacon)`` as literal text.
    """
    return re.sub(r"([\[\]!])", r"\\\1", md(text))


def build_markdown(
    doc: ReportDocument, *, limit: int = MARKDOWN_LIMIT, report_link: str = REPORT_LINK
) -> str:
    """The Markdown summary: posture, counts, findings table, top details, attestation.

    The result is at most ``limit`` bytes of UTF-8. Finding details are dropped first, then
    rows of the findings table; whatever is dropped is replaced by :data:`TRUNCATION_MARKER`
    and a link to the full report, so a truncated summary says so instead of being rejected.
    """
    head = "\n".join(_head_lines(doc))
    table = [
        "## Findings",
        "",
        "| ID | Severity | Title | CWE | Location | Status |",
        "|---|---|---|---|---|---|",
    ]
    rows = [
        f"| {_finding_link(doc, v.report_id, report_link)} | {v.severity} | "
        f"{md(v.title)} | {md(v.cwe_label)} | `{md(v.location_label)}` | {md(v.status)} |"
        for v in doc.views
    ]
    detailed = doc.has_section("findings")
    middle = "\n".join(
        _gap_lines(doc)
        + _settled_lines(doc)
        + (_discovery_lines(doc) if detailed else [])
        + _roadmap_lines(doc)
    )
    tail_text = "\n".join(_tail_lines(doc))
    marker = f"\n{TRUNCATION_MARKER} See the [full report]({report_link}).\n"
    fixed = (
        _size(head)
        + _size(middle)
        + _size(tail_text)
        + _size(marker)
        + _size(_DETAILS_OPEN + _DETAILS_CLOSE)
        + _size(doc.details_elsewhere or "")
        + 16
    )
    budget = limit - fixed - _size("\n".join(table)) - 2
    kept_rows: list[str] = []
    for row in rows:
        if _size(row) + 1 > budget:
            break
        kept_rows.append(row)
        budget -= _size(row) + 1
    truncated = len(kept_rows) < len(rows)
    detail_text = ""
    if not truncated and doc.views and detailed:
        for chunk in _detail_chunks(doc):
            if _size(detail_text) + _size(chunk) + 1 > budget:
                truncated = True
                break
            detail_text += chunk + "\n"
        if detail_text:
            detail_text = f"{_DETAILS_OPEN}{detail_text}{_DETAILS_CLOSE}"
    elsewhere = f"{doc.details_elsewhere}\n" if doc.details_elsewhere and doc.views else ""
    parts = [head, "\n".join([*table, *kept_rows, ""]), elsewhere, middle, detail_text]
    text = "\n".join(part for part in parts if part)
    if truncated:
        text = text.rstrip("\n") + "\n" + marker
    if tail_text:
        text = text.rstrip("\n") + "\n\n" + tail_text
    return _clip(text.rstrip("\n") + "\n", limit, marker)


def _finding_link(doc: ReportDocument, report_id: str, report_link: str) -> str:
    """The id of a finding, linked to its details when the report has them."""
    if not doc.has_section("findings"):
        return md(report_id)
    return f"[{md(report_id)}]({report_link}#{anchor(report_id)})"


def _head_lines(doc: ReportDocument) -> list[str]:
    """Title, ids, posture and counts, then the executive summary."""
    facts = doc.facts
    lines = [
        f"# {md(doc.title)}: {md(doc.project_name)}",
        "",
        f"**Report** {md(doc.report_id)} · **Classification** {md(doc.classification)} · "
        f"**Generated** {doc.generated_at.strftime('%Y-%m-%d %H:%M UTC')}",
        "",
    ]
    if doc.scan_reference:
        # The id the dashboard shows, so a reader can tie the file to the scan it came from.
        lines += [f"**Scan** {md(doc.scan_reference)} (pipeline {md(str(doc.scan.id))})", ""]
    if facts:
        lines += [
            f"**Overall risk: {facts.posture}** · {facts.total} findings{_posture(doc)}",
            "",
            "| Critical | High | Medium | Low | Info |",
            "|---:|---:|---:|---:|---:|",
            "| " + " | ".join(str(count) for _, count in facts.by_severity) + " |",
            "",
        ]
    if doc.change.asked:
        lines += ["## What this change did", "", md(doc.change.sentence), ""]
    lines += ["## Executive summary", ""]
    for block in doc.executive:
        if block.id != "overview":
            lines += [f"### {md(block.heading)}", ""]
        lines += [md(p) + "\n" for p in block.paragraphs]
        lines += [f"- {md(item)}" for item in block.bullets]
        lines.append("")
    return lines


def _gap_lines(doc: ReportDocument) -> list[str]:
    """What the scan did not look at, so that few findings do not read as a clean result."""
    gaps = doc.coverage_gaps()
    if not gaps:
        return []
    return ["## What this scan did not cover", "", *(f"- {md_prose(text)}" for text in gaps), ""]


def _posture(doc: ReportDocument) -> str:
    posture = doc.posture
    if posture is None:
        return ""
    return (
        f" · posture score {posture.score} of 100, grade {posture.grade} ({posture.method_version})"
    )


def _settled_lines(doc: ReportDocument) -> list[str]:
    """The findings that a suppression or the baseline names, with who, why and until when."""
    settled = doc.settled
    if not settled.shown:
        return []
    lines = [f"## {SETTLED_TITLE}", "", *(f"{md(text)}\n" for text in settled.sentences)]
    if settled.rows:
        lines += [
            "| ID | Severity | Location | Decision | Why | Approved by | Until |",
            "|---|---|---|---|---|---|---|",
        ]
    for row in settled.rows[:MAX_SETTLED]:
        said = row.decision
        why = f"{said.why} (without effect because: {said.reason})" if said.reason else said.why
        lines.append(
            f"| {md(row.report_id)} | {row.severity} | `{md(row.location)}` | {md(said.label)} | "
            f"{md_prose(_short(why))} | {md_prose(_short(said.who))} | {md(said.until)} |"
        )
    if len(settled.rows) > MAX_SETTLED:
        lines += ["", f"{len(settled.rows) - MAX_SETTLED} more are listed in the full report."]
    lines += ["", *(f"- {md_prose(_short(text))}" for text in settled.problems[:MAX_SETTLED]), ""]
    return lines


def _short(text: str) -> str:
    """``text`` for a table cell: a justification may be a page long."""
    return text if len(text) <= MAX_CELL else f"{text[:MAX_CELL].rstrip()}..."


def _roadmap_lines(doc: ReportDocument) -> list[str]:
    if not doc.roadmap or not doc.has_section("roadmap"):
        return []
    return [
        "## Remediation roadmap",
        "",
        "| Priority | Timeline | Action | Findings |",
        "|---|---|---|---|",
        *(
            f"| {r.priority} | {md(r.lane)} ({md(r.window)}) | {md(r.action)} | "
            f"{md(', '.join(r.report_ids))} |"
            for r in doc.roadmap
        ),
        "",
    ]


def _discovery_lines(doc: ReportDocument) -> list[str]:
    """Issues the discover task suggested: unconfirmed, apart from the findings (E23-02)."""
    head = ["## Issues suggested by the model (unconfirmed)", "", DISCOVERY_NOTE, ""]
    if doc.discoveries_dropped:
        head += [dropped_sentence(doc.discoveries_dropped), ""]
    if not doc.discoveries:
        return head if doc.discoveries_dropped else []
    return [
        *head,
        "| Near | Suggested issue | Status | CWE | Location |",
        "|---|---|---|---|---|",
        *(
            f"| {md(d.near or 'no finding')} | {md(d.title)} | {md(d.status)} | CWE-{d.cwe} | "
            f"`{md(d.path)}:{d.line}` |"
            for d in doc.discoveries
        ),
        "",
    ]


def _detail_chunks(doc: ReportDocument) -> list[str]:
    """One block of text per finding, in report order."""
    chunks = []
    for v in doc.views:
        entry = [
            f"### {md(v.report_id)}: {md(v.title)}",
            "",
            f"- **Severity:** {v.severity} · **Risk:** {v.risk_score} ({v.risk_band}) · "
            f"**Confidence:** {v.confidence}",
            f"- **CWE:** {md(v.cwe_label)} · **OWASP:** {md(v.owasp_label)}",
            f"- **Location:** `{md(v.location_label)}`",
            *([f"- **Change:** {md(v.change_label)}"] if v.change_label else []),
            *([f"- **Decision:** {md_prose(v.decision.sentence)}"] if v.decision else []),
            *([f"- **Gate:** {md_prose(v.gate_label)}"] if v.gate_label else []),
            f"- **Remediation:** {md_prose(v.remediation_short_term)}",
        ]
        if v.rating.exploitation:
            entry.append(f"- **Exploitation:** {md(v.rating.exploitation)}")
        if v.verdict:
            source = ", ".join(part for part in (v.verdict.model, v.verdict.origin) if part)
            entry.append(f"- **Model assessment:** {md(v.verdict.label)} ({md(source)})")
            if v.verdict.injection:
                entry.append(f"- **Possible prompt injection:** {md_prose(v.verdict.injection)}")
            if v.verdict.votes:
                entry.append(f"- **How the model voted:** {md(v.verdict.votes)}")
            for judge in v.verdict.judges:
                who = md(f"{judge.provider} / {judge.model}")
                entry.append(f"  - {who}: {md(judge.decision)}")
                if judge.reasoning:
                    entry.append(f"    {md_prose(judge.reasoning)}")
            if v.verdict.evidence:
                entry.append(f"- **Evidence check:** {md(v.verdict.evidence)}")
            if v.verdict.needs:
                entry.append(f"- **The model still needed:** {md('; '.join(v.verdict.needs))}")
        chunks.append("\n".join(entry) + "\n")
    return chunks


def _tail_lines(doc: ReportDocument) -> list[str]:
    att = doc.privacy_attestation
    if not att or not doc.has_section("privacy"):
        return []
    reused = att.figure(ANSWERS_REUSED, "")
    return [
        "## Privacy attestation",
        "",
        f"- Privacy level: {md(att.default_level)}; provider {md(att.provider or 'none')} / "
        f"{md(att.model or 'none')}",
        *([f"- Recipient of payloads: {md(att.provider_terms)}"] if att.provider_terms else []),
        f"- Ledger entries: {att.ledger_entries}; sent {att.requests_sent}, blocked "
        f"{att.requests_blocked}",
        *(f"- Requests to {md(name)}: {md(asked)}" for name, asked in att.recipients),
        *([f"- Answers reused from the response cache, not sent: {reused}"] if reused else []),
        *(
            [f"- Told to coding assistants: {md(att.assistant_answers)}"]
            if att.assistant_answers
            else []
        ),
        f"- Ledger head: `{md(att.ledger_head_hash or 'none')}`; chain {md(att.chain_text)}",
        f"- Zero-leak check: {md(att.zero_leak.text)}",
    ]


def _size(text: str) -> int:
    return len(text.encode("utf-8"))


def _clip(text: str, limit: int, marker: str) -> str:
    """``text`` cut to ``limit`` UTF-8 bytes at a line boundary, ending with ``marker``.

    A last-resort guard for a summary whose fixed parts alone pass the cap.
    """
    if _size(text) <= limit:
        return text
    text = text.replace(marker, "\n")
    data = text.encode("utf-8")[: max(limit - _size(marker) - 1, 0)]
    cut = data.decode("utf-8", errors="ignore").rsplit("\n", 1)[0]
    return cut.rstrip("\n") + "\n" + marker


def anchor(report_id: str) -> str:
    """The HTML report anchor of a finding: the element id is its report id."""
    return re.sub(r"[^A-Za-z0-9._-]", "", report_id)


class MarkdownRenderer:
    """A size-capped Markdown summary for pull requests and job summaries."""

    format = "markdown"
    extension = "md"
    binary = False

    def render(
        self, doc: ReportDocument, out: Path, *, theme: Theme | None = None, context: Any = None
    ) -> Path:
        """Write ``doc`` to ``out``."""
        limit = MARKDOWN_LIMIT
        if isinstance(context, ReportingSettings):
            limit = context.markdown.max_bytes
        return write_text(out, build_markdown(doc, limit=limit))


class MdRenderer(MarkdownRenderer):
    """The Markdown summary under the short format name ``md``."""

    format = "md"
