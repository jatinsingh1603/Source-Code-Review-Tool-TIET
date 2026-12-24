"""The conversation on a pull or merge request: what is said, updated and settled.

Owning epic: E34. This module knows no host: it plans over a ``ReviewHost`` (``tracker.py``).

- Only what the change introduced or exposed becomes a comment, the most severe first and at most
  ``max_comments`` open ones. A finding whose lines the host does not show, that is over the limit
  or that the host refused is *listed*: in the summary, and where the host has them as an
  annotation.
- A finding is recognised by the fingerprint in the marker of the first comment, so a second push
  updates the text instead of repeating it. When it is gone, the thread gets one reply and is
  resolved; when it comes back, the thread is opened again. A thread that a person resolved is left
  as it is.
- A thread is settled only by a scan that read everything below the directory of that file.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from codekavach.integrations.pull_report import PullFinding, PullReport, anchor, settled_word
from codekavach.integrations.tracker import ReviewComment, ReviewHost, ReviewThread

BACK: Final = "back"


@dataclass(frozen=True)
class Words:
    """How a host writes; every text it returns is safe to show there."""

    comment: Callable[[PullFinding], str]
    settled: Callable[[str], str]  # by the reason of ``settled_word``, or ``BACK``
    refuse: Callable[[PullFinding, str], str | None]  # why a text must not be written


@dataclass
class Plan:
    """What one run changes."""

    new: list[tuple[PullFinding, ReviewComment]] = field(default_factory=list)
    edits: list[tuple[ReviewThread, str]] = field(default_factory=list)
    reopen: list[ReviewThread] = field(default_factory=list)
    settle: list[tuple[ReviewThread, str]] = field(default_factory=list)
    commented: list[PullFinding] = field(default_factory=list)
    listed: list[tuple[PullFinding, str]] = field(default_factory=list)  # with why
    withheld: dict[str, int] = field(default_factory=dict)


@dataclass
class Outcome:
    """What one run did; ``unresolved`` counts threads the token could not resolve or reopen."""

    created: int = 0
    updated: int = 0
    settled: int = 0
    reopened: int = 0
    unresolved: int = 0


def place(finding: PullFinding, lines: Mapping[int, str]) -> tuple[int, int] | None:
    """The first and last line of ``finding`` among the ``lines`` the host shows, or ``None``.

    The text decides, not the number: the scan read the change merged with its base, where lines may
    have moved. Without anchors (the file was gone) the numbers have to do.
    """
    span = range(finding.start_line, finding.end_line + 1)
    if not finding.anchors:
        hits = [n for n in span[:50] if n in lines]
        return (hits[0], hits[0]) if hits else None
    hashes = {n: anchor(text) for n, text in lines.items()}
    offsets = range(len(finding.anchors))
    whole = [
        start
        for start in hashes
        if all(hashes.get(start + i) == finding.anchors[i] for i in offsets)
    ]
    if whole:
        start = min(whole, key=lambda n: abs(n - finding.start_line))
        return start, start + len(finding.anchors) - 1
    # Part of the lines is not shown: the first one that is, in its own place.
    for i in offsets:
        if hashes.get(finding.start_line + i) == finding.anchors[i]:
            return finding.start_line + i, finding.start_line + i
    return None


def _match(
    findings: Sequence[PullFinding], threads: Sequence[ReviewThread]
) -> dict[str, ReviewThread]:
    """The thread of each finding, also one that an older version marked differently."""
    by_key: dict[str, ReviewThread] = {}
    for thread in threads:
        by_key.setdefault(thread.key, thread)
    found: dict[str, ReviewThread] = {}
    for finding in findings:
        if finding.fingerprint in by_key:
            found[finding.fingerprint] = by_key[finding.fingerprint]
            continue
        for earlier in finding.earlier_fingerprints:
            candidate = by_key.get(earlier)
            if candidate is not None and candidate.path == finding.path:
                found[finding.fingerprint] = candidate
                break
    return found


def plan(
    report: PullReport, threads: Sequence[ReviewThread], host: ReviewHost | None, words: Words,
    *, max_comments: int,
) -> Plan:  # fmt: skip
    """Decide what to write; without a host every new comment counts as placed at its own line."""
    out = Plan()
    matched = _match(report.findings, threads)
    fresh: list[tuple[PullFinding, str]] = []
    for finding in report.shown:
        body = words.comment(finding)
        if reason := words.refuse(finding, body):
            out.withheld[reason] = out.withheld.get(reason, 0) + 1
            continue
        thread = matched.get(finding.fingerprint)
        if thread is None:
            fresh.append((finding, body))
            continue
        if thread.resolved and not thread.settled:
            out.listed.append((finding, "resolved"))  # by a person, who has the last word there
            continue
        out.commented.append(finding)
        if thread.body != body:
            out.edits.append((thread, body))
        if thread.settled:
            out.reopen.append(thread)
    room = max(0, max_comments - len(out.commented))
    for finding, body in fresh:
        lines = host.lines(finding.path) if host is not None else None
        at = (finding.start_line, finding.start_line) if lines is None else place(finding, lines)
        if at is None:
            out.listed.append((finding, "outside"))
        elif len(out.new) >= room:
            out.listed.append((finding, "limit"))
        else:
            start, line = at
            comment = ReviewComment(
                finding.fingerprint, finding.path, line, body, start if start < line else None
            )
            out.new.append((finding, comment))
    _settle(report, threads, matched, out)
    return out


def _settle(
    report: PullReport,
    threads: Sequence[ReviewThread],
    matched: Mapping[str, ReviewThread],
    out: Plan,
) -> None:
    finding_of = {thread.key: key for key, thread in matched.items()}
    by_key = {finding.fingerprint: finding for finding in report.findings}
    below = f"{report.directory}/" if report.directory else ""
    seen: set[str] = set()
    for thread in threads:
        if thread.resolved or thread.settled or thread.key in seen:
            continue
        seen.add(thread.key)
        finding = by_key.get(finding_of.get(thread.key, ""))
        judged = report.whole and thread.path.startswith(below)
        word = settled_word(finding)
        if word is not None and (finding is not None or judged):
            out.settle.append((thread, word))


def carry_out(planned: Plan, host: ReviewHost, words: Words) -> Outcome:
    """Write the plan: first what exists, then the new comments.

    Each step can be repeated, so a run that a rate limit cut off is finished by the next one. A
    comment the host refuses moves to ``planned.listed``.
    """
    done = Outcome()
    for thread, body in planned.edits:
        host.edit(thread, body)
        done.updated += 1
    for thread in planned.reopen:
        if thread.resolved and not host.resolve(thread, False):
            done.unresolved += 1
        host.reply(thread, words.settled(BACK))
        done.reopened += 1
    for thread, reason in planned.settle:
        if not host.resolve(thread, True):
            done.unresolved += 1
        host.reply(thread, words.settled(reason))
        done.settled += 1
    if planned.new:
        refused = {comment.key for comment in host.add([comment for _, comment in planned.new])}
        for finding, _ in planned.new:
            if finding.fingerprint in refused:
                planned.listed.append((finding, "refused"))
            else:
                planned.commented.append(finding)
                done.created += 1
        planned.new = []
        planned.listed.sort(key=lambda item: (-item[0].view.rank, item[0].path))
    return done
