"""What the scan of a change says on its pull request, as one checked file.

Owning epic: E34.

``PullReport`` is all that the conversation on a pull request is made from. ``build_report`` makes
it from a stored scan. In a workflow with one job the report is used at once. For a pull request
from a fork the job that scans has no token that may write, so it writes the report to a file and a
second job publishes it (``docs/reference/integrations-github.md``). Whoever opened the pull request
controls that file. ``read_report`` therefore treats it as data: a size limit, a closed schema with
limits on every text, and the repository and commit the second job knows from GitHub itself.

The report holds no line of code. ``anchors`` are hashes of the lines a finding covers, because
a pull request is scanned as merged with its base, where a line can have another number than in the
view the host shows.
"""

import hashlib
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, Final, Literal, Self

from pydantic import Field, StringConstraints, ValidationError, model_validator

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.fingerprint import FINGERPRINT_PATTERN
from codekavach.core.models.paths import RepoPath
from codekavach.integrations.github.findings import FindingView
from codekavach.integrations.store import applied_fail_on, failing_unread

if TYPE_CHECKING:
    from codekavach.integrations.store import StoredScan

MAX_REPORT_BYTES: Final = 8 * 1024 * 1024
MAX_FINDINGS: Final = 5000
MAX_ANCHORS: Final = 50
REPOSITORY: Final = r"^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}$"
COMMIT: Final = r"^[0-9a-f]{40}$"

Fingerprint = Annotated[str, StringConstraints(pattern=FINGERPRINT_PATTERN)]
Anchor = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Word = Annotated[str, StringConstraints(pattern=r"^[a-z_]{0,40}$")]
Short = Annotated[str, StringConstraints(max_length=300)]
Long = Annotated[str, StringConstraints(max_length=3000)]
Count = Annotated[int, Field(ge=0, le=1_000_000)]
LanguageWord = Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9 #+./-]{0,39}$")]


class ReportRefused(ValueError):  # noqa: N818 - says what happened to the file
    """The file is no report of this pull request; the message holds nothing from the file."""


class PullFinding(KavachModel):
    """One finding. A finding that is not shown keeps only what identifies it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    fingerprint: Fingerprint
    earlier_fingerprints: tuple[Fingerprint, ...] = Field(default=(), max_length=20)
    severity: Literal["critical", "high", "medium", "low", "info"]
    status: Word
    change: Literal["introduced", "exposed", "existing", "unknown", ""] = ""
    mode: Literal["monitor", "comment", "block", ""] = Field(
        default="", description="What a gate rule or a team decision says; empty without one."
    )
    path: RepoPath
    start_line: int = Field(ge=1, le=10_000_000)
    end_line: int = Field(ge=1, le=10_000_000)
    anchors: tuple[Anchor, ...] = Field(default=(), max_length=MAX_ANCHORS)
    title: Short = ""
    cwe: tuple[Annotated[str, StringConstraints(pattern=r"^CWE-\d{1,6}$")], ...] = Field(
        default=(), max_length=20
    )
    rule_id: Short = ""
    confidence: Word = ""
    model_contributed: bool = False
    impact: Long = ""
    remediation: Long = ""

    @model_validator(mode="after")
    def _check_lines(self) -> Self:
        if self.end_line < self.start_line:
            raise ValueError("a finding ends before it starts")
        return self

    @property
    def shown(self) -> bool:
        """Whether it becomes a comment: open, caused by the change and not only monitored."""
        return self.view.announced and self.change in ("introduced", "exposed")

    @property
    def view(self) -> FindingView:
        """The finding as the GitHub features read it."""
        return FindingView(
            fingerprint=self.fingerprint,
            id=self.fingerprint,
            title=self.title,
            severity=self.severity,
            confidence=self.confidence,
            status=self.status,
            cwe=self.cwe,
            rule_id=self.rule_id,
            remediation=self.remediation,
            impact=self.impact,
            path=self.path,
            start_line=self.start_line,
            end_line=self.end_line,
            model_contributed=self.model_contributed,
            earlier_fingerprints=self.earlier_fingerprints,
            change=self.change,
            mode=self.mode,
        )


class PullReport(KavachModel):
    """The scan of one change: its findings and what the summary comment says about the scan."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    schema_version: Literal[1] = 1
    repository: Annotated[str, StringConstraints(pattern=REPOSITORY)]
    pull: int = Field(ge=1, le=1_000_000_000)
    head_sha: Annotated[str, StringConstraints(pattern=COMMIT)]
    scan_id: Annotated[str, StringConstraints(pattern=r"^scan_[0-9A-HJKMNP-TV-Z]{26}$")]
    directory: RepoPath | None = Field(
        default=None, description="The scanned directory below the root of the repository."
    )
    compared: bool = Field(description="Whether the scan was compared with a base.")
    whole: bool = Field(
        description="Every file of the directory was read, so an absent finding is gone."
    )
    failed_stages: tuple[Annotated[str, StringConstraints(max_length=100)], ...] = Field(
        default=(), max_length=100
    )
    fail_on: Literal["critical", "high", "medium", "low", "info", "none"]
    unread_files: Count = Field(
        default=0,
        description="Source files of the change that could not be read or parsed and that fail the "
        "gate; 0 when the settings of the scan do not count them.",
    )
    without_rules: tuple[tuple[LanguageWord, Count], ...] = Field(
        default=(),
        max_length=100,
        description="Files of the scanned directory that no code analysis covers, by language.",
    )
    failed_checks: tuple[Short, ...] = Field(
        default=(),
        max_length=10,
        description="What the gate asks of the egress ledger and the scan does not meet.",
    )
    detail: Literal["full", "minimal"]
    privacy_level: Literal["L0", "L1", "L2", "L3", "L4"]
    payloads_sent: Count = 0
    payloads_blocked: Count = 0
    ledger: Literal["intact", "broken"]
    suppressions_attempted: Count = 0
    findings: tuple[PullFinding, ...] = Field(default=(), max_length=MAX_FINDINGS)

    def count(self, change: str) -> int:
        """The open findings with this state of change."""
        return sum(f.view.is_open and f.change == change for f in self.findings)

    @property
    def shown(self) -> list[PullFinding]:
        """The findings that become comments, the most severe first."""
        return sorted(
            (f for f in self.findings if f.shown),
            key=lambda f: (-f.view.rank, f.path, f.start_line, f.fingerprint),
        )


def anchor(line: str) -> str:
    """The hash that names a line by its text; blanks at the end do not count."""
    return hashlib.sha256(line.rstrip().encode("utf-8", "surrogateescape")).hexdigest()


def _anchors(root: Path, view: FindingView) -> tuple[str, ...]:
    """The hashes of the lines of ``view`` as they are on disk; empty when they cannot be read."""
    try:
        file = (root / view.path).resolve()
        if not file.is_relative_to(root.resolve()):
            return ()
        # Split as git does: another separator would shift every later line.
        lines = file.read_bytes().split(b"\n")
    except OSError:
        return ()
    chosen = lines[view.start_line - 1 : view.end_line][:MAX_ANCHORS]
    return tuple(anchor(line.decode("utf-8", "surrogateescape")) for line in chosen)


def _finding(view: FindingView, root: Path, detail: str) -> dict[str, Any]:
    """What is written about one finding; nothing but its identity unless it is shown."""
    kept: dict[str, Any] = {
        "fingerprint": view.fingerprint,
        "earlier_fingerprints": view.earlier_fingerprints[:20],
        "severity": view.severity,
        "status": view.status,
        "change": view.change,
        "mode": view.mode,
        "path": view.path,
        "start_line": view.start_line,
        "end_line": max(view.start_line, view.end_line),
    }
    if not (view.announced and view.change in ("introduced", "exposed")):
        return kept
    kept |= {
        "anchors": _anchors(root, view),
        "title": view.title,
        "cwe": view.cwe[:20],
        "rule_id": view.rule_id[:300],
        "confidence": view.confidence,
        "model_contributed": view.model_contributed,
    }
    if detail == "full":
        kept |= {"impact": view.impact or view.description, "remediation": view.remediation}
    return kept


def _egress(state_dir: Path, settings: Any, scan_id: str) -> dict[str, Any]:
    """How many payloads the ledger holds for the scan, and whether its chain is intact."""
    from codekavach.privacy.egress.ledger import (  # noqa: PLC0415 - opens the ledger's index
        LedgerError,
        open_reader,
    )

    try:
        totals = open_reader(state_dir, settings=settings).totals(scan_id)
    except (LedgerError, OSError):
        return {"ledger": "broken"}
    return {
        "ledger": "intact",
        "payloads_sent": totals.requests_sent,
        "payloads_blocked": totals.requests_blocked,
    }


def build_report(
    stored: "StoredScan",
    findings: Sequence[FindingView],
    *,
    settings: Any,
    repository: str,
    pull: int,
    head_sha: str,
    root: Path,
    directory: str | None,
    detail: Literal["full", "minimal"],
) -> PullReport:
    """The report of a stored scan whose paths start at ``root``, the top of the repository.

    Raises:
        ReportRefused: the scan has more findings than a report may hold.
    """
    from codekavach.risk.egress_gate import failed_checks  # noqa: PLC0415 - opens the ledger

    if len(findings) > MAX_FINDINGS:
        raise ReportRefused(f"the scan has more than {MAX_FINDINGS} findings")
    decided = [row["decision"]["state"] for row in stored.suppressed_and_known.get("rows", ())]
    level = settings.privacy.level
    fail_on = applied_fail_on(stored.fail_on, settings)
    return PullReport.model_validate(
        {
            "repository": repository,
            "pull": pull,
            "head_sha": head_sha,
            "scan_id": stored.scan_id,
            "directory": directory,
            "compared": stored.change is not None,
            # Nothing was looked for in an unread file, so a finding in it is not gone.
            "whole": not (stored.narrowed or stored.failed_stages or stored.unread_changed)
            and not (stored.change or {}).get("files_only"),
            "failed_stages": [name[:100] for name in stored.failed_stages[:100]],
            "fail_on": fail_on,
            "unread_files": failing_unread(stored.unread_changed, stored.fail_on_unread, fail_on),
            "without_rules": stored.without_rules[:100],
            "failed_checks": [
                item.message for item in failed_checks(settings, stored.state_dir, stored.scan_id)
            ],
            "detail": detail,
            "privacy_level": getattr(level, "value", level),
            "suppressions_attempted": sum(state in ("proposed", "refused") for state in decided),
            "findings": [_finding(view, root, detail) for view in findings],
            **_egress(stored.state_dir, settings, stored.scan_id),
        }
    )


def read_report(path: Path, *, repository: str, head_sha: str) -> PullReport:
    """The report in ``path``, checked against what the caller knows from GitHub.

    Raises:
        ReportRefused: the file is too large, is not a report, or is about another repository or
            commit.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_REPORT_BYTES + 1)
    except OSError:
        raise ReportRefused("the report cannot be read") from None
    if len(data) > MAX_REPORT_BYTES:
        raise ReportRefused(f"the report is larger than {MAX_REPORT_BYTES // 1024 // 1024} MB")
    try:
        report = PullReport.model_validate_json(data)
    except (ValidationError, RecursionError):
        raise ReportRefused("the file does not have the form of a report") from None
    if report.repository.lower() != repository.lower():
        raise ReportRefused("the report is about another repository")
    if report.head_sha != head_sha:
        raise ReportRefused("the report is about another commit")
    return report


def dump(report: PullReport) -> str:
    """``report`` as the text of the file."""
    return report.model_dump_json(exclude_defaults=True) + "\n"


def settled_word(finding: PullFinding | None) -> str | None:
    """Why the thread of a finding is settled, or ``None`` while it is not known to be."""
    if finding is None:
        return "gone"
    if finding.view.is_open:
        return "existing" if finding.change == "existing" else None
    return "suppressed" if finding.status == "suppressed" else "closed"


__all__ = [
    "PullFinding",
    "PullReport",
    "ReportRefused",
    "anchor",
    "build_report",
    "dump",
    "read_report",
    "settled_word",
]
