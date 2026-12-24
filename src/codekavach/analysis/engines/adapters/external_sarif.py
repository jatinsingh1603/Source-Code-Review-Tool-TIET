"""The external-SARIF engine: SARIF logs the client produced with their own scanners (E15-03).

Owning epic: E15. No executable runs: the adapter is *ingest-only* (``ingest_only = True``) and the
scheduler calls :meth:`ExternalSarifAdapter.ingest` instead of the sandbox. The operator lists the
files in ``engines.options.external-sarif.options.paths`` (comma-separated, relative to the scan
root) and names the producing tool in ``options.sub_id``, or before a file as ``tool=file`` when the
files come from several tools; ``tool.driver.name`` in the file is never trusted as an engine id, so
provenance in the report is the operator's word, recorded as ``external-sarif.<tool>``.

Every file is hostile input:

* a path outside the scan root or the reports directory (``reporting.output_dir``) is refused;
* a file over ``MAX_EXTERNAL_BYTES`` is refused, before it is read;
* the log is checked with ``validate_log`` before it is converted;
* a file with any result location that escapes the scan root (``..``, an absolute path elsewhere,
  a foreign scheme) is rejected whole, because a log that names files we did not scan is not a log
  of this scan; the rejection is counted and logged by file name only, never by content;
* a result about a file or a line that this source does not have is left out and counted: the log
  was made from another revision, and the finding would point at nothing.

Each candidate records the file it came from in ``properties["sarif.external_source"]``.
"""

import json
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Final

from pydantic import ValidationError

from codekavach.analysis.engines.adapters.common import option_text
from codekavach.analysis.engines.base import (
    SLUG_PATTERN,
    BuildTier,
    DistributionMode,
    EngineInvocation,
    EngineProbe,
    EngineRun,
    EngineSpec,
)
from codekavach.analysis.engines.sarif.errors import SarifFormatError, SarifSizeError
from codekavach.analysis.engines.sarif.ingest import IngestOptions, ingest_sarif, validate_log
from codekavach.analysis.engines.sarif.locations import resolve_uri
from codekavach.analysis.engines.sarif.model import ArtifactLocation, Location, SarifLog
from codekavach.config import Settings
from codekavach.core.log import get_logger
from codekavach.core.models import Candidate, Language
from codekavach.ingest.models import SourceFile

ENGINE_ID: Final = "external-sarif"
SOURCE_PROPERTY: Final = "sarif.external_source"
MAX_EXTERNAL_BYTES: Final = 64 * 1024 * 1024
MAX_FILES: Final = 64
NOT_OF_THIS_SOURCE: Final = frozenset({"file_missing", "region_outside_file"})
MAX_ENGINE_LABEL: Final = 64  # of ``Candidate.engine``
ALL_LANGUAGES: Final = frozenset(
    language for language in Language if language is not Language.UNKNOWN
)
_log = get_logger("codekavach.analysis.engines.adapters.external_sarif")

SPEC: Final = EngineSpec(
    id=ENGINE_ID,
    name="External SARIF",
    languages=ALL_LANGUAGES,
    tier=BuildTier.NO_BUILD,
    needs_build_inputs=True,
    output_format="sarif",
    spdx_licence="MIT",
    distribution=DistributionMode.BUNDLED,
    hosted_allowed=True,
    scans_proprietary_code=True,
    default_enabled=False,
    homepage="https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html",
)


class ExternalSarifRejectedError(SarifFormatError):
    """A configured file was refused; ``reason`` says why without quoting its content."""

    def __init__(self, name: str, reason: str) -> None:
        self.name = name
        self.reason = reason
        super().__init__([f"external SARIF file {name} rejected: {reason}"])


@dataclass(frozen=True, slots=True)
class ExternalFile:
    """One configured file, resolved and confined."""

    name: str
    path: Path
    tool: str | None = None


def _named(text: str) -> tuple[str | None, str]:
    """An entry of ``paths`` as its tool and its file: ``tool=file``, or only the file."""
    tool, sign, path = text.partition("=")
    if sign and path.strip() and SLUG_PATTERN.match(tool.strip()):
        return tool.strip(), path.strip()
    return None, text


def _confined(text: str, roots: Sequence[Path]) -> Path | None:
    """``text`` resolved inside one of ``roots``: the first where it exists, else the first."""
    confined: list[Path] = []
    for base in roots:
        candidate = Path(text) if Path(text).is_absolute() else base / text
        try:
            resolved = candidate.resolve()
            resolved.relative_to(base.resolve())
        except (OSError, ValueError):
            continue
        if resolved.is_file():
            return resolved
        confined.append(resolved)
    return confined[0] if confined else None


def _entries(settings: Settings, engine_id: str) -> list[tuple[str | None, str]]:
    listed = option_text(settings, engine_id, "paths") or ""
    return [_named(part.strip()) for part in listed.split(",") if part.strip()][:MAX_FILES]


def configured_files(
    root: Path, settings: Settings, engine_id: str = ENGINE_ID
) -> tuple[list[ExternalFile], list[ExternalSarifRejectedError]]:
    """The configured files that lie inside the scan root or the reports directory, and the rest."""
    report_dir = settings.reporting.output_dir
    roots = [root, report_dir if report_dir.is_absolute() else root / report_dir]
    accepted: list[ExternalFile] = []
    refused: list[ExternalSarifRejectedError] = []
    for tool, text in _entries(settings, engine_id):
        name = Path(text).name or text
        path = _confined(text, roots)
        if path is None:
            refused.append(ExternalSarifRejectedError(name, "the path is outside the scan root"))
        elif not path.is_file():
            refused.append(ExternalSarifRejectedError(name, "the file does not exist"))
        else:
            accepted.append(ExternalFile(name, path, tool))
    return accepted, refused


def _locations(log: SarifLog) -> list[tuple[ArtifactLocation, object]]:
    found: list[tuple[ArtifactLocation, object]] = []

    def add(location: Location | None, run: object) -> None:
        if location is not None and location.physical_location is not None:
            artifact = location.physical_location.artifact_location
            if artifact is not None:
                found.append((artifact, run))

    for run in log.runs or ():
        for result in run.results:
            for location in result.locations:
                add(location, run)
            for flow in result.code_flows:
                for thread in flow.thread_flows:
                    for step in thread.locations:
                        add(step.location, run)
    return found


def escaping_locations(text: bytes, root: Path) -> int:
    """How many result and code-flow locations of a SARIF log do not resolve inside ``root``."""
    try:
        log = SarifLog.model_validate(json.loads(text))
    except (ValueError, RecursionError, ValidationError):
        raise SarifFormatError(["the log does not match the SARIF structure"]) from None
    escaping = 0
    for artifact, run in _locations(log):
        named = artifact.uri or artifact.index is not None
        if named and resolve_uri(artifact, run, root) is None:  # type: ignore[arg-type]
            escaping += 1
    return escaping


def _left_out(name: str, skipped: dict[str, int]) -> str | None:
    """What a reader must know of the results of a file that did not become candidates."""
    elsewhere = sum(skipped.get(reason, 0) for reason in NOT_OF_THIS_SOURCE)
    unread = sum(n for reason, n in skipped.items() if reason not in NOT_OF_THIS_SOURCE)
    unread -= skipped.get("not_a_finding", 0)
    parts = []
    if elsewhere:
        parts.append(f"{elsewhere} result(s) about files or lines this source does not have")
    if unread:
        parts.append(f"{unread} result(s) without a rule or a usable location")
    return f"external SARIF file {name}: left out {' and '.join(parts)}" if parts else None


def ingest_external(
    file: ExternalFile,
    root: Path,
    *,
    engine_label: str,
    version: str | None = None,
    skipped: dict[str, int] | None = None,
) -> list[Candidate]:
    """The candidates of one external file, or :class:`ExternalSarifRejectedError`.

    ``skipped`` receives how many results were left out, by reason.
    """
    size = file.path.stat().st_size
    if size > MAX_EXTERNAL_BYTES:
        raise ExternalSarifRejectedError(file.name, f"{size} bytes is over the size limit")
    text = file.path.read_bytes()
    problems = validate_log(text)
    if problems:
        raise ExternalSarifRejectedError(file.name, "; ".join(problems[:3]))
    escaping = escaping_locations(text, root)
    if escaping:
        raise ExternalSarifRejectedError(file.name, f"{escaping} location(s) escape the scan root")
    try:
        found = ingest_sarif(
            text,
            engine_id=engine_label,
            root=root,
            engine_version=version,
            options=IngestOptions(max_bytes=MAX_EXTERNAL_BYTES),
            skipped=skipped,
        )
    except SarifSizeError:
        raise ExternalSarifRejectedError(file.name, "over the size limit") from None
    return [
        candidate.model_copy(
            update={"properties": (*candidate.properties, (SOURCE_PROPERTY, file.name[:200]))}
        )
        for candidate in found
    ]


class ExternalSarifAdapter:
    """Reads SARIF logs the client produced; runs nothing."""

    spec: EngineSpec = SPEC
    ingest_only: ClassVar[bool] = True
    fixed_sub_id: ClassVar[str | None] = None

    def sub_id(self, settings: Settings) -> str | None:
        """The producing tool's name the operator configured, checked against the id pattern."""
        if self.fixed_sub_id is not None:
            return self.fixed_sub_id
        value = option_text(settings, self.spec.id, "sub_id")
        return value if value is not None and SLUG_PATTERN.match(value) else None

    def engine_label(self, settings: Settings) -> str | None:
        """The ``engine`` of a file without a tool of its own: ``external-sarif.<sub_id>``."""
        sub = self.sub_id(settings)
        if sub is None:
            return None
        return sub if self.fixed_sub_id is not None else f"{self.spec.id}.{sub}"

    def probe(self, settings: Settings) -> EngineProbe:
        """Available when a producing tool is named; there is no executable to find."""
        named = any(tool for tool, _ in _entries(settings, self.spec.id))
        if self.engine_label(settings) is None and not named:
            return EngineProbe(
                self.spec.id,
                available=False,
                reason=f"set engines.options.{self.spec.id}.options.sub_id to the producing tool",
            )
        return EngineProbe(self.spec.id, available=True, version="sarif-2.1.0")

    def applies_to(self, languages: Collection[Language], files: Sequence[SourceFile]) -> bool:
        """Always: the files the operator listed decide what there is."""
        return True

    def build_invocation(
        self, root: Path, files: Sequence[SourceFile], settings: Settings
    ) -> EngineInvocation | None:
        """No process: the scheduler calls :meth:`ingest` instead."""
        return None

    def ingest(self, root: Path, settings: Settings) -> tuple[list[Candidate], list[str]]:
        """The candidates of every accepted file, and one note per refused or rejected file."""
        default = self.engine_label(settings)
        files, refused = configured_files(root, settings, self.spec.id)
        notes = [str(item) for item in refused]
        found: list[Candidate] = []
        for file in files:
            own = file.tool if self.fixed_sub_id is None else None
            label = f"{self.spec.id}.{own}" if own else default
            if label is None:
                notes.append(f"no producing tool is named for {file.name}; it was not read")
                continue
            try:
                skipped: dict[str, int] = {}
                found.extend(
                    ingest_external(
                        file, root, engine_label=label[:MAX_ENGINE_LABEL], skipped=skipped
                    )
                )
                if note := _left_out(file.name, skipped):
                    notes.append(note)
            except ExternalSarifRejectedError as rejected:
                _log.warning("external_sarif_rejected", engine=self.spec.id, file=rejected.name)
                notes.append(str(rejected))
        return found, notes

    def parse(self, run: EngineRun, root: Path) -> Sequence[Candidate]:
        """Candidates of one recorded file (the conformance kit's replay path)."""
        if run.output_path is None:
            raise SarifFormatError(["no SARIF file was given"])
        label = f"{self.spec.id}.recorded" if self.fixed_sub_id is None else self.fixed_sub_id
        return ingest_external(
            ExternalFile(run.output_path.name, run.output_path), root, engine_label=label
        )

    def install_hint(self) -> str:
        """Nothing to install: list the client's SARIF files in the engine's options."""
        return (
            f"nothing to install: set engines.options.{self.spec.id}.options.paths and "
            "options.sub_id"
        )
