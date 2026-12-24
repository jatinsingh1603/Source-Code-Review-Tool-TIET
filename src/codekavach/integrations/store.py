"""Read a stored scan and its findings for the integrations (GitHub, MCP, IDE export).

Owning epic: E34.

Read-only access to the local database through the stored-scan lookup. Findings are returned as
plain dictionaries that carry metadata and the evidence lines the scan already holds; the vault
is not touched, so original identifiers or secrets that were replaced never appear here.

A scan belongs to the project (the directory of ``codekavach.toml``, else the repository) but may
have read only a directory below it, and its paths are relative to that directory. ``load_scan``
finds the scan from any directory of the project, keeps the findings that lie in the directory
asked for and rewrites their paths relative to where the caller needs them to start.
"""

import posixpath
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Sequence

    from codekavach.core.models.finding import Finding
    from codekavach.core.models.scan import Scan


class ScanNotFoundError(LookupError):
    """No stored scan matches."""


@dataclass(frozen=True)
class StoredScan:
    """A stored scan with its findings as dictionaries.

    ``complete`` is false when a stage of the scan failed, a file of the change was unread, or when
    the scan or the directory asked for covers only part of the project: a finding that is absent
    then says nothing about whether it was fixed. ``narrowed`` is true when files of the scanned
    directory were left out on request, and ``failed_stages`` names the stages that failed and the
    engines that did not finish (``analyse-engines:<engine>``), whose findings are missing.
    ``unread_changed`` counts the source files of the change that nothing could be looked for in,
    and ``fail_on_unread`` is the setting about them. It and ``fail_on``, the severity threshold,
    are what the scan applied, not what the change under review words; ``fail_on`` is ``None`` in a
    scan of an older version. ``change`` says what a change scan was compared with and
    ``suppressed_and_known`` who suppressed what, why and until when, in the words of the reports.
    ``without_rules`` counts the files of each language that no code analysis covers.
    """

    scan_id: str
    state_dir: Path
    findings: list[dict[str, Any]]
    summary: dict[str, Any]
    subdirectory: str | None = None
    complete: bool = True
    narrowed: bool = False
    failed_stages: tuple[str, ...] = ()
    unread_changed: int = 0
    fail_on: str | None = None
    fail_on_unread: bool | None = None
    without_rules: tuple[tuple[str, int], ...] = ()
    git_commit: str | None = None
    git_branch: str | None = None
    git_dirty: bool | None = None
    change: dict[str, Any] | None = None
    suppressed_and_known: dict[str, Any] = field(default_factory=dict)


def _rebase(node: Any, base: str, start: str) -> None:
    """Rewrite every location below ``node`` from relative to ``base`` to relative to ``start``."""
    if isinstance(node, dict):
        if isinstance(node.get("path"), str) and "start_line" in node:
            node["path"] = posixpath.relpath(posixpath.join(base, node["path"]), start)
        for value in node.values():
            _rebase(value, base, start)
    elif isinstance(node, list):
        for value in node:
            _rebase(value, base, start)


def _lies_in(finding: dict[str, Any], base: str, directory: str) -> bool:
    path = posixpath.normpath(posixpath.join(base, finding["locations"][0]["path"]))
    return directory == "." or path.startswith(f"{directory}/")


def _gaps(scan: "Scan", state_dir: Path) -> tuple[str, ...]:
    """What the scan did not look for: failed stages, and engines that did not finish."""
    from codekavach.core.models.enums import ScanStatus, StageStatus  # noqa: PLC0415
    from codekavach.core.pipeline.items import ENGINE_STAGE  # noqa: PLC0415
    from codekavach.core.pipeline.keys import ITEM_FAILURES  # noqa: PLC0415
    from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
    from codekavach.core.store.base import ArtefactError  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

    if scan.status is ScanStatus.COMPLETED:
        return ()
    failed = [stage.name for stage in scan.stages if stage.status is StageStatus.FAILED]
    try:
        store = OnDiskArtefactStore.open_existing(StateLayout(state_dir), scan.id)
        items = store.get_json(ITEM_FAILURES) if store.has(ITEM_FAILURES) else None
    except ArtefactError:  # the artefacts of the scan were pruned; its record says enough
        items = None
    failed.extend(
        f"{ENGINE_STAGE}:{item.get('item_id')}"
        for item in (items if isinstance(items, list) else ())
        if isinstance(item, dict) and item.get("stage") == ENGINE_STAGE
    )
    # A later stage may have been left out because of an earlier one: never nothing to name.
    return tuple(dict.fromkeys(failed)) or ("a stage",)


def _decided(
    state_dir: Path, scan_id: str, kept: "list[tuple[Finding, dict[str, Any]]]"
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """What the change did, and what is suppressed or known, over the findings that are kept."""
    from codekavach.report.model.build import stored_decisions  # noqa: PLC0415
    from codekavach.report.model.decisions import ChangeView, SettledView  # noqa: PLC0415

    change, decisions = stored_decisions(state_dir, scan_id)
    compared = ChangeView.of(change, [finding for finding, _ in kept])
    settled = SettledView.of([(str(f.id), f) for f, _ in kept], decisions)
    # The paths of the rows start where the caller needs them to.
    places = {str(f.id): item["locations"][0] for f, item in kept}
    rows = [
        {
            **row.model_dump(mode="json"),
            "location": f"{places[row.report_id]['path']}:{places[row.report_id]['start_line']}",
            "label": row.decision.label,
            "why": row.decision.why,
            "who": row.decision.who,
            "until": row.decision.until,
        }
        for row in settled.rows
    ]
    said = {"rows": rows, "problems": list(settled.problems), "summary": list(settled.sentences)}
    if not compared.asked:
        return None, said
    return {**compared.model_dump(mode="json"), "summary": compared.sentence}, said


def applied_fail_on(applied: str | None, settings: Any) -> str:
    """The severity threshold for the gate of a stored scan.

    ``applied`` is the one the scan was judged by. The project file that ``settings`` were read from
    can be that of the change under review, which must not choose its own gate, so ``settings``
    count only for a scan of an older version, which did not record it.
    """
    value = settings.scan.fail_on if applied is None else applied
    return str(getattr(value, "value", value))


def failing_unread(unread: int, setting: bool | None, fail_on: str) -> int:
    """How many of the ``unread`` source files of a change fail the gate on GitHub.

    ``setting`` is ``scan.fail_on_unread`` as the scan applied it. The gate of a pull request is
    not watched by anybody, so an unset value counts them, as in the action, unless ``fail_on`` is
    ``none``.
    """
    strict = fail_on != "none" if setting is None else setting
    return unread if strict else 0


def load_scan(
    target: Path, settings: Any, scan: str = "latest", *, paths_from: Path | None = None
) -> StoredScan:
    """The scan ``scan`` (an id or ``latest``) of the project directory ``target``.

    ``target`` may be any directory of the project; only its findings are returned. ``latest``
    is the newest scan that read all of it, else the newest scan of a directory inside it.
    ``paths_from`` is the directory at or above ``target`` the paths are relative to, by default
    ``target`` itself; GitHub needs the top of the repository.

    Raises:
        ScanNotFoundError: there is no such finished scan, or it did not read ``target``.
    """
    from codekavach.config.paths import (  # noqa: PLC0415
        project_root_for,
        resolve_state_dir,
        subdirectory_of,
    )
    from codekavach.core.store.repositories import open_scan_lookup  # noqa: PLC0415

    root = project_root_for(target)
    directory = subdirectory_of(target, root)
    state_dir = resolve_state_dir(root, settings.project.state_dir)
    lookup = open_scan_lookup(state_dir)
    stored = lookup.latest(root, directory) if scan == "latest" else lookup.get(scan)
    if stored is None:
        raise ScanNotFoundError("no stored scan found; run codekavach scan first")
    findings = lookup.findings(str(stored.id))
    if findings is None:
        raise ScanNotFoundError("the scan did not finish; it has no findings")
    return stored_scan(
        stored, findings, state_dir, root, directory=directory, paths_from=paths_from or target
    )


def stored_scan(
    stored: "Scan",
    findings: "Sequence[Finding]",
    state_dir: Path,
    root: Path,
    *,
    directory: str | None,
    paths_from: Path,
) -> StoredScan:
    """``findings`` of ``stored`` that lie in ``directory`` of the project at ``root``.

    Raises:
        ScanNotFoundError: the scan did not read ``directory``.
    """
    from codekavach.core.models.enums import ScanStatus  # noqa: PLC0415
    from codekavach.core.models.gate import FindingGate  # noqa: PLC0415
    from codekavach.report.model.decisions import gate_label  # noqa: PLC0415
    from codekavach.report.model.masking import mask_text  # noqa: PLC0415

    base, wanted = stored.subdirectory or ".", directory or "."
    ends = {base, wanted}
    if "." not in ends and posixpath.commonpath([base, wanted]) not in ends:
        raise ScanNotFoundError(f"the scan read {base}, not {wanted}")
    kept = [(f, f.model_dump(mode="json")) for f in findings]
    kept = [(f, item) for f, item in kept if _lies_in(item, base, wanted)]
    dumped = [item for _, item in kept]
    start = paths_from.resolve().as_posix()
    for item in dumped:
        _rebase(item, posixpath.join(root.as_posix(), base), start)
        if decision := item.get("decision"):
            # A person's free text: masked here as in every report.
            for name in ("justification", "approved_by"):
                decision[name] = mask_text(decision[name]) if decision.get(name) else decision[name]
        if gate := item.get("gate"):
            gate["reason"] = gate_label(FindingGate.model_validate(gate))
            if decided := gate.get("decision"):
                # Who decided is said, masked, in the reason.
                gate["decision"] = {name: decided[name] for name in ("id", "kind", "effect")}
    change, settled = _decided(state_dir, str(stored.id), kept)
    by_severity: dict[str, int] = {}
    for item in dumped:
        by_severity[item["severity"]] = by_severity.get(item["severity"], 0) + 1
    unread = stored.summary.changed_files_unread if stored.summary else 0
    # Nothing was looked for in an unread file, so a finding in it is absent and not fixed.
    whole = not (stored.partial or stored.subdirectory or directory or unread)
    return StoredScan(
        scan_id=str(stored.id),
        state_dir=state_dir,
        findings=dumped,
        summary={"findings_total": len(dumped), "by_severity": by_severity},
        subdirectory=stored.subdirectory,
        complete=whole and stored.status is ScanStatus.COMPLETED,
        narrowed=stored.partial,
        failed_stages=_gaps(stored, state_dir),
        unread_changed=unread,
        fail_on=stored.summary.fail_on if stored.summary else None,
        fail_on_unread=stored.summary.fail_on_unread if stored.summary else None,
        without_rules=stored.summary.files_without_rules if stored.summary else (),
        git_commit=stored.git_commit,
        git_branch=stored.git_branch,
        git_dirty=stored.git_dirty,
        change=change,
        suppressed_and_known=settled,
    )
