"""SARIF logs of the client's own scanners, kept with a project and read by its scans.

Owning epic: E32. Decision: ADR-0027.

A log belongs to a project, one per producing tool. Each scan takes a copy into its workspace and
reads it with the ``external-sarif`` engine, so an imported result is correlated, rated, reviewed
under the privacy level and reported like any other finding, and carries ``external-sarif.<tool>``.
Uploading a new log of the same tool replaces the old one; removing it ends its findings with the
next scan.

A log is hostile input. It is checked before it is kept (size, structure, no location outside the
source), and again by the engine. Nothing of its content is quoted in an answer or the audit trail.
"""

import json
import re
import shutil
import tempfile
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final

from codekavach.analysis.engines.adapters.external_sarif import (
    ENGINE_ID,
    MAX_ENGINE_LABEL,
    MAX_EXTERNAL_BYTES,
    escaping_locations,
)
from codekavach.analysis.engines.base import SLUG_PATTERN
from codekavach.analysis.engines.manifest import load_manifest
from codekavach.analysis.engines.sarif.errors import SarifFormatError
from codekavach.analysis.engines.sarif.ingest import validate_log
from codekavach.server.db.models import utcnow
from codekavach.server.errors import ApiError

MAX_TOOLS: Final = 16
MAX_TOOL_NAME: Final = MAX_ENGINE_LABEL - len(ENGINE_ID) - 1
FOLDER: Final = "sarif"
WORKSPACE_FOLDER: Final = "imported"


@dataclass(frozen=True, slots=True)
class SarifImport:
    """One kept log, without its content."""

    tool: str
    results: int
    bytes: int
    uploaded_at: str
    uploaded_by: str


def _slug(name: object) -> str:
    text = re.sub(r"[^a-z0-9._-]+", "-", str(name or "").lower()).strip("-._")
    return text[:MAX_TOOL_NAME].rstrip("-._")


def _restricted() -> set[str]:
    """Tools whose licence needs a statement of the client before their results are used."""
    return {name for name, row in load_manifest().items() if not row.scans_proprietary_code}


def _refuse(code: str, message: str) -> ApiError:
    return ApiError(400, code, message)


def checked(data: bytes, tool: str | None) -> tuple[str, int]:
    """The tool a log is kept under, and how many results it has; or an :class:`ApiError`."""
    if len(data) > MAX_EXTERNAL_BYTES:
        raise ApiError(413, "upload_too_large",
                       f"a SARIF log may have {MAX_EXTERNAL_BYTES} bytes at most")  # fmt: skip
    problems = validate_log(data)
    if problems:
        raise _refuse("sarif_invalid", "this is not a SARIF 2.1.0 log: " + "; ".join(problems[:3]))
    with tempfile.TemporaryDirectory() as root:
        try:
            escaping = escaping_locations(data, Path(root))
        except SarifFormatError:
            raise _refuse("sarif_invalid", "this is not a SARIF 2.1.0 log") from None
    if escaping:
        raise _refuse(
            "sarif_outside_source",
            f"{escaping} location(s) of the log are not below the root of the source; run the "
            "scanner with paths relative to that root",
        )
    runs = json.loads(data)["runs"]
    drivers = [_slug(((run.get("tool") or {}).get("driver") or {}).get("name")) for run in runs]
    name = tool.strip().lower() if tool and tool.strip() else next(filter(None, drivers), "")
    if not SLUG_PATTERN.match(name) or len(name) > MAX_TOOL_NAME:
        raise _refuse("sarif_tool_invalid",
                      "name the tool with small letters, digits, '.', '_' or '-', at most "
                      f"{MAX_TOOL_NAME} characters")  # fmt: skip
    if held := _restricted() & {name, *drivers}:
        raise _refuse(
            "sarif_tool_restricted",
            f"the licence of {min(held)} needs a statement from you before its results are used: "
            f"set engines.options.{min(held)} on the server (docs/process/engine-adapters.md)",
        )
    return name, sum(len(run.get("results") or ()) for run in runs)


def _folder(uploads_dir: Path, project_id: str) -> Path:
    return uploads_dir / project_id / FOLDER


def listed(uploads_dir: Path, project_id: str) -> list[SarifImport]:
    """The logs kept with a project, by tool."""
    found: list[SarifImport] = []
    for record in sorted(_folder(uploads_dir, project_id).glob("*.json")):
        try:
            found.append(SarifImport(**json.loads(record.read_text(encoding="utf-8"))))
        except (OSError, ValueError, TypeError):
            continue
    return found


def keep(uploads_dir: Path, project_id: str, data: bytes, *, tool: str | None, by: str) -> Any:
    """Check a log and keep it in place of the tool's earlier one."""
    name, results = checked(data, tool)
    held = {item.tool for item in listed(uploads_dir, project_id)}
    if name not in held and len(held) >= MAX_TOOLS:
        raise ApiError(409, "sarif_too_many", f"a project keeps the logs of {MAX_TOOLS} tools")
    entry = SarifImport(name, results, len(data), utcnow().isoformat(), by)
    folder = _folder(uploads_dir, project_id)
    folder.mkdir(parents=True, exist_ok=True)
    record = json.dumps(asdict(entry)).encode()
    # The log goes first: a record without its log would promise findings that never come.
    for suffix, content in ((".sarif", data), (".json", record)):
        staging = folder / f".{name}{suffix}"
        staging.write_bytes(content)
        staging.replace(folder / f"{name}{suffix}")
    return entry


def remove(uploads_dir: Path, project_id: str, tool: str) -> bool:
    """Forget the log of a tool; ``False`` when there is none."""
    if tool not in {item.tool for item in listed(uploads_dir, project_id)}:
        return False
    for suffix in (".json", ".sarif"):
        (_folder(uploads_dir, project_id) / f"{tool}{suffix}").unlink(missing_ok=True)
    return True


def into_workspace(uploads_dir: Path, project_id: str, workspace: Path) -> list[SarifImport]:
    """Copy the project's logs beside a scan's source; returns those copied."""
    target = workspace / WORKSPACE_FOLDER
    shutil.rmtree(target, ignore_errors=True)
    copied: list[SarifImport] = []
    for item in listed(uploads_dir, project_id):
        log = _folder(uploads_dir, project_id) / f"{item.tool}.sarif"
        if log.is_file():
            target.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(log, target / log.name)
            copied.append(item)
    return copied


def scan_overrides(imports: Iterable[SarifImport], workspace: Path) -> dict[str, Any]:
    """The settings that make a scan read the copied logs; none when there is no log."""
    paths = ", ".join(f"{item.tool}={item.tool}.sarif" for item in imports)
    if not paths:
        return {}
    options = {"enabled": True, "options": {"paths": paths}}
    return {
        "engines": {"options": {ENGINE_ID: options}},
        # The engine reads below the source or the reports directory, and nowhere else.
        "reporting": {"output_dir": str(workspace / WORKSPACE_FOLDER)},
    }


def words(imports: Iterable[SarifImport]) -> str:
    """What a scan log says about the logs the scan reads."""
    each = ", ".join(
        f"{item.tool} ({item.results} result{'' if item.results == 1 else 's'}, "
        f"uploaded {item.uploaded_at[:10]})"
        for item in imports
    )
    return f"Reading the SARIF logs uploaded for this project: {each}"
