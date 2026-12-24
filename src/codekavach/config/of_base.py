"""The settings of a change scan that the change itself must not decide (ADR-0029).

Owning epic: E03 (extended by E21).

``codekavach.toml`` travels with the code, so a pull request can edit it: exclude the file with the
flaw, switch an analyser off, or set ``scan.fail_on`` to ``none``. In a scan of a change the
sections that say what is read, how it is analysed and what counts are therefore those of the base.
Everything else, privacy first, stays as the change has it: whoever makes the privacy settings
stricter in the same change must not have code sent under the old ones.

The settings of the operator (user file, environment, command line, a ``--config`` file outside the
repository, the policy of the organisation) apply on top as always. A new setting takes effect
with the scan after the one of the change that brings it, as a new suppression does.
"""

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Final, Literal

from codekavach.config.constants import PROJECT_FILE_NAME
from codekavach.config.errors import ConfigError
from codekavach.config.loader import LoadedConfig, ProjectText
from codekavach.config.models.scan import ScanSettings
from codekavach.config.paths import find_project_config, repository_root_for
from codekavach.core.models.enums import Severity

SECTIONS: Final = (
    "scan",
    "gate",
    "aggregate",
    "secrets",
    "ingest",
    "parsing",
    "taint",
    "analysis",
    "sca",
    "risk",
    "engines",
    "plugins",
)
"""What decides which findings there are and which of them count."""
UNREAD_KEY: Final = "scan.fail_on_unread"
FAIL_ON_KEY: Final = "scan.fail_on"
_LAXER: Final = frozenset({Severity.CRITICAL, "none"})  # than the default, ``high``


def with_base_settings(
    loaded: LoadedConfig,
    *,
    target: Path,
    read: Callable[[Path], bytes | None],
    load: Callable[[ProjectText], LoadedConfig],
) -> LoadedConfig:
    """``loaded`` with the :data:`SECTIONS` that the project file gives in the base.

    ``target`` is the scanned directory, ``read`` gives the bytes a file has in the base (``None``
    when it is not there) and ``load`` loads the configuration again with another project file. A
    project file of the base that cannot be used counts as absent, so its defaults apply.
    """
    top = (repository_root_for(target) or loaded.project_root).resolve()
    now = loaded.project_config
    if now is not None and not now.resolve().is_relative_to(top):
        return loaded  # a file of the operator, which no change can edit
    before = _in_base(now, target.resolve(), top, read)
    if now is not None and before.path == now and before.raw == now.read_bytes():
        return _with_gate_of(loaded, "project")
    base = _load(before, load)
    if base is None:
        return replace(without_base(loaded, target=target), base_settings="unusable")
    altered = {
        name: getattr(base.settings, name)
        for name in SECTIONS
        if getattr(base.settings, name) != getattr(loaded.settings, name)
    }
    if not altered:
        return _with_gate_of(loaded, "project")
    origins = {key: at for key, at in loaded.origins.items() if key.split(".")[0] not in altered}
    origins |= {key: at for key, at in base.origins.items() if key.split(".")[0] in altered}
    settings = loaded.settings.model_copy(update=altered)
    used = replace(loaded, settings=settings, origins=origins, base_settings="used")
    return _with_gate_of(used, "project")


def without_base(loaded: LoadedConfig, *, target: Path, threshold: bool = True) -> LoadedConfig:
    """``loaded`` for the scan of a change whose base says nothing about the project file.

    The change may then have written the gate rules of the project, so they can only make a finding
    stricter, also when the project is trusted, and its waiver for unread files does not count;
    with ``threshold`` neither does a milder ``scan.fail_on``.
    """
    own = without_own_waiver(loaded, target=target, threshold=threshold)
    return _with_gate_of(own, "untrusted")


def _with_gate_of(loaded: LoadedConfig, source: Literal["project", "untrusted"]) -> LoadedConfig:
    """``loaded`` with the gate rules of the project marked as accepted, or as not trusted.

    What stands in the base was reviewed when it got there, so it counts as the project's own.
    """
    gate = loaded.settings.gate
    rules = [
        rule.model_copy(update={"source": source})
        if rule.source in {"project", "untrusted"}
        else rule
        for rule in gate.rules
    ]
    if rules == gate.rules:
        return loaded
    marked = {"gate": gate.model_copy(update={"rules": rules})}
    return replace(loaded, settings=loaded.settings.model_copy(update=marked))


def without_own_waiver(
    loaded: LoadedConfig, *, target: Path, threshold: bool = True
) -> LoadedConfig:
    """``loaded`` for a change whose base gives no project file to go by.

    A project file that says ``scan.fail_on_unread = false`` may have been written by the change
    that hides a file, and here nothing can show that the base says it too. It then counts as
    unset, which the GitHub Action takes for yes. ``true`` stays: it only makes the gate stricter.
    With ``threshold`` the same holds for a ``scan.fail_on`` that lets more pass than the default.
    """
    now, scan = loaded.project_config, loaded.settings.scan
    if now is None:
        return loaded
    top = (repository_root_for(target) or loaded.project_root).resolve()
    if not now.resolve().is_relative_to(top):
        return loaded
    unset: dict[str, object] = {}
    if scan.fail_on_unread is False and _of_project(loaded, UNREAD_KEY):
        unset["fail_on_unread"] = None
    if threshold and scan.fail_on in _LAXER and _of_project(loaded, FAIL_ON_KEY):
        unset["fail_on"] = ScanSettings().fail_on
    if not unset:
        return loaded
    return replace(
        loaded,
        settings=loaded.settings.model_copy(update={"scan": scan.model_copy(update=unset)}),
        origins={
            key: at for key, at in loaded.origins.items() if key.removeprefix("scan.") not in unset
        },
    )


def _of_project(loaded: LoadedConfig, key: str) -> bool:
    """Whether neither the operator nor the organisation gave ``key``."""
    origin = loaded.origins.get(key)
    return origin is None or origin.layer not in {"user", "env", "cli", "org-policy"}


def _in_base(
    now: Path | None, target: Path, top: Path, read: Callable[[Path], bytes | None]
) -> ProjectText:
    """The project file the base would give this scan, found as :func:`find_project_config` does."""
    if now is not None and now != find_project_config(target):  # named with --config
        return ProjectText(now, read(now))
    for directory in (target, *target.parents):
        path = directory / PROJECT_FILE_NAME
        raw = read(path)
        if raw is not None:
            return ProjectText(path, raw)
        if directory == top:
            break
    return ProjectText(top / PROJECT_FILE_NAME, None)


def _load(before: ProjectText, load: Callable[[ProjectText], LoadedConfig]) -> LoadedConfig | None:
    for text in (before, ProjectText(before.path, None)):
        try:
            return load(text)
        except ConfigError:  # the base is no better than this, and the change may be the repair
            continue
    return None


__all__ = ["SECTIONS", "with_base_settings", "without_base"]
