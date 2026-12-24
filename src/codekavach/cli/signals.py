"""The CLI side of interrupting and resuming a scan (E05-14).

Owning epic: E05.

This module registers no signal handler. While a scan runs, the handlers of the pipeline
(``run_scan(handle_sigint=True)``, E04-29) own SIGINT and SIGTERM: the first signal cancels the
scan at the next safe point and leaves a resumable checkpoint, the second exits at once, and the
previous handlers are restored. ``KeyboardInterrupt`` in the phases before and after ``run_scan()``
reaches the single top-level handler of ``codekavach.cli.app``, which exits 130.

What lives here is what the CLI adds: the message and the JSON data of a cancelled scan, the
mapping of a refused resume to its error codes, the salt of a resumed scan, and the ``--resume``
spelling without a value.

A resumed scan must reuse the salt of its first attempt, or its pseudonyms would differ before
and after the interruption (I5). The checkpoint holds only the salt's fingerprint (I3). The salt of
a scan is therefore derived from the project salt, which the vault keeps sealed, and the scan id:
nothing more is stored, a rotated vault still gives it, and with a destroyed vault it is gone. When
the vault does not open, a new scan gets a random salt and cannot be resumed, which the message of
a cancelled scan says, and ``--resume`` is refused rather than continued with other pseudonyms. The
resume hint and the JSON data contain a scan id and a stage name only.
"""

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any, Final, NoReturn

from codekavach.cli.backends import load_backend
from codekavach.cli.console import get_err_console
from codekavach.cli.errors import UsageError

if TYPE_CHECKING:
    from codekavach.cli.output import Output
    from codekavach.config.loader import LoadedConfig
    from codekavach.core.pipeline.resume import ResumeMismatchError
    from codekavach.core.pipeline.salt import ScanSalt

RESUME_OPTION: Final = "--resume"
LATEST: Final = "latest"
SALT_BACKEND: Final = ("codekavach.privacy.vault.salt", "get_or_create_salt")
_DONE: Final = frozenset({"succeeded", "cached"})
_RESUME_CODES: Final = {
    "checkpoint": "resume_not_found",
    "status": "resume_not_cancelled",
    "codekavach_version": "resume_config_changed",
    "settings_fingerprint": "resume_config_changed",
    "salt_fingerprint": "resume_salt_changed",
    "target_digest": "resume_target_mismatch",
}
_RESUME_MESSAGES: Final = {
    "resume_not_found": "there is no interrupted scan to resume",
    "resume_not_cancelled": "the scan already finished",
    "resume_config_changed": "the configuration or CodeKavach changed since the scan started",
    "resume_salt_changed": "the scan salt is not the one the scan started with",
    "resume_target_mismatch": "the scan was started for another target",
}
_WITHOUT_RESUME: Final = "run without --resume to start a new scan"


def normalise_resume(argv: Sequence[str]) -> list[str]:
    """Give a bare ``--resume`` the value ``latest``.

    The option takes a scan id; written last or directly before another option it means the
    newest interrupted scan. Put the target before ``--resume`` (``scan . --resume``).
    """
    result: list[str] = []
    for index, token in enumerate(argv):
        result.append(token)
        if token != RESUME_OPTION:
            continue
        following = argv[index + 1] if index + 1 < len(argv) else None
        if following is None or following.startswith("-"):
            result.append(LATEST)
    return result


def last_completed_stage(outcome: Any) -> str | None:
    """The last stage of ``outcome`` that succeeded or was served from the cache."""
    done = [run.stage for run in outcome.result.stage_runs if str(run.outcome.value) in _DONE]
    return done[-1] if done else None


def cancellation_lines(
    scan_id: str, target: str, stage: str | None, *, resumable: bool = True
) -> list[str]:
    """What the user is told after a cancelled scan."""
    where = f"after stage '{stage}'" if stage else "before a stage completed"
    if not resumable:
        return [
            f"scan {scan_id} cancelled {where}",
            "it cannot be resumed: the vault did not open, so the salt of its pseudonyms is gone",
        ]
    return [
        f"scan {scan_id} cancelled {where}",
        f"resume with: codekavach scan {target} --resume {scan_id}",
    ]


def report_cancelled(
    out: "Output", target: str, outcome: Any, *, resumable: bool = True
) -> NoReturn:
    """Print the resume hint (stderr) or fill the JSON envelope, then end with exit 130.

    Raises:
        ScanCancelledError: always; the top-level handler maps it to exit 130.
    """
    from codekavach.core.pipeline.cancel import ScanCancelledError  # noqa: PLC0415

    scan_id = str(outcome.scan.id)
    out.result({"scan_id": scan_id, "resumable": resumable}, human=lambda _console: None)
    if out.json_mode:
        out.record_error("cancelled", "the scan was cancelled")
    else:
        console = get_err_console()
        stage = last_completed_stage(outcome)
        for line in cancellation_lines(scan_id, target, stage, resumable=resumable):
            console.print(line, markup=False, soft_wrap=True)
    raise ScanCancelledError("cancelled")


def resume_refusal(error: "ResumeMismatchError") -> UsageError:
    """The usage error (exit 2) of a resume that the pipeline refused."""
    code = _RESUME_CODES.get(error.field, "resume_not_found")
    return UsageError(_RESUME_MESSAGES[code], code=code, hint=_WITHOUT_RESUME)


class SaltOfScan:
    """What ``run_scan`` asks for the salt of a scan, by its id.

    ``kept`` is false after a new scan got a salt that nothing keeps.
    """

    def __init__(self, loaded: "LoadedConfig", *, resumed: bool) -> None:
        self._loaded = loaded
        self._resumed = resumed
        self.kept = True

    def __call__(self, scan_id: str) -> "ScanSalt":
        """The salt derived for ``scan_id``, or a random one for a new scan without a vault.

        Raises:
            UsageError: ``resume_salt_unavailable`` when a scan is resumed and the vault does not
                open; no other salt is used in that case.
        """
        from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415
        from codekavach.core.pipeline.salt import ScanSalt  # noqa: PLC0415

        settings = self._loaded.settings
        state_dir = resolve_state_dir(self._loaded.project_root, settings.project.state_dir)
        salt_of = load_backend(*SALT_BACKEND, feature="the salt of a scan")
        vault_error = load_backend(
            "codekavach.privacy.vault.errors", "VaultError", feature="the mapping vault"
        )
        try:
            salt: ScanSalt = salt_of(
                state_dir, settings, scan_id=scan_id, mode="scan", create=not self._resumed
            )
        except vault_error:
            if self._resumed:
                raise UsageError(
                    "the vault does not open, so the resumed scan would use other pseudonyms",
                    code="resume_salt_unavailable",
                    hint="codekavach vault status --unlock checks the key; " + _WITHOUT_RESUME,
                ) from None
            self.kept = False
            return ScanSalt.generate()
        return salt
