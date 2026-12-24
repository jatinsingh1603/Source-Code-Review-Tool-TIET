"""The scan job: materialise the source, run the real pipeline, store the results.

Owning epic: E32.

``execute_scan`` runs in a worker thread. It copies or extracts the project's source into the
scan's workspace, loads the configuration the way ``codekavach scan`` does (privacy level,
provider and model as overrides), calls ``run_scan`` with a cancellation token and an event bus,
and translates the pipeline's token-only events into the dashboard's stream. Afterwards it stores
the findings, computes the privacy summary from the ledger and renders the reports. The server
never talks to a model itself: when a remote provider is chosen and ``send`` is set, the request
carries the operator's consent into the pipeline, whose egress guard decides what leaves (I1, I4).

While the LLM stage runs, each verdict that lands is streamed at once as a ``finding`` event with
``phase = "verdict"`` and the candidate's id (most severe candidates are reviewed first); the
rated findings follow as ordinary ``finding`` events when the scan ends, each naming its
``candidate_ids`` so a client can replace the live entry.
"""

import json
import shutil
import traceback
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from codekavach.config.keys import held_secret
from codekavach.config.models.llm import AUTO
from codekavach.core.log import get_logger
from codekavach.ingest.gitmeta import GitMetadata, read_git_metadata
from codekavach.server import decisions, notices, vault_access
from codekavach.server.db.models import FindingRow, Project, ScanRow, Tenant, utcnow
from codekavach.server.db.tenancy import DEFAULT_TENANT, tenant_of
from codekavach.server.events import EventLog
from codekavach.server.github import resolved_reference
from codekavach.server.insights import carry_triage
from codekavach.server.jobs.changes import Changes, settings_of_change, since_ref, since_scan
from codekavach.server.jobs.workspace import (
    BASE_REF,
    SAMPLE_IGNORE,
    ArchiveLimits,
    IntakeError,
    assert_safe_clone_url,
    clone_git,
    copy_tree,
    extract_archive,
    keep_rule_files,
    mark_revision,
)
from codekavach.server.protected import protected_store
from codekavach.server.provider_keys import described, opened
from codekavach.server.results import (
    SEVERITY_ORDER,
    ScanPaths,
    ScanResults,
    finding_columns,
    policy_withheld,
    policy_withheld_code,
    read_findings,
    remember_provider,
    scan_env,
    scan_options,
    with_attestation,
)
from codekavach.server.sarif_imports import into_workspace, scan_overrides
from codekavach.server.sarif_imports import words as import_words

if TYPE_CHECKING:
    from collections.abc import Callable

    from sqlalchemy.orm import Session

    from codekavach.config import LoadedConfig
    from codekavach.config.models.llm import LLMSettings
    from codekavach.core.pipeline.cancel import CancellationToken
    from codekavach.core.pipeline.events import Event
    from codekavach.server.config import ServerConfig
    from codekavach.server.state import ServerState

_log = get_logger("codekavach.server.jobs.scan")

LOCAL_PROVIDERS: Final = frozenset({"mock", "replay"})
STAGE_LABELS: Final = {
    "intake": "Preparing source",
    "ingest": "Ingesting files",
    "parse": "Parsing code",
    "analyse-secrets": "Scanning for secrets",  # pragma: allowlist secret
    "analyse-authz": "Checking who may call each route",
    "analyse-iac": "Checking infrastructure as code",
    "analyse-sca": "Checking dependencies against OSV",
    "analyse-engines": "Running external engines",
    "analyse-rules": "Matching security rules",
    "analyse-taint": "Tracing tainted data flows",
    "analyse-base": "Comparing with the base of the change",
    "aggregate": "Aggregating candidates",
    "privacy-prepare": "Sanitising payloads (redaction, pseudonymisation, slicing)",
    "llm-review": "LLM review through the egress guard",
    "restore": "Restoring verdicts locally",
    "verify": "Checking the model's evidence against the code",
    "rate": "Rating risk and compliance",
    "privacy-check": "Verifying the egress ledger",
    "report": "Rendering reports",
}
_CHAIN_LABELS: Final = {
    "verified": "Ledger verified",
    "broken": "Ledger verification failed",
    "not_checked": "No ledger entries to verify",
}
TERMS_FILE: Final = Path("ground-truth") / "terms.txt"
# In the workspace of a diff scan, while it runs: the files of the git ref it is compared with.
BASE_DIR: Final = "base"
# Item failures that are expected on most code bases, worded for the scan log (reason, level).
ITEM_FAILURE_WORDS: Final = {
    "privacy_slice_failed": (
        "no code slice to send (secrets or dependencies)",
        "info",
    ),
    "privacy_slice_language": (
        "the file is of a kind that is not prepared for a model (a language without a grammar, a "
        "log, or a configuration file at L4 or with privacy.structured.enabled off), so nothing "
        "was sent",
        "warning",
    ),
    "privacy_slice_unavailable": (
        "no usable slice could be cut around the finding (code that does not parse, a generated "
        "or vendored file, or over the size budget), so nothing was sent",
        "warning",
    ),
    "privacy_detector_unavailable": (
        "a detector that privacy.detect requires is not available on this server, so nothing was "
        "sent; run codekavach doctor there",
        "warning",
    ),
    "privacy_protected_unknown": (
        "the project's store of protected content cannot be read, so nothing was sent (fail "
        "closed); an administrator can remove it and register the content again",
        "warning",
    ),
    "privacy_pseudonymise_failed": (
        "the names in the code could not all be replaced (code with syntax errors, or a listed "
        "domain term that is a keyword of the language), so nothing was sent",
        "warning",
    ),
    "privacy_redaction_failed": (
        "the secrets and terms in the code could not all be replaced, so nothing was sent",
        "warning",
    ),
    "privacy_validation_failed": (
        "the prepared code failed its last check, so nothing was sent",
        "warning",
    ),
    "existed_before_change": (
        "the base of the change has the finding too, so it was not reviewed again",
        "info",
    ),
    "finding_suppressed": ("suppressed; the reason is in the scan and its reports", "info"),
    "finding_in_baseline": ("accepted as known in the baseline", "info"),
    "verify_failed": (
        "a dismissal among them does not count and an example is shown as not checked",
        "warning",
    ),
    "llm_budget_exhausted": ("a limit of llm.budget was reached, so nothing was sent", "warning"),
    "llm_prompt_too_large": (
        "the prompt did not fit the model's context window, so the model did not judge the code",
        "warning",
    ),
    "llm_local_unavailable": (
        "the model on your own network did not answer; no other provider was asked instead",
        "warning",
    ),
    "llm_output_truncated": ("the model's answer was cut off at the output limit", "warning"),
}
# Pipeline warning codes, worded for the scan log; an unknown code is shown as it is.
WARNING_WORDS: Final = {
    "engine_network_not_isolated": (
        "External engines ran without network isolation (this host cannot create a network "
        "namespace); they read a read-only copy of the code and nothing is sent to a model"
    ),
    "detector_unavailable": (
        "An optional detector the settings ask for (privacy.detect) could not be used; detection "
        "continued without it"
    ),
    "perturbation_not_applied": (
        "A structure change the settings ask for (privacy.perturb) does not know the language of "
        "some payloads; they were sent with the structure of the code. The attestation counts them"
    ),
    "engine_unknown_id": "The settings name an engine this version does not know; it was ignored",
    "files_skipped": "Some files could not be parsed and were left out of code analysis",
    "partial_input": "A stage ran on partial input because an earlier stage failed",
    "scan_deadline": "The scan reached its time limit and stopped",
    "tool_versions_invalid": "Engine versions could not be recorded",
    "diff_base_unresolved": "The diff base could not be resolved; the whole tree was scanned",
    "submodules_not_scanned": "Git submodules were not scanned",
    "no_files_found": "No files to scan were found",
}
VERDICT_WORDS: Final = {
    "vulnerable": "confirmed by the model",
    "not_vulnerable": "judged not exploitable by the model",
    "undecided": "undecided by the model",
}
POLICY_FILE: Final = "codekavach.policy.toml"
# Finding counts depend on which external engines a machine has, so the log says when none ran.
NO_EXTERNAL_ENGINES: Final = (
    "No external engine (Opengrep, Bandit, ESLint) is installed for these languages on this "
    "server; CodeKavach's own engines ran. A machine with one installed reports more findings"
)
EAGER_FORMATS: Final = ("html", "json", "sarif")


# The cancellation reason the runner gives running scans when the server stops.
SERVER_STOPPED: Final = "server_stopped"
STOPPED_MESSAGE: Final = (
    "The server was stopped while this scan was running, so the scan did not finish. "
    "Start it again with Run again; anything already sent is listed in the egress ledger."
)


def estimate_words(data: dict[str, Any]) -> str:
    """What the model review is expected to use, for the scan log (counts only)."""
    from codekavach.core.notices import time_words, token_words  # noqa: PLC0415

    cost = data.get("cost_microusd")
    priced = f"about ${cost / 1_000_000:.4f}" if isinstance(cost, int) else "cost unknown"
    functions = data.get("functions")
    noun = "function" if functions == 1 else "functions"
    beside = f" and {functions} {noun} where no rule fired" if functions else ""
    tokens = token_words(
        int(data.get("input_tokens") or 0),
        int(data.get("output_tokens") or 0),
        basis=data.get("input_basis"),
    )
    models = int(data.get("models") or 1)
    judges = f", each judged by {models} models" if models > 1 else ""
    words = (
        f"Model review of {data.get('candidates')} candidates{beside}{judges}: up to "
        f"{data.get('requests')} requests, {tokens}, "
        f"{priced}, {time_words(data.get('seconds'))}"
    )
    if data.get("limit"):
        words += f"; llm.budget.{data['limit']} may stop it before it is complete"
    return words


class ScanCancelled(Exception):  # noqa: N818 - a control-flow signal, not an error
    """The scan was cancelled by a user."""


@dataclass
class ScanJob:
    """What a worker needs to run one scan."""

    scan_id: str
    state: "ServerState"
    token: "CancellationToken"
    # The organisation's own vault passphrase, when it keeps one (``server.vault_access``).
    vault_passphrase: str | None = field(default=None, repr=False)


class _Progress:
    """Turns pipeline events into dashboard events and progress figures."""

    def __init__(self, job: ScanJob, log: EventLog) -> None:
        self.job = job
        self.log = log
        self.total = 10
        self.done = 0
        self.findings_hint = 0
        self.counts: dict[str, tuple[Any, Any]] = {}
        self.queued: dict[str, tuple[str, list[int]]] = {}
        self.limited: dict[str, int] = {}  # per stage: candidates left out by the review limit
        self.failed: dict[str, Counter[str]] = {}  # per stage: item failures by error code
        self.privacy_failures = 0  # candidates that a privacy step refused (fail closed, I4)

    def _update(self, *, stage: str | None = None, progress: int | None = None) -> None:
        with self.job.state.db.transaction() as session:
            row = session.get(ScanRow, self.job.scan_id)
            if row is None:
                return
            if stage is not None:
                row.stage = stage
            if progress is not None:
                row.progress = max(row.progress, min(progress, 100))

    def percent(self) -> int:
        """Pipeline progress mapped to 5..90 percent."""
        return 5 + int(85 * self.done / max(self.total, 1))

    def _stage_ended(self, kind: str, stage: str, label: str, data: dict[str, Any]) -> None:
        """A stage finished, failed or was skipped: counts, log lines and progress."""
        self.done += 1
        if self.limited.get(stage):
            self.log.append(
                "log",
                {"level": "info", "message": f"{self.limited.pop(stage)} candidates kept "
                 "their deterministic evidence and were not sent to the model (review "
                 "limit); review any of them from its finding page"},
            )  # fmt: skip
        for code, number in sorted(self.failed.pop(stage, Counter()).items()):
            if code.startswith("privacy_") and not code.startswith("privacy_slice_"):
                self.privacy_failures += number
            reason, level = ITEM_FAILURE_WORDS.get(code, (f"{stage} failed ({code})", "warning"))
            # the review stage also fails a candidate after its request went out
            sent = "reviewed by" if stage == "llm-review" else "sent to"
            fate = f"not {sent} the model"
            if stage == "verify":
                fate = "with a model answer that could not be checked"
            self.log.append(
                "log",
                {"level": level, "message": f"{number} candidate{'s' if number != 1 else ''} "
                 f"{fate}: {reason}; reported with deterministic evidence"},
            )  # fmt: skip
        status = {"stage.finished": "completed", "stage.failed": "failed"}.get(str(kind), "skipped")
        count, total = self.counts.get(stage, (None, None))
        self.log.append(
            "stage",
            {"name": stage, "status": status, "label": label, "count": count, "total": total},
        )
        if kind == "stage.failed":
            self.log.append(
                "log",
                {"level": "warning", "message": f"stage {stage} failed "
                 f"({data.get('error_code', 'error')}); the scan continued without it"},
            )  # fmt: skip
        elif kind == "stage.finished":
            took = data.get("duration_ms")
            self.log.append("log", {"level": "info", "message": f"{label} done in {took} ms"})
            if stage == "analyse-engines" and not total:
                self.log.append("log", {"level": "info", "message": NO_EXTERNAL_ENGINES})
        percent = self.percent()
        self.log.append("progress", {"percent": percent, "message": f"{label} {status}"})
        self._update(progress=percent)

    def handle(self, event: "Event") -> None:
        """Map one pipeline event (only token fields are read)."""
        data = event.to_dict()
        kind = data.get("event")
        stage = str(data.get("stage", ""))
        label = STAGE_LABELS.get(stage, stage)
        if kind == "plan.resolved":
            stages = data.get("stages")
            self.total = len(stages) if isinstance(stages, list) else self.total
        elif kind == "stage.started":
            self.log.append(
                "stage",
                {"name": stage, "status": "started", "label": label, "count": 0, "total": None},
            )
            self._update(stage=stage)
        elif kind == "stage.progress":
            current, total = data.get("current"), data.get("total")
            unit = data.get("unit", "items")
            self.counts[stage] = (current, total)
            message = f"{label}: {current}/{total} {unit}" if total else f"{label}: {current}"
            self.log.append(
                "progress",
                {"percent": self.percent(), "message": message, "stage": stage,
                 "count": current, "total": total, "unit": unit},
            )  # fmt: skip
            if stage == "llm-review":
                # Live meter: candidates reviewed so far; bytes and checks follow at the end.
                self.log.append("egress", {"payloads": current, "total": total, "final": False})
        elif kind in {"stage.finished", "stage.failed", "stage.skipped"}:
            self._stage_ended(str(kind), stage, label, data)
        elif kind == "item.queued":
            cwe = data.get("cwe")
            self.queued[str(data.get("item_id"))] = (
                str(data.get("severity") or "medium"),
                [int(c) for c in cwe if isinstance(c, int)] if isinstance(cwe, list) else [],
            )
        elif kind == "item.context":
            self._context_round(data)
        elif kind == "item.reviewed":
            self._verdict(data)
        elif kind == "item.failed" and data.get("error_code") == "llm_review_limit":
            # One summary line when the stage ends, not one line per candidate.
            self.limited[stage] = self.limited.get(stage, 0) + 1
        elif kind == "item.failed":
            # Counted and logged once per error code when the stage ends (no raw item ids).
            self.failed.setdefault(stage, Counter())[str(data.get("error_code"))] += 1
        elif kind == "llm.estimated":
            self.log.append("log", {"level": "info", "message": estimate_words(data)})
        elif kind == "warning":
            code = str(data.get("code"))
            self.log.append("log", {"level": "warning", "message": WARNING_WORDS.get(code, code)})

    def _context_round(self, data: dict[str, Any]) -> None:
        """The model asked for more code: say how much was given, never what or why not."""
        given, refused = int(data.get("delivered") or 0), int(data.get("refused") or 0)
        message = (
            f"The model asked for more code: {given} added after sanitising, {refused} refused."
            if given
            else "The model asked for more code: none was given."
        )
        self.log.append("log", {"level": "info", "message": message})

    def _verdict(self, data: dict[str, Any]) -> None:
        """A model verdict landed: stream it as a live ``finding`` event (codes only)."""
        item = str(data.get("item_id"))
        severity, cwe = self.queued.get(item, ("medium", []))
        verdict = str(data.get("verdict"))
        label = ", ".join(f"CWE-{number}" for number in cwe) or "Candidate"
        current, total = data.get("current"), data.get("total")
        if current and total:
            # Two candidates of the same class otherwise read as one verdict, then its opposite.
            label = f"{current} of {total} · {label} ({severity})"
        words = VERDICT_WORDS.get(verdict, verdict)
        if verdict == "vulnerable" and _low_confidence(data.get("confidence")):
            # The findings table shows these as "Needs review"; the log must not say "confirmed".
            # Name the model's own confidence: the real model often answers "medium", and the
            # log said "low confidence" next to a table showing 0.60.
            words = (
                f"vulnerable per the model, {_confidence_words(data.get('confidence'))}: "
                "needs review"
            )
        self.log.append(
            "finding",
            {
                "id": item,
                "phase": "verdict",
                "severity": severity,
                "title": f"{label}: {words}",
                "verdict": verdict,
                "confidence": data.get("confidence"),
                "cwe": cwe,
                "reviewed": data.get("current"),
                "total": data.get("total"),
            },
        )


def _clone(
    project: Project, into: Path, config: "ServerConfig", base: str | None = None
) -> GitMetadata:
    """Clone the project's repository; a ``github`` one with the server's own token."""
    if project.source_type == "git":
        url = assert_safe_clone_url(project.source_url or "", config.git_allowed_hosts)
        return clone_git(url, into, ref=project.source_ref, base=base)
    if tenant_of(project) != DEFAULT_TENANT:  # the token belongs to the operator (ADR-0014)
        raise IntakeError(
            "github_source_forbidden",
            "only a project of the default organisation may read a repository with the server's "
            "GitHub token",
        )
    token = resolved_reference(config.github_token_refs)
    if token is None:
        raise IntakeError("github_token_missing", "the server has no GitHub token")
    url = assert_safe_clone_url(project.source_url or "", ("github.com",))
    return clone_git(url, into, ref=project.source_ref, token=token, base=base)


def _take_fetched(paths: ScanPaths, branch: object) -> GitMetadata:
    """Move in the commit that the GitHub App fetched; nothing here can fetch it again."""
    if not paths.fetched.is_dir():
        raise IntakeError("fetched_source_gone", "the commit the GitHub App fetched for this scan "
                          "is gone; ask GitHub to run the check again")  # fmt: skip
    paths.fetched.rename(paths.source)
    revision = read_git_metadata(paths.source)
    return revision.model_copy(update={"branch": branch, "dirty": False})


def _copy_directory(
    project: Project, into: Path, config: "ServerConfig", since: "_Base | None"
) -> GitMetadata:
    """Copy the directory on the server that an operator pointed the project at."""
    if not config.allow_local_paths:
        raise IntakeError("path_source_disabled", "local path sources are disabled")
    if tenant_of(project) != DEFAULT_TENANT:  # saved before only operators could (ADR-0014)
        raise IntakeError(
            "path_source_forbidden",
            "only a project of the default organisation may read a directory on the server",
        )
    original = Path(project.source_path or "")
    copy_tree(original, into)
    keep_rule_files(into, original)
    if since is not None and since.ref is not None:
        since.changes = since_ref(original, since.ref, name=since.ref, into=since.into)
    return read_git_metadata(original, check_dirty=True)


def _materialise(
    project: Project, paths: ScanPaths, job: ScanJob, since: "_Base | None" = None
) -> GitMetadata:
    """Bring the project's source into the scan workspace; returns the revision it is of.

    For a diff scan, ``since.changes`` then holds what differs from its base.
    """
    base_ref = since.ref if since is not None else None
    revision = GitMetadata()
    config = job.state.config
    source = paths.source
    if source.exists():
        shutil.rmtree(source)
    if project.source_type == "sample":
        sample = config.sample_dir
        if sample is None or not sample.is_dir():
            raise IntakeError("sample_missing", "the KavachBank sample is not installed")
        copy_tree(sample, source, ignore=SAMPLE_IGNORE)
    elif project.source_type == "path":
        revision = _copy_directory(project, source, config, since)
    elif project.source_type == "upload":
        archive = config.uploads_dir / project.id / (project.upload_name or "")
        if not project.upload_name or not archive.is_file():
            raise IntakeError("upload_missing", "no archive has been uploaded for this project")
        limits = ArchiveLimits(
            max_entries=config.max_archive_entries,
            max_bytes=config.max_extracted_bytes,
            max_ratio=config.max_compression_ratio,
        )
        extract_archive(archive, source, limits)
    elif project.source_type in {"git", "github"}:
        options = scan_options(paths)
        revision = (
            _take_fetched(paths, options.get("branch"))
            if options.get("fetched")
            else _clone(project, source, config, base_ref)
        )
        if since is not None and base_ref is not None:
            since.changes = since_ref(source, BASE_REF, name=base_ref, into=since.into)
    else:
        raise IntakeError("source_type_unknown", f"unknown source type {project.source_type}")
    if project.source_type != "path":
        keep_rule_files(source)
    if since is not None and base_ref is None:
        since.changes = since_scan(source, since.source, name=since.label)
    mark_revision(source, revision)
    return revision


@dataclass
class _Base:
    """What a diff scan is compared with: a git ref, or the code an earlier scan read.

    ``into`` is where the files of a git ref are written, ``source`` where those of the scan are.
    """

    into: Path
    ref: str | None = None
    label: str = ""
    source: Path | None = None
    changes: Changes | None = None


def _base_of(session: "Session", row: ScanRow) -> _Base | None:
    """The base of a diff scan; ``None`` for a scan of everything."""
    into = Path(str(row.workspace)) / BASE_DIR
    if row.base_ref is not None:
        return _Base(into, ref=row.base_ref, label=row.base_ref)
    if row.base_scan_id is None:
        return None
    base = session.get(ScanRow, row.base_scan_id)
    return _Base(
        into,
        label="SCN-" + row.base_scan_id.removeprefix("scn_")[:6].upper(),
        source=ScanPaths(Path(base.workspace)).source
        if base is not None and base.workspace
        else None,
    )


def server_policy(data_dir: Path) -> Path | None:
    """The admin's stored policy, if any.

    It stays in the data directory and is handed to the pipeline, never copied into the scanned
    tree (where it would be counted as a source file). It always wins: a policy file shipped in
    the project (a PR author's or a third party's) must not replace its never_send and per-path
    levels.
    """
    policy = data_dir / POLICY_FILE
    return policy if policy.is_file() else None


def _overrides(row: ScanRow, base: dict[str, Any]) -> dict[str, Any]:
    llm: dict[str, Any] = dict(base.get("llm", {}))
    if row.provider in {"", "none"}:
        llm["enabled"] = False
    else:
        llm["enabled"] = True
        llm["default_provider"] = row.provider
        if row.model:
            llm["model"] = row.model
    options = scan_options(ScanPaths(Path(row.workspace))) if row.workspace else {}
    if llm["enabled"] and isinstance(options.get("review_limit"), int):
        llm["review_limit"] = options["review_limit"]
    if llm["enabled"] and isinstance(options.get("discovery_limit"), int):
        llm["discovery_limit"] = options["discovery_limit"]
    overrides: dict[str, Any] = {"privacy": {"level": row.privacy_level}, "llm": llm}
    if row.rules:
        overrides["rules"] = {"paths": [str(item) for item in row.rules]}
    return overrides


def _with_discovery(overrides: dict[str, Any], paths: ScanPaths, tasks: list[str]) -> Any:
    """``overrides`` with the discover task beside the configured ``tasks``, also when read back."""
    asked = [*tasks, "discover"]
    stored = json.loads(paths.settings_json.read_text(encoding="utf-8"))
    stored["llm"] = {**(stored.get("llm") or {}), "tasks": asked}
    paths.settings_json.write_text(json.dumps(stored), encoding="utf-8")
    return {**overrides, "llm": {**overrides["llm"], "tasks": asked}}


def _terms_file(project: Project, job: ScanJob, paths: ScanPaths) -> Path | None:
    if project.source_type == "sample" and job.state.config.sample_dir is not None:
        candidate = job.state.config.sample_dir / TERMS_FILE
        return candidate if candidate.is_file() else None
    candidate = paths.source / ".codekavach-terms.txt"
    return candidate if candidate.is_file() else None


def _finish(job: ScanJob, status: str, *, error: str | None = None) -> None:
    with job.state.db.transaction() as session:
        row = session.get(ScanRow, job.scan_id)
        if row is not None:
            row.status = status
            row.finished_at = utcnow()
            row.error = error
            if status == "completed":
                row.progress = 100
                row.stage = "done"
    job.state.hub.log(job.scan_id).append("done", {"status": status, "error": error})


def _cancelled(job: ScanJob, log: Any) -> None:
    """End a cancelled scan: by the user, or by the server stopping (then it failed)."""
    if job.token.reason == SERVER_STOPPED:
        # Not the user's doing: say so, as a scan orphaned by a crash says it on restart.
        log.append("log", {"level": "error", "message": STOPPED_MESSAGE})
        _finish(job, "failed", error=STOPPED_MESSAGE)
    else:
        log.append("log", {"level": "warning", "message": "Scan cancelled by user"})
        _finish(job, "cancelled")


def _take_imports(
    job: ScanJob, scan: dict[str, Any], project: Project, paths: ScanPaths, log: EventLog
) -> None:
    """Let the scan read the SARIF logs that were uploaded for its project."""
    imports = into_workspace(job.state.config.uploads_dir, project.id, paths.workspace)
    if imports:
        scan["overrides"] |= scan_overrides(imports, paths.workspace)
        log.append("log", {"level": "info", "message": import_words(imports)})


def _intake(
    job: ScanJob, scan: dict[str, Any], project: Project, paths: ScanPaths, since: _Base | None
) -> dict[str, object]:
    """Bring the source, its base and the uploaded logs into the workspace: the ingest options."""
    log = job.state.hub.log(job.scan_id)
    log.append("stage", {"name": "intake", "status": "started", "label": STAGE_LABELS["intake"]})
    log.append("log", {"level": "info", "message": f"Source type: {project.source_type}"})
    revision = _materialise(project, paths, job, since)
    ingest: dict[str, object] = {} if revision.dirty is None else {"dirty": revision.dirty}
    if since is not None and since.changes is not None:
        ingest |= since.changes.ingest_options()
        log.append("log", {"level": "info", "message": since.changes.words(since.label)})
    _take_imports(job, scan, project, paths, log)
    log.append("stage", {"name": "intake", "status": "completed", "label": "Source ready"})
    return ingest


def execute_scan(job: ScanJob) -> None:
    """Run the scan ``job.scan_id`` end to end; every failure ends in a ``failed`` status."""
    state = job.state
    log = state.hub.log(job.scan_id)
    cancelled_before_start = False
    try:
        with state.db.transaction() as session:
            row = session.get(ScanRow, job.scan_id)
            if row is None or row.status == "cancelled":
                return
            if cancelled_before_start := job.token.is_cancelled:
                # Cancelled after a worker took the job but before it started: the runner could
                # not cancel the future, so the job records the final status itself.
                row.status, row.finished_at = "cancelled", utcnow()
                return
            project = session.get(Project, row.project_id)
            if project is None:
                row.status, row.error = "failed", "project deleted"
                return
            since = _base_of(session, row)
            row.status, row.started_at, row.stage, row.progress = "running", utcnow(), "intake", 1
            session.expunge(project)
            scan: dict[str, Any] = {
                "level": row.privacy_level,
                "provider": row.provider,
                "model": row.model,
                "send": row.send,
                "tenant_id": row.tenant_id,
                "project_id": row.project_id,
                "overrides": _overrides(row, state.provider_overrides()),
                "workspace": row.workspace,
            }
    finally:
        # After the commit, so a client that sees the event also reads the final status.
        if cancelled_before_start:
            log.append("done", {"status": "cancelled", "error": None})
    paths = ScanPaths(Path(str(scan["workspace"])))
    progress = _Progress(job, log)
    try:
        ingest = _intake(job, scan, project, paths, since)
        if job.token.is_cancelled:
            raise ScanCancelled
        _run_and_store(job, scan, project, paths, progress, ingest)
        _finish(job, "completed")
        _log.info("server_scan_completed", scan_id=job.scan_id)
    except ScanCancelled:
        _cancelled(job, log)
    except IntakeError as error:
        log.append("log", {"level": "error", "message": f"{error.code}: {error.message}"})
        _finish(job, "failed", error=f"{error.code}: {error.message}")
    except Exception as error:  # noqa: BLE001 - a failed job is reported, never a crashed worker
        _log.error(
            "server_scan_failed",
            scan_id=job.scan_id,
            error_type=type(error).__name__,
            where=traceback.extract_tb(error.__traceback__)[-1].name
            if error.__traceback__
            else None,
        )
        message = _safe_message(error)
        log.append("log", {"level": "error", "message": message})
        _finish(job, "failed", error=message)
    finally:
        if since is not None:
            shutil.rmtree(since.into, ignore_errors=True)


def _log_policy_withheld(outcome: Any, paths: ScanPaths, core_id: str, log: EventLog) -> None:
    """Say how many candidates the policy kept local; L0 and L4 scans say so on their own."""
    level = outcome.scan.privacy_level.value if outcome.scan.privacy_level else None
    kept = policy_withheld(paths, core_id) if level in {"L1", "L2", "L3"} else 0
    if kept:
        # Secrets and dependencies are never sliced, so only the others lower the payload count;
        # the log names both, so the two numbers add up.
        code = policy_withheld_code(paths, core_id)
        other = kept - code
        split = (
            f"{code} {'is a finding' if code == 1 else 'are findings'} in code or configuration, "
            f"the kind sent as a payload; {other} {'is a' if other == 1 else 'are'} secret or "
            f"dependency finding{'' if other == 1 else 's'}, which have no code to send"
        )
        log.append(
            "log",
            {"level": "info",
             "message": f"{kept} candidate{'s' if kept != 1 else ''} not sent to the model: the "
             "privacy policy keeps their files local (a never-send path, or L4, which fails "
             f"closed). {split}; all are reported with deterministic evidence"},
        )  # fmt: skip


def _log_milder(count: int, log: EventLog) -> None:
    """Say how many findings the decisions of the team made one step milder."""
    if count:
        are = "s are" if count != 1 else " is"
        said = f"{count} finding{are} one step milder because of an approved decision of the team"
        log.append("log", {"level": "info", "message": f"{said}; each says which"})


def _safe_message(error: Exception) -> str:
    """A short error text that names the error and, for our own errors, their message."""
    name = type(error).__name__
    module = type(error).__module__
    if module.startswith("codekavach") or isinstance(error, RuntimeError | ValueError):
        text = str(error).splitlines()[0] if str(error) else ""
        return f"{name}: {text[:300]}" if text else name
    return name


def _zero_leak_words(zero_leak: dict[str, Any]) -> str:
    """The zero-leak result for the log: passed, failed, or not run (no listed terms)."""
    checked = int(zero_leak.get("checked") or 0)
    if not checked:
        return "zero-leak check not run (no listed project terms)"
    if zero_leak.get("passed"):
        return f"zero-leak passed ({checked} listed terms)"
    found = int(zero_leak.get("occurrences") or 0)
    return f"zero-leak FAILED ({found} occurrence{'s' if found != 1 else ''})"


def _chain_words(privacy: Any) -> str:
    if privacy.chain_ok is None:
        return "No ledger entries, so there was no chain to verify"
    if privacy.chain_ok:
        return f"Ledger chain intact, {privacy.chain_guarantee}"
    return f"Ledger chain BROKEN ({privacy.chain_reason})"


def _floor_words(scan: dict[str, Any], settings: Any) -> str | None:
    """Say so when the provider's trust tier raises the level the scan was started at.

    The dashboard form refuses such a level; a scan started through the API still runs, and
    the privacy layer prepares every payload at the provider's floor. The scan keeps the level
    it was asked for, so the log must not leave "Privacy level L2" as the last word.
    """
    from codekavach.core.models.enums import PrivacyLevel  # noqa: PLC0415

    if not settings.llm.enabled or str(scan["level"]) in {"L0", "L4"}:
        return None
    provider = settings.llm.providers.get(scan["provider"])
    if provider is None:
        return None
    asked = [(str(scan["provider"]), provider), *settings.llm.panel()]
    floors = [(settings.privacy.floor_for_tier(each.effective_trust_tier), name, each)
              for name, each in asked]  # fmt: skip
    floor, name, provider = max(floors, key=lambda found: found[0].rank)
    if PrivacyLevel(str(scan["level"])).at_least(floor):
        return None
    tier = str(provider.effective_trust_tier.value)
    return (
        f"Provider {name} ({tier} tier) needs {floor.value} or stricter: "
        f"payloads are prepared at {floor.value}, not {scan['level']}"
    )


def _opening_words(
    scan: dict[str, Any], *, remote: bool, own: str | None = None, judges: Sequence[str] = ()
) -> str:
    """The scan log's privacy line; an L0 scan says nothing goes to a model, not "payloads sent".

    ``own`` is the model on the client's own network, which an L0 scan may still ask. ``judges`` are
    the further providers that receive the payloads.
    """
    if str(scan["level"]) == "L0":
        if own is not None:
            sent = "asked" if scan["send"] else "not asked (dry run)"
            return f"Privacy level L0: nothing leaves your network; model review by {own}, {sent}"
        return "Privacy level L0; no model review: nothing is sent to a model (local engines only)"
    where = "remote" if remote else "local"
    sent = "sent" if scan["send"] else "recorded only"
    also = f", judged too by {', '.join(judges)}" if judges else ""
    return (
        f"Privacy level {scan['level']}; provider {scan['provider']} ({where}){also}; "
        f"payloads {sent}"
    )


def _confidence_words(confidence: object) -> str:
    """``medium confidence`` or ``confidence 0.60``, as the model gave it."""
    if isinstance(confidence, int | float):
        value = float(confidence if confidence <= 1 else confidence / 100)
        return f"confidence {value:.2f}"
    text = str(confidence or "").strip().lower()
    return f"{text} confidence" if text else "low confidence"


def _low_confidence(confidence: object) -> bool:
    """True when the dashboard shows this verdict as "Needs review" (below 0.65, as in the UI)."""
    if isinstance(confidence, int | float):
        return float(confidence if confidence <= 1 else confidence / 100) < 0.65
    return str(confidence).lower() in {"low", "medium", "very low"}


def _run_and_store(  # noqa: PLR0917 - the parts of one run
    job: ScanJob,
    scan: dict[str, Any],
    project: Project,
    paths: ScanPaths,
    progress: _Progress,
    ingest: dict[str, object],
) -> None:
    """Run the pipeline and store its result, with the organisation's own secrets at hand.

    ``settings.json`` gets the overrides without any secret. Its provider keys exist in memory
    only, until this function returns.
    """
    owner = scan["tenant_id"] or DEFAULT_TENANT
    with job.state.db.transaction() as session:
        tenant = session.get(Tenant, owner)
        overrides = vault_access.described(scan["overrides"], tenant, job.state.config)
    overrides = described(job.state, owner, overrides)
    paths.workspace.mkdir(parents=True, exist_ok=True)
    gate = decisions.for_scan(job.state, scan["project_id"], paths)
    overrides["gate"] = {**overrides.get("gate", {}), **gate}
    paths.settings_json.write_text(json.dumps(overrides), encoding="utf-8")
    if vault_access.needs_passphrase(overrides) and job.vault_passphrase is None:
        raise IntakeError("vault_passphrase_required", "the organisation's vault passphrase is not "
                          "at hand; start the scan again and give it")  # fmt: skip
    with (
        held_secret(job.vault_passphrase) as passphrase,
        opened(job.state, owner, overrides) as live,
    ):
        used = (
            vault_access.with_passphrase(live, passphrase)
            if vault_access.needs_passphrase(overrides)
            else live
        )
        outcome, settings = _run_pipeline(job, scan, used, paths, progress, ingest)
        remember_provider(paths, settings)
        if outcome.result.status.value == "cancelled" or job.token.is_cancelled:
            raise ScanCancelled
        if outcome.result.status.value == "failed":
            failed = ", ".join(outcome.result.failed_stages()) or "unknown"
            cause = outcome.result.failure_cause()
            raise RuntimeError(
                f"the pipeline failed in stage {failed}{f': {cause}' if cause else ''}"
            )
        _store(job, outcome, settings, project, paths, progress)


def _repository_settings(
    paths: ScanPaths, load: "Callable[..., LoadedConfig]", log: EventLog
) -> dict[str, Any] | None:
    """What ``.github/codekavach.yml`` chose; ``None``, for good, when it may not or cannot be."""
    from codekavach.config import ConfigError  # noqa: PLC0415

    options = scan_options(paths)
    additions = options.pop("repository_settings", None)
    if not additions:
        return None
    try:
        load(project_additions=additions)
    except ConfigError as error:
        codes = ", ".join(sorted({str(issue.code) for issue in error.issues}))
        log.append("log", {"level": "warning", "message": "The settings of .github/codekavach.yml "
                           f"were not used: {codes}"})  # fmt: skip
        paths.options_json.write_text(json.dumps(options), encoding="utf-8")
        return None
    return dict(additions)


def _choose_provider(
    job: ScanJob, scan: dict[str, Any], llm: "LLMSettings", progress: _Progress
) -> bool:
    """Settle who reviews the scan and say so in its log; whether any of them is remote."""
    remote = leaves = False
    judges: list[str] = []
    if llm.enabled:
        if scan["provider"] == AUTO:  # the row keeps "auto" until the scan is stored
            scan["provider"], provider = llm.selected_provider()
        else:
            if scan["provider"] not in llm.providers:
                raise ValueError(f"provider {scan['provider']} is not configured on this server")
            provider = llm.providers[scan["provider"]]
        # every judge of llm.consensus_models is asked too, so whoever starts the scan agrees to all
        panel = llm.panel()
        judges = [name for name, _ in panel]
        remote = bool(provider.is_remote)
        leaves = remote or any(each.is_remote for _, each in panel)
        model = scan["model"] or llm.model or provider.model
        with job.state.db.transaction() as session:
            row = session.get(ScanRow, job.scan_id)
            if row is not None and model and not row.model:
                row.model = str(model)
    own = llm.local_review()
    words = _opening_words(scan, remote=remote, own=own[0] if own else None, judges=judges)
    progress.log.append("log", {"level": "info", "message": words})
    return leaves


def _run_pipeline(  # noqa: PLR0917 - the parts of one run
    job: ScanJob,
    scan: dict[str, Any],
    overrides: dict[str, Any],
    paths: ScanPaths,
    progress: _Progress,
    ingest: dict[str, object],
) -> tuple[Any, Any]:
    from codekavach.config import load_settings  # noqa: PLC0415
    from codekavach.core.pipeline.context import ConsentDecision  # noqa: PLC0415
    from codekavach.core.pipeline.events import InMemoryEventBus  # noqa: PLC0415
    from codekavach.core.pipeline.items import guard_extra  # noqa: PLC0415
    from codekavach.core.pipeline.runner import run_scan  # noqa: PLC0415
    from codekavach.core.pipeline.salt import ScanSalt  # noqa: PLC0415
    from codekavach.core.store.usage import share_pace  # noqa: PLC0415

    state = job.state
    env = scan_env(state.config.home_dir, state.passphrase_env)
    alone = partial(load_settings, target=paths.source, env=env)
    additions = _repository_settings(paths, partial(alone, cli_overrides=overrides), progress.log)

    def load(chosen: dict[str, Any]) -> "LoadedConfig":
        reload = partial(alone, cli_overrides=chosen, project_additions=additions)
        return settings_of_change(reload(), ingest, paths.source, reload)

    loaded = load(overrides)
    llm = loaded.settings.llm
    if (overrides.get("llm") or {}).get("discovery_limit") and "discover" not in llm.tasks:
        overrides = _with_discovery(overrides, paths, list(llm.tasks))
        loaded = load(overrides)
        llm = loaded.settings.llm
    leaves = _choose_provider(job, scan, llm, progress)
    consent = ConsentDecision(granted=True, source="flag") if leaves and scan["send"] else None
    if floor_words := _floor_words(scan, loaded.settings):
        progress.log.append("log", {"level": "warning", "message": floor_words})
    bus = InMemoryEventBus()
    unsubscribe = bus.subscribe(progress.handle)
    with guard_extra(lambda: _log.info("llm_pace_not_read")):
        share_pace(state.config.data_dir, paths.state_dir)
    try:
        outcome = run_scan(
            loaded,
            str(paths.source),
            salt=ScanSalt.generate(),
            bus=bus,
            cancellation=job.token,
            consent=consent,
            persist=False,
            no_send=not scan["send"],
            ingest_options=ingest or None,
            policy_file=server_policy(state.config.data_dir),
            protected_store=protected_store(state, scan["project_id"], paths),
        )
        with guard_extra(lambda: _log.info("llm_pace_not_kept")):
            share_pace(outcome.state_dir, state.config.data_dir)
    finally:
        unsubscribe()
    return outcome, loaded.settings


def _notices(
    paths: ScanPaths, core_id: str, log: EventLog, summary: Any, settings: Any
) -> list[dict[str, str]]:
    """The scan's notices and what it did not analyse, for its record and its log.

    A project in a language without rules would otherwise look like one without findings.
    """
    from codekavach.core.coverage import warning_notes  # noqa: PLC0415
    from codekavach.core.store.usage import read_notices  # noqa: PLC0415

    said = [(notice.code, notice.message) for notice in read_notices(paths.state_dir, core_id)]
    gaps = warning_notes(summary, settings)
    said += [(f"not_analysed_{number}", text) for number, text in enumerate(gaps, 1)]
    for _, message in said:
        log.append("log", {"level": "warning", "message": message})
    return [{"code": code, "message": message} for code, message in said]


def _render_reports(  # noqa: PLR0917 - the parts of one result
    job: ScanJob,
    project: Project,
    paths: ScanPaths,
    findings: Any,
    settings: Any,
    zero_leak: dict[str, Any],
    log: EventLog,
) -> int:
    """Render the reports every scan has ready; the number of formats asked for."""
    from codekavach.server.reports import available_formats, render  # noqa: PLC0415

    formats = [fmt for fmt in EAGER_FORMATS if fmt in available_formats(settings)]
    for fmt in formats:
        try:
            render(
                fmt,
                scan_json=paths.scan_json,
                state_dir=paths.state_dir,
                findings=findings,
                settings=job.state.report_settings(settings, project.tenant_id),
                out_dir=paths.reports,
                zero_leak=zero_leak,
                stem="report",
                project_name=project.name,
            )
        except Exception as error:  # noqa: BLE001 - a report can be rendered later on demand
            log.append("log", {"level": "warning", "message": f"{fmt} report not rendered: "
                               f"{type(error).__name__}"})  # fmt: skip
    return len(formats)


def _store(  # noqa: PLR0917 - the parts of one result
    job: ScanJob,
    outcome: Any,
    settings: Any,
    project: Project,
    paths: ScanPaths,
    progress: _Progress,
) -> None:
    state, log = job.state, progress.log
    core_id = str(outcome.scan.id)
    paths.scan_json.write_text(outcome.scan.model_dump_json(), encoding="utf-8")
    findings = read_findings(paths, core_id)
    summary = outcome.scan.summary
    counts = dict.fromkeys(SEVERITY_ORDER, 0)
    for finding in findings:
        counts[str(finding.severity.value)] = counts.get(str(finding.severity.value), 0) + 1
    with state.db.transaction() as session:
        row = session.get(ScanRow, job.scan_id)
        if row is None:
            return
        row.core_scan_id = core_id
        row.git_branch = outcome.scan.git_branch
        row.state_dir = str(paths.state_dir)
        row.counts = counts
        row.languages = [str(getattr(item, "value", item)) for item in outcome.scan.languages]
        row.files = int(getattr(summary, "files_scanned", 0) or 0) if summary else 0
        row.lines = int(getattr(summary, "lines_scanned", 0) or 0) if summary else 0
        for finding in findings:
            columns = finding_columns(finding)
            session.merge(FindingRow(scan_id=job.scan_id, tenant_id=row.tenant_id, **columns))
        session.flush()
        carried = carry_triage(session, row)
        milder = decisions.count_hits(session, row.project_id, findings)
    if carried:
        log.append(
            "log",
            {"level": "info",
             "message": f"{carried} unchanged finding{'s' if carried != 1 else ''} kept the "
             "reviewer's status from the previous scan"},
        )  # fmt: skip
    _log_milder(milder, log)
    _log_policy_withheld(outcome, paths, core_id, log)
    for finding in findings:
        log.append(
            "finding",
            {
                "id": str(finding.id),
                "severity": str(finding.severity.value),
                "title": finding.title,
                "candidate_ids": [str(item) for item in finding.provenance.candidate_ids],
            },
        )
    log.append(
        "stage", {"name": "privacy-check", "status": "started",
                  "label": STAGE_LABELS["privacy-check"]},
    )  # fmt: skip
    results = ScanResults(paths, core_id, settings)
    provider = settings.llm.selected_provider()[0] if settings.llm.enabled else None
    privacy = results.privacy_summary(
        level=str(outcome.scan.privacy_level.value)
        if outcome.scan.privacy_level
        else str(settings.privacy.level.value),
        provider=provider,
        model=None,
        terms_file=_terms_file(project, job, paths),
    )
    privacy_json = with_attestation(
        privacy, paths, core_id, settings, _terms_file(project, job, paths)
    )
    privacy_json["notices"] = _notices(paths, core_id, log, summary, settings)
    with state.db.transaction() as session:
        row = session.get(ScanRow, job.scan_id)
        if row is not None:
            row.privacy = privacy_json
            row.provider = provider or row.provider
            if not row.model and privacy.model:
                row.model = privacy.model
            notices.record_scan(
                session,
                row,
                budget_pct=settings.privacy.egress.aggregation_budget_pct,
                privacy_failures=progress.privacy_failures,
            )
            row.progress = 92
            row.stage = "report"
    log.append(
        "egress",
        {
            "payloads": privacy.payloads,
            "total": privacy.payloads,
            "sent": privacy.sent,
            "recorded": privacy.recorded,
            "blocked": privacy.blocked,
            "bytes": privacy.bytes_sent + privacy.bytes_recorded,
            "bytes_sent": privacy.bytes_sent,
            "secrets_checked": int(privacy.placeholders_by_type.get("secret", 0)),
            "terms_checked": int(privacy.zero_leak.get("checked", 0)),
            "terms_found": int(privacy.zero_leak.get("occurrences", 0)),
            "chain_ok": privacy.chain_ok,
            "chain_status": privacy.chain_status,
            "final": True,
        },
    )
    log.append(
        "stage",
        {"name": "privacy-check", "status": "completed",
         "label": _CHAIN_LABELS[privacy.chain_status],
         "count": privacy.chain_entries, "total": privacy.chain_entries},
    )  # fmt: skip
    log.append(
        "log",
        {"level": "error" if privacy.chain_ok is False else "info",
         "message": f"{_chain_words(privacy)}; "
         f"{privacy.payloads} payloads, {privacy.blocked} blocked; "
         f"{_zero_leak_words(privacy_json.get('zero_leak') or privacy.zero_leak)}"},
    )  # fmt: skip
    log.append("stage", {"name": "report", "status": "started", "label": STAGE_LABELS["report"]})
    count = _render_reports(job, project, paths, findings, settings, privacy.zero_leak, log)
    log.append(
        "stage",
        {"name": "report", "status": "completed", "label": "Reports ready",
         "count": count, "total": count},
    )  # fmt: skip
    log.append("progress", {"percent": 100, "message": f"{len(findings)} findings"})
