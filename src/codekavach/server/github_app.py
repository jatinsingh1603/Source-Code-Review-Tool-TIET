"""The GitHub App of the server: what it needs, what it accepts and when it works.

Owning epic: E32.

``GitHubApp`` exists when an operator configured one (``integrations.github.app_id``) and lives in
the process that serves the API, never in ``ServerState``: a scan that runs in a child process
gets the state, and must not get what opens the client's repositories. The private key and the
webhook secret are read once, and a variable that held one is taken out of the environment before
any child process can inherit it. ``app_auth.Signer`` keeps the key out of this process as well.

``accept`` verifies nothing (the route did) and does nothing but record a job of the kind
``github``, so GitHub gets its answer at once. ``app_max_concurrent_scans`` threads lease these
jobs from the database and run them (``jobs.github``), each as an ordinary scan of a project of
the default organisation. One more thread keeps the schedule.
"""

import hashlib
import json
import os
import platform
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Final

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from codekavach.config.cron import Cron
from codekavach.config.keys import resolve_secret
from codekavach.core.log import get_logger
from codekavach.integrations.github.app import verify_webhook_signature
from codekavach.integrations.github.app_auth import InstallationTokens, Signer
from codekavach.integrations.github.events import REPLAY_WINDOW, Task, dispatch, is_replay
from codekavach.integrations.github.transport import DEFAULT_API_URL, GitHubClient, GitHubError
from codekavach.server import audit
from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import JobRow, utcnow
from codekavach.server.db.tenancy import DEFAULT_TENANT
from codekavach.server.jobs import queue

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

    from codekavach.server.state import ServerState

_log = get_logger("codekavach.server.github_app")
KIND: Final = "github"
ACTOR: Final = "github-app"
POLL_SECONDS: Final = 1.0
KEPT_JOBS: Final = timedelta(days=7)
PURGE_EVERY: Final = 3600.0
RETRY_AFTER: Final = 60  # seconds, times the attempt, after GitHub could not be reached
RETRIED: Final = frozenset({"gh_network", "gh_rate_limited", "gh_http"})

type Connect = Callable[[str | None], GitHubClient]


@dataclass(frozen=True)
class AppAccess:
    """What the App may ask of GitHub, and with which settings it writes there."""

    settings: Any  # the operator's settings as a whole
    tokens: InstallationTokens
    connect: Connect

    @property
    def github(self) -> Any:
        """``integrations.github``."""
        return self.settings.integrations.github

    @property
    def host(self) -> str:
        """Where the repositories are cloned from."""
        api = str(self.github.api_url).rstrip("/")
        return "https://github.com" if api == DEFAULT_API_URL else api.removesuffix("/api/v3")

    def token(self, repo: str, permissions: dict[str, str]) -> str:
        """A token that opens this repository only, for these permissions only."""
        return self.tokens.token(repositories=(repo.split("/")[1],), permissions=permissions)

    @contextmanager
    def client(self, repo: str, permissions: dict[str, str]) -> Iterator[GitHubClient]:
        """A client with such a token."""
        with self.connect(self.token(repo, permissions)) as client:
            yield client


def _take_secret(reference: str) -> str:
    """The value behind ``reference``, whose variable no child process shall inherit."""
    value = resolve_secret(reference).get_secret_value()
    scheme, _, name = reference.partition(":")
    if scheme == "env":
        os.environ.pop(name, None)
    return value


class GitHubApp:
    """Accepts deliveries, runs their jobs and keeps the schedule."""

    def __init__(
        self,
        state: "ServerState",
        access: AppAccess,
        secret: str,
        *,
        now: Callable[[], datetime] = utcnow,
    ) -> None:
        self.state = state
        self.access = access
        self._secret = secret
        self._now = now
        self.halt = threading.Event()
        self._threads: list[threading.Thread] = []

    @classmethod
    def of(
        cls,
        state: "ServerState",
        *,
        signer: Signer | None = None,
        connect: Connect | None = None,
    ) -> "GitHubApp | None":
        """The App the operator configured, or ``None``.

        Raises:
            ConfigError: a secret reference names nothing.
            GitHubError: the private key cannot be used.
        """
        from codekavach.server.routers.platform import server_settings  # noqa: PLC0415

        settings = server_settings(state)
        gh = settings.integrations.github
        if gh.app_id is None:
            return None
        if not gh.enabled:
            _log.warning("github_app_off", hint="integrations.github.enabled is false")
            return None
        api_url = str(gh.api_url)
        dial = connect or (lambda token: GitHubClient(token, api_url=api_url))
        if signer is None and state.config.job_mode == "local":
            _log.warning(
                "github_app_key_beside_scans",
                hint="one process holds the App's key and parses code; see job mode queue in "
                "docs/deployment/github-app.md",
            )
        key = signer or _take_secret(gh.app_private_key).encode()
        tokens = InstallationTokens(str(gh.app_id), key, gh.installation_id, client_factory=dial)
        _log.info("github_app_ready", dry_run=gh.dry_run, schedule=gh.schedule_cron or "none")
        return cls(state, AppAccess(settings, tokens, dial), _take_secret(gh.webhook_secret))

    # --- deliveries ----------------------------------------------------------------------

    def signed(self, body: bytes, signature: str | None) -> bool:
        """Whether GitHub sent ``body``."""
        return verify_webhook_signature(body, signature, self._secret)

    def accept(self, name: str, delivery: str, body: bytes) -> str:
        """Record what a signed delivery asks for: ``queued``, ``ignored`` or ``duplicate``.

        Raises:
            ValueError: the body is not JSON.
        """
        try:
            payload = json.loads(body)
        except RecursionError:
            raise ValueError("nested too deeply") from None
        task = dispatch(name, payload, installation=self.access.github.installation_id)
        if not isinstance(task, Task):
            _log.info("github_event_ignored", reason=task.reason)
            return "ignored"
        if not self.enqueue(task, name=f"delivery:{delivery}", priority=1):
            return "duplicate"
        audit.record(
            self.state.db, actor=ACTOR, action="github.webhook", client="github",
            resource=", ".join(task.repositories)[:200],
            detail={"event": name, "task": task.kind, "pull": task.pull},
        )  # fmt: skip
        return "queued"

    def enqueue(self, task: Task, *, name: str, priority: int = 0) -> bool:
        """Queue ``task`` once per ``name``; ``False`` when it was queued within the hour.

        A newer event for a pull request ends the work on the older one.
        """
        job_id = "gh_" + hashlib.sha256(name.encode()).hexdigest()[:32]
        try:
            with self.state.db.transaction() as session:
                before = session.get(JobRow, job_id)
                if before is not None:
                    active = before.status not in queue.FINAL
                    if active or is_replay(as_utc(before.created_at), self._now()):
                        return False
                    session.delete(before)
                    session.flush()
                self._supersede(session, task)
                job = queue.enqueue(session, KIND, {"task": task.as_payload()},
                                    tenant=DEFAULT_TENANT, priority=priority,
                                    job_id=job_id)  # fmt: skip
                job.created_at = self._now()
        except IntegrityError:  # the same delivery, in another process of the server
            return False
        return True

    @staticmethod
    def _supersede(session: "Session", task: Task) -> None:
        """End what the new task makes pointless."""
        if task.kind in ("add", "schedule"):
            return
        active = select(JobRow).where(JobRow.kind == KIND, JobRow.status.in_(("queued", "running")))
        for job in session.scalars(active).all():
            old = Task.of_payload(job.payload["task"])
            same = old.kind == task.kind and old.repositories == task.repositories
            if task.kind == "pull_request":
                ends = same and old.pull == task.pull
            elif task.kind == "branch":
                ends = same and job.status == "queued"  # a scan of the branch may finish
            else:
                gone = task.kind == "remove_all" or set(old.repositories) <= set(task.repositories)
                ends = gone and old.kind in ("pull_request", "branch")
            if ends:
                queue.request_cancel(session, job.id)

    # --- work ----------------------------------------------------------------------------

    def start(self) -> None:
        """Start the workers and, with a schedule, the thread that keeps it."""
        gh = self.access.github
        targets: list[Callable[[], None]] = [self._work] * gh.app_max_concurrent_scans
        if gh.schedule_cron:
            targets.append(self._keep_schedule)
        for number, target in enumerate(targets):
            thread = threading.Thread(target=target, name=f"codekavach-github-{number}",
                                      daemon=True)  # fmt: skip
            thread.start()
            self._threads.append(thread)

    def stop(self, timeout: float = 10.0) -> None:
        """Stop; a job that is not finished goes back to the queue."""
        self.halt.set()
        until = time.monotonic() + timeout
        for thread in self._threads:
            thread.join(max(0.0, until - time.monotonic()))

    def _work(self) -> None:
        worker = f"{platform.node()}:{os.getpid()}:{threading.current_thread().name}"[:64]
        purge_at = 0.0
        while not self.halt.is_set():
            try:
                if time.monotonic() >= purge_at:
                    purge_at = time.monotonic() + PURGE_EVERY
                    self.purge()
                ran = self.run_one(worker)
            except Exception as error:  # noqa: BLE001 - the worker outlives a database that is away
                _log.error("github_worker_failed", error_type=type(error).__name__)
                ran = False
            if not ran:
                self.halt.wait(POLL_SECONDS)

    def run_one(self, worker: str) -> bool:
        """Lease and run one job; ``False`` when there is none."""
        from codekavach.server.jobs.github import run_task  # noqa: PLC0415

        with self.state.db.transaction() as session:
            queue.reap_expired_leases(session)
            job = queue.lease(session, worker, (KIND,))
            if job is None:
                return False
            job_id, attempt, payload = job.id, job.attempts or 1, dict(job.payload)
        status, code = "failed", None
        try:
            status = run_task(self, Task.of_payload(payload["task"]), job_id, worker)
        except GitHubError as error:
            code = error.code
            if code in RETRIED:
                # The lease runs out without a worker, and the queue gives the job to one again.
                with self.state.db.transaction() as session:
                    queue.renew(session, job_id, worker, RETRY_AFTER * attempt)
                _log.warning("github_job_waits", error_code=code, attempt=attempt)
                return True
            _log.warning("github_job_failed", error_code=code, status=error.status)
        except Exception as error:  # noqa: BLE001 - recorded on the job, the worker carries on
            code = type(error).__name__
            _log.warning("github_job_failed", error_type=code)
        with self.state.db.transaction() as session:
            if status == "queued":  # the server stops; this run does not count
                held = session.get(JobRow, job_id)
                if held is not None and held.lease_owner == worker:
                    held.status, held.attempts = "queued", max(0, attempt - 1)
                    held.lease_owner = held.lease_expires_at = None
            else:
                queue.finish(session, job_id, worker, status, code and code[:48])
        return True

    def purge(self) -> None:
        """Forget jobs that ended a week ago; a delivery counts as new after an hour anyway."""
        before = self._now() - max(KEPT_JOBS, REPLAY_WINDOW)
        with self.state.db.transaction() as session:
            session.execute(
                delete(JobRow).where(
                    JobRow.kind == KIND, JobRow.status.in_(queue.FINAL),
                    JobRow.finished_at < before,
                )
            )  # fmt: skip

    # --- the schedule --------------------------------------------------------------------

    def _keep_schedule(self) -> None:
        cron = Cron.parse(self.access.github.schedule_cron)
        due = cron.after(self._now())
        while not self.halt.wait(min(30.0, max(0.0, (due - self._now()).total_seconds()))):
            if self._now() < due:
                continue
            try:
                self.enqueue(Task("schedule"), name=f"schedule:{due.isoformat()}")
            except Exception as error:  # noqa: BLE001 - the next time comes
                _log.error("github_schedule_failed", error_type=type(error).__name__)
            due = cron.after(self._now())
