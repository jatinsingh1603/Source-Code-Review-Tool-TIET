"""One job of the GitHub App: ask GitHub what to scan, scan it, and publish the result.

Owning epic: E32.

The event only said where to look. What is scanned comes from GitHub when the job runs: the commit
a pull request has now, the commit it left its base at, and whether it comes from a fork. The two
commits are fetched here, in the process that holds the App's access, with a token that reads one
repository; the scan finds them in its workspace and never sees a token. The scan is an ordinary
one: it runs in the server's runner, with the server's policy, and is on the dashboard.

A check run says how the review ended, also when it did not finish: a required check that never
comes would be read as "not yet". Nothing is written with ``dry_run``, nor to a public repository
without ``public_repo_ack``.
"""

import hashlib
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from pydantic import BaseModel, ConfigDict, SecretStr, ValidationError
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from codekavach.core.log import get_logger
from codekavach.core.models.scan import Scan
from codekavach.integrations.github import repo_config
from codekavach.integrations.github.app import READ, WRITE
from codekavach.integrations.github.checks import create_check_run, create_failed_check
from codekavach.integrations.github.events import Commit, FullName, Task
from codekavach.integrations.github.findings import normalize_all
from codekavach.integrations.github.pull_request import publish
from codekavach.integrations.github.sync import confidential_terms, unmet
from codekavach.integrations.github.transport import GitHubClient, GitHubError
from codekavach.integrations.pull_report import build_report
from codekavach.integrations.store import StoredScan, failing_unread, stored_scan
from codekavach.server import audit
from codekavach.server.auth.dependencies import Principal
from codekavach.server.auth.sessions import PUBLIC_URL_ENV
from codekavach.server.db.models import FindingRow, JobRow, Project, ScanRow
from codekavach.server.db.tenancy import DEFAULT_TENANT
from codekavach.server.errors import ApiError
from codekavach.server.github_app import ACTOR, KIND, GitHubApp
from codekavach.server.jobs import queue
from codekavach.server.jobs.workspace import IntakeError, fetch_commits
from codekavach.server.reports import apply_statuses
from codekavach.server.results import ScanPaths, load_scan_settings, read_findings
from codekavach.server.schemas import ScanCreate
from codekavach.server.state import ServerState, new_id

if TYPE_CHECKING:
    pass

_log = get_logger("codekavach.server.jobs.github")
RENEW_SECONDS: Final = 30.0
POLL_SECONDS: Final = 0.5
# Of the scans the App made of one pull request or branch, and that sent nothing to a model.
KEPT_SCANS: Final = 10
MAX_PAGES: Final = 100
# These two let nothing leave the machine: a repository that asks for them gets no model review.
LOCAL_PROFILES: Final = frozenset({"airgapped", "offline"})


class _Answer(BaseModel):
    model_config = ConfigDict(frozen=True, extra="ignore", hide_input_in_errors=True)


class _Home(_Answer):
    full_name: FullName


class _Side(_Answer):
    sha: Commit
    repo: _Home | None = None


class _Pull(_Answer):
    state: str
    head: _Side
    base: _Side


class _CommitOf(_Answer):
    sha: Commit


class _Compared(_Answer):
    merge_base_commit: _CommitOf


class _Repository(_Answer):
    full_name: FullName
    default_branch: str
    visibility: str = ""
    private: bool = True


@dataclass(frozen=True)
class Target:
    """What is scanned."""

    repo: str
    commit: str
    branch: str  # what the scan is called on the dashboard; ``pull/N`` for a pull request
    public: bool
    pull: int | None = None
    base: str | None = None
    fork: bool = False


def run_task(app: GitHubApp, task: Task, job_id: str, worker: str) -> str:
    """Do ``task``; the final status of its job, or ``queued`` when the server stops first.

    Raises:
        GitHubError: GitHub refused something or could not be reached.
    """
    if task.kind == "schedule":
        return _schedule(app, job_id)
    if task.kind == "add":
        for repo in task.repositories:
            project_of(app.state, app.access.host, repo)
        return "completed"
    if task.kind in ("remove", "remove_all"):
        return "completed"  # accepting it ended what was queued; the results stay
    return _Review(app, task, job_id, worker).run()


def _schedule(app: GitHubApp, job_id: str) -> str:
    """Queue a scan of the default branch of every repository of the installation."""
    names: list[str] = []
    with app.access.connect(app.access.tokens.token(permissions={"metadata": "read"})) as client:
        for page in range(1, MAX_PAGES + 1):
            found = client.get_json("/installation/repositories", per_page=100, page=page)
            batch = found.get("repositories", [])
            names += [_read(_Home, item).full_name for item in batch if not item.get("archived")]
            if len(batch) < 100:
                break
    for repo in names:
        app.enqueue(Task("branch", (repo,)), name=f"{job_id}:{repo}")
    _log.info("github_schedule_queued", repositories=len(names))
    return "completed"


def _read[M: BaseModel](model: type[M], answer: Any) -> M:
    try:
        return model.model_validate(answer)
    except ValidationError:
        raise GitHubError("GitHub's answer could not be understood", code="gh_answer") from None


def _id_from(text: str) -> str:
    return "prj_" + hashlib.sha256(text.encode()).hexdigest()[:20]


def project_of(state: ServerState, host: str, repo: str) -> str:
    """The id of the project of ``repo`` in the default organisation, made when there is none.

    Two events of a new repository may ask at once, in two processes. Both would make the project
    with the same id, so the one that comes second finds the other's.
    """
    url = f"{host}/{repo}"
    known = select(Project.id).where(
        Project.source_type == "github",
        Project.tenant_id == DEFAULT_TENANT,
        func.lower(Project.source_url) == url.lower(),
    )
    own = _id_from(url.lower())
    try:
        with state.db.transaction() as session:
            found = session.scalars(known.order_by(Project.created_at)).first()
            if found is not None:
                return found
            while (taken := session.get(Project, own)) is not None:
                if (taken.source_url or "").lower() == url.lower():
                    return own  # made since the question above
                own = _id_from(own)  # somebody gave that project another address
            session.add(Project(id=own, name=repo[:128], source_type="github", source_url=url,
                                tenant_id=DEFAULT_TENANT, created_by=ACTOR,
                                description="Added by the GitHub App."))  # fmt: skip
    except IntegrityError:
        with state.db.transaction() as session:
            return session.scalars(known.order_by(Project.created_at)).one()
    return own


class _Review:
    """The scan of one commit, from the question what it is to its check run."""

    def __init__(self, app: GitHubApp, task: Task, job_id: str, worker: str) -> None:
        self.app = app
        self.access = app.access
        self.state = app.state
        self.task = task
        self.repo = task.repositories[0]
        self.job_id = job_id
        self.worker = worker
        self._renewed = time.monotonic()

    def run(self) -> str:
        """See ``run_task``."""
        with self.access.client(self.repo, READ) as client:
            target = self._target(client)
            if target is None:
                return "cancelled"  # closed or empty by now
            chosen = (
                repo_config.fetch(client, self.repo)
                if self.access.github.allow_repo_config
                else repo_config.RepoConfig()
            )
        scan_id = self._scan_of(target)
        if scan_id is None:
            try:
                scan_id = self._start(target, chosen)
            except (IntakeError, ApiError) as error:
                _log.warning("github_scan_not_started", error_code=error.code)
                self._publish_failure(target, error.code, None)
                return "failed"
        ended = self._wait(scan_id)
        if ended in ("queued", "cancelled"):
            return ended
        if ended != "completed":
            self._publish_failure(target, "the scan failed", scan_id)
            return "failed"
        self._publish(target, scan_id)
        self._forget_old_scans(scan_id, target)
        return "completed"

    # --- what ----------------------------------------------------------------------------

    def _target(self, client: GitHubClient) -> Target | None:
        home = _read(_Repository, client.get_json(f"/repos/{self.repo}"))
        self.repo = home.full_name
        public = home.visibility == "public" or not (home.visibility or home.private)
        if self.task.pull is None:
            branch = home.default_branch
            answer = client.request("GET", f"/repos/{self.repo}/commits/heads/{branch}",
                                    ok=(404, 409))  # fmt: skip
            if not answer.is_success:  # a repository without a commit
                return None
            return Target(self.repo, _read(_CommitOf, answer.json()).sha, branch, public)
        number = self.task.pull
        pull = _read(_Pull, client.get_json(f"/repos/{self.repo}/pulls/{number}"))
        if pull.state != "open":
            return None
        between = f"/repos/{self.repo}/compare/{pull.base.sha}...{pull.head.sha}"
        base = _read(_Compared, client.get_json(between, per_page=1)).merge_base_commit.sha
        # The repository of a fork may be gone; then the answer names none.
        fork = pull.head.repo is None or pull.head.repo.full_name.lower() != self.repo.lower()
        return Target(self.repo, pull.head.sha, f"pull/{number}", public, number, base, fork)

    def _scan_of(self, target: Target) -> str | None:
        """The scan that an earlier attempt of this job finished, for the same commit."""
        with self.state.db.transaction() as session:
            job = session.get(JobRow, self.job_id)
            done = (job.payload if job is not None else {}).get("scan") or {}
            row = session.get(ScanRow, done.get("id", ""))
            finished = row is not None and row.status == "completed"
        return str(done["id"]) if finished and done["commit"] == target.commit else None

    # --- scan ----------------------------------------------------------------------------

    def _model(self, target: Target, profile: str | None) -> dict[str, Any]:
        """Who reviews: the server's default provider, or nobody but the local engines."""
        defaults = self.state.get_settings()
        if (
            not self.access.github.app_model_review
            or target.fork
            or profile in LOCAL_PROFILES
            or not defaults.get("default_provider")
        ):
            return {"provider": "none", "privacy_level": "L0", "send": False}
        return {}

    def _start(self, target: Target, chosen: repo_config.RepoConfig) -> str:
        from codekavach.server.routers.scans import start_scan  # noqa: PLC0415 - imports the jobs

        scan_id: str = new_id("scn")
        paths = ScanPaths(Path(self.state.config.scans_dir / scan_id))
        try:
            fetch_commits(
                self.access.host, target.repo, paths.fetched, commit=target.commit,
                base=target.base, token=SecretStr(self.access.token(self.repo, READ)),
            )  # fmt: skip
            body = ScanCreate(
                mode="diff" if target.base else "full", diff_ref=target.base,
                **self._model(target, chosen.profile),
            )  # fmt: skip
            principal = Principal(user_id=ACTOR, username=ACTOR, role="developer", token="")
            options = {
                "fetched": True,
                "branch": target.branch,
                "repository_settings": chosen.as_settings(),
            }
            project_id = project_of(self.state, self.access.host, target.repo)
            with self.state.db.transaction() as session:
                project = session.get_one(Project, project_id)
                job = session.get(JobRow, self.job_id)
                if job is not None:
                    done = {"id": scan_id, "commit": target.commit}
                    job.payload = {**job.payload, "scan": done}
                start_scan(self.state, session, project, body, principal, "github",
                           scan_id=scan_id, options=options)  # fmt: skip
        except BaseException:
            shutil.rmtree(paths.workspace, ignore_errors=True)
            raise
        log = self.state.hub.log(scan_id)
        for name in chosen.refused:
            log.append("log", {"level": "warning", "message": f"{repo_config.PATH}: {name} was "
                               "refused; it may set include, exclude, profile and "
                               "fail_on"})  # fmt: skip
        return scan_id

    def _held(self) -> bool:
        """Whether this worker still has the job and nobody ended it; renews the lease in time."""
        with self.state.db.transaction() as session:
            if time.monotonic() - self._renewed >= RENEW_SECONDS:
                self._renewed = time.monotonic()
                if not queue.renew(session, self.job_id, self.worker):
                    return False
            job = session.get(JobRow, self.job_id)
            return job is not None and not job.cancel_requested and job.lease_owner == self.worker

    def _wait(self, scan_id: str) -> str:
        """Wait for the scan: its final status, or ``queued`` when the server stops."""
        while True:
            with self.state.db.transaction() as session:
                row = session.get(ScanRow, scan_id)
                status = row.status if row is not None else "cancelled"
            if self.app.halt.is_set():
                self.state.runner.cancel(scan_id)
                return "queued"
            if not self._held():
                self.state.runner.cancel(scan_id)
                return "cancelled"
            if status in queue.FINAL:
                return status
            self.app.halt.wait(POLL_SECONDS)

    # --- publish -------------------------------------------------------------------------

    def _may_write(self, target: Target, scan_id: str | None) -> bool:
        gh = self.access.github
        reason = None
        if gh.dry_run:
            reason = "integrations.github.dry_run is on"
        elif target.public and not gh.public_repo_ack:
            reason = "the repository is public and integrations.github.public_repo_ack is off"
        if reason and scan_id:
            self.state.hub.log(scan_id).append(
                "log", {"level": "warning", "message": f"Nothing was written to GitHub: {reason}"}
            )
        if reason:
            _log.warning("github_not_published", reason=reason)
        return reason is None

    @staticmethod
    def _details(scan_id: str | None) -> str | None:
        """The scan on the dashboard, when the operator says where people open it."""
        base = os.environ.get(PUBLIC_URL_ENV, "").strip().rstrip("/")
        return f"{base}/scans/{scan_id}" if base and scan_id else None

    def _publish_failure(self, target: Target, why: str, scan_id: str | None) -> None:
        if not self._may_write(target, scan_id):
            return
        summary = (
            f"The review of this commit did not finish ({why}), so nothing is known about it. "
            "Run the check again; the log is in CodeKavach."
        )
        with self.access.client(self.repo, WRITE) as client:
            create_failed_check(client, target.repo, target.commit, summary,
                                details_url=self._details(scan_id))  # fmt: skip
        self._record(target, scan_id, {"conclusion": "failure", "reason": why})

    def _stored(self, scan_id: str) -> tuple[StoredScan, Any, ScanPaths]:
        """The scan with what people decided on the server, and the settings it ran with."""
        with self.state.db.transaction() as session:
            row = session.get_one(ScanRow, scan_id)
            paths, core_id = ScanPaths(Path(str(row.workspace))), str(row.core_scan_id)
            statuses = {
                str(finding.id): str(finding.status)
                for finding in session.scalars(
                    select(FindingRow).where(FindingRow.scan_id == scan_id)
                )
            }
        record = Scan.model_validate_json(paths.scan_json.read_bytes())
        findings = apply_statuses(read_findings(paths, core_id), statuses)
        settings = load_scan_settings(paths, self.state.config.home_dir, self.state.passphrase_env)
        source = paths.source
        stored = stored_scan(record, findings, paths.state_dir, source.resolve(), directory=None,
                             paths_from=source)  # fmt: skip
        return stored, settings, paths

    def _publish(self, target: Target, scan_id: str) -> None:
        if not self._may_write(target, scan_id):
            return
        gh = self.access.github
        stored, settings, paths = self._stored(scan_id)
        views = normalize_all(stored.findings)
        with self.access.client(self.repo, WRITE) as client:
            if target.pull is None or not gh.app_comments:
                # Counts only: what a finding says is on the dashboard.
                fail_on = str(getattr(settings.scan.fail_on, "value", settings.scan.fail_on))
                written = create_check_run(
                    client, target.repo, target.commit, views, annotate=(),
                    fail_on=fail_on, failed_stages=stored.failed_stages,
                    unread=failing_unread(stored.unread_changed, stored.fail_on_unread, fail_on),
                    failed_checks=unmet(settings, stored.state_dir, stored.scan_id),
                    without_rules=stored.without_rules, details_url=self._details(scan_id),
                )  # fmt: skip
                self._record(target, scan_id, {"check": written.get("id"),
                                               "skipped": written["skipped"]})  # fmt: skip
                return
            detail = gh.review_detail
            if detail == "auto":
                detail = "minimal" if target.public else gh.detail_level
            report = build_report(
                stored, views, settings=settings, repository=target.repo, pull=target.pull,
                head_sha=target.commit, root=paths.source, directory=None,
                detail="full" if detail == "full" else "minimal",
            )  # fmt: skip
            terms = (
                *confidential_terms(settings, paths.source),
                *self.access.settings.privacy.domain_terms,
            )
            result = publish(
                report, client, dry_run=False, max_comments=gh.max_review_comments,
                protected=terms if target.public else (), details_url=self._details(scan_id),
            )  # fmt: skip
        if result["status"] == "partial":
            raise GitHubError("the rate limit was reached", code="gh_rate_limited")
        shown = {"status", "gate", "created", "updated", "settled"}
        self._record(target, scan_id, {k: v for k, v in result.items() if k in shown})

    def _record(self, target: Target, scan_id: str | None, detail: dict[str, Any]) -> None:
        audit.record(
            self.state.db, actor=ACTOR, action="github.publish", client="github",
            resource=target.repo,
            detail={"scan": scan_id, "pull": target.pull, "commit": target.commit, **detail},
        )  # fmt: skip

    def _forget_old_scans(self, scan_id: str, target: Target) -> None:
        """Remove all but the newest scans of this branch, each of which holds a copy of the code.

        A scan that sent code to a model stays, with its ledger, and so does one a person
        worked on.
        """
        with self.state.db.transaction() as session:
            project_id = session.get_one(ScanRow, scan_id).project_id
            old = session.scalars(
                select(ScanRow)
                .where(
                    ScanRow.project_id == project_id, ScanRow.created_by == ACTOR,
                    ScanRow.git_branch == target.branch, ScanRow.status.in_(queue.FINAL),
                )
                .order_by(ScanRow.created_at.desc())
                .offset(KEPT_SCANS)
            ).all()  # fmt: skip
            for row in old:
                if row.send or row.triage_updated_at is not None:
                    continue
                shutil.rmtree(str(row.workspace), ignore_errors=True)
                self.state.hub.forget(row.id)
                session.delete(row)


__all__ = ["KIND", "Target", "run_task"]
