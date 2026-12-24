"""The GitHub App from a signed event to the check run on the commit (#276).

The repositories are real and come over HTTP from ``git http-backend``; GitHub's API is the fake.
"""

import hashlib
import hmac
import json
import os
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import select

from codekavach.config import ConfigError
from codekavach.integrations.github.events import Task
from codekavach.integrations.github.transport import GitHubError
from codekavach.risk.egress_gate import FailedCheck
from codekavach.server import github_app
from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import AuditEvent, FindingRow, JobRow, Project, ScanRow, utcnow
from codekavach.server.github_app import AppAccess, GitHubApp
from codekavach.server.jobs.worker import run_worker
from codekavach.server.results import ScanPaths
from codekavach.server.state import ServerState
from tests.support.git_http import serve
from tests.support.github_fake import FakeGitHub, FakePullRequest
from tests.support.server import ADMIN_PASSWORD

pytestmark = [pytest.mark.integration, pytest.mark.allow_hosts(["127.0.0.1"])]
HOOK = "/api/v1/webhooks/github"
SECRET = "webhook-secret-of-the-test"  # pragma: allowlist secret
PREFIX = "CODEKAVACH_INTEGRATIONS__GITHUB__"
OLD = "import os\n\n\ndef old(name):\n    os.system('ls ' + name)\n"
NEW = "\n\ndef new(host):\n    os.system('ping ' + host)\n"
CLEAN = "def fine():\n    return 1\n"
WAIT = 120.0


@pytest.fixture(scope="session")
def pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


def git(root: Path, *arguments: str) -> str:
    identity = ("-c", "user.name=t", "-c", "user.email=t@example.invalid")
    done = subprocess.run(
        ["git", "-C", str(root), *identity, *arguments],  # noqa: S607
        check=True, capture_output=True, text=True,
    )  # fmt: skip
    return done.stdout.strip()


@dataclass
class Repository:
    """``o/r`` with a base that has a flaw and a pull request that adds another."""

    root: Path
    base: str
    head: str

    @classmethod
    def create(cls, parent: Path) -> "Repository":
        root = parent / "o" / "r"
        root.mkdir(parents=True)
        git(root, "init", "-q", "-b", "main")
        (root / "app.py").write_text(OLD, encoding="utf-8")
        base = cls._commit(root, "base")
        git(root, "checkout", "-q", "-b", "topic")
        (root / "app.py").write_text(OLD + NEW, encoding="utf-8")
        return cls(root, base, cls._commit(root, "change"))

    @staticmethod
    def _commit(root: Path, message: str) -> str:
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", message)
        return git(root, "rev-parse", "HEAD")

    def push(self, text: str) -> str:
        """Another commit on the pull request's branch."""
        (self.root / "app.py").write_text(text, encoding="utf-8")
        self.head = self._commit(self.root, "more")
        return self.head


@dataclass
class Deployment:
    """A server with an App, and everything around it."""

    client: TestClient
    fake: FakeGitHub
    repository: Repository
    headers: list[str]  # the Authorization headers git sent
    sent: int = field(default=0)

    @property
    def app(self) -> GitHubApp:
        found: GitHubApp = self.client.app.state.github_app  # type: ignore[attr-defined]
        return found

    def rows(self, model: Any) -> list[Any]:
        with self.app.state.db.transaction() as session:
            found: list[Any] = list(session.scalars(select(model)))
            session.expunge_all()
            return found

    def deliver(self, name: str, payload: dict[str, Any], delivery: str | None = None) -> Any:
        self.sent += 1
        body = json.dumps({"installation": {"id": 9}, **payload}).encode()
        signature = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
        return self.client.post(
            HOOK, content=body,
            headers={
                "X-GitHub-Event": name,
                "X-GitHub-Delivery": delivery or f"delivery-{self.sent}",
                "X-Hub-Signature-256": f"sha256={signature}",
                "Content-Type": "application/json",
            },
        )  # fmt: skip

    def pull(self, action: str = "opened", delivery: str | None = None) -> Any:
        head = {"sha": self.repository.head}
        repository = {"full_name": "o/r"}
        return self.deliver(
            "pull_request",
            {"action": action, "pull_request": {"number": 7, "head": head},
             "repository": repository},
            delivery,
        )  # fmt: skip

    def push(self) -> Any:
        repository = {"full_name": "o/r", "default_branch": "main"}
        return self.deliver("push", {"ref": "refs/heads/main", "after": self.repository.base,
                                     "repository": repository})  # fmt: skip

    def settle(self) -> list[str]:
        """Wait until nothing is queued or running; the status of every job."""
        until = time.monotonic() + WAIT
        while time.monotonic() < until:
            jobs = sorted(self.rows(JobRow), key=lambda job: str(job.created_at))
            if all(job.status in ("completed", "failed", "cancelled") for job in jobs):
                return [job.status for job in jobs]
            time.sleep(0.1)
        raise AssertionError([(job.status, job.error_code) for job in self.rows(JobRow)])


type Deploy = Callable[..., Deployment]


@pytest.fixture
def deploy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pem: str) -> Iterator[Deploy]:
    """Starts servers whose App works on a repository of the test."""
    opened: list[Any] = []

    def start(*, settings: dict[str, str] | None = None, visibility: str = "private",
              config_file: str | None = None, fork: bool = False,
              job_mode: str = "local") -> Deployment:  # fmt: skip
        repository = Repository.create(tmp_path / "git")
        served = serve(tmp_path / "git")
        address, headers = served.__enter__()
        opened.append(lambda: served.__exit__(None, None, None))
        monkeypatch.setattr(AppAccess, "host", property(lambda _self: address))
        monkeypatch.setenv("TEST_APP_KEY", pem)
        monkeypatch.setenv("TEST_APP_HOOK", SECRET)
        values = {
            "ENABLED": "true", "DRY_RUN": "false", "APP_ID": "42", "INSTALLATION_ID": "9",
            "APP_PRIVATE_KEY": "env:TEST_APP_KEY", "WEBHOOK_SECRET": "env:TEST_APP_HOOK",
            **(settings or {}),
        }  # fmt: skip
        for name, value in values.items():
            monkeypatch.setenv(PREFIX + name, value)
        monkeypatch.setenv("CODEKAVACH_PUBLIC_URL", "https://review.example.com")
        fake = FakeGitHub(visibility=visibility)
        patch = "@@ -3,3 +3,7 @@\n \n def old(name):\n     os.system('ls ' + name)\n" + "".join(
            f"+{line}\n" for line in NEW.splitlines()
        )
        fake.pull = FakePullRequest(repository.head, {"app.py": patch})
        fake.pull.base, fake.pull.fork = repository.base, fork
        fake.branch_head, fake.config_file = repository.base, config_file
        server = ServerConfig(data_dir=tmp_path / "data", ui_dir=None, workers=1,
                              admin_password=ADMIN_PASSWORD, job_mode=job_mode,
                              force_password_change=False)  # fmt: skip
        client = TestClient(create_app(server, github_connect=lambda _token: fake.client()))
        client.__enter__()
        opened.append(lambda: client.__exit__(None, None, None))
        return Deployment(client, fake, repository, headers)

    yield start
    for close in reversed(opened):
        close()


def test_a_pull_request_is_scanned_and_gets_its_check_and_its_comment(deploy: Deploy) -> None:
    server = deploy()
    answer = server.pull()
    assert (answer.status_code, answer.json()) == (202, {"ok": True, "status": "queued"})
    assert server.settle() == ["completed"]

    (scan,) = server.rows(ScanRow)
    assert (scan.status, scan.base_ref, scan.git_branch) == (
        "completed", server.repository.base, "pull/7",
    )  # fmt: skip
    assert (scan.provider, scan.send, scan.created_by) == ("none", False, "github-app")
    (project,) = server.rows(Project)
    assert (project.source_type, project.name, project.tenant_id) == (
        "github",
        "o/r",
        "tenant_default",
    )
    assert project.source_url is not None and project.source_url.endswith("/o/r")

    # The flaw the change added is commented on; the one the base has does not count.
    pull = server.fake.pull
    assert pull is not None
    assert [thread["path"] for thread in pull.threads] == ["app.py"]
    assert pull.threads[0]["line"] == 9
    (check,) = server.fake.check_runs
    assert (check["head_sha"], check["conclusion"]) == (server.repository.head, "failure")
    assert check["details_url"] == f"https://review.example.com/scans/{scan.id}"

    # Tokens open this repository only; the one that reads does not write, and the other way round.
    assert {json.dumps(scope, sort_keys=True) for scope in server.fake.tokens} == {
        json.dumps({"repositories": ["r"], "permissions": permissions}, sort_keys=True)
        for permissions in (
            {"contents": "read", "metadata": "read", "pull_requests": "read"},
            {"checks": "write", "metadata": "read", "pull_requests": "write"},
        )
    }
    assert all(header.startswith("Basic ") for header in server.headers)
    # Neither the token nor the address of the clone stays beside the code.
    workspace = Path(str(scan.workspace))
    kept = b"".join(p.read_bytes() for p in workspace.rglob("*") if p.is_file())
    assert b"ghs_" not in kept and server.app.access.host.encode() not in kept
    actions = [event.action for event in server.rows(AuditEvent)]
    assert {"github.webhook", "github.publish"} <= set(actions)


def test_what_a_reviewer_decided_on_the_server_counts_on_the_pull_request(deploy: Deploy) -> None:
    server = deploy()
    server.push()
    server.pull()
    assert server.settle() == ["completed", "completed"]
    assert len(server.rows(Project)) == 1
    with server.app.state.db.transaction() as session:
        for row in session.scalars(select(FindingRow)):
            row.status, row.updated_at = "false_positive", utcnow()
    server.repository.push(OLD + NEW + "\n# a remark\n")
    assert server.fake.pull is not None
    server.fake.pull.head = server.repository.head
    server.pull("synchronize")
    assert server.settle()[-1] == "completed"
    assert server.fake.check_runs[-1]["conclusion"] == "success"
    assert server.fake.pull.threads[0]["isResolved"]


def test_a_push_scans_the_default_branch_and_says_only_how_many(deploy: Deploy) -> None:
    server = deploy()
    assert server.push().json()["status"] == "queued"
    assert server.settle() == ["completed"]
    (scan,) = server.rows(ScanRow)
    assert (scan.git_branch, scan.base_ref, scan.base_scan_id) == ("main", None, None)
    (check,) = server.fake.check_runs
    assert (check["head_sha"], check["conclusion"]) == (server.repository.base, "failure")
    assert check["output"]["annotations"] == [] and "os.system" not in json.dumps(check)


def test_the_same_delivery_and_events_without_work_start_nothing(deploy: Deploy) -> None:
    server = deploy()
    assert server.pull(delivery="one").json()["status"] == "queued"
    assert server.pull(delivery="one").json()["status"] == "duplicate"
    assert server.deliver("ping", {"zen": "x"}).json()["status"] == "ignored"
    assert server.deliver("star", {"action": "created"}).json()["status"] == "ignored"
    other = {"action": "deleted", "installation": {"id": 10}}
    assert server.deliver("installation", other).json()["status"] == "ignored"
    server.settle()
    assert len(server.rows(JobRow)) == len(server.rows(ScanRow)) == 1
    # After an hour the same event may be sent again on purpose.
    with server.app.state.db.transaction() as session:
        for job in session.scalars(select(JobRow)):
            job.created_at = utcnow() - timedelta(hours=1, seconds=1)
    assert server.pull(delivery="one").json()["status"] == "queued"
    server.settle()


def test_a_newer_commit_ends_the_work_on_the_older_one(deploy: Deploy) -> None:
    server = deploy(settings={"APP_MAX_CONCURRENT_SCANS": "1"})
    server.pull()
    server.pull("synchronize")
    server.pull("synchronize")
    states = server.settle()
    assert states[-1] == "completed" and states[1] == "cancelled"
    assert len({check["head_sha"] for check in server.fake.check_runs}) == 1


def test_a_closed_pull_request_is_not_scanned(deploy: Deploy) -> None:
    server = deploy()
    assert server.fake.pull is not None
    server.fake.pull.state = "closed"
    server.pull()
    assert server.settle() == ["cancelled"]
    assert server.rows(ScanRow) == [] and server.fake.check_runs == []


def test_a_scan_that_cannot_run_is_a_failed_check_not_a_missing_one(deploy: Deploy) -> None:
    server = deploy()
    assert server.fake.pull is not None
    server.fake.pull.head = "b" * 40  # GitHub names a commit that cannot be fetched
    server.pull()
    assert server.settle() == ["failed"]
    (check,) = server.fake.check_runs
    assert (check["head_sha"], check["conclusion"]) == ("b" * 40, "failure")
    assert "git_fetch_failed" in check["output"]["summary"]
    assert server.rows(ScanRow) == []
    assert not list(server.app.state.config.scans_dir.iterdir())


def test_dry_run_scans_and_writes_nothing(deploy: Deploy) -> None:
    server = deploy(settings={"DRY_RUN": "true"})
    server.pull()
    assert server.settle() == ["completed"]
    assert [scan.status for scan in server.rows(ScanRow)] == ["completed"]
    writes = {path for _, path in server.fake.writes() if not path.endswith("/access_tokens")}
    assert writes == set()


def test_a_public_repository_gets_nothing_unless_the_operator_accepts_it(deploy: Deploy) -> None:
    server = deploy(visibility="public")
    server.pull()
    assert server.settle() == ["completed"]
    assert server.fake.check_runs == [] and server.fake.pull is not None
    assert server.fake.pull.threads == server.fake.pull.comments == []


def test_a_public_repository_gets_the_minimum(deploy: Deploy) -> None:
    server = deploy(visibility="public", settings={"PUBLIC_REPO_ACK": "true"})
    server.pull()
    assert server.settle() == ["completed"]
    assert server.fake.pull is not None
    (thread,) = server.fake.pull.threads
    assert "Impact" not in thread["said"][0]["body"]


def test_without_comments_there_is_the_check_only(deploy: Deploy) -> None:
    server = deploy(settings={"APP_COMMENTS": "false"})
    server.pull()
    assert server.settle() == ["completed"]
    assert server.fake.pull is not None
    assert server.fake.pull.threads == server.fake.pull.comments == []
    (check,) = server.fake.check_runs
    assert check["conclusion"] == "failure" and check["output"]["annotations"] == []


@pytest.mark.parametrize("comments", ["true", "false"])
def test_a_changed_file_that_nobody_can_read_fails_the_check(deploy: Deploy, comments: str) -> None:
    server = deploy(settings={"APP_COMMENTS": comments})
    (server.repository.root / "hidden.py").write_text("# \0\n" + NEW, encoding="utf-8")
    assert server.fake.pull is not None
    server.fake.pull.head = server.repository.push(OLD)
    server.pull()
    assert server.settle() == ["completed"]
    check = server.fake.check_runs[-1]
    assert check["conclusion"] == "failure"
    assert "1 source file(s) of this change could not be read" in check["output"]["summary"]


@pytest.mark.parametrize("comments", ["true", "false"])
def test_a_gate_on_the_egress_ledger_that_is_not_met_fails_the_check(
    deploy: Deploy, monkeypatch: pytest.MonkeyPatch, comments: str
) -> None:
    unmet = FailedCheck("payloads_blocked", "the egress guard blocked 1 payload(s)")
    monkeypatch.setattr("codekavach.risk.egress_gate.failed_checks", lambda *_, **__: (unmet,))
    server = deploy(settings={"APP_COMMENTS": comments}, config_file="fail_on: critical\n")
    assert server.fake.pull is not None
    server.fake.pull.head = server.repository.push(OLD + "\n\nSAFE = 1\n")
    server.pull()
    assert server.settle() == ["completed"]
    (check,) = server.fake.check_runs
    assert check["conclusion"] == "failure"
    assert "blocked 1 payload" in check["output"]["summary"]


@pytest.mark.parametrize(
    ("fork", "chosen", "provider"),
    [(False, None, "mock"), (True, None, "none"), (False, "profile: airgapped\n", "none")],
)
def test_a_model_reviews_only_when_the_operator_wants_it_and_never_a_fork(
    deploy: Deploy, fork: bool, chosen: str | None, provider: str
) -> None:
    server = deploy(settings={"APP_MODEL_REVIEW": "true"}, fork=fork, config_file=chosen)
    server.app.state.put_settings({"default_provider": "mock"})
    server.pull()
    assert server.settle() == ["completed"]
    (scan,) = server.rows(ScanRow)
    assert (scan.status, scan.provider) == ("completed", provider)


def test_the_repository_chooses_what_is_read_and_what_fails(deploy: Deploy) -> None:
    text = "fail_on: none\nexclude: ['app.py']\nllm: {default_provider: openai}\n"
    server = deploy(config_file=text)
    server.push()
    assert server.settle() == ["completed"]
    (scan,) = server.rows(ScanRow)
    assert sum(scan.counts.values()) == 0
    assert server.fake.check_runs[0]["conclusion"] == "success"
    log = json.dumps([event.data for event in server.app.state.hub.log(scan.id).all()])
    assert "llm was refused" in log and "openai" not in log


def test_the_repository_chooses_nothing_when_the_operator_forbids_it(deploy: Deploy) -> None:
    server = deploy(settings={"ALLOW_REPO_CONFIG": "false"}, config_file="fail_on: none\n")
    server.push()
    assert server.settle() == ["completed"]
    assert server.fake.check_runs[0]["conclusion"] == "failure"
    assert not any("contents" in path for _, path in server.fake.log)


def test_an_outage_of_github_after_the_scan_costs_no_second_scan(
    deploy: Deploy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(github_app, "RETRY_AFTER", 1)
    server = deploy()
    server.fake.checks_down = 1
    server.pull()
    assert server.settle() == ["completed"]
    assert len(server.rows(ScanRow)) == len(server.fake.check_runs) == 1


def test_installing_makes_projects_and_uninstalling_ends_what_waits(deploy: Deploy) -> None:
    server = deploy()
    server.app.stop()  # nothing takes the jobs
    added = {"action": "created", "repositories": [{"full_name": "o/r"}, {"full_name": "o/two"}]}
    assert server.deliver("installation", added).json()["status"] == "queued"
    assert server.app.run_one("test")
    assert {project.name for project in server.rows(Project)} == {"o/r", "o/two"}
    server.pull()
    server.push()
    gone = {"action": "removed", "repositories_removed": [{"full_name": "o/r"}]}
    server.deliver("installation_repositories", gone)
    states = {job.payload["task"]["kind"]: job.status for job in server.rows(JobRow)}
    assert states == {"add": "completed", "pull_request": "cancelled", "branch": "cancelled",
                      "remove": "queued"}  # fmt: skip


def test_the_schedule_scans_every_repository_once_per_time(
    deploy: Deploy, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = deploy()
    assert server.app.enqueue(Task("schedule"), name="schedule:now")
    assert not server.app.enqueue(Task("schedule"), name="schedule:now")  # another process
    assert server.settle() == ["completed", "completed"]
    (scan,) = server.rows(ScanRow)
    assert (scan.status, scan.git_branch) == ("completed", "main")
    # An archived repository is left out.
    assert [job.payload["task"]["repositories"] for job in server.rows(JobRow)
            if job.payload["task"]["kind"] == "branch"] == [["o/r"]]  # fmt: skip


def test_the_schedule_thread_queues_when_the_time_comes(
    deploy: Deploy, monkeypatch: pytest.MonkeyPatch
) -> None:
    server = deploy()
    server.app.stop()
    app = GitHubApp(server.app.state, server.app.access, SECRET)
    asked: list[str] = []
    times = iter([utcnow().replace(minute=0, second=0) + timedelta(seconds=n) for n in range(60)])

    def enqueue(task: Task, *, name: str, priority: int = 0) -> bool:
        asked.append(name)
        app.halt.set()
        return True

    settings = app.access.github.model_copy(update={"schedule_cron": "* * * * *"})
    monkeypatch.setattr(AppAccess, "github", property(lambda _self: settings))
    monkeypatch.setattr(app, "enqueue", enqueue)
    monkeypatch.setattr(app, "_now", lambda: next(times) + timedelta(seconds=59))
    monkeypatch.setattr(app.halt, "wait", lambda _seconds: app.halt.is_set())
    app._keep_schedule()
    assert len(asked) == 1 and asked[0].startswith("schedule:")


def test_a_stopped_server_gives_its_job_back(deploy: Deploy) -> None:
    server = deploy()
    server.app.stop()
    server.pull()
    # The halt flag is set, so the wait for the scan ends at once.
    assert server.app.run_one("test")
    (job,) = [row for row in server.rows(JobRow) if row.kind == "github"]
    assert (job.status, job.attempts, job.lease_owner) == ("queued", 0, None)
    assert server.fake.check_runs == []


def test_old_scans_of_a_branch_go_unless_they_sent_code_or_were_worked_on(
    deploy: Deploy, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codekavach.server.jobs import github as job  # noqa: PLC0415

    monkeypatch.setattr(job, "KEPT_SCANS", 1)
    server = deploy()
    server.push()
    server.settle()
    (first,) = server.rows(ScanRow)
    with server.app.state.db.transaction() as session:
        for name, change in (("scn_sent", {"send": True}), ("scn_triaged",
                             {"triage_updated_at": utcnow()}), ("scn_plain", {})):  # fmt: skip
            old = ScanRow(id=name, project_id=first.project_id, tenant_id="default",
                          status="completed", git_branch="main", created_by="github-app",
                          workspace=str(server.app.state.config.scans_dir / name),
                          created_at=utcnow() - timedelta(days=1), **change)  # fmt: skip
            session.add(old)
            ScanPaths(Path(str(old.workspace))).source.mkdir(parents=True)
    server.push()
    server.settle()
    kept = {scan.id for scan in server.rows(ScanRow)}
    assert {"scn_sent", "scn_triaged"} <= kept and not {"scn_plain", first.id} & kept
    assert not (server.app.state.config.scans_dir / "scn_plain").exists()
    assert len(kept) == 3


def test_no_child_process_can_inherit_the_secrets_of_the_app(
    deploy: Deploy, tmp_path: Path, pem: str
) -> None:
    server = deploy()
    seen = subprocess.run(["env"], capture_output=True, text=True, check=True).stdout  # noqa: S607
    held = pem.splitlines()[1]
    assert "TEST_APP_KEY" not in os.environ and held not in seen and SECRET not in seen
    # What a scan in a child process is given, and what it could read below the data directory.
    state = server.app.state
    assert "github_app" not in vars(state)
    files = [p for p in (tmp_path / "data").rglob("*") if p.is_file()]
    assert not any(held.encode() in p.read_bytes() for p in files)
    assert not any(SECRET.encode() in p.read_bytes() for p in files)
    for shown in (repr(server.app.access), repr(server.app)):
        assert held not in shown and SECRET not in shown


def test_a_scan_worker_does_the_work_without_the_secrets(deploy: Deploy) -> None:
    server = deploy(job_mode="queue")
    server.pull()
    worker = ServerState(server.app.state.config)  # what ``serve --worker`` makes
    halt = threading.Event()
    thread = threading.Thread(target=run_worker, args=(worker,), kwargs={"stop": halt})
    thread.start()
    try:
        assert set(server.settle()) == {"completed"}
    finally:
        halt.set()
        thread.join()
        worker.close()
    assert {job.kind for job in server.rows(JobRow)} == {"github", "scan"}
    assert server.fake.check_runs[0]["conclusion"] == "failure"
    assert server.fake.pull is not None and len(server.fake.pull.threads) == 1


def test_the_key_can_stay_with_another_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TEST_APP_HOOK", SECRET)
    for name, value in (("ENABLED", "true"), ("APP_ID", "42"), ("INSTALLATION_ID", "9"),
                        ("APP_PRIVATE_KEY", "env:NOT_SET_ANYWHERE"),
                        ("WEBHOOK_SECRET", "env:TEST_APP_HOOK")):  # fmt: skip
        monkeypatch.setenv(PREFIX + name, value)
    signed: list[bytes] = []

    def signer(data: bytes) -> bytes:
        signed.append(data)
        return b"x"

    fake = FakeGitHub()
    config = ServerConfig(data_dir=tmp_path / "data", ui_dir=None, workers=1)
    app = create_app(config, github_signer=signer, github_connect=lambda _token: fake.client())
    app.state.github_app.access.token("o/r", {"metadata": "read"})
    assert len(signed) == 1
    app.state.server.close()


def test_a_server_with_half_an_app_does_not_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = ServerConfig(data_dir=tmp_path / "data", ui_dir=None, workers=1)
    monkeypatch.setenv(PREFIX + "ENABLED", "true")
    monkeypatch.setenv(PREFIX + "APP_ID", "42")
    with pytest.raises(ConfigError, match="installation_id"):
        create_app(config)
    monkeypatch.setenv(PREFIX + "INSTALLATION_ID", "9")
    monkeypatch.setenv(PREFIX + "WEBHOOK_SECRET", "env:TEST_APP_HOOK")
    monkeypatch.setenv(PREFIX + "APP_PRIVATE_KEY", "env:TEST_APP_KEY")
    with pytest.raises(ConfigError):
        create_app(config)
    monkeypatch.setenv("TEST_APP_HOOK", SECRET)
    monkeypatch.setenv("TEST_APP_KEY", "not a key")
    with pytest.raises(GitHubError, match="private key") as refused:
        create_app(config)
    assert "not a key" not in str(refused.value)
