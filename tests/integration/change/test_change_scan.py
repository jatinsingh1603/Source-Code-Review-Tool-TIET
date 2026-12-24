"""``--diff-since`` reads the whole tree and says what the change did (#240, ADR-0030).

Every test runs the real stages over a real git repository. No model is involved: which findings are
reviewed and what is sent is covered by ``test_change_review.py``.
"""

import time
from pathlib import Path

import pytest

from codekavach.config import load_settings
from codekavach.core.models import BaseAnalysis, ChangeState, Finding, FindingStatus
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.runner import ScanOutcome, run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.core.store.usage import read_notices
from tests.support.hostile import commit_files, git, has_git, make_repo
from tests.support.ingest import SALT_HEX, stages_registry

pytestmark = pytest.mark.skipif(not has_git(), reason="git is not installed")

STAGES = (
    "ingest", "parse", "analyse-rules", "analyse-taint", "analyse-secrets", "analyse-base",
    "aggregate", "rate",
)  # fmt: skip
HELPER = "def clean(value):\n    return int(value)\n"
ROUTE = """import sqlite3

from flask import Flask, request

from helper import clean

app = Flask(__name__)


@app.route("/user")
def user():
    name = clean(request.args.get("id"))
    con = sqlite3.connect("x.db")
    return str(con.execute("SELECT * FROM users WHERE id = " + name).fetchall())
"""
OLD = """import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    os.system("ping " + request.args.get("host"))
    return "ok"
"""
PROJECT = {"helper.py": HELPER, "route.py": ROUTE, "old.py": OLD}


def scan(
    root: Path,
    since: str | None,
    *,
    target: Path | None = None,
    stages: tuple[str, ...] = STAGES,
    **options: object,
) -> ScanOutcome:
    env = {"CODEKAVACH_HOME": str(root.parent / "home")}
    return run_scan(
        load_settings(target=root, env=env),
        str(target or root),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=stages_registry(*stages),
        persist=False,
        ingest_options={**({"diff_since": since} if since else {}), **options},
    )


def store_of(outcome: ScanOutcome) -> OnDiskArtefactStore:
    return OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)


def findings_of(outcome: ScanOutcome) -> list[Finding]:
    return store_of(outcome).get_list(keys.FINDINGS, Finding)


def states(outcome: ScanOutcome) -> dict[str, str | None]:
    """The state of the most severe finding of each file."""
    found: dict[str, str | None] = {}
    for finding in findings_of(outcome):
        state = finding.change.value if finding.change else None
        found.setdefault(finding.locations[0].path, state)
    return found


def notices(outcome: ScanOutcome) -> str:
    return " ".join(n.message for n in read_notices(outcome.state_dir, str(outcome.scan.id)))


def project(tmp_path: Path, files: dict[str, str] | None = None) -> Path:
    repo = make_repo(tmp_path / "repo", {".gitignore": ".codekavach/\n", **(files or PROJECT)})
    git(repo, "tag", "base")
    return repo


def test_a_sanitiser_removed_elsewhere_exposes_an_unchanged_sink(tmp_path: Path) -> None:
    repo = project(tmp_path)
    commit_files(repo, {"helper.py": HELPER.replace("int(value)", "value")}, "change")
    outcome = scan(repo, "base")
    assert states(outcome) == {"route.py": "exposed", "old.py": "existing"}
    assert outcome.scan.summary is not None
    assert dict(outcome.scan.summary.by_change) == {
        ChangeState.INTRODUCED: 0,
        ChangeState.EXPOSED: 1,
        ChangeState.EXISTING: 1,
        ChangeState.UNKNOWN: 0,
    }
    assert not StateLayout(outcome.state_dir).base_dir(str(outcome.scan.id)).exists()
    assert not outcome.scan.partial


def test_a_guard_that_stops_refusing_exposes_the_route_it_was_for(tmp_path: Path) -> None:
    guard = """from functools import wraps
from flask import abort, session


def require_member(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if "member" not in session:
            abort(401)
        return view(*args, **kwargs)
    return inner
"""
    app = """from flask import Flask
from guard import require_member

app = Flask(__name__)


@app.post("/crates")
@require_member
def add_crate():
    return "added"
"""
    repo = project(tmp_path, {"guard.py": guard, "web.py": app})
    open_guard = guard.replace("            abort(401)", "            pass")
    commit_files(repo, {"guard.py": open_guard}, "change")
    outcome = scan(repo, "base", stages=(*STAGES[:4], "analyse-authz", *STAGES[4:]))
    (finding,) = findings_of(outcome)
    assert [engine.rule_id for engine in finding.provenance.engines] == ["authz.unverified_guard"]
    assert finding.change is ChangeState.INTRODUCED


def test_a_new_flaw_is_introduced_and_an_old_one_is_not(tmp_path: Path) -> None:
    repo = project(tmp_path)
    above = "# a comment\n" * 40 + OLD
    new = OLD.replace("ping", "trace")
    commit_files(repo, {"old.py": above, "new.py": new}, "change")
    assert states(scan(repo, "base")) == {
        "old.py": "existing",
        "route.py": "existing",
        "new.py": "introduced",
    }


def test_a_second_copy_above_the_first_is_the_new_one(tmp_path: Path) -> None:
    repo = project(tmp_path)
    call = '    os.system("ping " + request.args.get("host"))\n'
    commit_files(repo, {"old.py": OLD.replace(call, call * 2)}, "change")
    found = [f.change for f in findings_of(scan(repo, "base")) if f.locations[0].path == "old.py"]
    assert sorted(str(c) for c in found) == ["existing", "introduced"]


def test_moved_and_renamed_code_adds_nothing(tmp_path: Path) -> None:
    repo = project(tmp_path)
    (repo / "old.py").unlink()
    git(repo, "mv", "route.py", "renamed.py")
    # Not a rename for git: the new file holds much more, and the old one is gone.
    filler = "".join(f"def f{n}():\n    return {n}\n\n\n" for n in range(80))
    commit_files(repo, {"views/ping.py": filler + OLD}, "move")
    assert set(states(scan(repo, "base")).values()) <= {"existing"}
    assert "views/ping.py" in states(scan(repo, "base"))


def test_a_deleted_file_leaves_nothing_behind(tmp_path: Path) -> None:
    repo = project(tmp_path)
    (repo / "old.py").unlink()
    commit_files(repo, {}, "delete")
    assert states(scan(repo, "base")) == {"route.py": "existing"}


def test_an_untracked_file_is_part_of_the_change(tmp_path: Path) -> None:
    repo = project(tmp_path)
    (repo / "draft.py").write_text(OLD.replace("ping", "draft"), encoding="utf-8")
    assert states(scan(repo, "base"))["draft.py"] == "introduced"


def test_a_sub_directory_is_compared_with_the_same_sub_directory(tmp_path: Path) -> None:
    repo = project(tmp_path, {f"svc/{name}": text for name, text in PROJECT.items()})
    commit_files(repo, {"svc/helper.py": HELPER.replace("int(value)", "value")}, "change")
    outcome = scan(repo, "base", target=repo / "svc")
    assert states(outcome) == {"route.py": "exposed", "old.py": "existing"}


def test_an_unresolvable_base_makes_every_finding_count(tmp_path: Path) -> None:
    repo = project(tmp_path)
    outcome = scan(repo, "no-such-ref")
    assert set(states(outcome).values()) == {"unknown"}
    assert "could not be found" in notices(outcome)


def test_a_shallow_clone_without_the_base_counts_everything(tmp_path: Path) -> None:
    origin = project(tmp_path)
    base = git(origin, "rev-parse", "base")
    commit_files(origin, {"helper.py": HELPER + "\n"}, "change")
    shallow = tmp_path / "shallow"
    git(tmp_path, "clone", "-q", "--depth", "1", "--no-tags", origin.as_uri(), str(shallow))
    outcome = scan(shallow, base)
    assert set(states(outcome).values()) == {"unknown"}
    assert "fetch-depth" in notices(outcome)


def test_an_earlier_scan_can_be_the_base(tmp_path: Path) -> None:
    repo = project(tmp_path)
    before = scan(repo, None)
    commit_files(repo, {"helper.py": HELPER.replace("int(value)", "value")}, "change")
    assert states(scan(repo, str(before.scan.id))) == {"route.py": "exposed", "old.py": "existing"}


def test_a_stage_that_fails_on_the_base_leaves_its_findings_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from codekavach.analysis.taint.stage import AnalyseTaintStage  # noqa: PLC0415

    real = AnalyseTaintStage.run

    def run(self: AnalyseTaintStage, ctx: object) -> None:
        if "-base" in str(ctx.source_root):  # type: ignore[attr-defined]
            raise RuntimeError("only on the base")
        real(self, ctx)  # type: ignore[arg-type]

    monkeypatch.setattr(AnalyseTaintStage, "run", run)
    outcome = scan(project(tmp_path), "base")
    taint = [f for f in findings_of(outcome) if f.provenance.engines[0].engine.endswith("taint")]
    assert taint and {f.change for f in taint} == {ChangeState.UNKNOWN}
    assert "analyse-taint gave no result for the base" in notices(outcome)


def test_a_failing_comparison_calls_nothing_old(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: object, **_kwargs: object) -> int:
        raise RuntimeError("boom")

    monkeypatch.setattr("codekavach.analysis.aggregate.base_stage.export_base", broken)
    outcome = scan(project(tmp_path), "base")
    assert set(states(outcome).values()) == {"unknown"}
    assert "analyse-base" in outcome.result.gaps()


def test_a_change_cannot_hide_a_file_with_its_own_ignore_rules(tmp_path: Path) -> None:
    repo = project(tmp_path)
    ignore = {".codekavachignore": "evil.py\nold.py\nbuildlog/\n"}
    commit_files(repo, {**ignore, "evil.py": OLD.replace("ping", "evil")}, "change")
    (repo / "buildlog").mkdir()
    outcome = scan(repo, "base")
    assert states(outcome) == {
        "evil.py": "introduced",
        "old.py": "existing",
        "route.py": "existing",
    }
    assert "hide 2 files" in notices(outcome)
    git(repo, "tag", "-f", "base")  # once merged, the rules hold
    assert states(scan(repo, "base")) == {"route.py": "existing"}


@pytest.mark.parametrize("base", ["base", "scan"])
def test_a_changed_file_that_cannot_be_read_is_named_as_a_gap(tmp_path: Path, base: str) -> None:
    repo = project(tmp_path, {**PROJECT, "legacy.js": "x = 1 // \0\n"})
    since = str(scan(repo, None).scan.id) if base == "scan" else base
    assert "could not be read" not in notices(scan(repo, since))  # an old gap is no news
    # An interpreter skips the comment, so the program works and the flaw with it.
    commit_files(repo, {"old.py": OLD, "route.py": ROUTE + "# \0\n"}, "change")
    outcome = scan(repo, since)
    assert states(outcome) == {"old.py": "existing"}
    assert "alters one source file that could not be read" in notices(outcome)
    # Hiding the file by an ignore rule on top of that does not hide the gap.
    commit_files(repo, {".codekavachignore": "route.py\n"}, "change")
    if base == "base":
        assert "alters one source file that could not be read" in notices(scan(repo, since))


def test_files_only_reads_the_changed_files_and_gives_no_state(tmp_path: Path) -> None:
    repo = project(tmp_path)
    commit_files(repo, {"new.py": OLD.replace("ping", "trace")}, "change")
    outcome = scan(repo, "base", diff_files_only=True)
    assert states(outcome) == {"new.py": None}
    assert outcome.scan.partial
    assert not store_of(outcome).get(keys.BASE_ANALYSIS, BaseAnalysis).compared


def test_the_status_of_a_finding_does_not_depend_on_the_change(tmp_path: Path) -> None:
    outcome = scan(project(tmp_path), "base")
    assert {f.status for f in findings_of(outcome)} == {FindingStatus.OPEN}


@pytest.mark.slow
def test_a_small_change_costs_less_than_two_and_a_half_scans(tmp_path: Path) -> None:
    files = {
        f"pkg{n % 20}/mod{n}.py": OLD.replace("ping", f"ping{n}") + ROUTE.replace("user", f"u{n}")
        for n in range(150)
    }
    repo = project(tmp_path, {**files, "helper.py": HELPER})
    env = {"CODEKAVACH_HOME": str(tmp_path / "home")}

    def timed(since: str | None, state: str) -> float:
        started = time.monotonic()
        outcome = run_scan(
            load_settings(
                target=repo, env={**env, "CODEKAVACH_PROJECT__STATE_DIR": str(tmp_path / state)}
            ),
            str(repo),
            salt=ScanSalt.from_hex(SALT_HEX),
            registry=stages_registry(*STAGES),
            persist=False,
            ingest_options={"diff_since": since} if since else {},
        )
        assert outcome.scan.summary is not None and outcome.scan.summary.findings_total > 0
        return time.monotonic() - started

    timed(None, "warm-imports")
    full = timed(None, "a")
    commit_files(repo, {"helper.py": HELPER + "\n\nEXTRA = 1\n"}, "one file")
    assert timed("base", "b") < 2.5 * full + 0.5
