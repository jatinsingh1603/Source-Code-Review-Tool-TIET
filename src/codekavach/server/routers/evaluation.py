"""Routes ``/evaluation``: the latest detection and leakage results, and a run on the sample.

Owning epic: E32.

``GET /evaluation`` reads the newest ``results.json`` of each kind (detection, leakage) below
``<data_dir>/evaluation``, where ``POST /evaluation/run`` writes and where an operator may point
``codekavach eval detection|leakage --out``. A run evaluates the bundled KavachBank sample with
the mock provider only: it starts ``codekavach eval detection`` and then ``codekavach eval
leakage`` as child processes (each with its own home directory and vault passphrase, so the
server's environment is untouched) on a background thread, one run at a time. Nothing is sent to a
model; the leakage harness attacks the payloads locally.

The leakage step is **blind**: the privacy layer is not told which business terms are planted, so
the gate shows what the tool protects by itself. A run whose canary gate fails is not a failed run:
the step and the run end as ``gate_failed``, and the report that names the category and the ledger
entries is served like any other. No attack runs after a failed gate, so a second leakage step
follows in which the terms are listed (``leakage-supplied``). Its figures say what a client gets who
lists every term. They are served with their arm named, and never as the verdict of the gate.
"""

import json
import os
import subprocess
import sys
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from fastapi import APIRouter, Depends, Request

from codekavach.core.log import get_logger
from codekavach.server import audit
from codekavach.server.auth.dependencies import Principal, StateDep, client_of, require
from codekavach.server.db.tenancy import DEFAULT_TENANT
from codekavach.server.errors import ApiError
from codekavach.server.rbac import Permission
from codekavach.server.results import SERVER_ONLY_VARIABLES
from codekavach.server.schemas import EvaluationRunBody
from codekavach.server.state import ServerState, new_id

_log = get_logger("codekavach.server.evaluation")

router = APIRouter(tags=["evaluation"])
ReadDep = Depends(require(Permission.read))
RunDep = Depends(require(Permission.settings_write))
KINDS: Final = ("detection", "leakage")
SUPPLIED: Final = "leakage-supplied"
"""The step that follows a blind leakage run whose gate failed; its result has the other arm."""
JOB_FILE: Final = "job.json"
RUN_TIMEOUT_SECONDS: Final = 3600
GATE_FAILED: Final = "gate_failed"
"""The outcome of a run whose canary gate found something in a payload."""
GATE_EXIT: Final = 3  # the privacy-block exit code of ``codekavach eval leakage``
_lock = threading.Lock()
_running: dict[str, threading.Thread] = {}


def evaluation_dir(state: ServerState) -> Path:
    """Where evaluation runs are written."""
    return state.config.data_dir / "evaluation"


def _of_arm(dictionary: str) -> Callable[[dict[str, Any]], bool]:
    """Whether a leakage result is of the arm ``dictionary``.

    A result without an arm was written before arms existed, when the terms were always listed.
    """
    return lambda data: (data.get("arm") or {}).get("dictionary", "supplied") == dictionary


def _attacked(data: dict[str, Any]) -> bool:
    """Whether an attack was run: none is after a failed gate."""
    return any(
        (entry.get("identifier") or {}).get("subword_rate") is not None
        or entry.get("leakage_score") is not None
        for entry in (data.get("levels") or {}).values()
    )


def _latest(
    root: Path, kind: str, wanted: Callable[[dict[str, Any]], bool] = lambda _data: True
) -> tuple[Path, dict[str, Any]] | None:
    best: tuple[float, Path, dict[str, Any]] | None = None
    if not root.is_dir():
        return None
    for path in root.rglob("results.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            mtime = path.stat().st_mtime
        except (OSError, ValueError):
            continue
        if (
            isinstance(data, dict)
            and data.get("kind") == kind
            and wanted(data)
            and (best is None or mtime > best[0])
        ):
            best = (mtime, path, data)
    return (best[1], best[2]) if best is not None else None


def _benchmarks(data: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    dataset = (data.get("dataset") or {}).get("name")
    for arm in data.get("arms") or []:
        overall = arm.get("overall") or {}
        rows.append(
            {
                "dataset": dataset,
                "arm": arm.get("arm"),
                "level": arm.get("level"),
                "provider": arm.get("provider"),
                "findings": arm.get("findings"),
                "precision": overall.get("precision"),
                "recall": overall.get("recall"),
                "f1": overall.get("f1"),
                "f1_ci": overall.get("f1_ci"),
                "tp": overall.get("tp"),
                "fp": overall.get("fp"),
                "fn": overall.get("fn"),
                "skipped_reason": arm.get("skipped_reason"),
            }
        )
    return rows


def _attacks(data: dict[str, Any]) -> list[dict[str, Any]]:
    levels = data.get("levels") or {}
    experiments: tuple[tuple[str, str, str | None, str], ...] = (
        ("canary", "Canary exposure (passed)", "canary", "passed"),
        ("identifier", "Identifier recovery (sub-word rate)", "identifier", "subword_rate"),
        ("inference", "Sector inference (evidence share)", "inference", "evidence_share"),
        ("stitching", "Slice stitching (coverage)", "stitching", "coverage"),
        ("call-graph", "Calls between functions rebuilt (share of all)", "stitching", "calls"),
        (
            "reidentification",
            "Project recognised among public ones (first of all)",
            "reidentification",
            "top1_rate",
        ),
        ("leakage_score", "Leakage score (0 to 100)", None, "leakage_score"),
    )

    def read(entry: dict[str, Any], section: str | None, name: str) -> Any:
        holder = entry.get(section) if section else entry
        if name == "calls":
            holder, name = ((holder or {}).get("graph") or {}).get("call_edges"), "recall"
        return holder.get(name) if isinstance(holder, dict) else None

    rows = [
        {
            "experiment": key,
            "description": label,
            "by_level": {level: read(entry, section, name) for level, entry in levels.items()},
        }
        for key, label, section, name in experiments
    ]
    return rows + _model_attacks(levels)


def _model_attacks(levels: dict[str, Any]) -> list[dict[str, Any]]:
    """The attacks by a model, each with who carried it out; none when no attacker was named."""
    names = (
        ("model-identifier", "exact", "Names guessed"),
        ("model-domain", "sector_top1", "Business sector named first"),
        ("model-reconstruction", "ngram", "Code rewritten (n-gram similarity)"),
    )
    rows = []
    for key, rate, label in names:
        blocks = {level: entry.get(key) or {} for level, entry in levels.items()}
        run = next((block["run"] for block in blocks.values() if block.get("run")), None)
        if run is None:
            continue
        who = (
            "the offline baseline, which is no model"
            if run.get("provider") == "offline"
            else f"{run.get('provider')}, model {run.get('model')}"
        )
        rows.append(
            {
                "experiment": key,
                "description": f"{label} by {who}",
                "by_level": {level: block.get(rate) for level, block in blocks.items()},
            }
        )
    return rows


def _job(state: ServerState) -> dict[str, Any] | None:
    root = evaluation_dir(state)
    jobs = (
        sorted(root.glob(f"*/{JOB_FILE}"), key=lambda p: p.stat().st_mtime) if root.is_dir() else []
    )
    if not jobs:
        return None
    try:
        data: dict[str, Any] = json.loads(jobs[-1].read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data


def _shown(job: dict[str, Any] | None, principal: Principal) -> dict[str, Any] | None:
    """The run without the name of who started it, outside the default organisation."""
    if job is None or principal.tenant_id == DEFAULT_TENANT:
        return job
    return {key: value for key, value in job.items() if key != "requested_by"}


@router.get("/evaluation")
def get_evaluation(state: StateDep, principal: Principal = ReadDep) -> dict[str, Any]:
    """The newest detection and leakage results, shaped for the evaluation page."""
    root = evaluation_dir(state)
    detection = _latest(root, "detection")
    blind = _latest(root, "leakage", _of_arm("none"))
    supplied = _latest(root, "leakage", _of_arm("supplied"))
    # A stored scan (``--scan``) has no planted value, so it never stands for the blind run.
    leakage = blind or supplied or _latest(root, "leakage", _of_arm("configured"))
    # The figures of the attacks: from the blind run, or from the other one when its gate failed.
    attacked = next((run for run in (blind, supplied) if run and _attacked(run[1])), leakage)
    result: dict[str, Any] = {
        "sample": False,
        "available": detection is not None or leakage is not None,
        "benchmarks": _benchmarks(detection[1]) if detection else [],
        "frontier": (attacked[1].get("frontier") or []) if attacked else [],
        "attacks": _attacks(attacked[1]) if attacked else [],
        "attacks_arm": (attacked[1].get("arm") or None) if attacked else None,
        "zero_leak": leakage[1].get("zero_leak") if leakage else None,
        "ablations": (attacked[1].get("ablations") or []) if attacked else [],
        "detection": None,
        "leakage": None,
        "leakage_supplied": None,
        "job": _shown(_job(state), principal),
    }
    for kind, found in (
        ("detection", detection),
        ("leakage", leakage),
        ("leakage_supplied", supplied),
    ):
        if found is not None:
            path, data = found
            result[kind] = {
                "dataset": data.get("dataset"),
                "method": data.get("method") or data.get("adversary"),
                "generated_at": datetime.fromtimestamp(path.stat().st_mtime, tz=UTC),
                "path": str(path.relative_to(root)) if root in path.parents else path.name,
                "results": data,
            }
    return result


def _write_job(path: Path, job: dict[str, Any]) -> None:
    path.write_text(json.dumps(job, default=str, indent=2), encoding="utf-8")


def _command(
    kind: str, dataset: Path, levels: list[str], out: Path, limit: int | None
) -> list[str]:
    name = "leakage" if kind == SUPPLIED else kind
    command = [sys.executable, "-P", "-m", "codekavach", "eval", name, "--dataset", str(dataset)]
    for level in levels:
        command += ["--level", level]
    # Always named: a provider in the server's environment must not turn this into a real run.
    command += ["--provider", "mock"]
    if kind == "detection" and limit is not None:
        command += ["--limit", str(limit)]
    if name == "leakage":
        command += ["--dictionary", "supplied" if kind == SUPPLIED else "none"]
    return [*command, "--out", str(out)]


def _child_env(home: Path) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(SERVER_ONLY_VARIABLES) and not key.startswith("CODEKAVACH_LLM")
    }
    env["CODEKAVACH_HOME"] = str(home)
    return env


def run_job(state: ServerState, run_dir: Path, job: dict[str, Any], dataset: Path) -> None:
    """Run the steps in child processes, one after the other; record each in ``job.json``."""
    job_file = run_dir / JOB_FILE
    home = run_dir / "home"
    home.mkdir(parents=True, exist_ok=True)
    for step in job["steps"]:
        step["status"] = "running"
        step["started_at"] = datetime.now(UTC)
        _write_job(job_file, job)
        out = run_dir / step["kind"]
        try:
            completed = subprocess.run(
                _command(step["kind"], dataset, job["levels"] or [], out, job.get("limit")),
                env=_child_env(home),
                cwd=run_dir,
                capture_output=True,
                text=True,
                timeout=RUN_TIMEOUT_SECONDS,
                check=False,
            )
            written = (out / "results.json").is_file()
            if completed.returncode == 0 and written:
                step["status"] = "completed"
            elif completed.returncode == GATE_EXIT and written and step["kind"] != "detection":
                # The evaluation worked and says that something leaked: its report is shown.
                step["status"] = GATE_FAILED
                if step["kind"] == "leakage":
                    job["steps"].append({"kind": SUPPLIED, "status": "queued"})
            else:
                step["status"] = "failed"
            step["exit_code"] = completed.returncode
            if step["status"] == "failed":
                step["error"] = (completed.stderr or completed.stdout or "")[-500:]
        except (OSError, subprocess.SubprocessError) as error:
            step["status"], step["error"] = "failed", type(error).__name__
        step["finished_at"] = datetime.now(UTC)
        _write_job(job_file, job)
    statuses = {step["status"] for step in job["steps"]}
    job["status"] = next((s for s in ("failed", GATE_FAILED) if s in statuses), "completed")
    job["finished_at"] = datetime.now(UTC)
    _write_job(job_file, job)
    _log.info("server_evaluation_finished", run_id=job["id"], status=job["status"])


def _start(target: Any, *args: Any) -> threading.Thread:
    thread = threading.Thread(target=target, args=args, name="ck-evaluation", daemon=True)
    thread.start()
    return thread


@router.post("/evaluation/run", status_code=202)
def run_evaluation(
    request: Request,
    state: StateDep,
    body: EvaluationRunBody | None = None,
    principal: Principal = RunDep,
) -> dict[str, Any]:
    """Start the detection and leakage evaluation of the sample with the mock provider.

    Without ``levels`` every level the organisation policy of the server permits is evaluated.
    """
    dataset = state.config.sample_dir
    if dataset is None or not (dataset / "ground-truth").is_dir():
        raise ApiError(409, "sample_missing", "the KavachBank sample and its ground truth are "
                       "not installed on this server")  # fmt: skip
    chosen = body or EvaluationRunBody()
    levels = list(chosen.levels) if chosen.levels else None
    with _lock:
        active = [thread for thread in _running.values() if thread.is_alive()]
        if active:
            raise ApiError(409, "evaluation_running", "an evaluation run is already in progress")
        run_id = new_id("eval")
        run_dir = evaluation_dir(state) / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        job: dict[str, Any] = {
            "id": run_id,
            "status": "running",
            "provider": "mock",
            "dataset": "kavachbank",
            "levels": levels,
            "limit": chosen.limit,
            "requested_by": principal.username,
            "started_at": datetime.now(UTC),
            "finished_at": None,
            "steps": [{"kind": kind, "status": "queued"} for kind in KINDS],
        }
        _write_job(run_dir / JOB_FILE, job)
        _running.clear()
        _running[run_id] = _start(run_job, state, run_dir, job, dataset)
    audit.record(state.db, actor=principal.username, action="evaluation.run", resource=run_id,
                 client=client_of(request), detail={"levels": levels})  # fmt: skip
    return job


@router.get("/evaluation/runs/{run_id}")
def evaluation_run(run_id: str, state: StateDep, principal: Principal = ReadDep) -> dict[str, Any]:
    """The status of one evaluation run."""
    path = evaluation_dir(state) / run_id / JOB_FILE
    if not run_id.startswith("eval_") or "/" in run_id or not path.is_file():
        raise ApiError(404, "not_found", "no such evaluation run")
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return _shown(data, principal) or {}
