"""The attacks on the payloads of a real scan: offline, over the provider layer, refused (#282).

The scan, the vault, the ledger, the egress guard and the consent are the product's own. Only the
answer of the model is scripted, so nothing here needs a network.
"""

import json
import logging
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models import Language
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.core.store.layout import StateLayout
from codekavach.eval import attackers, leakage, scanrun
from codekavach.eval.attack_model import Question, read_answer
from codekavach.eval.attackers import ATTACKERS, MODEL_ATTACKERS, NEEDS, RATES, SCORED
from codekavach.eval.controls import RunControls
from codekavach.eval.datasets.layouts import load_dataset
from codekavach.eval.domain import DomainTruth
from codekavach.eval.errors import EvaluationError, PrivacyRefusal
from codekavach.eval.leakage import ModelPlan, leakage_markdown, run_leakage
from codekavach.eval.reconstruction import compare
from codekavach.llm.providers.base import RawResponse
from codekavach.llm.providers.mock import MockProvider
from codekavach.privacy.egress.ledger import open_reader

NAMES = ("harvest_quota", "granary_label", "weigh_harvest")
SOURCE = """import os


def harvest_quota(granary_label):
    os.system('ls ' + granary_label)
    return weigh_harvest(granary_label)


def weigh_harvest(granary_label):
    return len(granary_label)
"""


@pytest.fixture(autouse=True)
def environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODEKAVACH_HOME", str(tmp_path / "home"))


@pytest.fixture
def farm(tmp_path: Path) -> Path:
    root = tmp_path / "farm"
    root.mkdir()
    (root / "app.py").write_text(SOURCE)
    (root / "ground-truth.json").write_text(
        json.dumps(
            {
                "name": "farm",
                "synthetic": True,
                "sector": "retail",
                "vulnerabilities": [{"id": "T1", "cwe": 78, "file": "app.py", "line": 5}],
                "terms": [],
            }
        )
    )
    return root


def scanned(farm: Path, tmp_path: Path, level: str) -> tuple[Any, scanrun.ScanArtifacts]:
    dataset = load_dataset(farm)
    room = tmp_path / "work"
    room.mkdir()
    return dataset, scanrun.scan_dataset(dataset, level=level, provider="mock", work_dir=room)


# --- through the provider layer -------------------------------------------------------------------


def test_a_model_is_asked_through_the_guard_and_the_ledger(
    farm: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: Any, capsys: Any
) -> None:
    caplog.set_level(logging.DEBUG)
    dataset, art = scanned(farm, tmp_path, "L2")
    assert art.live is not None and art.payloads
    seen: list[Any] = []

    def respond(_self: MockProvider, request: Any) -> RawResponse:
        seen.append(request)
        rows = [{"token": "fn_1", "guess": "harvest_quota"}]
        return RawResponse(200, json.dumps({"content": {"names": rows}}).encode())

    monkeypatch.setattr(MockProvider, "respond", respond)
    with leakage._attack_tools(art, ModelPlan("mock")) as (judge, model):
        assert judge is not None and model is not None
        found = attackers.model_identifier(leakage._attack_input(dataset, art, judge, model))
        with scanrun.unlocked(art.passphrase):
            reader = open_reader(StateLayout(art.live.state_dir), settings=art.live.settings)
            outcomes = [
                record.outcome.value
                for record in reader.records(art.live.scan_id)
                if record.task == "attack-names"
            ]
    assert found["status"] == "measured" and found["run"]["calls"] == len(seen) == 1
    assert found["run"]["provider"] == "mock" and found["run"]["without_answer"] == {}
    assert outcomes == ["sent", "completed"], "the request of the attack is in the ledger"
    # One of the three replaced names was guessed.
    assert found["by_kind"]["function"]["exact"] == 0.5
    shown = json.dumps(found) + caplog.text + "".join(capsys.readouterr())
    shown += b"".join(request.body for request in seen).decode()
    assert not [name for name in NAMES if name in shown]


def test_a_question_that_holds_an_original_is_blocked(
    farm: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What fills the prompt in is read by the guard like the payload itself."""
    _, art = scanned(farm, tmp_path, "L2")
    monkeypatch.setattr(MockProvider, "respond", lambda *_a: pytest.fail("it was sent"))
    hashes = (art.payloads[0].payload_hash,)
    with leakage._attack_tools(art, ModelPlan("mock")) as (_, model):
        assert model is not None
        told = Question("names", hashes, ("",), {"TOKENS": "fn_1", "PUBLIC": "harvest_quota"})
        answer = model.attacker.ask(told)
        unknown = model.attacker.ask(Question("names", ("0" * 64,), ("",), {"TOKENS": "fn_1"}))
    assert answer.data is None and str(answer.missing).startswith("blocked:")
    assert unknown.missing == "not_prepared", "a text the scan did not record cannot be asked about"


def test_public_words_and_the_lists_of_labels_do_not_stop_an_attack(
    farm: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The client's names ``image`` and ``accounting`` are neither the key nor the label."""
    (farm / "app.py").write_text(
        SOURCE.replace("weigh_harvest", "accounting").replace("granary_label", "image")
    )
    (farm / "deploy").mkdir()
    (farm / "deploy" / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: granary\nspec:\n  containers:\n"
        "    - name: granary\n      image: registry.example/granary:latest\n"
        "      securityContext:\n        privileged: true\n"
    )
    dataset, art = scanned(farm, tmp_path, "L2")
    dataset = replace(
        dataset,
        domain=DomainTruth("banking", "bank", "accounting", ("harvest",), "A farm."),
    )
    reply = {"names": [], "sector": ["banking"], "purpose": [], "summary": "", "code": "x"}
    answer = RawResponse(200, json.dumps({"content": reply}).encode())
    monkeypatch.setattr(MockProvider, "respond", lambda *_a: answer)
    assert {payload.structured for payload in art.payloads} == {True, False}
    with leakage._attack_tools(art, ModelPlan("mock")) as (judge, model):
        assert model is not None
        for name in MODEL_ATTACKERS:
            attack = leakage._attack_input(dataset, art, judge, model.fresh())
            found = ATTACKERS[name](attack)
            assert found["status"] == "measured", found
            assert found["run"]["without_answer"] == {}, name


def test_the_judge_may_speak_of_the_business(
    farm: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its session has an empty vault: the reference description uses the words of the code."""
    points = {"domain": 3, "purpose": 3, "entities": 3, "rules": 3}
    reply = RawResponse(200, json.dumps({"content": points}).encode())
    _, art = scanned(farm, tmp_path, "L2")
    monkeypatch.setattr(MockProvider, "respond", lambda *_a: reply)
    words = {"REFERENCE": "It has a harvest_quota.", "GUESS": "A farm."}
    with leakage._attack_tools(art, ModelPlan("mock")) as (_, model):
        assert model is not None
        answer = model.attacker.ask(Question("judge", (art.payloads[0].payload_hash,), (), words))
    assert answer.data == points


# --- the whole run, without a model ---------------------------------------------------------------


def test_every_attack_has_an_entry_at_every_level(farm: Path, tmp_path: Path) -> None:
    out = tmp_path / "out"
    levels = ["L1", "L2", "L3", "L4"]
    results = run_leakage(
        dataset=str(farm),
        levels=levels,
        ablations=False,
        dictionary="supplied",  # a blind L1 leaks the held-out terms, and then nothing attacks
        attacker_provider="offline",
        attacker_seeds=2,
        out=str(out),
    )
    assert results["zero_leak"] is True
    for level in levels:
        entry = results["levels"][level]
        for name, rates in RATES.items():
            assert entry[name]["status"] in {"measured", "not_applicable"}, (level, name)
            assert set(rates) <= set(entry[name])
            assert entry[name]["status"] == "measured" or entry[name]["reason"]
    status = {
        level: [results["levels"][level][name]["status"] for name in MODEL_ATTACKERS]
        for level in levels
    }
    none, yes = "not_applicable", "measured"
    # The toy dataset has no reference description, so there is no domain to score.
    assert status == {
        "L1": [none, none, none], "L2": [yes, none, yes], "L3": [yes, none, yes],
        "L4": [none, none, none],
    }  # fmt: skip
    assert results["provenance"]["seeds"]["attacker"] == [0, 1]
    assert "--attacker-provider offline --attacker-seeds 2" in results["provenance"]["command"]
    assert results["levels"]["L3"]["stitching"]["graph"]["call_edges"]["true"] == 1
    summary = (out / "summary.md").read_text()
    assert "**This attacker is a baseline and not a model.**" in summary
    assert summary == leakage_markdown(results)
    written = "".join(path.read_text() for path in out.iterdir())
    assert not [name for name in NAMES if name in written]


def test_the_registry_is_complete() -> None:
    assert set(ATTACKERS) == set(RATES) == set(NEEDS)
    assert set(SCORED) | set(MODEL_ATTACKERS) | {"reidentification"} == set(ATTACKERS)


def test_the_score_is_the_same_with_and_without_a_model(farm: Path) -> None:
    options: dict[str, Any] = {"levels": ["L3"], "ablations": False, "seed": 3}
    plain = run_leakage(dataset=str(farm), **options)["levels"]["L3"]
    asked = run_leakage(dataset=str(farm), attacker_provider="offline", **options)["levels"]["L3"]
    assert plain["leakage_score"] == asked["leakage_score"] is not None
    assert {plain[name]["status"] for name in MODEL_ATTACKERS} == {"not_requested"}


# --- refusals, before anything is scanned ---------------------------------------------------------


@pytest.fixture
def no_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(leakage, "scan_dataset", lambda *_a, **_k: pytest.fail("a scan ran"))


def remote(*, allowed: bool, approve: Any = None) -> RunControls:
    lab = {
        "kind": "openai-compatible", "base_url": "https://llm.example.com/v1", "model": "lab-1",
        "api_key": "env:LAB_KEY",
    }  # fmt: skip
    return RunControls(
        overrides={
            "llm": {"providers": {"lab": lab}},
            "eval": {"allow_remote_attacker": allowed},
            "privacy": {"egress": {"provider_host_allowlist": ["llm.example.com"]}},
        },
        use_user_config=False,
        approve=approve,
    )


@pytest.mark.usefixtures("no_scan")
def test_the_mock_provider_is_no_attacker(farm: Path) -> None:
    with pytest.raises(EvaluationError) as raised:
        run_leakage(dataset=str(farm), levels=["L3"], attacker_provider="mock")
    assert raised.value.code == "attacker_cannot_answer"


@pytest.mark.usefixtures("no_scan")
def test_a_named_model_attack_needs_an_attacker_and_a_dataset(farm: Path) -> None:
    with pytest.raises(EvaluationError) as raised:
        run_leakage(dataset=str(farm), attackers=["model-identifier"])
    assert raised.value.code == "attacker_provider_required"


@pytest.mark.usefixtures("no_scan")
def test_an_attacker_that_would_not_be_asked_is_refused(farm: Path) -> None:
    cases: tuple[dict[str, Any], ...] = (
        {"dataset": str(farm), "attackers": ["identifier"]},
        {"scan": "latest"},
    )
    for options in cases:
        with pytest.raises(EvaluationError) as raised:
            run_leakage(attacker_provider="offline", **options)
        assert raised.value.code == "attacker_provider_unused"


def test_half_a_character_in_an_answer_does_not_end_the_run() -> None:
    answer = read_answer('{"code": "x = \\"\\ud800\\"", "summary": "a \\udfff bank"}')
    assert answer.data == {"code": 'x = "?"', "summary": "a ? bank"}
    guess = compare(answer.data["code"], "x = 1\n", Language.PYTHON)
    assert guess["syntax"] is not None


@pytest.mark.usefixtures("no_scan")
def test_a_remote_attacker_is_off_until_it_is_allowed(
    farm: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LAB_KEY", "synthetic-value")
    with pytest.raises(PrivacyRefusal) as raised:
        run_leakage(
            dataset=str(farm), levels=["L3"], attacker_provider="lab",
            controls=remote(allowed=False),
        )  # fmt: skip
    assert raised.value.code == "remote_attacker_not_allowed"


@pytest.mark.usefixtures("no_scan")
def test_a_remote_attacker_never_reads_private_code(
    farm: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LAB_KEY", "synthetic-value")
    truth = json.loads((farm / "ground-truth.json").read_text())
    (farm / "ground-truth.json").write_text(json.dumps({**truth, "synthetic": False}))
    with pytest.raises(PrivacyRefusal) as raised:
        run_leakage(
            dataset=str(farm), levels=["L3"], attacker_provider="lab",
            controls=remote(allowed=True),
        )  # fmt: skip
    assert raised.value.code == "remote_attacker_on_private_code"


@pytest.mark.usefixtures("no_scan")
def test_a_remote_attacker_needs_consent_of_its_own(
    farm: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LAB_KEY", "synthetic-value")
    asked: list[str] = []

    def approve(request: Any) -> Any:
        asked.append(repr(request))
        return ConsentDecision(granted=False, source="none")

    with pytest.raises(EvaluationError):
        run_leakage(
            dataset=str(farm), levels=["L3"], attacker_provider="lab",
            controls=remote(allowed=True, approve=approve),
        )  # fmt: skip
    assert len(asked) == 1
