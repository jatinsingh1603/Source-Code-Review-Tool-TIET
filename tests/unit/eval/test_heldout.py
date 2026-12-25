"""Planted values that are made up when the run starts (#281)."""

import ast
import json
from collections import Counter
from pathlib import Path

import pytest
import yaml

from codekavach.core.models import Language
from codekavach.eval.datasets.layouts import resolve_dataset
from codekavach.eval.heldout import HELD_OUT_FILES, held_out
from codekavach.eval.leakage import run_leakage
from tests.support.symbols import table_of

ROOT = Path(__file__).resolve().parents[3]


def test_a_seed_gives_its_own_values_every_time() -> None:
    first, again, other = held_out(5), held_out(5), held_out(6)
    assert (first.files, first.canaries) == (again.files, again.canaries)
    assert not {c.value for c in first.canaries} & {c.value for c in other.canaries}
    assert "5" in repr(first) and not any(c.value in repr(first) for c in first.canaries)


def test_every_value_is_in_a_module_that_parses() -> None:
    held = held_out(1)
    assert set(held.files) == set(HELD_OUT_FILES)
    code = "\n".join(held.files.values())
    joined = code.replace("_", " ").casefold()
    for canary in held.canaries:
        camel = "".join(w if not i else w.title() for i, w in enumerate(canary.value.split()))
        assert canary.value in code or canary.value in joined or camel in code
    for path, text in held.files.items():
        if path.endswith(".py"):
            ast.parse(text)
        elif path.endswith(".yaml"):
            assert yaml.safe_load(text)["kind"] == "Pod"
        elif path.endswith(".js"):
            _, table = table_of(Language.JAVASCRIPT, text)
            assert table.symbols


def test_every_held_out_value_is_in_what_a_blind_scan_reads_and_l1_hides_the_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The modules are sent whole at L1, so that a value of each shape is really put to the test."""
    monkeypatch.setenv("CODEKAVACH_HOME", str(tmp_path / "home"))
    dataset = tmp_path / "toy"
    dataset.mkdir()
    (dataset / "app.py").write_text("import os\n\n\ndef run(name):\n    os.system(name)\n")
    (dataset / "ground-truth.json").write_text(
        json.dumps({"vulnerabilities": [{"id": "T1", "cwe": 78, "file": "app.py", "line": 5}]})
    )
    for seed in (3, 4):
        found = run_leakage(dataset=str(dataset), levels=["L1", "L2"], ablations=False, seed=seed)
        kinds = Counter(canary.category for canary in held_out(seed).canaries)
        for level, entry in found["levels"].items():
            rates = entry["canary"]["held_out"]
            assert {kind: rate["of"] for kind, rate in rates.items()} == kinds, level
            assert rates["secret"]["count"] == rates["pii"]["count"] == 0, entry["canary"]["found"]
        assert found["levels"]["L1"]["canary"]["held_out"]["term"]["count"] > 0
        assert found["levels"]["L2"]["canary"]["passed"]


def test_no_value_is_known_to_the_repository_or_the_dataset() -> None:
    known = {canary.value for canary in resolve_dataset("kavachbank").canaries}
    sources = [p.read_text() for p in (ROOT / "src/codekavach/privacy").rglob("*.py")]
    for canary in held_out(2).canaries:
        assert canary.value not in known
        assert not any(canary.value in text for text in sources)


def test_a_run_records_its_seed_and_no_value(tmp_path: Path) -> None:
    dataset = tmp_path / "toy"
    dataset.mkdir()
    (dataset / "app.py").write_text("import os\n\n\ndef run(name):\n    os.system(name)\n")
    (dataset / "ground-truth.json").write_text(
        json.dumps({"vulnerabilities": [{"id": "T1", "cwe": 78, "file": "app.py", "line": 5}]})
    )
    results = run_leakage(
        dataset=str(dataset), levels=["L3"], ablations=False, seed=9, out=str(tmp_path / "out")
    )
    assert results["provenance"]["seeds"]["held_out"] == 9
    assert "--dictionary none --seed 9 --no-ablations" in results["provenance"]["command"]
    drawn = run_leakage(dataset=str(dataset), levels=["L3"], ablations=False)
    assert isinstance(drawn["provenance"]["seeds"]["held_out"], int)
    written = "".join(path.read_text() for path in (tmp_path / "out").iterdir())
    assert not any(canary.value in written for canary in held_out(9).canaries)
    assert "at most" in written, "no leak is printed with the rate it still allows"
    # The probes are no part of the dataset: they change neither its recall nor its precision.
    assert results["levels"]["L3"]["detection_f1"] == pytest.approx(1.0)
