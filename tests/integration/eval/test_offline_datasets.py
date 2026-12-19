"""The dataset tooling with the network blocked: list, ensure, truth and a match run (E36-01)."""

import io
from pathlib import Path
from types import SimpleNamespace

from codekavach.config.models.root import Settings
from codekavach.eval.datasets.__main__ import run
from codekavach.eval.datasets.truth import load_ground_truth
from codekavach.eval.matching import Matcher

REPO = Path(__file__).parents[3]


def test_list_ensure_truth_and_match_work_offline(tmp_path: Path) -> None:
    settings = Settings.model_validate({"eval": {"cache_dir": str(tmp_path / "cache")}})
    out, err = io.StringIO(), io.StringIO()
    assert run(["list"], settings=settings, out=out, err=err) == 0
    assert "kavachbank" in out.getvalue() and "access_controlled" in out.getvalue()
    out = io.StringIO()
    assert run(["ensure", "kavachbank"], settings=settings, out=out, err=err) == 0
    assert (tmp_path / "cache" / "kavachbank").is_dir()
    meta = next((tmp_path / "cache" / "kavachbank").iterdir())
    assert (meta / "SOURCE.json").is_file() and (meta / "LICENCE.txt").is_file()
    out = io.StringIO()
    assert run(["ensure", "kavachbank"], settings=settings, out=out, err=err) == 0
    assert "cache hit" in out.getvalue()
    out = io.StringIO()
    assert run(["truth", "kavachbank"], settings=settings, out=out, err=err) == 0
    assert "vulnerable" in out.getvalue() and "services/" not in out.getvalue()
    err = io.StringIO()
    assert run(["ensure", "owasp-benchmark-python"], settings=settings, out=out, err=err) == 1
    assert "eval.allow_download" in err.getvalue()
    truth = load_ground_truth("kavachbank", settings=settings, repo_root=REPO)
    item = truth.items[0]
    assert item.region is not None
    hit = SimpleNamespace(
        id="f1", cwe=(item.cwe,),
        locations=(SimpleNamespace(path=item.path, start_line=item.region.start_line + 2,
                                   end_line=item.region.start_line + 2),),
    )  # fmt: skip
    report = Matcher().match([hit], truth)
    assert len(report.true_positives) == 1
    assert len(report.false_negatives) == len(truth) - 1


def test_the_cache_directory_is_outside_the_working_tree_or_ignored() -> None:
    ignore = (REPO / ".gitignore").read_text(encoding="utf-8")
    from codekavach.eval.datasets.cache import cache_root  # noqa: PLC0415

    default = cache_root(Settings())
    assert not default.resolve().is_relative_to(REPO.resolve()) or ".cache" in ignore
