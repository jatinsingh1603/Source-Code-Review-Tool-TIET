"""Nothing that states the answer is part of what is scanned (#279, docs/eval/DATA_HYGIENE.md)."""

from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.eval.datasets import layouts
from codekavach.eval.datasets.layouts import Dataset, load_dataset, resolve_dataset
from codekavach.eval.decontaminate import Decontaminator, juliet_tell_tales, owasp_tell_tales
from codekavach.eval.scanrun import copy_dataset
from tests.support.benchmarks import BUILDERS, generic, owasp

RECORDS = ("SOURCE.json", "LICENCE.txt", "ground-truth.jsonl", "ground-truth.jsonl.sha256")


def copied(dataset: Dataset, tmp_path: Path) -> list[str]:
    copy = tmp_path / "copy"
    copy_dataset(dataset, copy)
    return sorted(p.relative_to(copy).as_posix() for p in copy.rglob("*") if p.is_file())


@pytest.mark.parametrize("layout", list(BUILDERS))
def test_the_scanned_copy_holds_no_truth_file(layout: str, tmp_path: Path) -> None:
    root = BUILDERS[layout](tmp_path / "data")
    for name in RECORDS:
        (root / name).write_text("{}")
    dataset = load_dataset(root)
    assert dataset.truth_files, "every layout declares where its answers are"
    files = copied(dataset, tmp_path)
    assert files, "the code itself is copied"
    for name in (*dataset.truth_files, *RECORDS):
        assert (root / name).exists()
        assert not [f for f in files if f == name or f.startswith(f"{name}/")]


def test_only_the_declared_files_are_left_out(tmp_path: Path) -> None:
    files = copied(load_dataset(generic(tmp_path / "data")), tmp_path)
    assert files == ["app.py", "docs/ground-truth.json"]


def test_the_manifest_layout_leaves_out_labels_and_recorded_answers(tmp_path: Path) -> None:
    files = copied(resolve_dataset("kavachbank"), tmp_path)
    assert "services/api/accounts.py" in files
    assert not [f for f in files if f.startswith(("ground-truth/", "cassettes/"))]


@pytest.mark.parametrize("layout", ["owasp", "juliet"])
def test_names_paths_and_comments_do_not_give_the_answer(layout: str, tmp_path: Path) -> None:
    dataset = load_dataset(BUILDERS[layout](tmp_path / "data"))
    copy = tmp_path / "copy"
    cleaner = copy_dataset(dataset, copy)
    files = [p for p in copy.rglob("*") if p.is_file()]
    text = "\n".join(f"{p.relative_to(copy)}\n{p.read_text()}" for p in files).lower()
    for word in (
        "benchmarktest0",
        "sqli-00",
        "cmdi-00",
        "cwe89",
        "flaw",
        "bad(",
        "badsink",
        "goodg2b",
    ):
        assert word not in text
    # A finding in the copy is matched under the dataset's own path, at the same line.
    originals = {cleaner.original(p.relative_to(copy).as_posix()) for p in files}
    assert {item.file for item in dataset.truth} <= originals
    for path in files:
        source = dataset.root / cleaner.original(path.relative_to(copy).as_posix())
        assert len(path.read_text().splitlines()) == len(source.read_text().splitlines())


def test_a_name_is_replaced_the_same_way_everywhere() -> None:
    cleaner = Decontaminator(juliet_tell_tales())
    name = cleaner.path("CWE89_SQL_Injection__x_01.java").removesuffix(".java")
    assert f"class {name} " in cleaner.text("class CWE89_SQL_Injection__x_01 {}")
    assert "http://example.com" in cleaner.text('"http://example.com"')
    assert cleaner.text("badge = goodbye") == "badge = goodbye"


@given(st.text(alphabet='ab/*\n "CWE89_flaw', max_size=200))
def test_cleaning_keeps_every_line_where_it_was(text: str) -> None:
    for tales in (juliet_tell_tales(), owasp_tell_tales(["sqli"])):
        assert Decontaminator(tales).text(text).count("\n") == text.count("\n")


def test_limiting_a_dataset_keeps_what_the_loader_declared(tmp_path: Path) -> None:
    dataset = load_dataset(owasp(tmp_path / "data"))
    limited = dataset.limited(1)
    assert limited.truth_files == dataset.truth_files
    assert limited.tell_tales == dataset.tell_tales
    assert len(limited.vulnerabilities) == 1 < len(dataset.vulnerabilities)


def test_only_business_terms_are_listed_for_the_scan() -> None:
    """A planted secret in the domain terms would hide a secret detector that misses it."""
    dataset = resolve_dataset("kavachbank")
    terms = {c.value for c in dataset.canaries if c.category == "term"}
    assert "festival bonus" in terms
    assert "hunter2hunter2" not in terms
    assert layouts.TERMS.name == "terms.txt"


def test_a_link_brings_nothing_into_the_copy(tmp_path: Path) -> None:
    """A scan skips symbolic links; followed, they would bring in files from outside the dataset."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "private.py").write_text("import os\nos.system(input())\n")
    root = generic(tmp_path / "data")
    (root / "linked.py").symlink_to(outside / "private.py")
    (root / "linked").symlink_to(outside)
    (root / "answers.txt").symlink_to("ground-truth.json")
    (root / "broken").symlink_to(tmp_path / "gone")
    assert copied(load_dataset(root), tmp_path) == ["app.py", "docs/ground-truth.json"]


def test_the_output_of_an_earlier_scan_of_the_dataset_is_not_scanned(tmp_path: Path) -> None:
    root = generic(tmp_path / "data")
    for name in (".codekavach", "codekavach-report"):
        (root / name).mkdir()
        (root / name / "old.json").write_text("{}")
    assert copied(load_dataset(root), tmp_path) == ["app.py", "docs/ground-truth.json"]


def test_good_and_bad_inside_a_name_are_replaced_too() -> None:
    text = Decontaminator(juliet_tell_tales()).text(
        "#ifndef OMITBAD\nstatic int helperBad(void) { return dataGoodBuffer + case_bad; }\n"
    )
    for word in ("OMITBAD", "helperBad", "dataGoodBuffer", "case_bad"):
        assert word not in text
    kept = "Goodbye goodness badge isBadge"
    assert Decontaminator(juliet_tell_tales()).text(kept) == kept
