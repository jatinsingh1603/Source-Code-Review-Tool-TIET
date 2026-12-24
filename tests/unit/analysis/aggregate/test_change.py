"""How a finding is told to be new, exposed or old (ADR-0028)."""

from pathlib import Path

import pytest

from codekavach.analysis.aggregate.change import (
    SourceText,
    base_candidates,
    classify,
    silenced_keys,
    was_silenced,
)
from codekavach.core.models import (
    BaseAnalysis,
    Candidate,
    ChangeSet,
    ChangeState,
    FileChange,
    Location,
)
from codekavach.core.models.fingerprint import FingerprintParts, fingerprint_fields, snippet_hash

LINES = "".join(f"call_{n}()\n" for n in range(1, 30))
STAGE = "analyse-rules"


def tree(root: Path, **files: str) -> SourceText:
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (root / f"{name}.py").write_text(text, encoding="utf-8")
    return SourceText(root)


def cand(path: str, line: int, code: str, *, engine: str = "e", symbol: str = "f") -> Candidate:
    parts = FingerprintParts(
        engine=engine, rule_id="r", path=path, symbol=symbol, snippet_hash=snippet_hash([code])
    )
    return Candidate.create(
        rule_id="r",
        engine=engine,
        locations=(Location(path=path, start_line=line, end_line=line),),
        **fingerprint_fields([parts])[0],
    )


def analysed(source: SourceText | None, *found: Candidate, **facts: object) -> BaseAnalysis:
    kept = base_candidates(found, source, lambda _candidate: False)
    return BaseAnalysis.model_validate({"compared": True, "candidates": kept, **facts})


def change(*files: FileChange, **facts: object) -> ChangeSet:
    return ChangeSet.model_validate({"base": "main", "kind": "commit", "files": files, **facts})


def state_of(
    candidate: Candidate, what: ChangeSet, base: BaseAnalysis, source: SourceText
) -> ChangeState | None:
    return classify({STAGE: [candidate]}, what, base, source).get(str(candidate.id))


def test_the_base_decides_and_not_the_line(tmp_path: Path) -> None:
    head, before = tree(tmp_path / "h", a=LINES), tree(tmp_path / "b", a=LINES)
    base = analysed(before, cand("a.py", 3, "call_3()"))
    everything = change(FileChange(path="a.py"))
    assert state_of(cand("a.py", 9, "call_3()"), everything, base, head) is ChangeState.EXISTING
    new = cand("a.py", 5, "call_5()")
    touched = change(FileChange(path="a.py", lines=((5, 5),)))
    beside = change(FileChange(path="a.py", lines=((6, 9),)))
    assert state_of(new, touched, base, head) is ChangeState.INTRODUCED
    assert state_of(new, beside, base, head) is ChangeState.EXPOSED
    assert state_of(new, change(), base, head) is ChangeState.EXPOSED


def test_copies_are_counted(tmp_path: Path) -> None:
    source = tree(tmp_path, a="same()\nsame()\nsame()\n")
    base = analysed(source, cand("a.py", 1, "same()"))
    first, second, third = (cand("a.py", n, "same()") for n in (1, 2, 3))
    states = classify(
        {STAGE: [first, second, third]},
        change(FileChange(path="a.py", lines=((1, 2),))),
        base,
        source,
    )
    assert [states[str(c.id)].value for c in (first, second, third)] == [
        "introduced",
        "introduced",
        "existing",
    ]


def test_a_renamed_file_is_looked_up_under_its_old_name(tmp_path: Path) -> None:
    source = tree(tmp_path, new=LINES, old=LINES)
    base = analysed(source, cand("old.py", 3, "call_3()"))
    moved = change(FileChange(path="new.py", previous_path="old.py", lines=()))
    assert state_of(cand("new.py", 3, "call_3()"), moved, base, source) is ChangeState.EXISTING


def test_code_that_moved_is_old_only_one_for_one(tmp_path: Path) -> None:
    source = tree(tmp_path, old=LINES, new=LINES, copy=LINES)
    before = cand("old.py", 3, "call_3()")
    added = change(FileChange(path="new.py"), FileChange(path="copy.py"))
    moved, copied = cand("new.py", 3, "call_3()"), cand("copy.py", 3, "call_3()")
    base = analysed(source, before)
    assert state_of(moved, added, base, source) is ChangeState.EXISTING
    both = classify({STAGE: [moved, copied]}, added, base, source)
    assert sorted(state.value for state in both.values()) == ["existing", "introduced"]
    # still in its old place: the other one is a copy
    kept = classify({STAGE: [before, moved]}, added, base, source)
    assert kept[str(moved.id)] is ChangeState.INTRODUCED
    # another function, or a base without its source: not the same code for sure
    elsewhere = cand("new.py", 3, "call_3()", symbol="g")
    assert state_of(elsewhere, added, base, source) is ChangeState.INTRODUCED
    assert state_of(moved, added, analysed(None, before), source) is ChangeState.INTRODUCED


@pytest.mark.parametrize(
    ("facts", "engine", "state"),
    [
        ({"unknown_engines": ("opengrep",)}, "opengrep", ChangeState.UNKNOWN),
        ({"unknown_engines": ("opengrep",)}, "e", ChangeState.EXISTING),
        ({"unknown_stages": (STAGE,)}, "e", ChangeState.UNKNOWN),
        ({}, "external-sarif.zap", ChangeState.UNKNOWN),
        ({"compared": False}, "e", ChangeState.UNKNOWN),
    ],
)
def test_what_the_base_cannot_say_stays_open(
    tmp_path: Path, facts: dict[str, object], engine: str, state: ChangeState
) -> None:
    source = tree(tmp_path, a=LINES)
    candidate = cand("a.py", 3, "call_3()", engine=engine)
    assert state_of(candidate, change(), analysed(source, candidate, **facts), source) is state
    assert state.counts is (state is not ChangeState.EXISTING)


def test_another_version_of_the_tool_explains_a_missing_result(tmp_path: Path) -> None:
    source = tree(tmp_path, a=LINES)
    old, new = cand("a.py", 3, "call_3()"), cand("a.py", 5, "call_5()")
    base = analysed(source, old, same_tool=False)
    assert state_of(old, change(), base, source) is ChangeState.EXISTING
    assert state_of(new, change(), base, source) is ChangeState.UNKNOWN


def test_a_secret_of_the_history_is_old_when_the_base_holds_its_commit(tmp_path: Path) -> None:
    source = tree(tmp_path, a=LINES)
    facts = (("secret.commit", "abc"), ("secret.in_history", "true"))
    secret = cand("a.py", 1, "x").evolve(properties=facts)
    base = analysed(source, commits=("abc",))
    assert state_of(secret, change(), base, source) is ChangeState.EXISTING
    assert state_of(secret, change(), analysed(source), source) is ChangeState.INTRODUCED


def test_a_scan_without_a_base_gives_no_state(tmp_path: Path) -> None:
    source = tree(tmp_path, a=LINES)
    candidate = cand("a.py", 3, "call_3()")
    assert classify({STAGE: [candidate]}, ChangeSet(), BaseAnalysis(), source) == {}
    narrowed = change(files_only=True)
    assert classify({STAGE: [candidate]}, narrowed, BaseAnalysis(), source) == {}


def test_an_inline_marker_is_old_when_the_base_has_it_on_the_same_finding(tmp_path: Path) -> None:
    source = tree(tmp_path, a=LINES)
    candidate = cand("a.py", 3, "call_3()")
    base = analysed(source, candidate)
    assert not was_silenced(candidate, change(), base, silenced_keys(base))
    marked = BaseAnalysis(
        compared=True, candidates=base_candidates([candidate], source, lambda _c: True)
    )
    assert was_silenced(candidate, change(), marked, silenced_keys(marked))


def test_without_the_results_of_the_base_only_an_untouched_marker_is_old() -> None:
    candidate = cand("a.py", 3, "call_3()")
    nothing = BaseAnalysis()

    def old(what: ChangeSet) -> bool:
        return was_silenced(candidate, what, nothing, set())

    assert old(change())
    assert old(change(FileChange(path="a.py", lines=((9, 9),))))
    for line in (2, 3):  # the line above may hold the marker
        assert not old(change(FileChange(path="a.py", lines=((line, line),))))
    assert not old(change(FileChange(path="a.py")))
    assert not old(ChangeSet(base="gone"))
