"""Slices of configuration files and SQL, which are cut by lines (E26-02)."""

import pytest

from codekavach.core.models import CodeSlice, SegmentRole, SliceStrategy
from codekavach.privacy.slicing.base import SlicingError
from codekavach.privacy.slicing.budget import SliceBudget
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.select import StrategySelector
from tests.support.slicing import candidate_at, make_index

FILLING = "\n".join(f"    setting{n}: {n}" for n in range(200))
MANIFEST = f"""apiVersion: v1
kind: Deployment
metadata:
  name: api
other:
{FILLING}
spec:
  # one container
  containers:
    - name: api
      securityContext:
        privileged: true
tail:
{FILLING}
"""
AT = MANIFEST.split("\n").index("        privileged: true") + 1


def cut(
    sources: dict[str, str],
    path: str,
    line: int,
    *,
    tokens: int = 3000,
    whole: bool = False,
    cwe: tuple[int, ...] = (250,),
) -> CodeSlice:
    ceiling = SliceStrategy.WHOLE_FILE if whole else SliceStrategy.TAINT_PATH
    return StrategySelector(ceiling=ceiling).build(
        candidate_at(path, line, cwe=cwe), make_index(sources), budget=SliceBudget(tokens)
    )


def text_of(slice_: CodeSlice) -> str:
    return "\n[...]\n".join(segment.text.expose() for segment in slice_.segments)


def test_a_window_keeps_the_lines_it_is_nested_in_and_the_kind_of_the_document() -> None:
    slice_ = cut({"k8s.yaml": MANIFEST}, "k8s.yaml", AT, tokens=500)
    text = text_of(slice_)
    assert slice_.strategy is SliceStrategy.SINK_WINDOW
    assert text.startswith("apiVersion: v1\nkind: Deployment\n")
    for line in ("spec:", "  containers:", "    - name: api", "        privileged: true"):
        assert line in text.split("\n")
    assert "metadata:" not in text and "setting100:" not in text
    primary = [s for s in slice_.segments if s.role is SegmentRole.PRIMARY]
    assert len(primary) == 1 and primary[0].region.contains_line(AT)


def test_every_line_of_a_slice_is_the_line_of_the_file() -> None:
    lines = MANIFEST.split("\n")
    for segment in cut({"k8s.yaml": MANIFEST}, "k8s.yaml", AT, tokens=500).segments:
        region = segment.region
        assert segment.text.expose().split("\n") == lines[region.start_line - 1 : region.end_line]


def test_l1_and_l2_take_the_whole_file_and_fall_back_to_the_window() -> None:
    whole = cut({"k8s.yaml": MANIFEST}, "k8s.yaml", AT, tokens=20_000, whole=True)
    assert whole.strategy is SliceStrategy.WHOLE_FILE and whole.fallback_reason is None
    part = cut({"k8s.yaml": MANIFEST}, "k8s.yaml", AT, tokens=500, whole=True)
    assert part.strategy is SliceStrategy.SINK_WINDOW
    assert part.fallback_reason == "over_budget" and part.truncated


def test_a_dockerfile_is_always_taken_whole() -> None:
    text = "FROM python:3\n" + "RUN true\n" * 60 + "CMD app\n"
    assert cut({"Dockerfile": text}, "Dockerfile", 1).segments[0].region.end_line == 62


def test_a_finding_about_something_missing_shows_the_block_it_is_missing_from() -> None:
    text = "resource:\n  limits:\n" + "".join(f"    k{n}: 1\n" for n in range(60)) + "next: 1\n"
    text = text.replace("    k0: 1\n", "    k0: 1\n    encrypted: false\n")
    here = text_of(cut({"a.yaml": text}, "a.yaml", 4, cwe=(311,)))
    assert "    k59: 1" in here and "next: 1" not in here
    assert "    k59: 1" not in text_of(cut({"a.yaml": text}, "a.yaml", 4, tokens=300))


def test_a_section_header_names_the_part_of_a_toml_file() -> None:
    text = "[first]\n" + "a = 1\n" * 80 + "[server]\n" + "b = 1\n" * 80 + "debug = true\n"
    shown = text_of(cut({"a.toml": text}, "a.toml", 163, tokens=300))
    assert shown.startswith("[server]\n[...]\n") and "[first]" not in shown


def test_sql_shows_the_statement_and_not_the_one_before_it() -> None:
    text = "SELECT 1;\nSELECT 2;\nCREATE FUNCTION f()\nAS $$\nEXECUTE a || b\n;\nSELECT 3;\n"
    assert text_of(cut({"a.sql": text}, "a.sql", 5)).startswith("CREATE FUNCTION f()\n")


def test_a_line_that_is_over_the_budget_is_refused() -> None:
    with pytest.raises(SlicingError) as refused:
        cut({"a.json": '{"a": "' + "word " * 4000 + '"}\n'}, "a.json", 1, tokens=200)
    assert refused.value.reason == "over_budget"


def test_a_file_that_may_not_be_sent_is_not_read() -> None:
    index = make_index({"a.yaml": "a: 1\n"}, never_send=lambda path: path == "a.yaml")
    with pytest.raises(SlicingError) as refused:
        StrategySelector().build(candidate_at("a.yaml", 1), index, budget=SliceBudget(500))
    assert refused.value.reason == "policy_never_send"


def test_without_the_setting_no_configuration_file_has_a_slice() -> None:
    made = make_index({"a.yaml": "a: 1\n"})
    index = ParseIndex(files=made._files, ast={})
    with pytest.raises(SlicingError) as refused:
        StrategySelector().build(candidate_at("a.yaml", 1), index, budget=SliceBudget(500))
    assert refused.value.reason == "unsupported_language"
