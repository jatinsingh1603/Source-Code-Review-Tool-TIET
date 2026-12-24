"""Every published CWE resolves to official facts and to advice that fits it, or to neutral text."""

import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml

from codekavach.core.cwe import default_data_dir
from codekavach.report.model.library import GENERIC, LIBRARY, cwe_name, lookup, owasp_category
from codekavach.risk.taxonomy.loader import (
    BASELINE_GROUP,
    FALLBACK_FAMILY,
    KnowledgeBase,
    KnowledgeBaseError,
    parse_knowledge_base,
)
from codekavach.risk.taxonomy.mapper import StandardsAnnotator

DATA = default_data_dir()
ROOT = Path(__file__).resolve().parents[3]
VALIDATE = "Validate untrusted input on the server against an allow-list"


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return parse_knowledge_base(DATA)


@pytest.fixture(scope="module")
def published() -> dict[int, dict[str, object]]:
    content = json.loads((DATA / "cwe" / "mitre.json").read_text(encoding="utf-8"))
    return {int(number): row for number, row in content["entries"].items()}


def _numbers(value: object) -> set[int]:
    if isinstance(value, bool):
        return set()
    if isinstance(value, int):
        return {value}
    if isinstance(value, list | tuple | set):
        return set().union(*map(_numbers, value)) if value else set()
    if isinstance(value, dict):
        return _numbers(list(value.values()))
    return set()


def _adapter_cwes() -> set[int]:
    """The CWEs named in the engine adapters, the IaC and SCA stages and the fallback table."""
    analysis = ROOT / "src" / "codekavach" / "analysis"
    found: set[int] = set()
    for path in analysis.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        found.update(int(n) for n in re.findall(r"CWE-(\d+)", text))
        found.update(int(n) for n in re.findall(r"\bcwe\w*\"?\s*[=:]\s*\(?(\d+)", text))
    for path in analysis.rglob("cwe_fallback.toml"):
        found |= _numbers(tomllib.loads(path.read_text(encoding="utf-8")))
    return found


def test_every_cwe_a_finding_can_carry_is_known(kb: KnowledgeBase) -> None:
    adapters = _adapter_cwes()
    assert len(adapters) > 30, "the adapter tables moved: this test reads none of them"
    assert not sorted(adapters - set(kb.weaknesses))


@pytest.mark.parametrize(
    ("cwe", "expected"),
    [
        (415, "Release each allocation once"),
        (307, "Limit failed sign-in attempts"),
        (620, "Ask for the current password"),
        (640, "single-use reset token"),
        (88, "end-of-options marker"),
        (91, "XML library"),
        (113, "response API"),
        (285, "Enforce authorisation on the server"),
        (922, "Do not store the data"),
        (1236, "prefix a cell"),
        (252, "Check the return value"),
        (522, "salted hashes"),
        (134, "constant format string"),
        (476, "before it is used"),
        (416, "one owner responsible"),
        (404, "release every resource"),
        (297, "host name"),
        (546, "seldom gives an attacker anything"),
    ],
)
def test_advice_fits_the_weakness(kb: KnowledgeBase, cwe: int, expected: str) -> None:
    advice = StandardsAnnotator(kb).annotations((cwe,)).remediation
    assert expected in " ".join(advice.split())
    assert VALIDATE not in advice


@pytest.mark.parametrize("cwe", [999_999, 664, 1302, 435])
def test_a_weakness_without_guidance_gets_neutral_text(kb: KnowledgeBase, cwe: int) -> None:
    family = kb.family_for((cwe,))
    notes = StandardsAnnotator(kb).annotations((cwe,))
    assert family.key == FALLBACK_FAMILY == "unclassified"
    assert VALIDATE not in notes.remediation
    assert "no specific guidance" in notes.remediation
    baseline = {(c.framework, c.id) for c in kb.groups[BASELINE_GROUP]}
    assert {(ref.scheme, ref.id) for ref in notes.compliance} == baseline


def test_only_input_validation_weaknesses_get_input_validation_advice(kb: KnowledgeBase) -> None:
    def under_validation(cwe: int) -> bool:
        current: int | None = cwe
        while current is not None:
            # 20 validation, 172 encoding, 178 case, 182-184 filters, 228 malformed input, 99 names
            if current in {20, 99, 172, 178, 182, 183, 184, 228}:
                return True
            current = kb.weaknesses[current].parent
        return False

    wrong = [
        entry.id
        for entry in kb.weaknesses.values()
        if entry.family == "input-validation"
        and entry.abstraction != "category"
        and not under_validation(entry.id)
    ]
    assert not wrong


def test_a_broad_category_does_not_hide_the_weakness(kb: KnowledgeBase) -> None:
    primary = kb.primary((417, 352))
    assert primary is not None
    assert primary.id == 352


@pytest.mark.parametrize(
    ("cwes", "expected"),
    [
        ((20, 89), 89),  # validation gives way to the weakness it enables
        ((74, 77, 78), 78),  # an ancestor gives way to its descendant
        ((284, 862), 862),
        ((693, 20), 20),  # and any guidance is better than none
        ((79, 89), 79),  # otherwise the order stands
        ((1284, 787), 1284),  # advice of its own is not generic
        ((999_999, 416), 416),
    ],
)
def test_the_most_specific_weakness_decides(
    kb: KnowledgeBase, cwes: tuple[int, ...], expected: int
) -> None:
    primary = kb.primary(cwes)
    assert primary is not None
    assert primary.id == expected


def test_our_rows_agree_with_the_published_list(
    kb: KnowledgeBase, published: dict[int, dict[str, object]]
) -> None:
    rows = yaml.safe_load((DATA / "cwe" / "catalogue.yaml").read_text(encoding="utf-8"))
    requirements = {number.partition("-")[2] for number in kb.asvs}
    for row in rows["weaknesses"]:
        official = published[row["id"]]
        assert set(row.get("capec", [])) <= _numbers(official.get("capec", [])), row["id"]
        assert set(row.get("asvs", [])) <= requirements, row["id"]


def test_the_evaluation_hierarchy_agrees_with_the_published_list(
    published: dict[int, dict[str, object]],
) -> None:
    view = yaml.safe_load((DATA / "cwe" / "research-view.yaml").read_text(encoding="utf-8"))
    for node in view["nodes"]:
        official = published[node["id"]]
        assert node["abstraction"] == official["abstraction"], node["id"]


def test_the_published_list_keeps_its_licence_and_version() -> None:
    content = json.loads((DATA / "cwe" / "mitre.json").read_text(encoding="utf-8"))
    assert "Copyright (c) 2006-2026, The MITRE Corporation" in content["copyright"]
    assert "royalty-free license to use CWE" in content["licence"]
    sources = yaml.safe_load((DATA / "SOURCES.yaml").read_text(encoding="utf-8"))
    release = content["release"]
    assert re.fullmatch(r"[0-9a-f]{64}", release["sha256"])
    assert release["version"] in sources["sources"]["cwe"]["version"]
    assert release["date"] in sources["sources"]["cwe"]["version"]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("families:\n  xss: [79, 79]\n", "twice"),
        ("families:\n  xss: [987654]\n", "does not list"),
        ("families:\n  no-such-family: [79]\n", "unknown family"),
    ],
)
def test_a_wrong_assignment_is_refused(tmp_path: Path, text: str, message: str) -> None:
    for path in DATA.rglob("*"):
        if path.is_file():
            target = tmp_path / path.relative_to(DATA)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
    (tmp_path / "cwe" / "assignments.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(KnowledgeBaseError, match=message):
        parse_knowledge_base(tmp_path)


def test_the_report_library_covers_what_the_catalogue_covers(kb: KnowledgeBase) -> None:
    assert set(LIBRARY) <= set(kb.weaknesses)
    old, new = owasp_category("A03:2021"), owasp_category("A03:2025")
    assert old is not None and old.title == "Injection"
    assert new is not None and new.title == "Software Supply Chain Failures"
    assert owasp_category("A03", "2021") == old
    assert owasp_category("A03") is None, "without an edition the category is not known"
    assert owasp_category("A03:2017") is None
    double_free = lookup((415,))
    assert double_free is not GENERIC
    assert double_free.name == cwe_name(415) == "Double Free"
    assert "Definition of CWE-415, The MITRE Corporation" in double_free.description
    assert "Release each allocation once" in double_free.short_term
    assert lookup((999_999,)) is GENERIC
