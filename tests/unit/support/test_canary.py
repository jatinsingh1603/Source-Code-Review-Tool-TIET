"""The canary corpus helper (E28-02): manifest agreement, value forms and silent failures."""

from pathlib import Path

import pytest

from tests.support.canary import (
    ENCODED_PLACEMENTS,
    Canary,
    assert_no_canaries,
    forms_of,
    leaks,
    load_canaries,
    manifest_entries,
    markers,
    materialise,
    materialised_line,
    resolve,
    written,
)

PLACEMENTS = {
    "assignment",
    "base64",
    "comment",
    "concatenation",
    "docstring",
    "hex",
    "interpolation",
    "log_statement",
    "multiline_string",
    "structured_data",
}


def test_the_manifest_and_the_templates_agree_in_both_directions() -> None:
    in_files = sorted((f, line, ref) for f, line, _, ref in markers())
    in_manifest = sorted((e["file"], e["line"], e["value_ref"]) for e in manifest_entries())
    assert in_files == in_manifest


def test_an_encoded_marker_is_listed_with_its_placement() -> None:
    placement = {(e["file"], e["line"], e["value_ref"]): e["placement"] for e in manifest_entries()}
    for file, line, encoding, ref in markers():
        if encoding is not None:
            assert placement[(file, line, ref)] == ENCODED_PLACEMENTS[encoding]


def test_every_entry_is_well_formed() -> None:
    canaries = load_canaries()
    assert len({c.id for c in canaries}) == len(canaries)
    for canary in canaries:
        assert canary.placement in PLACEMENTS
        assert canary.value_ref.startswith(f"{canary.kind}:{canary.subtype}")
        if canary.kind == "term":
            assert canary.l1 is None
        else:
            assert canary.l1 in {"caught", "missed"}
        assert all(len(form) >= 4 for form in canary.forms)


def test_python_and_javascript_cover_the_core_placements() -> None:
    by_file: dict[str, set[str]] = {}
    for canary in load_canaries():
        by_file.setdefault(canary.file.split("/")[0], set()).add(canary.placement)
    core = {"assignment", "base64", "comment", "concatenation", "hex", "interpolation"}
    assert core <= by_file["python"]
    assert core <= by_file["javascript"]


def test_the_forms_follow_the_placement() -> None:
    value = resolve("secret:aws_access_key")
    assert forms_of("assignment", value) == (value,)
    assert forms_of("base64", value) == (written("b64", value),)
    assert forms_of("hex", value) == (value.encode().hex(),)
    first, second = forms_of("concatenation", value)
    assert first + second == value
    assert written("split", value) == f'{first}" + "{second}'
    pem = resolve("secret:private_key_block")
    assert len(forms_of("multiline_string", pem)) > 2


def _canary(form: str) -> Canary:
    return Canary("CN-T-001", "secret", "x", "secret:x", "f.py", 1, "assignment", "caught", (form,))


def test_a_leak_is_found_inside_a_longer_token_and_case_folded() -> None:
    canary = _canary("AbCdEfGh")
    assert leaks({"payload 1": "xxabcdefghxx", "payload 2": "clean"}, [canary]) == [
        ("payload 1", "CN-T-001")
    ]
    assert leaks({"p": "ab"}, [_canary("ab")]) == []  # shorter than four characters


def test_a_failure_names_the_canary_and_never_its_value() -> None:
    canary = _canary("SyntheticValue1234")
    assert "SyntheticValue1234" not in repr(canary)
    with pytest.raises(AssertionError) as failure:
        assert_no_canaries({"ledger 3": "..SyntheticValue1234.."}, [canary])
    assert "CN-T-001" in str(failure.value)
    assert "ledger 3" in str(failure.value)
    assert "SyntheticValue1234" not in str(failure.value)


def test_a_manifest_line_maps_to_the_materialised_line_that_holds_the_value(tmp_path: Path) -> None:
    corpus = materialise(tmp_path)
    shifted = 0
    for canary in load_canaries():
        lines = (corpus / canary.file).read_text(encoding="utf-8").splitlines()
        number = materialised_line(canary.file, canary.line)
        shifted += number != canary.line
        first = canary.forms[0].splitlines()[0]
        assert first.casefold() in lines[number - 1].casefold(), canary.id
    assert shifted, "no canary sits below a multi-line value, so the shift goes untested"
