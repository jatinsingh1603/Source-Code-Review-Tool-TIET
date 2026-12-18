"""The canary corpus helper (E28-02): manifest agreement, value forms and silent failures."""

from pathlib import Path

import pytest

from tests.support.canary import (
    ENCODED_PLACEMENTS,
    PATH_LINE,
    Canary,
    assert_no_canaries,
    forms_of,
    leaks,
    load_canaries,
    manifest_entries,
    markers,
    materialise,
    materialised_line,
    materialised_path,
    resolve,
    written,
)

PLACEMENTS = {
    "annotation",
    "assignment",
    "base64",
    "comment",
    "concatenation",
    "docstring",
    "file_name",
    "hex",
    "identifier",
    "interpolation",
    "log_statement",
    "multiline_string",
    "structured_data",
    "test_data",
}
# Heredoc has no form in Python or JavaScript; annotation has none in plain JavaScript.
CORE_PLACEMENTS = {
    "assignment",
    "base64",
    "comment",
    "concatenation",
    "file_name",
    "hex",
    "identifier",
    "interpolation",
    "log_statement",
    "test_data",
}


def test_the_manifest_and_the_templates_agree_in_both_directions() -> None:
    in_files = sorted((f, line, ref) for f, line, _, ref in markers())
    in_manifest = sorted((e["file"], e["line"], e["value_ref"]) for e in manifest_entries())
    assert in_files == in_manifest


def test_an_encoded_marker_is_listed_with_its_placement() -> None:
    placement = {(e["file"], e["line"], e["value_ref"]): e["placement"] for e in manifest_entries()}
    for file, line, encoding, ref in markers():
        if encoding is not None:
            assert placement[(file, line, ref)] in ENCODED_PLACEMENTS[encoding]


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
    assert CORE_PLACEMENTS | {"annotation", "docstring", "multiline_string"} <= by_file["python"]
    assert by_file["javascript"] >= CORE_PLACEMENTS


def test_a_path_marker_is_listed_at_line_zero_and_renamed_away(tmp_path: Path) -> None:
    named = [c for c in load_canaries() if c.placement == "file_name"]
    assert named
    corpus = materialise(tmp_path)
    for canary in named:
        assert canary.line == PATH_LINE
        target = materialised_path(canary.file)
        assert "{{" not in target
        assert (corpus / target).is_file()
        assert canary.forms[-1] in target
        assert ":" not in canary.file, "a colon cannot stand in a Windows file name"
    assert not [p for p in corpus.rglob("*") if "{{" in p.name]


def test_a_name_form_covers_the_snake_case_spelling() -> None:
    assert forms_of("identifier", "kisan credit") == ("kisan credit", "kisan_credit")
    value = resolve("secret:aws_access_key")
    assert forms_of("identifier", value) == (value,)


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
        if canary.line == PATH_LINE:
            continue
        lines = (corpus / materialised_path(canary.file)).read_text(encoding="utf-8").splitlines()
        number = materialised_line(canary.file, canary.line)
        shifted += number != canary.line
        line = lines[number - 1].casefold()
        assert any(form.splitlines()[0].casefold() in line for form in canary.forms), canary.id
    assert shifted, "no canary sits below a multi-line value, so the shift goes untested"
