"""Patterns over Java and Go: declared types, fields of a receiver, formatted strings (#235)."""

import pytest

from codekavach.core.models import Language
from tests.support.rules import lines_of, matches_of

DYNAMIC = {"metavariable": "$X", "kind": "dynamic_string"}
REQUEST = {"metavariable": "$X", "kind": "request_derived"}


def go_lines(
    body: str, *, parameters: str = "name string", kind: dict[str, str] = DYNAMIC
) -> list[int]:
    match = {"any": [{"pattern": "$D.Query($X)", "where": [kind]}]}
    code = (
        'package a\nconst Table = "t"\nvar other = "u"\n'
        f"func (h *Handler) find({parameters}) {{\n{body}\n}}\n"
    )
    found = matches_of(code, match, language=Language.GO, id="go.sqli.typed", languages=["go"])
    return [line - 4 for line in lines_of(code, found)]


def java_lines(
    body: str, *, parameters: str = "String name", kind: dict[str, str] = DYNAMIC
) -> list[int]:
    match = {"any": [{"pattern": "$S.executeQuery($X)", "where": [kind]}]}
    code = (
        f'class A {{ static final String t = "t";\nObject find({parameters}) {{\n{body}\n}}\n}}\n'
    )
    found = matches_of(
        code, match, language=Language.JAVA, id="java.sqli.typed", languages=["java"]
    )
    return [line - 2 for line in lines_of(code, found)]


@pytest.mark.parametrize("receiver", ["db", "h.DB", "h.store.DB", "h.open()"])
def test_a_go_pattern_matches_any_receiver_and_its_built_string(receiver: str) -> None:
    assert go_lines(f'{receiver}.Query("a" + name + "b")') == [1]
    assert go_lines(f"{receiver}.Query(`a` + name)") == [1]
    assert go_lines(f'{receiver}.Query("a")') == []


def test_a_formatted_or_assigned_go_string_is_dynamic() -> None:
    assert go_lines('db.Query(fmt.Sprintf("a %s", name))') == [1]
    assert go_lines('q := "a" + name\ndb.Query(q)') == [2]
    assert go_lines('var q = "a" + name\ndb.Query(q)') == [2]
    assert go_lines('q := "a"\ndb.Query(q)') == []


def test_a_go_constant_or_number_does_not_make_a_string_dynamic() -> None:
    assert go_lines('db.Query("a" + Table)') == []
    assert go_lines('db.Query("a" + other)') == []
    assert go_lines('db.Query(fmt.Sprintf("a %d", id))', parameters="id int64") == []


def test_go_request_data_is_told_from_what_the_program_makes() -> None:
    handler = "w http.ResponseWriter, r *http.Request"
    assert go_lines('db.Query(r.FormValue("q"))', parameters=handler, kind=REQUEST) == [1]
    assert go_lines("db.Query(w)", parameters=handler, kind=REQUEST) == []
    assert go_lines("db.Query(ctx)", parameters="ctx context.Context", kind=REQUEST) == []
    assert go_lines('db.Query(c.Param("q"))', parameters="c *gin.Context", kind=REQUEST) == [1]


def test_a_built_java_string_is_dynamic() -> None:
    assert java_lines('s.executeQuery("a" + name);') == [1]
    assert java_lines('this.s.executeQuery(String.format("a %s", name));') == [1]
    assert java_lines('String q = "a" + name;\ns.executeQuery(q);') == [2]
    assert java_lines('s.executeQuery("a" + "b");') == []


def test_a_java_constant_or_number_does_not_make_a_string_dynamic() -> None:
    assert java_lines('s.executeQuery("a" + t);') == []
    assert java_lines('s.executeQuery("a" + Names.TABLE);') == []
    assert java_lines('s.executeQuery("a" + id);', parameters="long id") == []
    assert java_lines('int n = 1;\ns.executeQuery("a" + n);') == []


def test_a_java_method_name_is_not_mistaken_for_a_parameter() -> None:
    assert java_lines("s.executeQuery(config.name());", kind=REQUEST) == []
    assert java_lines("s.executeQuery(name.trim());", kind=REQUEST) == [1]
    assert java_lines("s.executeQuery(x);", parameters="final String... x", kind=REQUEST) == [1]


def test_a_typescript_parameter_is_request_data_unless_it_is_a_number() -> None:
    match = {"any": [{"pattern": "run($X)", "where": [REQUEST]}]}
    code = (
        "function a(id: string) { run(id); }\nfunction b(id: number) { run(id); }\n"
        "function c({ id }: Query) { run(id); }\nfunction d(id?: string) { run(id); }\n"
    )
    found = matches_of(
        code,
        match,
        language=Language.TYPESCRIPT,
        id="javascript.sqli.typed",
        languages=["javascript", "typescript"],
    )
    assert lines_of(code, found) == [1, 3, 4]
