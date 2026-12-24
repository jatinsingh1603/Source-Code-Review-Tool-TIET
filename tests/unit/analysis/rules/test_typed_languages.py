"""Patterns over Java and Go: declared types, fields of a receiver, formatted strings (#235)."""

import time
from itertools import pairwise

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


def test_everything_added_to_a_java_string_counts() -> None:
    assert java_lines('String q = "a ";\nq += name;\ns.executeQuery(q);') == [3]
    assert java_lines('String q = "a ";\nq = q + name;\ns.executeQuery(q);') == [3]
    assert java_lines('String q = "a ";\nq += 1;\ns.executeQuery(q);') == []
    assert java_lines('s.executeQuery("a ".concat(name));') == [1]
    assert java_lines('s.executeQuery((String) ("a " + name));') == [1]
    assert java_lines('s.executeQuery(asc ? "a " + name : "b");') == [1]
    assert java_lines('s.executeQuery(asc ? "a" : "b");') == []
    # what is added after the call changes nothing
    assert java_lines('String q = "a ";\ns.executeQuery(q);\nq += name;') == []


def test_a_java_string_builder_is_followed_through_its_calls() -> None:
    built = 'StringBuilder b = new StringBuilder("a ");\n'
    assert java_lines(built + "b.append(name).append(1);\ns.executeQuery(b.toString());") == [3]
    assert java_lines(built + 'b.append("x");\ns.executeQuery(b.toString());') == []
    chained = 's.executeQuery(new StringBuilder().append("a ").append(name).toString());'
    assert java_lines(chained) == [1]
    assert java_lines("s.executeQuery(name.toString());") == []


def test_a_value_turned_into_a_number_cannot_change_a_statement() -> None:
    assert java_lines('s.executeQuery("a " + Integer.parseInt(name));') == []
    assert java_lines('s.executeQuery("a " + (int) name);') == []
    assert go_lines('db.Query("a " + strconv.Itoa(n))') == []
    assert go_lines('db.Query(fmt.Sprintf("a * %d", p.Limit))') == []
    assert go_lines('db.Query(fmt.Sprintf("a %[1]d", p.Limit))') == [1]
    assert go_lines('db.Query(fmt.Sprintf("a %d %s", p.Limit, name))') == [1]
    assert go_lines('db.Query(fmt.Sprintf("a %d", p.Limit, name))') == [1]  # one verb too few


def _lines(
    code: str, language: Language, pattern: str, kind: dict[str, str] | None = None
) -> list[int]:
    match = {"any": [{"pattern": pattern, **({"where": [kind]} if kind else {})}]}
    name = f"{language.value}.test.form"
    return lines_of(
        code, matches_of(code, match, language=language, id=name, languages=[language.value])
    )


def test_a_go_import_under_another_name_is_still_the_package() -> None:
    code = (
        'package a\nimport (\n  ex "os/exec"\n  "crypto/rand"\n  mrand "math/rand/v2"\n)\n'
        "func f() {\n  ex.Command(x)\n  mrand.Int()\n  mrand := 1\n  other.Command(x)\n}\n"
    )
    assert _lines(code, Language.GO, "exec.Command($X)") == [8]
    assert _lines(code, Language.GO, "rand.Int()") == [9]
    assert _lines(code, Language.GO, "ex.Command($X)") == [8]


@pytest.mark.parametrize(
    ("language", "code", "pattern", "found"),
    [
        (
            Language.JAVA,
            'class A { void f() {\njava.security.MessageDigest.getInstance("x");\n'
            'this.MessageDigest.getInstance("x");\nMine.MessageDigest.getInstance("x"); } }',
            "MessageDigest.getInstance($X)",
            [2],
        ),
        (
            Language.JAVA,
            "class A { void f() {\nnew java.util.Random();\nnew Mine.Random(); } }",
            "new Random()",
            [2],
        ),
        (
            Language.CSHARP,
            "class A { void F() {\nSystem.IO.File.Delete(x);\nmine.File.Delete(x); } }",
            "File.Delete($X)",
            [2],
        ),
        (
            Language.CSHARP,
            "class A { void F() {\nc.Query<User>(x);\nc.Other<User>(x); } }",
            "$C.Query($X)",
            [2],
        ),
        (
            Language.PHP,
            "<?php namespace A;\n\\md5($x);\n\\Mine\\md5($x);\nmd5($x);",
            "md5($X)",
            [2, 4],
        ),
    ],
)
def test_a_name_written_with_its_package_is_the_same_name(
    language: Language, code: str, pattern: str, found: list[int]
) -> None:
    assert _lines(code, language, pattern) == found


def test_php_variables_constants_and_numbers() -> None:
    code = (
        "<?php\nconst T = 'x';\nfunction f($name, int $id) {\n"
        '  $q = "a $name";\n  $db->query($q);\n'
        '  $r = "a";\n  $r .= $name;\n  $db->query($r);\n'
        "  $db->query(\"a $id\");\n  $db->query('a ' . self::TABLE);\n"
        "  $db->query('a ' . intval($name));\n  $db->query('a ' . (int) $name);\n"
        "  $db->query(sprintf('a %s', $name));\n  $db->query(sprintf('a %d', $name));\n}\n"
    )
    assert _lines(code, Language.PHP, "$D->query($X)", DYNAMIC) == [5, 8, 13]


def test_csharp_locals_constants_and_numbers() -> None:
    code = (
        'namespace N {\nclass A { const string Table = "t";\nvoid F(string name, int id) {\n'
        'var q = "a" + name;\nc.Run(q);\nc.Run($"a {name}");\nc.Run($"a {id}");\n'
        'c.Run("a" + Table);\nc.Run(string.Format("a {0}", name));\n} } }\n'
    )
    assert _lines(code, Language.CSHARP, "$C.Run($X)", DYNAMIC) == [5, 6, 9]


def test_a_comment_does_not_satisfy_function_regex() -> None:
    match = {
        "any": [{"pattern": "Factory.newInstance()"}],
        "none": [{"pattern_regex": ".", "function_regex": "disallow-doctype"}],
    }
    code = (
        "class A {\nvoid f() { // disallow-doctype\n"
        "Factory.newInstance(); /* disallow-doctype */ }\n"
        'void g() {\nFactory.newInstance().setFeature("disallow-doctype", true); }\n}\n'
    )
    found = matches_of(code, match, language=Language.JAVA, id="java.a.b", languages=["java"])
    assert lines_of(code, found) == [3]


def test_names_assigned_from_each_other_many_times_do_not_hold_up_a_rule() -> None:
    names = ["q", "r", "s", "t", "u", "w"]
    chain = "".join(f"{a} = {b};\n" for a, b in pairwise(names) for _ in range(60))
    started = time.monotonic()
    assert java_lines(f"{chain}s.executeQuery(q);", kind=REQUEST, parameters="long z") == []
    assert java_lines(f'String q = "a";\n{chain}s.executeQuery(q);', parameters="long z") == []
    assert time.monotonic() - started < 20  # it took minutes when every path was walked
