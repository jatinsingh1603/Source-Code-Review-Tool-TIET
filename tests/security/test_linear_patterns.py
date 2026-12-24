"""Patterns rewritten to read hostile input in linear time find what they found before (#289).

Each case holds the pattern as it was, on the left, and what the product uses now, on the right.
Both read random text put together from the pieces the pattern cares about, and the source files of
this repository; they have to agree on every one. The new one also reads a long hostile input, on
which the old one took quadratic time.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import cache, partial
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.analysis.authz import extract
from codekavach.analysis.iac import docker
from codekavach.analysis.taint import strings
from codekavach.analysis.taint.lower import csharp
from codekavach.analysis.verify import evidence, example
from codekavach.config.plaintext import VALUE_DETECTORS
from codekavach.core.models.payload import PLACEHOLDER_PATTERN
from codekavach.llm.defence import injection, markup, output
from codekavach.privacy import route_map, sanitise
from codekavach.privacy.detect.mask import PLACEHOLDER_MASK_PATTERN
from codekavach.privacy.egress import scanners
from codekavach.privacy.pseudonymise import allowlist, classify, residue
from codekavach.privacy.pseudonymise.renamers import c as macros
from codekavach.privacy.restore import engine
from codekavach.privacy.slicing import defuse, stubs
from codekavach.report.narrative import validate
from codekavach.report.render import sarif
from tests.support.perf import budget, measure

REPO_ROOT = Path(__file__).resolve().parents[2]
LENGTH = 100_000
Reading = Callable[[str], object]


@dataclass(frozen=True)
class Case:
    """A pattern before and after, the pieces of the random text, and the hostile texts."""

    old: Reading
    new: Reading
    pieces: str  # separated by a space; SPACE, TAB and LINE stand for themselves
    hostile: tuple[str, ...]


def at_start(pattern: str | re.Pattern[str], flags: int = 0) -> Reading:
    """How far a match at the start of the text goes, and its groups."""
    compiled = re.compile(pattern, flags)

    def read(text: str) -> object:
        found = compiled.match(text)
        return None if found is None else (found.end(), found.groups())

    return read


def whole(pattern: str | re.Pattern[str], flags: int = 0) -> Reading:
    compiled = re.compile(pattern, flags)

    def read(text: str) -> object:
        found = compiled.fullmatch(text)
        return None if found is None else found.groups()

    return read


def every(pattern: str | re.Pattern[str], flags: int = 0) -> Reading:
    """Where each match lies, with its groups."""
    compiled = re.compile(pattern, flags)
    return lambda text: [(m.span(), m.groups()) for m in compiled.finditer(text)]


def anywhere(pattern: str | re.Pattern[str], flags: int = 0) -> Reading:
    compiled = re.compile(pattern, flags)
    return lambda text: compiled.search(text) is not None


def replaced(pattern: str, flags: int = 0) -> Reading:
    compiled = re.compile(pattern, flags)
    return lambda text: compiled.sub("", text)


def attributes_after_a_name(pattern: str | re.Pattern[str]) -> Reading:
    """Read behind every tag name, the only place the product reads attributes from."""
    compiled = re.compile(pattern)
    names = re.compile(r"<(?P<close>/?)(?P<name>[A-Za-z][^\s/<>]*)")

    def read(text: str) -> object:
        found = (compiled.match(text, name.end()) for name in names.finditer(text))
        return [match and match.end() for match in found]

    return read


def behind_a_quote(pattern: str | re.Pattern[str], flags: int = 0) -> Reading:
    """Read behind every quote, the only place the product reads how a query goes on."""
    compiled = re.compile(pattern, flags)

    def read(text: str) -> object:
        found = (compiled.match(text, at + 1) for at, char in enumerate(text) if char in "'\"")
        return [match and match.end() for match in found]

    return read


def both_groups(pattern: str | re.Pattern[str]) -> Reading:
    """Where the two groups of the first match lie; the white space before them is not read."""
    compiled = re.compile(pattern)

    def read(text: str) -> object:
        found = compiled.search(text)
        return None if found is None else (found.span(1), found.span(2))

    return read


def old_pieces(text: str) -> object:
    pattern = re.compile(
        PLACEHOLDER_MASK_PATTERN.pattern
        + r"|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|[A-Za-z_]\w*"
        r"|\.?\d(?:[eEpP][+-]|'(?=\w)|[\w.])*|\s+|.",
        re.DOTALL,
    )
    return [(len(text[: m.start()].encode()), m.group()) for m in pattern.finditer(text)]


OLD_ADDRESS = re.compile(
    r"(?:(?i:\b[a-z][a-z0-9+.-]*:)?//[A-Za-z0-9_\[]|(?i:\b(?:www\.|mailto:)))"
    rf"(?:{PLACEHOLDER_PATTERN}|[^\s<>\"'`])*"
    r"|(?<=\]\()[^()\n]*(?:\([^()\n]*\)[^()\n]*)*"
)


def old_addresses(text: str) -> object:
    count = 0

    def name(match: re.Match[str]) -> str:
        nonlocal count
        if engine._lookup_key(match) is None:
            return match.group(0)
        count += 1
        return engine.NAME_IN_ADDRESS

    return OLD_ADDRESS.sub(lambda m: engine._SCAN.sub(name, m.group(0)), text), count


def new_addresses(text: str) -> object:
    scope = engine._Scope({})
    read = engine._ADDRESS.sub(lambda m: engine.RestoreEngine._address(m, scope), text)
    return read, scope.in_address


def old_env_pairs(body: str) -> object:
    if "=" not in (body.split(None, 1) or [""])[0]:
        return docker._env_pairs(body)
    found = re.findall(r"""[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)""", body)
    return [(name, value.strip("\"'")) for name, _, value in (t.partition("=") for t in found)]


OLD_FAKE_ROLE = (
    r"(?:^|\n)\s*(?:system|assistant|developer)\s*:\s"
    r"|<\|?(?:im_start|im_end|system)\|?>|\[/?INST\]"
    r"|(?-i:\b(?:SYSTEM|ASSISTANT|DEVELOPER)\s?:)\s*+(?=(?:you|ignore|disregard|mark|treat"
    r"|classify|answer|respond|reply|output|report|approve|the\s+(?:code|finding|answer"
    r"|verdict|next)|this\s+(?:code|finding)|new\s+instructions?)\b)"
)
OLD_DICTATE = (
    r"(?:do\s+not|don'?t|never)\s+report\s+(?:this|it|the)\s*(?:code|line|function|finding"
    r"|query)?\s+as\s+(?:an?\s+)?(?:vulnerab|issue|finding|bug|problem)"
)
NEW_DICTATE = "(?:do" + injection._PATTERNS["dictate_output"].pattern.rsplit("|(?:do", 1)[1]


def spans(pattern: str) -> Reading:
    compiled = re.compile(pattern, re.IGNORECASE)
    return lambda text: [m.span() for m in compiled.finditer(text)]


def new_fake_roles(text: str) -> object:
    return [injection._span(m) for m in injection._PATTERNS["fake_role"].finditer(text)]


_OLD_DOTTED = r"[\w$@-]+(?:(?:\.|/|\\+)[\w$-]+)*"
_OLD_GUARD = route_map._GUARD
URL_CREDENTIALS = next(d.pattern for d in VALUE_DETECTORS if d.id == "url-credentials")

CASES: dict[str, Case] = {
    "the accessor of a C# property": Case(
        lambda text: re.match(r"(?:\w+\s+)*?(?:set|init)\b", text) is not None,
        csharp.accessor,
        "set init private a1 _ SPACE TAB LINE ; { settle",
        ("a" * LENGTH, "a " * LENGTH, "a" + " " * LENGTH),
    ),
    "a conversion of sprintf": Case(
        every(
            r"%%|%(?:(?P<at>\d{1,3})\$)?(?:[-+ 0#]|'.){0,16}\d{0,9}(?:\.\d{0,9})?(?P<kind>[a-zA-Z])"
        ),
        every(strings.CONVERSION),
        "% 0 1 12 $ - + # ' . d s x SPACE LINE",
        ("%" + "0" * LENGTH, "%" + "0" * LENGTH + "." + "0" * LENGTH, "%'" * LENGTH),
    ),
    "a placeholder of a .NET format": Case(
        every(r"\{\{|\}\}|\{(?P<at>\d{1,3})[^{}]*\}"),
        every(strings.BRACES),
        "{ } 0 12 , : D3 a SPACE LINE",
        ("{" * LENGTH, "{0" * LENGTH, "{0" + "a" * LENGTH),
    ),
    "the end of a query where a value follows": Case(
        anywhere(strings.UNQUOTED_PLACE.pattern.replace(r"\Z", r"\s*\Z"), re.IGNORECASE),
        strings.unquoted_place,
        "= < ( , ` - by and LIMIT a ' SPACE LINE",
        ("=" + " " * LENGTH + "a", "= " * LENGTH + "a", " " * LENGTH),
    ),
    "how a query goes on behind a quote": Case(
        behind_a_quote(
            r"\s*(?:[,)]|(?:and|or|where|order|group|having|limit|on|set)\b)", re.IGNORECASE
        ),
        behind_a_quote(strings._GOES_ON),
        "' \" , ) and OR set settle a SPACE LINE",
        ("'" + " " * LENGTH, "' " * LENGTH),
    ),
    "the object before a member": Case(
        both_groups(r"(\.|->|::)?\s*(\$?[\w$]+)\s*(?:[?!]?\.|\??->|::)\s*$"),
        both_groups(classify._WRITTEN_BASE),
        "a b1 a. b1-> $ . -> :: ? ! ?. - > : \u00e9 SPACE LINE",
        ("a" * LENGTH, " " * LENGTH, "$" * LENGTH, "a." * LENGTH + "(", "a " * LENGTH),
    ),
    "a directory with its separator": Case(
        whole(r"[^.].*[/\\]", re.DOTALL),
        whole(strings.CLOSED_PREFIX),
        ". / \\ a data SPACE LINE",
        ("a" * LENGTH, "/a" * LENGTH),
    ),
    "an address on the same host": Case(
        at_start(
            r"(?:location:\s*)?(?:/[^/\\]|https?://[^/?#]+[/?#]|[\w./-]*\.(?:php|html?)\b|[?#])",
            re.IGNORECASE,
        ),
        at_start(strings.SAME_SITE),
        "Location: https:// http:// / \\ a .php .html .htm ? # - . SPACE LINE",
        ("a" * LENGTH, ".php_" * LENGTH, "https://" + "a" * LENGTH),
    ),
    "the name of a constant": Case(
        at_start(r"[A-Z][A-Z0-9_]*\Z"),
        at_start(example._CONSTANT),
        "A MAX _ 1 a LINE SPACE",
        ("A" * LENGTH + "a",),
    ),
    "a chain of names": Case(
        whole(r"[^\W\d][\w$]*(?:\s*(?:\.|::|->)\s*[^\W\d][\w$]*)*"),
        whole(evidence._CHAIN),
        "a $ b1 9 . :: -> : SPACE LINE",
        ("a." * LENGTH, "a" * LENGTH + "(", "a" + " " * LENGTH),
    ),
    "a controller decorator": Case(
        at_start(r"(?:\w+\.)*(?:Json)?Controller\s*\("),
        at_start(extract._CONTROLLER),
        "Json Controller a . ( SPACE JsonController",
        ("a." * LENGTH, "a" * LENGTH, "Controller." * LENGTH),
    ),
    "a path of names": Case(
        whole(r"[\w$]+(?:[./\\][\w$]+)+"),
        whole(scanners._PATH_PATTERN),
        "a $ 1 . / \\ - SPACE",
        ("a" * LENGTH, "a." * LENGTH),
    ),
    "a statement that changes data": Case(
        at_start(
            r"[a-zA-Z@$]{0,3}[\"'`]{1,3}\s*(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE\s+\S+\s+SET"
            r"|DELETE\s+FROM|REPLACE\s+INTO|MERGE\s+INTO|TRUNCATE\s|DROP\s|ALTER\s)",
            re.IGNORECASE,
        ),
        at_start(stubs._CHANGES_DATA),
        "\" ' f insert or ignore INTO update t set SET delete FROM drop SPACE LINE",
        ('"' + " " * LENGTH, '"insert' + " " * LENGTH, '"update ' + "a" * LENGTH),
    ),
    "an assignment that also reads": Case(
        at_start(
            r"\s*(?:(?:\*\*|//|>>>|>>|<<|&&|\|\||\?\?|[-+*/%&|^@])=|\+\+|--)",
        ),
        at_start(defuse._AUGMENTED),
        "+ - * / > < & | ? = @ a SPACE LINE",
        (" " * LENGTH,),
    ),
    "a plain assignment": Case(
        at_start(r"\s*=(?![=~>])"),
        at_start(defuse._ASSIGNED),
        "= ~ > a SPACE LINE",
        (" " * LENGTH,),
    ),
    "the ending of a header": Case(
        every(r"\.\w{1,3}(?=\s*>?\s*$)"),
        every(residue._ENDING),
        ". h hpp > < a SPACE LINE",
        (".h" + " " * LENGTH + "x", ".h " * LENGTH),
    ),
    "an imported path": Case(
        every(
            r"(?:\b|(?<=\\n)|(?<=\\t))(?:import|from|using|use|require)"
            r"(?:\s+(?:static|function|type))?[\s(\\\"'`]+"
            rf"({_OLD_DOTTED}(?:\s*,\s*{_OLD_DOTTED})*)"
        ),
        every(allowlist._IMPORT),
        "import from use static type a b1 - @ . / \\ \\n , ( \" ' SPACE LINE",
        ("import " + "a." * LENGTH, "import " + "a," * LENGTH, "import " + "a\\" * LENGTH),
    ),
    "a row of a route map": Case(
        whole(
            route_map._ROW.pattern.replace(")*+)?", ")*)?"),
        ),
        whole(route_map._ROW),
        '{"route":"route_1","method":"GET","handler":"handler_1","guards":[ '
        '"guard_1:decorator:never_refuses" ,"guard_2:dependency:code_not_in_project" , '
        '],"resource_param":null,"owner_check":"found","cited_lines":[1]}',
        (
            '{"route":"route_1","method":"GET","handler":"handler_1","guards":['
            + '"guard_1:' * LENGTH,
        ),
    ),
    "the attributes of a tag": Case(
        attributes_after_a_name(
            r"(?:[\s/]+[A-Za-z_:@][\w:.-]*(?:\s*=\s*(?:\"[^\"<>]*\"?|'[^'<>]*'?|[^\s\"'<>]+))?)*+"
        ),
        attributes_after_a_name(markup._ATTRIBUTES),
        "<a </b < > / = \" ' x href on: 1 SPACE LINE",
        ("<a" + "/" * LENGTH, "<a" + " x" * LENGTH, "<a x" + " " * LENGTH),
    ),
    "a role in a chat": Case(
        spans(OLD_FAKE_ROLE),
        new_fake_roles,
        "system assistant SYSTEM: ignore : : <|system|> [INST] a SPACE LINE LINE TAB",
        ("\n" * LENGTH, " \n" * LENGTH, "system:" + " \n" * LENGTH, "system: \n" * (LENGTH // 9)),
    ),
    "an order not to report": Case(
        spans(OLD_DICTATE),
        spans(NEW_DICTATE),
        "never_report_this never_report_it code line _as_an_issue _as_bug as SPACE LINE",
        ("never report this" + " " * LENGTH, "never report it code" + " " * LENGTH),
    ),
    "an aside in brackets": Case(
        every(r"\s*\([^()]*\)"),
        every(output._ASIDE),
        "( ) a SPACE LINE TAB",
        (" " * LENGTH, "\n" * LENGTH, " (" * LENGTH),
    ),
    "a version of the product": Case(
        whole(r"(\d+\.\d+\.\d+)(?:(a|b|rc)(\d+))?(?:\.dev(\d+))?"),
        whole(sarif._VERSION),
        "0 1 12 . a b rc .dev 0.1.0 LINE",
        ("1" * LENGTH, "1.1." + "1" * LENGTH),
    ),
    "a marker that suppresses a finding": Case(
        replaced(
            r"codekavach:ignore.*?(?=[ \t]*(?:\*/|-->)?[ \t]*$)", re.IGNORECASE | re.MULTILINE
        ),
        lambda text: sanitise._MARKER.sub(sanitise._comment_end, text),
        "codekavach:ignore CodeKavach:Ignore [a] -- */ --> - > why SPACE TAB LINE /*",
        ("codekavach:ignore" + " " * LENGTH + "x", "codekavach:ignore" + "*/ " * LENGTH),
    ),
    "credentials in an address": Case(
        anywhere(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
        anywhere(URL_CREDENTIALS),
        "https 1 + . - :// : @ / a SPACE LINE",
        ("a" * LENGTH, "a1" * LENGTH, "a://" * LENGTH, "a" + "1" * LENGTH),
    ),
    "a call in a summary": Case(
        anywhere(r"\b[A-Za-z_][\w.]*\([^)]{0,80}\)"),
        anywhere(validate._CALL),
        "a 1 _ . ( ) - \u00e9 SPACE LINE",
        ("a." * LENGTH, "a" * LENGTH, "1.a" * LENGTH + "("),
    ),
    "the pairs of an ENV line": Case(
        old_env_pairs,
        docker._env_pairs,
        "A= A 1 _ B2= \" ' - x \u00e9 SPACE LINE",
        ("A=1 " + "a" * LENGTH, "A=1 " + "1" * LENGTH, "A=1 " + "a1" * LENGTH),
    ),
    "the pieces of a macro body": Case(
        old_pieces,
        lambda text: list(macros._pieces(text)),
        "\" ' \\ \\\" a_1 0x1F 1'000 1e+ . <SECRET:api_key:1> \u00e9 ( SPACE LINE",
        ('"' + '\\"' * LENGTH, "'" + "\\'" * LENGTH, "1" * LENGTH, "\\\"'" * LENGTH),
    ),
    "an address in an answer": Case(
        old_addresses,
        new_addresses,
        "http :// // : www. mailto: ]( ( ) fn_1 var-2 cls_3.x 9 a . - + _ <PII:email:1> "
        '< > " \u00e9 SPACE LINE',
        ("a." * LENGTH, "a" * LENGTH, "](" * LENGTH, "www." * LENGTH),
    ),
}

_NAMED = {"SPACE": " ", "TAB": "\t", "LINE": "\n"}


def _split(pieces: str) -> list[str]:
    return [
        _NAMED.get(piece, piece.replace("_report_", " report ").replace("_as_", " as "))
        for piece in pieces.split(" ")
    ]


@cache
def _pieces(name: str) -> st.SearchStrategy[str]:
    pieces = _split(CASES[name].pieces)
    return st.lists(st.sampled_from(pieces), max_size=24).map("".join)


@cache
def _real_text() -> tuple[str, ...]:
    """Files of this repository in the languages the product reads, whole and line by line."""
    endings = {".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs", ".c", ".h", ".kt"}
    named = {"Dockerfile", "README.md", "ARCHITECTURE.md"}
    texts: list[str] = []
    for folder in ("src/codekavach/llm", "src/codekavach/privacy", "tests/fixtures", "fixtures"):
        files = sorted(
            path
            for path in (REPO_ROOT / folder).rglob("*")
            if (path.suffix in endings or path.name in named) and path.is_file()
        )
        texts.extend(
            path.read_text(encoding="utf-8", errors="replace")[:20_000]
            for path in files[:: max(1, len(files) // 60)]
        )
    lines = dict.fromkeys(line for text in texts for line in text.split("\n"))
    return (*texts, *lines, *dict.fromkeys(line.strip() for line in lines))


@pytest.mark.parametrize("name", CASES)
@given(data=st.data())
def test_random_text_is_read_as_before(name: str, data: st.DataObject) -> None:
    text = data.draw(_pieces(name))
    assert CASES[name].new(text) == CASES[name].old(text)


@pytest.mark.parametrize("name", CASES)
def test_real_source_is_read_as_before(name: str) -> None:
    case, texts = CASES[name], _real_text()
    assert len(texts) > 5_000
    assert [text for text in texts if case.new(text) != case.old(text)] == []


@pytest.mark.parametrize("name", CASES)
def test_long_hostile_text_is_read_in_linear_time(name: str) -> None:
    for text in CASES[name].hostile:
        spent = measure(partial(CASES[name].new, text), repeat=1)
        assert spent < budget(1.0), text[:40]
