"""The ``secret.context`` detector: a secret beside the word that says what it is.

Owning epic: E08 (#281).

``secret.assignment`` reads one shape, ``name = "value"``. A secret stands in many others, and at
L1, where a comment, a text and a configuration file keep their words, each of them would leave the
machine. This detector reads the shapes in which something else than an assignment names the value:

* **Configuration files.** The bare value of a ``Dockerfile`` (``ENV``, ``ARG``, a shell command), a
  shell script, a ``.properties``, ``.ini``, ``.conf`` or ``.env`` file with blanks or a comment
  after it, a YAML value with a comment, in a flow map or as a block; the element and the attribute
  of XML; a pair of ``name`` and ``value`` (Kubernetes, ECS, ``<add key= value=>``); the default of
  a Terraform variable.
* **Commands and addresses**: ``--password=...``, ``?token=...``, ``Bearer ...``.
* **SQL**: ``IDENTIFIED BY '...'``, ``PASSWORD '...'`` and the column of an ``INSERT``.
* **Code**: ``environ["DB_PASSWORD"] = "..."``, a typed declaration, a fallback
  (``getenv("X", "...")``, ``|| "..."``), a comparison, a setter, ``define('X', '...')``.
* **Words**: ``password: ...`` in a comment or a text, and a random token there that nothing names.

**How sure.** Where the shape itself says that the value belongs to the name, every value counts. In
prose, a comparison or a list of arguments a plain word after ``token`` is usually no secret, so
there the value must look made up: it holds a digit or a sign that no word has. What nothing gives
away, a password of plain letters as the third argument of ``connect``, is not found.

It redacts and is not used to *report* a hard-coded credential: a wrong guess costs a review one
word and a wrong report costs a person's time (``register_secret_detectors(fragments=False)``).
Every pattern is bounded. This module performs no network operation.
"""

import re
from collections.abc import Iterator
from functools import lru_cache
from itertools import pairwise
from pathlib import PurePosixPath
from typing import Final

from codekavach.core.models import Confidence, Language, PlaceholderKind, RawCode, RepoPath
from codekavach.parsing.subtokens import split_subtokens
from codekavach.privacy.detect.base import TypedSpan
from codekavach.privacy.detect.offsets import ByteOffsets
from codekavach.privacy.detect.safe_regex import safe_compile
from codekavach.privacy.detect.secrets.assignment import (
    CONFIG_SUFFIXES,
    MEDIUM_MIN_LENGTH,
    is_credential_name,
    is_literal_value,
)
from codekavach.privacy.detect.secrets.entropy import shannon_entropy
from codekavach.privacy.detect.secrets.filters import (
    FilterContext,
    Verdict,
    first_match,
    is_placeholder,
)

DETECTOR_ID: Final = "secret.context"
SUBTYPE: Final = "generic_credential"
RANDOM_SUBTYPE: Final = "high_entropy_string"

# Names that hold a credential when they end in one of these words. ``secret.assignment`` looks
# for its words anywhere in a name; these are too common for that (``pass_rate``, ``salt_lake``).
_LAST_WORDS: Final = frozenset(
    {
        "pass", "passphrase", "passcode", "requirepass", "masterauth", "credentials", "creds",
        "pswd", "psw", "salt", "pepper",
    }
)  # fmt: skip
_LAST_PAIRS: Final = frozenset(
    {
        "encryption_key", "master_key", "shared_key", "account_key", "storage_key", "service_key",
        "auth_key", "jwt_key", "hmac_key", "aes_key", "cipher_key", "consumer_key", "license_key",
        "webhook_key",
    }
)  # fmt: skip
_SHELL_LIKE: Final = frozenset({Language.DOCKERFILE, Language.SHELL})
_CONFIGURATION: Final = _SHELL_LIKE | {
    Language.YAML,
    Language.TOML,
    Language.JSON,
    Language.XML,
    Language.TERRAFORM,
}
_XML_SUFFIXES: Final = frozenset({".xml", ".config", ".csproj", ".props", ".plist"})
# No pattern below but the random token can match a text that holds none of these: a sub-word of a
# name is in the lower-cased text.
_NEEDED: Final = (
    "auth", "basic", "bearer", "cred", "identified", "key", "pass", "pepper", "psw", "pwd",
    "salt", "secret", "token",
)  # fmt: skip
_NEVER_FIRST: Final = frozenset("$%<!&*|>@{[(#`")

_QUOTED = r"""(?:"(?P<dq>(?:[^"\\\r\n]|\\.){4,512})"|'(?P<sq>(?:[^'\\\r\n]|\\.){4,512})')"""
_NAME = r"(?P<name>[A-Za-z_][\w.\-]{0,63})"
_BARE = r"""(?P<bare>[^\s"'`;|&<>()]{4,512})"""
_WORD_START = r"(?<![\w.\-$])"

# --- every value counts: the shape ties it to the name -------------------------------------------
_TIED: Final = tuple(
    safe_compile(pattern, flags)
    for pattern, flags in (
        # db_pass = "...", for the names that ``secret.assignment`` does not know
        (rf"""{_WORD_START}{_NAME}["']?[ \t]*(?::=|=>|=(?!=)|:(?!:))[ \t]*{_QUOTED}""", 0),
        # environ["DB_PASSWORD"] = "..."
        (rf"""\[[ \t]*["']{_NAME}["'][ \t]*\][ \t]*=(?!=)[ \t]*{_QUOTED}""", 0),
        # password: str = "..."
        (rf"{_WORD_START}{_NAME}\??[ \t]*:[\w.\[\]|?, \t]{{1,80}}=(?!=)[ \t]*{_QUOTED}", 0),
        # process.env.DB_PASSWORD || "..."
        (rf"""{_WORD_START}{_NAME}["']?[\])]*[ \t]*(?:\|\||\?\?|\?:|\bor\b)[ \t]*{_QUOTED}""", 0),
        # getenv("DB_PASSWORD", "...")
        (
            r"\b(?:getenv|env|get\w{0,30}|define|put|set\w{0,30}|add\w{0,30}|default\w{0,30}"
            rf"""|config|property|option|param\w{{0,20}})[ \t]*\([ \t]*["']{_NAME}["'][ \t]*,"""
            rf"[ \t]*{_QUOTED}",
            re.IGNORECASE,
        ),
        # CREATE USER ... IDENTIFIED BY '...', ALTER ROLE ... PASSWORD '...'
        (
            r"\b(?:identified\s{1,20}(?:with\s{1,20}\S{1,64}\s{1,20})?by(?:\s{1,20}password)?"
            r"|password(?:\s{1,20}for\s{1,20}\S{1,100})?)(?:\s{1,20}|\s{0,20}=\s{0,20})"
            r"'(?P<sq>(?:[^'\\\r\n]|\\.){4,512})'",
            re.IGNORECASE,
        ),
        # - name: DB_PASSWORD        "name": "DB_PASSWORD",        <add key="DB_PASSWORD"
        #   value: ...               "value": "..."                     value="..."/>
        (
            rf"""\b(?:name|key|id)["']?[ \t]*[:=][ \t]*["']?{_NAME}["']?"""
            r"(?:[ \t]{0,8},)?\s{1,80}"
            rf"""["']?(?:default)?value["']?[ \t]*[:=][ \t]*(?:{_QUOTED}|(?P<bare>[^\s"',]"""
            r"[^\r\n]{3,511}))",
            re.IGNORECASE,
        ),
        # variable "db_password" { default = "..." }
        (
            rf"\bvariable[ \t]{{1,8}}\"{_NAME}\"[ \t]*\{{[^{{}}]{{0,600}}?\bdefault[ \t]*=[ \t]*"
            rf"{_QUOTED}",
            0,
        ),
        # --password=...   ?token=...
        (rf"(?<![\w\-])--?{_NAME}=(?:{_QUOTED}|{_BARE})", 0),
        (rf"""[?&]{_NAME}=(?P<bare>[^\s"'`&<>#(){{}}]{{4,512}})""", 0),
        # Spring's <property name="password"><value>...</value>
        (
            rf"""<(?:\w{{1,20}}:)?(?:property|entry|add|param|parameter|setting)\s[^<>]{{0,200}}?"""
            rf"""\b(?:name|key)=["']{_NAME}["'][^<>]{{0,200}}>\s{{0,80}}(?:<value>)?\s{{0,80}}"""
            r"(?P<bare>[^<>]{4,512})</",
            0,
        ),
    )
)
_ELEMENT: Final = safe_compile(
    rf"<(?:\w{{1,20}}:)?{_NAME}(?:\s[^<>]{{0,200}})?>(?P<bare>[^<>]{{4,512}})</"
)

# --- the value must look made up: the shape only stands near the name -----------------------------
_NEAR: Final = tuple(
    safe_compile(pattern, flags)
    for pattern, flags in (
        # if password == "..."
        (rf"""{_WORD_START}{_NAME}["']?[\])]*[ \t]*[!=]==?[ \t]*{_QUOTED}""", 0),
        (rf"{_QUOTED}[ \t]*(?:[!=]==?[ \t]*|\.equals[ \t]*\([ \t]*){_NAME}", 0),
        # password.equals("...")
        (rf"{_WORD_START}{_NAME}\.equals[ \t]*\([ \t]*{_QUOTED}", 0),
        # ("password", "...")
        (rf"""["']{_NAME}["'][ \t]*,[ \t]*{_QUOTED}""", 0),
        # mysql --password ...
        (rf"(?<![\w\-])--?{_NAME}[ \t]{{1,8}}(?:{_QUOTED}|{_BARE})", 0),
    )
)
_CALL: Final = safe_compile(  # setPassword("...")
    rf"{_WORD_START}{_NAME}[ \t]*\([ \t]*{_QUOTED}[ \t]*[,)]"
)
_BEARER: Final = safe_compile(
    r"\b(?:bearer|basic)[ \t]{1,8}(?P<bare>[A-Za-z0-9._~+/=\-]{12,2048})", re.IGNORECASE
)
_IN_WORDS: Final = safe_compile(
    rf"""(?<![\w.\-$<]){_NAME}["']?[ \t]{{0,8}}(?:[:=]|\b(?:is|was|to)\b)[ \t]{{0,8}}"""
    r"""(?P<bare>[^\s"'`;,|&<>(){}\[\]]{6,512})"""
)

# --- the lines of a configuration file -----------------------------------------------------------
_SHELL_PAIR: Final = safe_compile(rf"{_WORD_START}{_NAME}={_BARE}")
_ENV_LINE: Final = safe_compile(
    rf"(?mi)^[ \t]*(?:ENV|ARG)[ \t]{{1,20}}{_NAME}[ \t]{{1,20}}(?P<bare>[^\r\n]{{4,512}})$"
)
_KEY_LINE: Final = safe_compile(
    rf"""(?m)^[ \t\-]*(?:export[ \t]{{1,8}})?["']?{_NAME}["']?[ \t]*(?P<sep>[=:]|[ \t])[ \t]*"""
    r"""(?P<bare>[^\s"'=:][^\r\n]{3,511})"""
)
_FLOW_PAIR: Final = safe_compile(
    rf"""[{{,][ \t]*["']?{_NAME}["']?[ \t]*:[ \t]{{1,8}}"""
    r"""(?P<bare>[^\s"',{}\[\]][^\r\n,{}]{3,511})"""
)
_BLOCK_HEAD: Final = safe_compile(
    rf"""(?m)^(?P<indent>[ \t\-]*)["']?{_NAME}["']?[ \t]*:[ \t]*"""
    r"(?:[|>][+\-0-9]{0,3}[ \t]*)?\r?\n"
)
_YAML_COMMENT: Final = safe_compile(r"[ \t]#")
_MAX_BLOCK_LINES: Final = 200

# --- INSERT INTO users (name, password) VALUES (...) ----------------------------------------------
_INSERT: Final = safe_compile(
    r"\binsert\s{1,20}(?:ignore\s{1,20})?into\s{1,20}[^\s(]{1,200}\s{0,20}\((?P<columns>[^()]{1,4000})\)"
    r"\s{0,20}values\s{0,20}",
    re.IGNORECASE,
)
_SQL_VALUE: Final = safe_compile(r"'(?P<text>(?:[^'\\]|''|\\.){0,4000})'|(?P<mark>[(),;])")
_MAX_SQL_VALUES: Final = 20_000

# --- a random token that nothing names ------------------------------------------------------------
_TOKEN: Final = safe_compile(r"(?<![\w+/=.\-@])[A-Za-z0-9_\-]{20,512}(?![\w+/=\-])")
_LETTERS: Final = safe_compile(r"[A-Z]?[a-z]{3,}|[A-Z]{4,}")
_MIN_TOKEN_BITS: Final = 3.8
_COMMENT: Final = safe_compile(r"(?:^|[\s;{}])(?:#|//|/\*|--|<!--)|^[ \t]*\*")


@lru_cache(maxsize=8192)
def names_a_secret(name: str) -> bool:
    """Whether a value called ``name`` is a secret; wider than ``is_credential_name``."""
    if is_credential_name(name):
        return True
    words = [word.lower() for word in split_subtokens(name) if not word.isdigit()]
    return bool(words) and (words[-1] in _LAST_WORDS or "_".join(words[-2:]) in _LAST_PAIRS)


def _sets_a_secret(name: str) -> bool:
    """Whether a call of ``name`` is given a secret: ``setPassword``, not ``password.encode``."""
    last = name.rpartition(".")[2]
    words = split_subtokens(last)
    return bool(words) and words[0].lower() != "get" and names_a_secret(last)


def looks_made_up(value: str) -> bool:
    """Whether ``value`` holds a digit or a sign that no word, name or path has.

    A number alone, a version, an address of a file and a word do not.
    """
    if any(char.isspace() for char in value) or not any(char.isalpha() for char in value):
        return False
    return any(char.isdigit() or char in "!#$%^&*+=?~" for char in value)


def is_random_token(value: str) -> bool:
    """Whether ``value`` is random text and no name: mixed letters and digits, and few words."""
    changes = sum(a.isdigit() != b.isdigit() for a, b in pairwise(value))
    if changes < 4 or not (any(c.isupper() for c in value) and any(c.islower() for c in value)):
        return False
    joints = value.count("_") + value.count("-")
    if joints >= 4 and len(value) < 8 * (joints + 1):
        return False  # TLS_DH_anon_WITH_RC4_128_MD5, a GUID
    in_words = sum(len(match.group()) for match in _LETTERS.finditer(value))
    return 2 * in_words < len(value) and shannon_entropy(value) >= _MIN_TOKEN_BITS


def _found(match: re.Match[str]) -> tuple[int, int]:
    """The place of the value in ``match``, whichever way it was written."""
    groups = match.re.groupindex
    for group in ("dq", "sq", "bare"):
        if group in groups and match[group] is not None:
            return match.span(group)
    raise ValueError("a pattern without a value")


def _counts(value: str) -> bool:
    return is_literal_value(value) and value[0] not in _NEVER_FIRST


def _is_configuration(path: str, language: Language) -> bool:
    name = PurePosixPath(path).name.lower()
    suffix = PurePosixPath(name).suffix
    return (
        language in _CONFIGURATION
        or name.startswith(".env")
        or suffix in CONFIG_SUFFIXES
        or suffix in _XML_SUFFIXES
    )


def _in_words(raw: str, at: int) -> bool:
    """Whether ``at`` stands in a comment or a text, judged by the line before it."""
    line = raw[max(raw.rfind("\n", 0, at) + 1, at - 400) : at]
    return any(line.count(quote) % 2 for quote in "\"'`") or _COMMENT.search(line) is not None


def _is_harmless(raw: str, at: int, value: str, path: str) -> bool:
    """Whether the filters of the other detectors know the random ``value`` for something else."""
    end = raw.find("\n", at)
    line = raw[raw.rfind("\n", 0, at) + 1 : len(raw) if end < 0 else end]
    rule = first_match(value, FilterContext(path=path, line=line))
    return rule is not None and rule.verdict is Verdict.DROP


def _inserted(raw: str) -> Iterator[tuple[int, int]]:
    """The texts an ``INSERT`` puts in a column that names a secret."""
    for match in _INSERT.finditer(raw):
        columns = [column.strip().strip('`"[]') for column in match["columns"].split(",")]
        wanted = {n for n, column in enumerate(columns) if names_a_secret(column)}
        if not wanted:
            continue
        depth = at = 0
        for count, value in enumerate(_SQL_VALUE.finditer(raw, match.end())):
            mark = value["mark"]
            if count >= _MAX_SQL_VALUES or (mark == ";" and not depth):
                break
            if mark == "(":
                depth, at = depth + 1, at if depth else 0
            elif mark == ")":
                depth -= 1
            elif mark == "," and depth == 1:
                at += 1
            elif mark is None and depth >= 1 and at in wanted:
                yield value.span("text")


def _blocks(raw: str) -> Iterator[tuple[int, int]]:
    """The lines below a YAML key that names a secret, one by one: a block or a folded value."""
    for match in _BLOCK_HEAD.finditer(raw):
        if not names_a_secret(match["name"]):
            continue
        block = raw[match.start() : match.end()].rstrip()[-1:] != ":"
        at = match.end()
        for _ in range(_MAX_BLOCK_LINES):
            end = raw.find("\n", at)
            end = len(raw) if end < 0 else end
            line = raw[at:end].rstrip()
            text = line.lstrip()
            if text and len(line) - len(text) <= len(match["indent"]):
                break
            # Without a block mark, a line with a colon is a map: its keys are read on their own.
            if text and (block or not (": " in text or text.endswith(":") or text[0] == "-")):
                yield at + len(line) - len(text), at + len(line)
            at = end + 1
            if at >= len(raw):
                break


def _shell_values(raw: str) -> Iterator[tuple[int, int]]:
    """``NAME=value`` in a shell command, and ``ENV NAME value``."""
    for pattern in (_SHELL_PAIR, _ENV_LINE):
        for match in pattern.finditer(raw):
            if names_a_secret(match["name"]):
                yield match.span("bare")


def _line_values(raw: str, *, yaml: bool) -> Iterator[tuple[int, int]]:
    """The rest of a line after a key; a comment stays only where the format surely has them."""
    for match in _KEY_LINE.finditer(raw):
        if not names_a_secret(match["name"]):
            continue
        start, end = match.span("bare")
        comment = _YAML_COMMENT.search(raw, start, end) if yaml else None
        end = comment.start() if comment else end
        while end > start and raw[end - 1] in " \t;":
            end -= 1
        if match["sep"] in "=:" or looks_made_up(raw[start:end]):
            yield start, end


def _lines(raw: str, language: Language) -> Iterator[tuple[int, int]]:
    """The values that a configuration file writes without quotes.

    In the formats left out a value without quotes is a reference, or there is none.
    """
    if language in _SHELL_LIKE:
        yield from _shell_values(raw)
    elif language is Language.UNKNOWN:
        yield from _line_values(raw, yaml=False)
    elif language is Language.YAML:
        yield from _line_values(raw, yaml=True)
        for match in _FLOW_PAIR.finditer(raw):
            if names_a_secret(match["name"]):
                yield match.span("bare")
        yield from _blocks(raw)


class ContextDetector:
    """The ``secret.context`` detector."""

    id = DETECTOR_ID
    kinds = frozenset({PlaceholderKind.SECRET})

    def _named(self, raw: str, *, config: bool, language: Language) -> Iterator[tuple[int, int]]:
        for pattern in _TIED:
            for match in pattern.finditer(raw):
                if "name" not in match.re.groupindex or names_a_secret(match["name"]):
                    yield _found(match)
        for pattern in (*_NEAR, _CALL, _ELEMENT):
            for match in pattern.finditer(raw):
                start, end = _found(match)
                sure = (config and pattern is _ELEMENT) or looks_made_up(raw[start:end])
                named = _sets_a_secret if pattern is _CALL else names_a_secret
                if sure and named(match["name"]):
                    yield start, end
        for match in _BEARER.finditer(raw):
            if looks_made_up(match["bare"]):
                yield match.span("bare")
        for match in _IN_WORDS.finditer(raw):
            if (
                names_a_secret(match["name"])
                and looks_made_up(match["bare"])
                and (config or _in_words(raw, match.start()))
            ):
                yield match.span("bare")
        yield from _inserted(raw)
        if config:
            yield from _lines(raw, language)

    def detect(self, text: RawCode, *, path: RepoPath, language: Language) -> list[TypedSpan]:
        """Spans of the values that a name, a keyword or their own randomness gives away."""
        raw = text.expose()
        offsets = ByteOffsets(raw)
        config = _is_configuration(path, language)
        lowered = raw.lower()
        named = (
            self._named(raw, config=config, language=language)
            if any(word in lowered for word in _NEEDED)
            else ()
        )
        places = {place: SUBTYPE for place in named if _counts(raw[place[0] : place[1]])}
        for match in _TOKEN.finditer(raw):
            value = match.group()
            if (
                is_random_token(value)
                and (config or _in_words(raw, match.start()))
                and not _is_harmless(raw, match.start(), value, path)
            ):
                places.setdefault(match.span(), RANDOM_SUBTYPE)
        return [
            TypedSpan(
                kind=PlaceholderKind.SECRET,
                subtype=subtype,
                start_byte=offsets.at(start),
                end_byte=offsets.at(end),
                confidence=(
                    Confidence.MEDIUM
                    if subtype == SUBTYPE
                    and end - start >= MEDIUM_MIN_LENGTH
                    and not is_placeholder(raw[start:end])
                    else Confidence.LOW
                ),
                detector=self.id,
            )
            for (start, end), subtype in sorted(places.items())
        ]


__all__ = ["DETECTOR_ID", "ContextDetector", "is_random_token", "looks_made_up", "names_a_secret"]
