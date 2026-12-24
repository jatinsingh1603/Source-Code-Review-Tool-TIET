"""What the common method names of each language do with outside data, as data (E17-01, E17-02).

Owning epic: E17. A call of a library method that no catalogue entry names is judged by its last
name: ``trim`` returns text made of its object, ``get`` returns what a container holds, ``add``
stores its argument. The same name means different things in different languages, so each language
has its own ``Vocabulary``. Python and JavaScript share one, whose words are in ``strings.py``.

Java, Go, PHP and C# say more: the class of an object is known, so ``carriers`` lists library
calls by qualified name whose result holds what they are given (``java.nio.file.Paths.get``), and
``numbers`` are the declared types that hold no text, which the compiler or the runtime enforces.
A call that nothing here and no catalogue entry explains is an unknown callee
(``taint.unknown_callee``).
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final

from codekavach.analysis.rules.pack import CONTEXTS
from codekavach.analysis.taint.strings import (
    NARROWING,
    NARROWING_TYPES,
    OBJECT_PARSERS,
    READ_METHODS,
    STRING_METHODS,
    Narrowing,
)


@dataclass(frozen=True, slots=True)
class Vocabulary:
    """The words of one language."""

    strings: Mapping[str, str]
    """Methods and functions whose result is made of their object and arguments, and how."""
    reads: Mapping[str, str]
    """Methods whose result is what their object holds."""
    parsers: frozenset[str]
    """Those that can turn text back into an object, which undoes ``strings.TEXT_CLEARS``."""
    validators: frozenset[str]
    """Tests of a value against a list."""
    mutators: frozenset[str]
    """Methods that store their arguments in their object."""
    conversions: Mapping[str, Narrowing]
    """Functions without a qualifier that clear contexts of what they convert."""
    types: Mapping[str, Narrowing]
    """Declared types that clear contexts of the value they hold."""
    carriers: frozenset[str] = frozenset()
    """Qualified library calls whose result holds what they are given."""
    getters: tuple[str, ...] = ()
    """How the name of a method without arguments starts that returns a part of its object."""
    not_lists: frozenset[str] = frozenset()
    """Qualified functions that share a name with a validator but do not look into a list."""
    numbers: frozenset[str] = field(default=frozenset())
    """The names of ``types`` that hold a number, a boolean, a date or an identifier."""


NUMBER: Final = Narrowing(
    frozenset(CONTEXTS) - {"deserialisation"},
    "the compiler or the runtime makes sure that it holds a number, a boolean, a date or an "
    "identifier, whose text has none of the characters an injection or a path needs",
)
"""What a value of a declared type without text is harmless for."""


def _named(**operations: str) -> dict[str, str]:
    """``{"trim": "strip"}`` from ``strip="trim ..."``: the words of each operation."""
    return {word: operation for operation, words in operations.items() for word in words.split()}


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


def _typed(
    *,
    strings: dict[str, str],
    reads: str,
    parsers: str,
    validators: str,
    mutators: str,
    numbers: str,
    carriers: str,
    getters: tuple[str, ...] = (),
    not_lists: str = "",
    conversions: str = "",
) -> Vocabulary:
    return Vocabulary(
        strings=MappingProxyType(strings),
        reads=MappingProxyType(dict.fromkeys(["__getitem__", *reads.split()], "read")),
        parsers=_words(parsers),
        validators=_words(validators),
        mutators=_words(mutators),
        conversions=MappingProxyType(
            dict.fromkeys([*numbers.split(), *conversions.split()], NUMBER)
        ),
        types=MappingProxyType(dict.fromkeys(numbers.split(), NUMBER)),
        carriers=_words(carriers),
        getters=getters,
        not_lists=_words(not_lists),
        numbers=_words(numbers),
    )


DYNAMIC: Final = Vocabulary(
    strings=MappingProxyType(STRING_METHODS),
    reads=MappingProxyType(READ_METHODS),
    parsers=OBJECT_PARSERS,
    validators=_words("includes has contains __contains__"),
    mutators=_words("append add extend update insert push unshift setdefault appendleft put set"),
    conversions=MappingProxyType(NARROWING),
    types=MappingProxyType(NARROWING_TYPES),
)
"""Python, JavaScript and TypeScript."""

JAVA: Final = _typed(
    strings=_named(
        format="format formatted",
        join="join",
        concat="concat",
        replace="replace replaceAll replaceFirst",
        strip="strip stripLeading stripTrailing trim trimToEmpty trimToNull",
        case="toLowerCase toUpperCase capitalize",
        slice="substring subSequence substringBefore substringAfter subpath",
        split="split",
        pad="leftPad rightPad",
        repeat="repeat",
        convert="toString valueOf getBytes toCharArray intern defaultString toPath",
        serialise="writeValueAsString toJson",
        encode="encode encodeToString decode readValue readTree fromJson convertValue",
    ),
    reads=(
        "get getOrDefault orElse orElseGet orElseThrow stream toList collect next nextElement "
        "nextLine values keySet entrySet getValue getKey getFirst getLast iterator elements remove "
        "poll peek pop findFirst findAny filter sorted distinct limit skip readLine lines "
        "readAllBytes asText textValue path element first"
    ),
    parsers="readValue readTree fromJson convertValue decode parse",
    validators="contains containsKey",
    mutators=(
        "add addAll addFirst addLast put putAll putIfAbsent append insert push offer set "
        "addAttribute"
    ),
    numbers=(
        "int long short byte double float boolean Integer Long Short Byte Double Float Boolean "
        "BigInteger BigDecimal UUID LocalDate LocalDateTime LocalTime Instant OffsetDateTime "
        "ZonedDateTime Duration YearMonth Year"
    ),
    carriers=(
        "java.io.File java.io.InputStreamReader java.io.BufferedReader java.io.StringReader "
        "java.io.ByteArrayInputStream java.net.URI java.net.URI.create java.net.URI.toURL "
        "java.net.URL java.nio.file.Path.of java.nio.file.Path.resolve java.nio.file.Path.toFile "
        "java.nio.file.Path.normalize java.nio.file.Path.toAbsolutePath java.nio.file.Paths.get "
        "java.net.http.HttpRequest.newBuilder java.net.http.HttpRequest.Builder.uri "
        "java.net.http.HttpRequest.Builder.build okhttp3.Request.Builder.build "
        "java.lang.StringBuilder java.lang.StringBuffer java.lang.String java.util.Arrays.asList "
        "java.util.ArrayList java.util.HashMap java.util.List.of java.util.List.copyOf "
        "java.util.Map.of java.util.Set.of java.util.Optional.of java.util.Optional.ofNullable "
        "java.util.Scanner org.xml.sax.InputSource"
    ),
    getters=("get", "is"),
)

GO: Final = _typed(
    strings=_named(
        format="Sprintf Sprint Sprintln Errorf Appendf Format",
        join="Join",
        concat="Concat",
        replace="Replace ReplaceAll ReplaceAllString ReplaceAllLiteralString",
        strip=(
            "Trim TrimSpace TrimPrefix TrimSuffix TrimLeft TrimRight TrimFunc CutPrefix CutSuffix"
        ),
        case="ToLower ToUpper Title ToTitle",
        split="Split SplitN SplitAfter SplitSeq Fields Cut",
        repeat="Repeat",
        convert="Clean Quote FromSlash ToSlash Clone",
        serialise="Marshal MarshalIndent",
        encode=(
            "Unmarshal Decode DecodeString EncodeToString QueryUnescape PathUnescape UnescapeString"
        ),
    ),
    reads=(
        "Get Query Value Values String Bytes Text First ReadString ReadLine ReadBytes Load Params "
        "Param Encode Hostname Port EscapedPath Elem Interface"
    ),
    parsers="Unmarshal Decode",
    validators="Contains __contains__ __getitem__",
    mutators="Add Set Append WriteString Write WriteByte WriteRune Store Push",
    numbers=(
        "bool int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 float32 float64 UUID "
        "Duration Time"
    ),
    carriers=(
        "net.http.NewRequest net.http.NewRequestWithContext net.url.Parse net.url.ParseQuery "
        "net.url.ParseRequestURI path.Join path.filepath.Join path.filepath.Abs io.ReadAll "
        "io.LimitReader io.TeeReader io.NopCloser io.ioutil.ReadAll bufio.NewReader "
        "bufio.NewScanner encoding.json.NewDecoder encoding.xml.NewDecoder strings.NewReader "
        "bytes.NewBufferString bytes.NewBuffer bytes.NewReader slices.Clone maps.Clone"
    ),
    not_lists="strings.Contains bytes.Contains",
)


_VOCABULARIES: Final[Mapping[str, Vocabulary]] = MappingProxyType({"go": GO, "java": JAVA})


def vocabulary_of(language: str) -> Vocabulary:
    """The words of ``language`` (a value of ``Language``)."""
    return _VOCABULARIES.get(language, DYNAMIC)


__all__ = ["DYNAMIC", "GO", "JAVA", "NUMBER", "Vocabulary", "vocabulary_of"]
