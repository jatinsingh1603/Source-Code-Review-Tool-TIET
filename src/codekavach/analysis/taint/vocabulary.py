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
    value_first: bool = False
    """Whether a function that looks into a list takes the value first (``in_array($x, $list)``)."""
    addresses: frozenset[str] = frozenset()
    """Qualified functions that take the text of an address apart (``new URL(text)``)."""
    hosts: frozenset[str] = frozenset()
    """The members and methods of such an object that say which host it leads to."""
    address_part: str = ""
    """The second argument that makes such a function return the host alone."""
    resolvers: frozenset[str] = frozenset()
    """Qualified functions that take every ``..`` out of a path (``filepath.Clean``)."""
    path_methods: frozenset[str] = frozenset()
    """Methods without arguments that do so for the path that is their object."""
    same_file: frozenset[str] = frozenset()
    """Methods without arguments that return another form of the path that is their object."""
    prefixes: frozenset[str] = frozenset()
    """Tests of how a text begins, of which a directory needs its separator at the end."""
    directories: frozenset[str] = frozenset()
    """Tests whether a path is in a directory, which compare whole names."""
    local_paths: frozenset[str] = frozenset()
    """Qualified functions that say that a path does not lead out of where it is used."""
    positions: frozenset[str] = frozenset()
    """Functions that say where a text is found in another: at ``0`` it begins with it."""
    relatives: Mapping[str, int] = field(default_factory=dict)
    """Qualified functions that say how to get from a directory to a path, with the argument the
    path is: the answer starts with ``..`` when the path is outside."""
    common: frozenset[str] = frozenset()
    """Qualified functions that return the directory several paths have in common."""
    parents: frozenset[str] = frozenset()
    """Members of a path that hold every directory it is in."""
    raising: frozenset[str] = frozenset()
    """Methods of a path that raise when it is not in the directory they are given."""
    substrings: frozenset[str] = frozenset()
    """Tests whether a text holds another."""
    text_builders: frozenset[str] = frozenset()
    """Classes whose object holds a text that methods add to."""
    appenders: frozenset[str] = frozenset()
    """Methods that put their arguments behind the text of such an object."""
    measures: frozenset[str] = frozenset()
    """Library methods that say something about a value and return nothing of its text."""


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
    measures: str = "",
    value_first: bool = False,
    addresses: str = "",
    hosts: str = "",
    address_part: str = "",
    resolvers: str = "",
    path_methods: str = "",
    same_file: str = "",
    prefixes: str = "",
    directories: str = "",
    local_paths: str = "",
    positions: str = "",
    relatives: Mapping[str, int] | None = None,
    substrings: str = "",
    text_builders: str = "",
    appenders: str = "",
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
        measures=_words(measures),
        value_first=value_first,
        addresses=_words(addresses),
        hosts=_words(hosts),
        address_part=address_part,
        resolvers=_words(resolvers),
        path_methods=_words(path_methods),
        same_file=_words(same_file),
        prefixes=_words(prefixes),
        text_builders=_words(text_builders),
        appenders=_words(appenders),
        directories=_words(directories),
        local_paths=_words(local_paths),
        positions=_words(positions),
        relatives=MappingProxyType(dict(relatives or {})),
        substrings=_words(substrings),
    )


DYNAMIC: Final = Vocabulary(
    strings=MappingProxyType(STRING_METHODS),
    reads=MappingProxyType(READ_METHODS),
    parsers=OBJECT_PARSERS,
    validators=_words("includes has contains __contains__"),
    mutators=_words("append add extend update insert push unshift setdefault appendleft put set"),
    conversions=MappingProxyType(NARROWING),
    types=MappingProxyType(NARROWING_TYPES),
    addresses=_words(
        "URL url.URL node:url.URL url.parse node:url.parse urllib.parse.urlparse "
        "urllib.parse.urlsplit"
    ),
    hosts=_words("hostname host netloc origin"),
    resolvers=_words(
        "os.path.realpath os.path.abspath os.path.normpath path.resolve path.join path.normalize "
        "node:path.resolve node:path.join node:path.normalize fs.realpathSync node:fs.realpathSync"
    ),
    path_methods=_words("resolve"),
    same_file=_words("as_posix"),
    prefixes=_words("startswith startsWith"),
    directories=_words("is_relative_to"),
    positions=_words("indexOf"),
    relatives=MappingProxyType(
        {"path.relative": 1, "node:path.relative": 1, "os.path.relpath": 0, "posixpath.relpath": 0}
    ),
    common=_words("os.path.commonpath posixpath.commonpath"),
    parents=_words("parents"),
    raising=_words("relative_to"),
    substrings=_words("includes"),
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
    addresses="java.net.URI java.net.URI.create java.net.URL",
    hosts="getHost getAuthority",
    path_methods="normalize toRealPath getCanonicalPath getCanonicalFile",
    same_file="toPath toFile getPath toAbsolutePath getAbsolutePath getAbsoluteFile",
    prefixes="startsWith",
    directories="java.nio.file.Path.startsWith",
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
    addresses="net.url.Parse net.url.ParseRequestURI",
    hosts="Host Hostname",
    resolvers=(
        "path.filepath.Join path.filepath.Clean path.filepath.Abs path.filepath.EvalSymlinks "
        "path.Join path.Clean"
    ),
    prefixes="HasPrefix",
    relatives={"path.filepath.Rel": 1},
    substrings="Contains",
    local_paths="path.filepath.IsLocal io.fs.ValidPath",
)


PHP: Final = _typed(
    value_first=True,
    addresses="parse_url",
    hosts="host",
    address_part="PHP_URL_HOST",
    resolvers="realpath",
    prefixes="str_starts_with",
    positions="strpos mb_strpos stripos",
    strings=_named(
        format="sprintf vsprintf date_format format",
        join="implode join",
        concat="concat",
        replace=(
            "str_replace str_ireplace substr_replace preg_replace preg_replace_callback "
            "mb_ereg_replace strtr replace replaceMatches"
        ),
        strip="trim ltrim rtrim chop nl2br wordwrap stripslashes stripcslashes strip_tags",
        case=(
            "strtolower strtoupper ucfirst ucwords lcfirst mb_strtolower mb_strtoupper "
            "mb_convert_case lower upper"
        ),
        slice=(
            "substr mb_substr mb_strcut strstr stristr strrchr mb_strstr before after dirname "
            "pathinfo"
        ),
        split="explode str_split mb_str_split preg_split",
        pad="str_pad",
        repeat="str_repeat",
        convert=(
            "strval strrev iconv mb_convert_encoding utf8_encode utf8_decode addslashes quotemeta "
            "preg_quote toString __toString"
        ),
        serialise="serialize json_encode http_build_query var_export print_r",
        encode=(
            "base64_encode base64_decode urlencode urldecode rawurlencode rawurldecode hex2bin "
            "json_decode html_entity_decode htmlspecialchars_decode gzuncompress gzinflate "
            "gzdecode convert_uudecode str_rot13 parse_url unserialize"
        ),
    ),
    reads=(
        "get input all first last toArray only except validated getContents getContent value data "
        "offsetGet read getClientOriginalName getClientOriginalExtension getClientFilename "
        "getArrayCopy keys values fetch"
    ),
    parsers="json_decode unserialize",
    validators=(
        "in_array array_key_exists array_search __contains__ __getitem__ ctype_digit ctype_alpha "
        "ctype_alnum ctype_xdigit is_numeric is_int is_integer is_float is_bool"
    ),
    mutators="add push put set append prepend attach merge setAttribute offsetSet",
    numbers=(
        "int float bool integer double boolean false true null void DateTime DateTimeImmutable "
        "DateTimeInterface Carbon CarbonImmutable CarbonInterface"
    ),
    conversions=(
        "intval floatval doubleval boolval absint number_format count sizeof strlen mb_strlen "
        "strpos stripos strrpos mb_strpos mb_stripos substr_count strcmp strcasecmp strncmp "
        "strncasecmp isset empty is_null is_string is_array is_object is_file is_dir is_callable "
        "is_a is_subclass_of file_exists is_readable is_writable filesize filemtime time mktime "
        "strtotime checkdate abs floor ceil round intdiv array_sum rand mt_rand random_int crc32 "
        "ip2long ord preg_match preg_match_all method_exists class_exists function_exists "
        "property_exists defined str_contains str_starts_with str_ends_with password_verify "
        "hash_equals password_hash md5 sha1 md5_file sha1_file hash hash_file hash_hmac bin2hex "
        "dechex uniqid gettype get_class get_debug_type array_push file_get_contents file readfile "
        "shell_exec exec system passthru file_put_contents"
    ),
    carriers=(
        "array_merge array_merge_recursive array_replace array_values array_keys array_slice "
        "array_splice array_filter array_map array_unique array_reverse array_combine "
        "array_column array_chunk array_fill_keys array_flip array_diff array_diff_key "
        "array_intersect array_intersect_key array_pop array_shift array_pad array_reduce "
        "current reset end next prev key max min compact iterator_to_array func_get_args collect "
        "str fgets stream_get_contents ArrayObject ArrayIterator SplFileInfo "
        "Illuminate.Support.Str.of Illuminate.Support.Arr.get Illuminate.Support.Collection.make"
    ),
    getters=("get",),
)

CSHARP: Final = _typed(
    strings=_named(
        format="Format AppendFormat",
        join="Join AppendJoin",
        concat="Concat Append AppendLine Insert Combine",
        replace="Replace Remove",
        strip="Trim TrimStart TrimEnd",
        case="ToLower ToUpper ToLowerInvariant ToUpperInvariant",
        slice="Substring",
        split="Split",
        pad="PadLeft PadRight",
        convert="ToString Normalize ToCharArray AsSpan AsMemory",
        serialise="Serialize SerializeObject",
        encode=(
            "GetString GetBytes FromBase64String ToBase64String Deserialize DeserializeObject "
            "DeserializeAsync UrlDecode HtmlDecode UnescapeDataString Parse"
        ),
    ),
    reads=(
        "First FirstOrDefault Last LastOrDefault Single SingleOrDefault ElementAt Select "
        "SelectMany Where OrderBy OrderByDescending Skip Take Distinct Reverse ToList ToArray "
        "ToDictionary ToHashSet AsEnumerable Cast OfType GetValueOrDefault GetValue GetValues Get "
        "Pop Peek Dequeue ReadToEnd ReadToEndAsync ReadLine ReadLineAsync ReadAsStringAsync "
        "ReadFromJsonAsync ReadFormAsync CopyTo CopyToAsync OpenReadStream Value"
    ),
    parsers="Deserialize DeserializeObject DeserializeAsync ReadFromJsonAsync Parse",
    validators=("Contains ContainsKey TryGetValue IsLocalUrl IsDefined __contains__"),
    not_lists="System.String.Contains",
    addresses="Uri Uri.TryCreate",
    hosts="Host DnsSafeHost IdnHost Authority",
    resolvers="System.IO.Path.GetFullPath Path.GetFullPath",
    prefixes="StartsWith",
    relatives={"System.IO.Path.GetRelativePath": 1, "Path.GetRelativePath": 1},
    substrings="Contains",
    mutators=(
        "Add AddRange Append AppendLine AppendFormat AppendJoin Push Enqueue Insert Write "
        "WriteLine WriteAsync TryAdd"
    ),
    text_builders="StringBuilder System.Text.StringBuilder",
    appenders="Append AppendLine AppendFormat",
    numbers=(
        "int long short byte sbyte uint ulong ushort float double decimal bool Int32 Int64 Int16 "
        "Byte Single Double Decimal Boolean Guid DateTime DateTimeOffset TimeSpan DateOnly "
        "TimeOnly BigInteger IPAddress CancellationToken"
    ),
    measures=(
        "IndexOf IndexOfAny LastIndexOf StartsWith EndsWith Equals IsNullOrEmpty Exists "
        "IsNullOrWhiteSpace CompareTo Compare Count LongCount Any AnyAsync All GetHashCode "
        "IsMatch ComputeHash HashData HashPassword VerifyHashedPassword SequenceEqual GetType "
        "ExecuteNonQuery ExecuteNonQueryAsync ExecuteReader ExecuteReaderAsync ExecuteScalar "
        "ExecuteScalarAsync SaveChanges SaveChangesAsync"
    ),
    carriers=(
        "System.String.Copy String.Copy Path.Combine Path.Join Path.GetFullPath Uri Uri.TryCreate "
        "UriBuilder "
        "MemoryStream StringReader StringContent StreamReader XmlTextReader FileInfo "
        "StringBuilder String ArraySegment Tuple.Create Task.FromResult ValueTask.FromResult "
        "WebUtility.UrlDecode HttpUtility.UrlDecode HttpUtility.HtmlDecode"
    ),
    getters=("Get", "get_"),
)

_VOCABULARIES: Final[Mapping[str, Vocabulary]] = MappingProxyType(
    {"csharp": CSHARP, "go": GO, "java": JAVA, "php": PHP}
)


def vocabulary_of(language: str) -> Vocabulary:
    """The words of ``language`` (a value of ``Language``)."""
    return _VOCABULARIES.get(language, DYNAMIC)


__all__ = ["CSHARP", "DYNAMIC", "GO", "JAVA", "NUMBER", "PHP", "Vocabulary", "vocabulary_of"]
