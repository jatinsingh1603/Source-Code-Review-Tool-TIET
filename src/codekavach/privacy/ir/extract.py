"""The L4 fact extractor: one candidate in, vocabulary-bound facts out (E27-01).

Owning epic: E27.

``FactExtractor.extract`` reads the candidate, its taint path when one exists and the parsed sink
file on the trusted side, and runs seven passes: source, sink and API, sanitisers, path shape,
guards and branches, types, and framework context with string skeletons. Every answer is a member
of a closed vocabulary, a clamped count or a public API name, so client text read here goes no
further. With no taint path the passes degrade to the rule hit, the sink line and the enclosing
function. A sink kind the extractor cannot name is ``unknown``; a bundle that fails the closed
vocabulary check raises ``AbstractionError`` and the candidate is not prepared.
"""

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final

from codekavach.core.log import get_logger
from codekavach.core.models import Candidate, Language, Location, TaintPath
from codekavach.core.models.enums import TaintRole
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.symbols import SymbolTable
from codekavach.privacy.ir.schema import (
    Fact,
    FactBundle,
    FactIndex,
    FactKind,
    assert_closed_vocabulary,
    is_public_api,
)
from codekavach.privacy.ir.skeleton import classify_skeleton, skeleton_counts
from codekavach.privacy.ir.vocab import (
    CLAMP,
    FrameworkContext,
    GuardKind,
    PositionFact,
    SanitiserKind,
    SinkKind,
    SourceKind,
    TypeFact,
)
from codekavach.privacy.policy.decision import PolicyDecision
from codekavach.privacy.pseudonymise.allowlist import NoAllowlistError, PublicAllowlist

if TYPE_CHECKING:
    from codekavach.config import Settings

_log = get_logger(__name__)

DEFAULT_MAX_FACTS: Final = 64

_CWE_SINKS: Final[Mapping[int, SinkKind]] = {
    **dict.fromkeys((89, 564, 943), SinkKind.SQL_EXECUTE),
    **dict.fromkeys((77, 78, 88), SinkKind.OS_COMMAND),
    **dict.fromkeys((22, 23, 36, 73), SinkKind.FILE_PATH),
    918: SinkKind.HTTP_REQUEST,
    1336: SinkKind.TEMPLATE_RENDER,
    **dict.fromkeys((79, 80), SinkKind.HTML_OUTPUT),
    502: SinkKind.DESERIALISE,
    **dict.fromkeys((94, 95), SinkKind.CODE_EVAL),
    90: SinkKind.LDAP_QUERY,
    643: SinkKind.XPATH_QUERY,
    601: SinkKind.REDIRECT,
    **dict.fromkeys((93, 117), SinkKind.LOG_WRITE),
    **dict.fromkeys((327, 328, 329, 330, 759, 760, 916), SinkKind.CRYPTO_OPERATION),
}
# The last name of a callee that marks each sink kind, used when the CWE says nothing.
_CALLEE_SINKS: Final[tuple[tuple[SinkKind, frozenset[str]], ...]] = (
    (SinkKind.SQL_EXECUTE, frozenset({"execute", "executemany", "executescript", "query", "raw"})),
    (
        SinkKind.OS_COMMAND,
        frozenset({"system", "popen", "spawn", "spawnSync", "execSync", "check_output", "call"}),
    ),
    (SinkKind.CODE_EVAL, frozenset({"eval", "exec", "Function", "compile"})),
    (
        SinkKind.DESERIALISE,
        frozenset({"loads", "load", "unserialize", "deserialize", "unpickle"}),
    ),
    (
        SinkKind.FILE_PATH,
        frozenset({"open", "readFile", "readFileSync", "sendFile", "createReadStream", "unlink"}),
    ),
    (SinkKind.HTTP_REQUEST, frozenset({"urlopen", "fetch", "request", "get", "post", "axios"})),
    (SinkKind.TEMPLATE_RENDER, frozenset({"render", "render_template", "render_template_string"})),
    (SinkKind.HTML_OUTPUT, frozenset({"send", "write", "innerHTML", "html"})),
    (SinkKind.CRYPTO_OPERATION, frozenset({"md5", "sha1", "new", "createCipher", "encrypt"})),
    (SinkKind.REDIRECT, frozenset({"redirect"})),
)
_FAMILIES: Final[Mapping[SinkKind, str]] = {
    SinkKind.SQL_EXECUTE: "db.execute",
    SinkKind.LDAP_QUERY: "db.execute",
    SinkKind.XPATH_QUERY: "db.execute",
    SinkKind.OS_COMMAND: "proc.spawn",
    SinkKind.CODE_EVAL: "proc.spawn",
    SinkKind.FILE_PATH: "fs.open",
    SinkKind.HTTP_REQUEST: "http.request",
    SinkKind.REDIRECT: "http.request",
    SinkKind.TEMPLATE_RENDER: "template.render",
    SinkKind.HTML_OUTPUT: "template.render",
    SinkKind.CRYPTO_OPERATION: "crypto.hash",
}
# A callee starts only at the head of a dotted name, never inside one or after a member dot, so a
# long chain with no call (minified code) is read once instead of once per character.
_CALL: Final = re.compile(r"(?<![\w$])(?<![\w$]\.)([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\(")

_SOURCES: Final[tuple[tuple[SourceKind, re.Pattern[str]], ...]] = (
    (SourceKind.HTTP_COOKIE, re.compile(r"\bcookies?\b|getCookie", re.I)),
    (SourceKind.HTTP_HEADER, re.compile(r"\b(request|req)\.(headers|get\(|header\()|getHeader")),
    (
        SourceKind.HTTP_BODY,
        re.compile(r"\b(request|req)\.(form|json|get_json|data|POST|body|files)\b"),
    ),
    (SourceKind.PATH_PARAM, re.compile(r"\breq\.params\b|@PathVariable|path_params")),
    (
        SourceKind.HTTP_PARAM,
        re.compile(r"\b(request|req)\.(args|GET|query|query_params|values)\b|getParameter"),
    ),
    (SourceKind.CLI_ARG, re.compile(r"\bsys\.argv\b|\bargparse\b|process\.argv")),
    (SourceKind.ENV_VAR, re.compile(r"\bos\.environ\b|\bgetenv\b|process\.env\b")),
    (SourceKind.DESERIALISED_INPUT, re.compile(r"\b(json|pickle|yaml)\.loads?\(|JSON\.parse")),
    (SourceKind.FILE_READ, re.compile(r"\.read\(\)|readFile|\bfs\.read")),
    (SourceKind.DB_READ, re.compile(r"\.fetch(one|all|many)\(")),
    (SourceKind.MESSAGE_QUEUE, re.compile(r"\b(consume|on_message|subscribe)\(")),
    (SourceKind.RPC_ARG, re.compile(r"\bgrpc\b|\brpc\b", re.I)),
)
_SANITISERS: Final[tuple[tuple[SanitiserKind, re.Pattern[str]], ...]] = (
    (
        SanitiserKind.ESCAPE_HTML,
        re.compile(
            r"html\.escape|\bescape\(|markupsafe|DOMPurify|"
            r"sanitize|textContent|bleach\.clean"
        ),
    ),
    (SanitiserKind.ESCAPE_SHELL, re.compile(r"shlex\.quote|shell-quote|escapeshellarg")),
    (SanitiserKind.ESCAPE_SQL, re.compile(r"escape_string|\.escape\(|quote_ident")),
    (
        SanitiserKind.PATH_NORMALISE_AND_CHECK,
        re.compile(r"(normpath|realpath|abspath|path\.resolve|path\.normalize)\("),
    ),
    (SanitiserKind.ENCODE_URL, re.compile(r"parse\.quote|encodeURIComponent|urlencode\(")),
    (SanitiserKind.TYPE_CAST, re.compile(r"\b(int|float|parseInt|parseFloat|Number|UUID)\(")),
    (SanitiserKind.REGEX_VALIDATE, re.compile(r"\bre\.(match|fullmatch|search)\(|\.test\(")),
    (SanitiserKind.LENGTH_CHECK, re.compile(r"\blen\([^)]*\)\s*[<>]|\.length\s*[<>]")),
    (
        SanitiserKind.ALLOWLIST_CHECK,
        re.compile(
            r"\bnot in\b|\bin (ALLOWED|ALLOW|[A-Z_]{4,})\b|\.includes\(|allow_?list|"
            r"white_?list",
            re.I,
        ),
    ),
)
_PARAMETERISED: Final = re.compile(r"\b(execute|executemany|query)\(\s*[\"'`][^\"'`]*[\"'`]\s*,")
_CONCAT: Final = re.compile(
    r"[\"'`]\s*\+|\+\s*[\"'`]|\bf[\"'][^\"']*\{|\.format\(|[\"']\s*%\s*[\w(]|\$\{"
)
_GUARDS: Final[tuple[tuple[GuardKind, re.Pattern[str]], ...]] = (
    (
        GuardKind.AUTHENTICATION_CHECK,
        re.compile(
            r"@(login_required|require_auth|requires_auth|authenticated|auth_required)\b|"
            r"is_authenticated|requireAuth|passport\.authenticate|ensureAuthenticated"
        ),
    ),
    (
        GuardKind.AUTHORISATION_CHECK,
        re.compile(r"has_perm|permission_required|authori[sz]e|check_permission|\bcan\("),
    ),
    (GuardKind.ROLE_COMPARISON, re.compile(r"\brole\b|is_admin|isAdmin|require_role", re.I)),
    (
        GuardKind.OWNERSHIP_COMPARISON,
        re.compile(r"\bowner|user_id\s*[!=]=|\.user\.id\s*[!=]=|belongs_to|current_user\.id"),
    ),
    (GuardKind.NULL_CHECK, re.compile(r"\bis (not )?None\b|[!=]==? ?(null|undefined)\b|if not \w")),
    (GuardKind.BOUNDS_CHECK, re.compile(r"\blen\([^)]*\)\s*[<>]|\.length\s*[<>]|[<>]=? ?MAX")),
    (GuardKind.FEATURE_FLAG, re.compile(r"feature_?flag|is_enabled\(|\bflags\.", re.I)),
    (GuardKind.EXCEPTION_HANDLER, re.compile(r"^\s*(try\s*[:{]|except\b|catch\s*\()")),
)
_BRANCH: Final = re.compile(r"^\s*(if|elif|else if|case|switch|when)\b|\?.*:")
_LOOP: Final = re.compile(r"^\s*(for|while|async for)\b|\.forEach\(")
_RETURN: Final = re.compile(r"^\s*return\b")
_PARAMS: Final = re.compile(r"\(([^)]*)\)")
_NAME: Final = re.compile(r"[A-Za-z_$][\w$]*")
_ROUTE_PARAM: Final = re.compile(r"<(?:\w+:)?(\w+)>|/:(\w+)")
_FRAMEWORKS: Final[tuple[tuple[FrameworkContext, re.Pattern[str], re.Pattern[str]], ...]] = (
    # (context, a file-level marker, an entry-point marker near the function)
    (
        FrameworkContext.FLASK_ROUTE,
        re.compile(r"^\s*(from|import) flask\b", re.M),
        re.compile(r"@\w+\.(route|get|post|put|delete|patch)\("),
    ),
    (
        FrameworkContext.DJANGO_VIEW,
        re.compile(r"^\s*(from|import) django\b", re.M),
        re.compile(r"\(\s*request\b|@api_view|View\)"),
    ),
    (
        FrameworkContext.EXPRESS_ROUTE,
        re.compile(r"require\(\s*['\"]express['\"]\s*\)|from\s+['\"]express['\"]"),
        re.compile(r"\(\s*req\s*,\s*res\b|\.(get|post|put|delete|use)\("),
    ),
    (
        FrameworkContext.SPRING_CONTROLLER,
        re.compile(r"@(Rest)?Controller\b"),
        re.compile(r"@(Get|Post|Put|Delete|Request)Mapping\b"),
    ),
    (
        FrameworkContext.ASPNET_ACTION,
        re.compile(r"\bControllerBase\b|\bController\b"),
        re.compile(r"\[Http(Get|Post|Put|Delete)"),
    ),
    (
        FrameworkContext.RAILS_ACTION,
        re.compile(r"<\s*ApplicationController\b"),
        re.compile(r"^\s*def \w+"),
    ),
    (
        FrameworkContext.LAMBDA_HANDLER,
        re.compile(r"def lambda_handler|exports\.handler|handler\(\s*event\s*,\s*context"),
        re.compile(r"def lambda_handler|exports\.handler|handler\(\s*event"),
    ),
)
_HTTP_SOURCES: Final = frozenset(
    {
        SourceKind.HTTP_PARAM,
        SourceKind.HTTP_HEADER,
        SourceKind.HTTP_BODY,
        SourceKind.HTTP_COOKIE,
        SourceKind.PATH_PARAM,
        SourceKind.CLI_ARG,
        SourceKind.ENV_VAR,
    }
)


@dataclass(slots=True)
class _Draft:
    """A fact before its identifier is assigned, with where it came from."""

    kind: FactKind
    value: str | None = None
    api: str | None = None
    position: PositionFact | None = None
    attributes: dict[str, int] = field(default_factory=dict)
    location: Location | None = None

    def clamp(self) -> bool:
        clamped = False
        for name, number in self.attributes.items():
            if number > CLAMP:
                self.attributes[name] = CLAMP
                clamped = True
        return clamped


@dataclass(frozen=True, slots=True)
class _View:
    """The lines the passes read: the region around the candidate in the sink file."""

    lines: tuple[str, ...]
    path: str
    region_start: int  # first line of the enclosing function, decorators included
    source_line: int
    sink_line: int

    def text(self, line: int) -> str:
        return self.lines[line - 1] if 1 <= line <= len(self.lines) else ""

    def span(self, start: int, end: int) -> Iterable[tuple[int, str]]:
        for number in range(max(start, 1), min(end, len(self.lines)) + 1):
            yield number, self.lines[number - 1]

    def at(self, line: int) -> Location:
        line = min(max(line, 1), max(len(self.lines), 1))
        return Location(path=self.path, start_line=line, end_line=line)


def _first_match[T](patterns: Sequence[tuple[T, re.Pattern[str]]], text: str) -> T | None:
    return next((kind for kind, pattern in patterns if pattern.search(text)), None)


def _strip_comment(line: str, language: Language) -> str:
    marker = "#" if language is Language.PYTHON else "//"
    return line.split(marker, 1)[0] if marker in line else line


class FactExtractor:
    """Turns one candidate into a ``FactBundle`` drawn from the closed vocabularies.

    One instance serves a scan. ``allowlists`` maps a language to its public allowlist; a
    language without one keeps no API name verbatim, which is the strict answer.
    """

    def __init__(
        self,
        *,
        max_facts: int = DEFAULT_MAX_FACTS,
        include_guard_facts: bool = True,
        include_type_facts: bool = True,
        allowlist_for: Callable[[Language], PublicAllowlist | None] | None = None,
    ) -> None:
        self._max_facts = max_facts
        self._guards = include_guard_facts
        self._types = include_type_facts
        self._allowlist_for = allowlist_for or (lambda _language: None)

    @classmethod
    def from_settings(cls, settings: "Settings") -> "FactExtractor":
        """An extractor configured by ``privacy.ir`` with each language's public allowlist."""
        ir = settings.privacy.ir
        cache: dict[Language, PublicAllowlist | None] = {}

        def allowlist_for(language: Language) -> PublicAllowlist | None:
            if language not in cache:
                try:
                    cache[language] = PublicAllowlist.from_settings(language, settings)
                except NoAllowlistError:
                    cache[language] = None
            return cache[language]

        return cls(
            max_facts=ir.max_facts,
            include_guard_facts=ir.include_guard_facts,
            include_type_facts=ir.include_type_facts,
            allowlist_for=allowlist_for,
        )

    def extract(
        self,
        candidate: Candidate,
        *,
        parsed: ParsedFile,
        symbols: SymbolTable | None,
        taint_path: TaintPath | None,
        decision: PolicyDecision | None = None,
    ) -> FactBundle:
        """The facts of ``candidate``; raises ``AbstractionError`` when they cannot be proven."""
        return self.extract_with_index(
            candidate, parsed=parsed, symbols=symbols, taint_path=taint_path, decision=decision
        )[0]

    def extract_with_index(
        self,
        candidate: Candidate,
        *,
        parsed: ParsedFile,
        symbols: SymbolTable | None,
        taint_path: TaintPath | None,
        decision: PolicyDecision | None = None,
    ) -> tuple[FactBundle, FactIndex]:
        """The bundle and the raw index of where each fact came from (trusted side only)."""
        del decision  # the level was decided upstream; facts do not depend on which rule won
        allowlist = self._allowlist_for(candidate.language)
        view = _view(candidate, parsed, symbols, taint_path)
        language = candidate.language
        drafts: list[_Draft] = []
        framework = _framework(view, parsed)
        source = _source(view, language, framework)
        drafts.append(source)
        sink = _sink(candidate, view, language, allowlist)
        drafts.append(sink)
        drafts.extend(_sanitisers(view, language, taint_path))
        drafts.append(_path(view, language, taint_path))
        if self._guards:
            drafts.extend(_guards(view, language))
            drafts.append(_control(view, language))
        if self._types:
            drafts.extend(_types(SourceKind(source.value or "unknown"), drafts))
        framework.location = view.at(view.region_start)
        drafts.append(framework)
        drafts.extend(_skeletons(parsed, view))
        drafts, truncated = self._truncate(drafts)
        facts: list[Fact] = []
        index: list[tuple[str, Location]] = []
        for number, draft in enumerate(drafts, start=1):
            clamped = draft.clamp()
            fact_id = f"f{number}"
            facts.append(
                Fact(
                    id=fact_id,
                    kind=draft.kind,
                    value=draft.value,
                    api=draft.api,
                    position=draft.position,
                    attributes=tuple(sorted(draft.attributes.items())),
                    clamped=clamped,
                )
            )
            if draft.location is not None:
                index.append((fact_id, draft.location))
        bundle = FactBundle(
            cwe=tuple(candidate.cwe),
            language=language,
            facts=tuple(facts),
            truncated=truncated,
        )
        assert_closed_vocabulary(bundle, allowlist=allowlist)
        _log.debug("l4_facts_extracted", facts=len(facts), truncated=truncated)
        return bundle, FactIndex(bundle_hash=bundle.bundle_hash(), locations=tuple(index))

    def _truncate(self, drafts: list[_Draft]) -> tuple[list[_Draft], bool]:
        """Drop types, then guards and control, then skeletons, from the end, until it fits."""
        if len(drafts) <= self._max_facts:
            return drafts, False
        kept = list(drafts)
        for kinds in (
            {FactKind.TYPE},
            {FactKind.GUARD, FactKind.CONTROL},
            {FactKind.LITERAL_SHAPE},
        ):
            while len(kept) > self._max_facts:
                victim = next(
                    (i for i in range(len(kept) - 1, -1, -1) if kept[i].kind in kinds), None
                )
                if victim is None:
                    break
                del kept[victim]
        return kept[: self._max_facts], True


def _view(
    candidate: Candidate,
    parsed: ParsedFile,
    symbols: SymbolTable | None,
    taint_path: TaintPath | None,
) -> _View:
    lines = tuple(parsed.source.expose().splitlines())
    sink_location = candidate.locations[0]
    source_line = sink_location.start_line
    if taint_path is not None:
        if taint_path.sink.location.path == parsed.path:
            sink_location = taint_path.sink.location
        if taint_path.source.location.path == parsed.path:
            source_line = taint_path.source.location.start_line
    region_start = min(source_line, sink_location.start_line)
    if symbols is not None:
        for extent in symbols.extents:
            outer = extent.location
            if outer.start_line <= sink_location.start_line <= outer.end_line:
                region_start = min(region_start, outer.start_line)
                break
    else:
        region_start = _function_start(lines, sink_location.start_line, region_start)
    while region_start > 1 and _is_decorator(lines[region_start - 2]):
        region_start -= 1  # decorators and attributes belong to the function
    if taint_path is None:  # the function's own line, after its decorators
        source_line = region_start
        while source_line < sink_location.start_line and _is_decorator(lines[source_line - 1]):
            source_line += 1
    return _View(
        lines=lines,
        path=parsed.path,
        region_start=region_start,
        source_line=min(source_line, sink_location.start_line),
        sink_line=sink_location.start_line,
    )


def _is_decorator(line: str) -> bool:
    return line.lstrip().startswith(("@", "["))


_DEF: Final = re.compile(r"^\s*(async\s+)?(def|function)\b|=>\s*(?:\{\s*)?$|^\s*(public|private)\s")


def _function_start(lines: Sequence[str], sink_line: int, fallback: int) -> int:
    for number in range(min(sink_line, len(lines)), 0, -1):
        if _DEF.search(lines[number - 1]):
            return number
    return fallback


def _framework(view: _View, parsed: ParsedFile) -> _Draft:
    text = parsed.source.expose()
    near = "\n".join(line for _, line in view.span(view.region_start, view.sink_line))
    for context, file_marker, entry_marker in _FRAMEWORKS:
        if file_marker.search(text) and entry_marker.search(near):
            return _Draft(FactKind.FRAMEWORK, context.value)
    return _Draft(FactKind.FRAMEWORK, FrameworkContext.NONE.value)


def _signature_params(view: _View) -> list[str]:
    for _, line in view.span(view.region_start, view.sink_line):
        if _is_decorator(line):
            continue
        found = _PARAMS.search(line)
        if found is None:
            continue
        names = []
        for part in found.group(1).split(","):
            name = _NAME.search(part.split("=")[0].split(":")[0])
            if name is not None:
                names.append(name.group(0))
        return names
    return []


def _source(view: _View, language: Language, framework: _Draft) -> _Draft:
    location = view.at(view.source_line)
    for _, line in view.span(view.source_line, view.sink_line):
        kind = _first_match(_SOURCES, _strip_comment(line, language))
        if kind is not None:
            return _Draft(FactKind.SOURCE, kind.value, location=location)
    params = _signature_params(view)
    sink_text = view.text(view.sink_line)
    index = next(
        (i for i, name in enumerate(params) if re.search(rf"\b{re.escape(name)}\b", sink_text)),
        None,
    )
    attributes = {} if index is None else {"param_index": index}
    decorators = "\n".join(line for _, line in view.span(view.region_start, view.source_line))
    if framework.value != FrameworkContext.NONE.value:
        routed = {name for pair in _ROUTE_PARAM.findall(decorators) for name in pair if name}
        tainted = params[index] if index is not None else None
        kind = SourceKind.PATH_PARAM if tainted in routed else SourceKind.HTTP_PARAM
        return _Draft(FactKind.SOURCE, kind.value, attributes=attributes, location=location)
    unknown = SourceKind.UNKNOWN.value
    return _Draft(FactKind.SOURCE, unknown, attributes=attributes, location=location)


def _sink(
    candidate: Candidate, view: _View, language: Language, allowlist: PublicAllowlist | None
) -> _Draft:
    line = _strip_comment(view.text(view.sink_line), language)
    callees = _CALL.findall(line)
    kind = next((_CWE_SINKS[c] for c in candidate.cwe if c in _CWE_SINKS), None)
    chosen: str | None = None
    for sink_kind, names in _CALLEE_SINKS:
        if kind is not None and sink_kind is not kind:
            continue
        match = next((c for c in callees if c.rsplit(".", 1)[-1] in names), None)
        if match is not None:
            chosen = match
            kind = kind or sink_kind
            break
    if chosen is None and callees:
        chosen = callees[0]
    kind = kind or SinkKind.UNKNOWN
    if chosen is not None and is_public_api(chosen, allowlist):
        api = chosen
    else:
        api = _FAMILIES.get(kind, "unknown")
    return _Draft(FactKind.SINK, kind.value, api=api, location=view.at(view.sink_line))


def _position(view: _View, line: int) -> PositionFact:
    if _is_decorator(view.text(line)) and line < view.sink_line:
        return PositionFact.AFTER_SOURCE  # a decorator guards the entry, before any use
    if line >= view.sink_line:
        return PositionFact.BEFORE_SINK
    if line <= view.source_line:
        return PositionFact.AFTER_SOURCE
    return PositionFact.BETWEEN


def _sanitisers(view: _View, language: Language, taint_path: TaintPath | None) -> list[_Draft]:
    found: dict[str, _Draft] = {}
    lines = list(view.span(view.source_line, view.sink_line))
    if taint_path is not None:
        lines.extend(
            (step.location.start_line, view.text(step.location.start_line))
            for step in taint_path.steps
            if step.role is TaintRole.SANITISER and step.location.path == view.path
        )
    for number, raw in lines:
        line = _strip_comment(raw, language)
        kinds = [kind for kind, pattern in _SANITISERS if pattern.search(line)]
        if number == view.sink_line and _PARAMETERISED.search(line) and not _CONCAT.search(line):
            kinds.insert(0, SanitiserKind.PARAMETERISED_QUERY)
        for kind in kinds:
            if kind.value not in found:
                found[kind.value] = _Draft(
                    FactKind.SANITISER,
                    kind.value,
                    position=_position(view, number),
                    location=view.at(number),
                )
    if not found:
        none = SanitiserKind.NONE.value
        return [_Draft(FactKind.SANITISER, none, location=view.at(view.sink_line))]
    return list(found.values())


def _path(view: _View, language: Language, taint_path: TaintPath | None) -> _Draft:
    length = len(taint_path.steps) - 1 if taint_path is not None else 1
    first = view.source_line if taint_path is not None else view.sink_line
    concat = sum(
        len(_CONCAT.findall(_strip_comment(line, language)))
        for _, line in view.span(first, view.sink_line)
    )
    return _Draft(
        FactKind.PATH,
        attributes={"path_length": max(length, 1), "concat_count": concat, "distinct_sinks": 1},
        location=view.at(view.sink_line),
    )


def _guards(view: _View, language: Language) -> list[_Draft]:
    found: dict[tuple[str, PositionFact], _Draft] = {}
    for number, raw in view.span(view.region_start, view.sink_line):
        line = _strip_comment(raw, language)
        kinds = [kind for kind, pattern in _GUARDS if pattern.search(line)]
        if number < view.sink_line and _RETURN.search(line) and number > view.region_start:
            kinds.append(GuardKind.EARLY_RETURN)
        position = _position(view, number)
        for kind in kinds:
            key = (kind.value, position)
            if key not in found:
                found[key] = _Draft(
                    FactKind.GUARD, kind.value, position=position, location=view.at(number)
                )
    return list(found.values())


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _control(view: _View, language: Language) -> _Draft:
    branches = 0
    loops = 0
    sink_indent = _indent(view.text(view.sink_line))
    for number, raw in view.span(view.region_start, view.sink_line):
        line = _strip_comment(raw, language)
        if _BRANCH.search(line):
            branches += 1
        if number < view.sink_line and _LOOP.search(line) and _indent(line) < sink_indent:
            loops += 1
    return _Draft(
        FactKind.CONTROL,
        attributes={"branch_count": branches, "loop_depth": loops},
        location=view.at(view.region_start),
    )


def _types(source: SourceKind, drafts: Sequence[_Draft]) -> list[_Draft]:
    found: list[TypeFact] = []
    if source in _HTTP_SOURCES:
        found.append(TypeFact.STRING)
    elif source is SourceKind.FILE_READ:
        found.append(TypeFact.BYTES)
    elif source is SourceKind.DESERIALISED_INPUT:
        found.append(TypeFact.COLLECTION)
    if any(d.kind is FactKind.SANITISER and d.value == SanitiserKind.TYPE_CAST for d in drafts):
        found.append(TypeFact.INTEGER)
    return [_Draft(FactKind.TYPE, kind.value) for kind in dict.fromkeys(found)]


def _skeletons(parsed: ParsedFile, view: _View) -> list[_Draft]:
    literals = [
        literal
        for literal in parsed.literal_spans
        if view.source_line <= literal.location.start_line <= view.sink_line
    ]
    firsts: dict[str, Location] = {}
    for literal in literals:
        firsts.setdefault(classify_skeleton(literal).value, literal.location)
    return [
        _Draft(
            FactKind.LITERAL_SHAPE,
            kind.value,
            attributes={"occurrences": count},
            location=firsts.get(kind.value),
        )
        for kind, count in skeleton_counts(literals)
    ]
