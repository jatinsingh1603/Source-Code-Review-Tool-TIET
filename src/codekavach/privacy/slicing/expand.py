"""Cutting what a context request asks for, and joining it to the slice already sent (E23-03).

Owning epic: E11, used by the context loop of E23.

Three cuts, one per kind of request the resolver supports besides a function body:

* **callers** (``caller_sites``, ``caller_slice``): who calls a function, from the call graph. The
  usual open question about a finding is "can an attacker control this argument?", and the answer
  is in a caller. At most ``MAX_CALLERS`` call sites are shown, those in a route handler or another
  entry point first, and each is cut *around the call*: the statements the arguments depend on,
  what controls the call and the signature of the caller, not the caller's whole body.
* **a type** (``type_slice``): the class header and its fields, with every method as a signature
  stub; an interface, a type alias or an enum whole, because it is nothing but a signature.
* **the join** (``merge_slices``): one slice holding the first slice and the added code, so that
  the payload built from it has one hash and one line map that cover everything the model reads.

Files the policy does not send, vendored, generated and minified files are skipped here as they are
everywhere in this package (``ParseIndex.is_excluded``). Everything is a pure function of its input
(invariant I5).
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from tree_sitter import Node

from codekavach.config import Settings
from codekavach.core.models import (
    Candidate,
    CodeRegion,
    CodeSlice,
    Language,
    Location,
    RawCode,
    SegmentRole,
    SliceSegment,
    SliceStrategy,
    Stub,
    StubReason,
)
from codekavach.core.models.text import split_lines
from codekavach.parsing.callgraph import CallGraph, module_ids
from codekavach.parsing.functions import FunctionRange
from codekavach.privacy.slicing.assemble import assemble, numbered_labels
from codekavach.privacy.slicing.base import SlicingError
from codekavach.privacy.slicing.budget import SliceBudget, estimate
from codekavach.privacy.slicing.cutting import (
    Range,
    context_ranges,
    is_coherent,
    merge_ranges,
    supported_language,
    trim_blank,
)
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.languages import LanguageShape, shape_of
from codekavach.privacy.slicing.pathslice import close_blocks, opening_blocks
from codekavach.privacy.slicing.select import StrategySelector
from codekavach.privacy.slicing.shape import (
    SUPPORTED,
    Lines,
    body_of,
    first,
    frame_of,
    is_a,
    runs,
    span,
    with_heredocs,
)
from codekavach.privacy.slicing.signatures import DECLARED
from codekavach.privacy.slicing.strategies.enclosing import slice_id_for
from codekavach.privacy.slicing.stubs import StubSet, calls_named, fit_stubs, function_stub

MAX_CALLERS: Final = 2
MAX_TYPE_LINES: Final = 60
MAX_METHOD_STUBS: Final = 12
MIN_SITE_TOKENS: Final = 64
# How a framework marks code that the outside world can reach. A name is only used to order the
# callers, never as evidence that one is or is not reachable.
_ENTRY_DECORATOR: Final = re.compile(
    r"(?i)(?:^|[.@])(?:route|get|post|put|patch|delete|head|options|websocket|api_view|command|task"
    r"|handler|(?:get|post|put|patch|delete|request)mapping)\b"
    r"|\[\s*(?:http(?:get|post|put|patch|delete)|route)\b"
)
_ENTRY_HEADER: Final = re.compile(
    r"\(\s*(?:self\s*,\s*)?(?:request|req|event)\b"
    r"|\b(?:HttpServletRequest|HttpRequest|http\.Request|gin\.Context|echo\.Context)\b"
)
# A method of an interface and of the class behind it: more definitions than these are other
# functions that happen to share the name.
_MAX_DEFINITIONS: Final = 2
_CALLABLE: Final = frozenset({"function", "method"})
_ENTRY_NAMES: Final = frozenset({"main", "handler", "lambda_handler"})
_ROLE_RANK: Final = {
    SegmentRole.PRIMARY: 3,
    SegmentRole.TAINT_STEP: 2,
    SegmentRole.CONTEXT: 1,
    SegmentRole.IMPORTS: 0,
}


@dataclass(frozen=True, slots=True)
class CallerSites:
    """The call sites chosen for a request, how many there were and how many were withheld."""

    sites: tuple[Location, ...]
    found: int
    withheld: int


# --- callers -----------------------------------------------------------------------------------


def _is_entry(parsed: ParseIndex, path: str, function: FunctionRange) -> bool:
    lines = split_lines(parsed.source_of(path).expose())

    def text_of(where: Location) -> str:
        return "\n".join(lines[where.start_line - 1 : where.end_line])

    if any(_ENTRY_DECORATOR.search(text_of(item)) for item in function.decorators):
        return True
    return function.symbol_name in _ENTRY_NAMES or bool(
        _ENTRY_HEADER.search(text_of(function.header))
    )


def _bound_names(parsed: ParseIndex, path: str, name: str) -> frozenset[str]:
    """What ``path`` calls the function ``name``: its own name, and any import alias of it."""
    return frozenset(
        {name}
        | {
            ref.bound
            for ref in parsed.symbols_of(path).imports
            if ref.bound and ref.imported == name
        }
    )


def _caller_functions(parsed: ParseIndex, path: str, qualified: str) -> list[FunctionRange]:
    return [f for f in parsed.function_ranges_of(path) if f.qualified_name == qualified]


def caller_sites(
    parsed: ParseIndex, path: str, function: FunctionRange, *, limit: int = MAX_CALLERS
) -> CallerSites:
    """The call sites of ``function`` (defined in ``path``) to show, entry points first.

    One site per caller. The call graph covers Python, JavaScript and TypeScript; in the other
    languages the callers are the functions that call the name. Both are best effort, so a caller
    may be missing; a caller in a file that may not be sent is counted as withheld and never
    returned.
    """
    language = parsed.parsed_of(path).language
    withheld = 0
    ranked: list[tuple[bool, str, int, Location]] = []
    for where, owner in _callers(parsed, path, function, language):
        if parsed.is_excluded(where)[0]:
            withheld += 1
            continue
        if not parsed.has_parsed(where) or parsed.parsed_of(where).language is not language:
            continue
        names = _bound_names(parsed, where, function.symbol_name)
        for found in _owners(parsed, where, owner):
            lines = _call_lines(parsed, where, names, found)
            if not lines:
                continue
            entry = found is None or _is_entry(parsed, where, found)
            site = Location(path=where, start_line=lines[0], end_line=lines[0])
            ranked.append((not entry, where, lines[0], site))
    ranked.sort(key=lambda item: item[:3])
    return CallerSites(tuple(item[3] for item in ranked[:limit]), len(ranked), withheld)


def _owners(parsed: ParseIndex, path: str, owner: str | None) -> Sequence[FunctionRange | None]:
    """The functions ``owner`` names; ``""`` is the code in no function, ``None`` is everything."""
    if owner is None:
        return (*parsed.function_ranges_of(path), None)
    return _caller_functions(parsed, path, owner) if owner else (None,)


def _callers(
    parsed: ParseIndex, path: str, function: FunctionRange, language: Language
) -> list[tuple[str, str | None]]:
    """The files that call ``function`` and the caller in each; ``None`` for any in the file.

    Outside the call graph's languages a name defined in more than ``_MAX_DEFINITIONS`` files
    says too little about which function a call means, so nothing is returned for it.
    """
    if language in DECLARED:
        name = function.symbol_name
        if len(parsed.paths_defining(name, _CALLABLE)) > _MAX_DEFINITIONS:
            return []
        return [(where, None) for where in parsed.paths_mentioning(name, language)]
    graph = parsed.callgraph
    if not isinstance(graph, CallGraph):
        return []
    callers = {
        caller
        for module in module_ids(path, language)
        for caller in graph.callers(f"{module}.{function.qualified_name}")
    }
    return [located for node in sorted(callers) if (located := parsed.module_of(node)) is not None]


def _call_lines(
    parsed: ParseIndex, path: str, names: frozenset[str], owner: FunctionRange | None
) -> list[int]:
    """The lines of ``path`` that call one of ``names`` inside ``owner`` (or in no function)."""
    found = calls_named(parsed, path, names)
    if owner is not None:
        return [n for n in found if owner.full.start_line <= n <= owner.full.end_line]
    inside = [(f.full.start_line, f.full.end_line) for f in parsed.function_ranges_of(path)]
    return [n for n in found if not any(start <= n <= end for start, end in inside)]


def caller_slice(
    candidate: Candidate, parsed: ParseIndex, sites: Sequence[Location], settings: Settings
) -> CodeSlice:
    """The code around each call site: a backward slice, or the statement outside a function.

    Raises:
        SlicingError: no site could be cut within its share of the token budget.
    """
    section = settings.privacy.slice
    selector = StrategySelector(
        ceiling=SliceStrategy.BACKWARD_SLICE,
        defuse_depth=section.defuse_depth,
        callee_depth=section.callee_depth,
    )
    budget = SliceBudget(max(MIN_SITE_TOKENS, section.max_tokens // max(1, len(sites))))
    made: list[CodeSlice] = []
    failure = SlicingError("no_enclosing_code")
    for site in sites:
        wanted = candidate.evolve(locations=(site,), taint_path=None)
        try:
            made.append(selector.build(wanted, parsed, budget=budget))
        except SlicingError as refused:
            failure = refused
    if not made:
        raise failure
    return merge_slices(candidate, made[0], made[1:], parsed)


# --- types -------------------------------------------------------------------------------------


def type_named(parsed: ParseIndex, name: str, from_path: str) -> tuple[str, Node] | None:
    """The one class, interface, alias or enum called ``name``: this file first, then anywhere."""
    for paths in ((from_path,), parsed.paths_defining(name)):
        found = [
            (path, node)
            for path in dict.fromkeys(paths)
            if parsed.has_parsed(path)
            for node in _types_in(parsed, path)
            if (named := _name_of(node)) is not None and named.text == name.encode("utf-8")
        ]
        if len(found) == 1:
            return found[0]
        if found:
            return None
    return None


def _name_of(node: Node) -> Node | None:
    """The name of a type: a field of its node, or in Kotlin the first identifier in it."""
    return node.child_by_field_name("name") or next(
        (child for child in node.named_children if child.type == "type_identifier"), None
    )


def _types_in(parsed: ParseIndex, path: str) -> list[Node]:
    file = parsed.parsed_of(path)
    if file.tree is None or file.language not in SUPPORTED:
        return []
    shape = shape_of(file.language)
    types = shape.classes | shape.short_types
    found: list[Node] = []
    stack = [file.tree.root_node]
    while stack:
        node = stack.pop()
        if is_a(node, types) and _name_of(node) is not None:
            # In C ``struct ledger *l`` names a type that another place defines.
            defined = not node.type.endswith("_specifier") or node.child_by_field_name("body")
            if defined:
                found.append(node)
        stack.extend(reversed(node.named_children))
    return found


def _is_method(member: Node, shape: LanguageShape) -> bool:
    if member.type == "template_declaration":
        return any(is_a(child, shape.functions) for child in member.named_children)
    inner = (
        member.child_by_field_name("definition")
        if member.type == "decorated_definition"
        else member.child_by_field_name("value") or member
    )
    return is_a(inner, shape.functions)


def _type_lines(node: Node, language: Language) -> set[int]:
    """The header, the fields and the closing line of a class; a short type whole."""
    shape = shape_of(language)
    body = body_of(node, language)
    frame = None if body is None else frame_of(body, language)
    if is_a(node, shape.short_types) or body is None or frame is None:
        around = node.parent if node.parent is not None and is_a(node, {"type_spec"}) else node
        return set(range(first(around), span(around).end + 1))
    keep = set(range(frame.opening.start, frame.opening.end + 1))
    for member in body.named_children:
        if not _is_method(member, shape) and member.type != "decorator":
            keep.update(range(first(member), span(member).end + 1))
    if frame.closing is not None:
        keep.add(frame.closing.start)
    return keep


def type_slice(
    candidate: Candidate, parsed: ParseIndex, path: str, node: Node, *, budget: SliceBudget
) -> CodeSlice:
    """The signature-level cut of the type ``node`` of ``path``; its methods become stubs.

    Raises:
        SlicingError: the file cannot be sent or cut, or the type does not fit.
    """
    excluded, reason = parsed.is_excluded(path)
    if excluded:
        raise SlicingError(reason)
    language = supported_language(parsed, path)
    file = parsed.parsed_of(path)
    lines = with_heredocs(file, _type_lines(node, language))
    if len(lines) > MAX_TYPE_LINES:
        raise SlicingError("over_budget")
    if language is Language.PYTHON and file.tree is not None:
        lines = close_blocks(opening_blocks(file.tree.root_node, language), lines)
    ranges = [Range(path, run, "code") for run in runs(lines)]
    ranges.extend(Range(path, run, "context") for run in context_ranges(file, node))
    segments = _segments(parsed, ranges, primary=(path, min(lines)))
    if not is_coherent(parsed, segments, language):
        raise SlicingError("not_coherent")
    inside = span(node)
    shown = {n for s in segments for n in range(s.region.start_line, s.region.end_line + 1)}
    stubs = [
        stub
        for function in parsed.function_ranges_of(path)
        if function.kind == "method"
        and inside.contains(function.header.start_line)
        and function.header.start_line not in shown
        and (stub := function_stub(parsed, path, function, StubReason.CLASS_CONTEXT)) is not None
    ][:MAX_METHOD_STUBS]
    labels = numbered_labels([path])
    if estimate(assemble(segments, (), language=language, labels=labels)) > budget.max_tokens:
        raise SlicingError("over_budget")
    fitted, total = fit_stubs(
        StubSet(stubs=tuple(stubs)),
        segments,
        language=language,
        labels=labels,
        max_tokens=budget.max_tokens,
    )
    return CodeSlice(
        id=slice_id_for(candidate, segments),
        candidate_id=candidate.id,
        language=language,
        strategy=SliceStrategy.ENCLOSING_FUNCTION,
        segments=tuple(segments),
        stubs=fitted.stubs,
        token_estimate=total,
        truncated=len(fitted.stubs) < len(stubs),
    )


# --- joining slices ----------------------------------------------------------------------------


def _segments(
    parsed: ParseIndex, ranges: list[Range], *, primary: tuple[str, int]
) -> list[SliceSegment]:
    """The merged ranges as segments; a range's ``kind`` is a segment role or a cutting kind."""
    sources: dict[str, list[str]] = {}

    def lines_of(path: str) -> list[str]:
        return sources.setdefault(path, split_lines(parsed.source_of(path).expose()))

    known = {role.value: role for role in _ROLE_RANK if role is not SegmentRole.PRIMARY}
    segments: list[SliceSegment] = []
    for path, found, kinds in merge_ranges(ranges, lines_of):
        lines = lines_of(path)
        trimmed = trim_blank(lines, found)
        if trimmed is None:
            continue
        if path == primary[0] and trimmed.contains(primary[1]):
            role = SegmentRole.PRIMARY
        else:
            role = max(
                (known.get(kind, SegmentRole.CONTEXT) for kind in kinds),
                key=_ROLE_RANK.__getitem__,
            )
        segments.append(
            SliceSegment(
                path=path,
                region=CodeRegion(start_line=trimmed.start, end_line=trimmed.end),
                text=RawCode("\n".join(lines[trimmed.start - 1 : trimmed.end])),
                role=role,
            )
        )
    return segments


def _shown(segments: Iterable[SliceSegment], stub: Stub) -> bool:
    """Whether the definition a stub stands for is now in the slice itself."""
    return stub.path is not None and any(
        segment.path == stub.path
        and stub.line is not None
        and segment.region.contains_line(stub.line)
        for segment in segments
    )


def merge_slices(
    candidate: Candidate, base: CodeSlice, extras: Sequence[CodeSlice], parsed: ParseIndex
) -> CodeSlice:
    """``base`` with the code of ``extras``: overlapping ranges joined, one primary segment.

    The strategy, the purpose and the recall record stay those of ``base``. A stub whose
    definition one of the slices now shows is dropped.

    Raises:
        SlicingError: the slices are in different languages, or the joined text does not parse.
    """
    if any(extra.language is not base.language for extra in extras):
        raise SlicingError("unsupported_language")
    anchor = next(s for s in base.segments if s.role is SegmentRole.PRIMARY)
    ranges = [
        Range(
            segment.path,
            _region(segment),
            (SegmentRole.CONTEXT if segment.role is SegmentRole.PRIMARY else segment.role).value,
        )
        for item in (base, *extras)
        for segment in item.segments
    ]
    segments = _segments(parsed, ranges, primary=(anchor.path, anchor.region.start_line))
    if not is_coherent(parsed, segments, base.language):
        raise SlicingError("not_coherent")
    stubs: dict[tuple[str, str | None, int | None], Stub] = {}
    for item in (base, *extras):
        for stub in item.stubs:
            if not _shown(segments, stub):
                stubs.setdefault((stub.symbol, stub.path, stub.line), stub)
    kept = tuple(stubs.values())
    labels = numbered_labels(sorted({s.path for s in segments}))
    return CodeSlice(
        id=slice_id_for(candidate, segments, base.strategy),
        candidate_id=candidate.id,
        language=base.language,
        strategy=base.strategy,
        segments=tuple(segments),
        stubs=kept,
        token_estimate=estimate(assemble(segments, kept, language=base.language, labels=labels)),
        truncated=base.truncated or any(extra.truncated for extra in extras),
        purpose=base.purpose,
        fallback_reason=base.fallback_reason,
        recall=base.recall,
    )


def _region(segment: SliceSegment) -> Lines:
    return Lines(segment.region.start_line, segment.region.end_line)
