"""Tests whether the reason a model gives holds in the code (issue 247, evidence check).

Owning epic: E23. Two things in an answer can be tested without asking anybody: the lines it cites,
and the sanitiser or guard a dismissal says makes the value safe. A line is good when it is one of
the lines the model was shown. A sanitiser is good when all of this is true:

1. the name is in the code, on the cited line, and not in a comment or a string;
2. it is on the way from the source to the dangerous call: the reported taint path runs through it,
   or every way to the call passes it and it is about the value the call receives;
3. it is right for this flaw: a catalogue entry says it covers the context of the call, or it can
   reject the value (it raises, or it decides a branch of which one side never gets to the call) by
   something that says what the value is (``guards.py``). A test that the value is there, is text
   or has some length rejects nothing that matters;
4. no other value of the finding is left open: what the reported source gives can reach the call in
   several parts, and a test of one of them, or of something else, does not settle the rest.

A finding that says something is missing (``core.absence``) can be dismissed only by who saw the
whole function: when a call in it, or a use of one of its parameters, was not among the lines the
model was shown, the dismissal has no support, whatever it cites.

What cannot be decided (a language the taint engine does not lower, a flaw that is not a data flow)
is ``not_checked``, and the answer then counts as it did before this check existed. What is decided
against the answer names the first thing that was wrong.
"""

import re
from collections.abc import Callable, Iterable, Mapping
from typing import Final, NamedTuple

from codekavach.analysis.taint.annotations import narrowed_contexts
from codekavach.analysis.taint.catalogue import SINK_CLASSES, Binding
from codekavach.analysis.taint.defuse import Site, places_in, reads_of
from codekavach.analysis.taint.ir import (
    Branch,
    Call,
    Const,
    Expr,
    IRFunction,
    Place,
    Raise,
    Return,
    Stmt,
)
from codekavach.analysis.taint.project import FunctionKey, calls_of
from codekavach.analysis.taint.stage import LANGUAGES, TAINT_ENGINE
from codekavach.analysis.taint.strings import ANY_CONTEXT, NARROWING, last_segment
from codekavach.analysis.verify.code import CodeFile, ScanCode
from codekavach.analysis.verify.flow import FunctionFlow, Gate
from codekavach.analysis.verify.guards import Reader, receiving
from codekavach.analysis.verify.origins import Origin, Outside, start_of
from codekavach.core.absence import handler_of, rests_on_absence
from codekavach.core.models import Candidate, Location, TaintStep
from codekavach.core.models.check import RationaleProblem, RationaleStatus
from codekavach.core.models.text import split_lines
from codekavach.parsing import REGISTRY
from codekavach.parsing.spec import NodeKind
from codekavach.privacy.restore.models import RestoredVerdict

Shown = Mapping[str, frozenset[int]]
"""The lines of each file the model was shown for one candidate."""

MAX_SPOTS: Final = 50  # places looked at when a dismissal names no line
_IDENTIFIER: Final = re.compile(r"[^\W\d][\w$]*")
_ENTERS_AT: Final = re.compile(r" arg (\d+)\Z")
_CHAIN: Final = re.compile(r"[^\W\d][\w$]*(?:\s*(?:\.|::|->)\s*[^\W\d][\w$]*)*+")

_RELATED_CWES: Final[dict[int, str]] = {
    23: "path",
    36: "path",
    73: "path",
    77: "shell",
    80: "html",
    88: "shell",
    94: "code",
    116: "html",
    564: "sql",
}
_SELF: Final = frozenset({"self", "cls", "this"})
_CONTEXTS: Final[dict[str, frozenset[str]]] = {
    "http": frozenset({"url"}),
    "redirect": frozenset({"url"}),
    "deserialise": frozenset({"deserialisation"}),
    "code": frozenset({"code", "js"}),
}
"""The catalogue contexts of the sink kinds that are not named after their context."""


class Rationale(NamedTuple):
    """The result for one answer: the status, what was wrong, and what the dismissal names."""

    status: RationaleStatus
    problem: RationaleProblem | None = None
    sanitiser: str = ""
    location: Location | None = None


class _Judged(NamedTuple):
    """The result for one place where the named thing occurs; lower ranks are kept first."""

    rank: int
    status: RationaleStatus
    problem: RationaleProblem | None = None


_GOOD: Final = _Judged(0, "supported")
_OPEN: Final = _Judged(1, "not_checked")
_WRONG_KIND: Final = _Judged(2, "unsupported", "sanitiser_wrong_kind")
_UNPROVEN: Final = _Judged(3, "unsupported", "sanitiser_unproven")
_PARTIAL: Final = _Judged(4, "unsupported", "sanitiser_partial")
_OFF_PATH: Final = _Judged(5, "unsupported", "sanitiser_off_path")


def kinds_of(candidate: Candidate) -> frozenset[str]:
    """The sink kinds a finding is about; empty when it is not a data-flow weakness."""
    found = {_RELATED_CWES[cwe] for cwe in candidate.cwe if cwe in _RELATED_CWES}
    found |= {kind for kind, item in SINK_CLASSES.items() if set(item.cwe) & set(candidate.cwe)}
    if candidate.engine == TAINT_ENGINE:
        found |= {candidate.rule_id.rsplit(".", 1)[-1]} & set(SINK_CLASSES)
    return frozenset(found)


def contexts_of(kinds: Iterable[str]) -> frozenset[str]:
    """The contexts a sanitiser has to cover for sinks of ``kinds``, as the catalogues say it."""
    return frozenset().union(*(_CONTEXTS.get(kind, frozenset({kind})) for kind in kinds))


def check_rationale(
    verdict: RestoredVerdict, candidate: Candidate, shown: Shown, code: ScanCode
) -> Rationale:
    """Whether what ``verdict`` rests on is there; an undecided answer rests on nothing."""
    if verdict.is_vulnerable is None:
        return Rationale("not_checked")
    lost = any(claim.section == "cited_lines" for claim in verdict.dropped_claims)
    if lost and not verdict.cited_locations:
        return Rationale("unsupported", "line_not_shown")
    if verdict.is_vulnerable is False and rests_on_absence(candidate):
        hidden = _first_hidden(candidate, shown, code)
        if hidden is not None:
            return Rationale("unsupported", "operation_not_shown", location=hidden)
    if verdict.is_vulnerable is False and verdict.sanitiser is not None:
        return _check_sanitiser(verdict, candidate, shown, code)
    return Rationale("supported" if verdict.cited_locations else "not_checked")


def _first_hidden(candidate: Candidate, shown: Shown, code: ScanCode) -> Location | None:
    """The first call or use of a parameter, in the functions of the finding, nobody was shown."""
    for place in (candidate.primary_location, handler_of(candidate)):
        file = None if place is None else code.file(place.path)
        around = None if place is None or file is None else file.function_at(place)
        if place is None or file is None or around is None:
            continue
        seen = shown.get(place.path, frozenset())
        for line in sorted(_acting_lines(file, around) - seen):
            return Location(path=place.path, start_line=line, end_line=line)
    return None


def _acting_lines(file: CodeFile, around: Location) -> set[int]:
    """The lines of a function on which something is called or a parameter is used."""
    kinds = REGISTRY.get(file.language).node_kinds()
    calls = kinds.get(NodeKind.CALL, frozenset())
    lines: set[int] = set()
    pending = [] if file.parsed.tree is None else [file.parsed.tree.root_node]
    while pending:
        node = pending.pop()
        first, last = node.start_point[0] + 1, node.end_point[0] + 1
        if last < around.start_line or first > around.end_line:
            continue
        if node.is_named and node.type in calls and around.start_line <= first:
            lines.add(first)
        pending.extend(node.children)
    return lines | {
        symbol.location.start_line
        for symbol in file.table.symbols
        if symbol.kind == "parameter"
        and around.start_line <= symbol.location.start_line <= around.end_line
    }


def _check_sanitiser(
    verdict: RestoredVerdict, candidate: Candidate, shown: Shown, code: ScanCode
) -> Rationale:
    claim = verdict.sanitiser
    assert claim is not None  # noqa: S101 - checked by the caller
    said = claim.name[:512]
    if claim.location is None and any(
        dropped.section == "sanitiser" and dropped.reason == "unmappable_line"
        for dropped in verdict.dropped_claims
    ):
        return Rationale("unsupported", "line_not_shown", said)
    lines = (
        [(claim.location.path, claim.location.start_line)]
        if claim.location is not None
        else [(path, line) for path in sorted(shown) for line in sorted(shown[path])]
    )
    spots = [
        (path, line, name)
        for path, line in lines
        for name in names_in(claim.name)
        if (file := code.file(path)) is not None and in_code(file, line, name)
    ][:MAX_SPOTS]
    if not spots:
        return Rationale("unsupported", "sanitiser_not_found", said, claim.location)
    path_view = PathView(candidate, code, spots)
    judged = [(path_view.judge(*spot), spot) for spot in spots]
    best, (path, line, _) = min(judged, key=lambda item: item[0].rank)
    place = claim.location or Location(path=path, start_line=line, end_line=line)
    return Rationale(best.status, best.problem, said, place)


def names_in(text: str) -> tuple[str, ...]:
    """The name to look for: the last part of ``shlex.quote(x)``, or each name of a phrase."""
    head = text.split("(", 1)[0].strip().removeprefix("new ")
    if _CHAIN.fullmatch(head):
        return (_IDENTIFIER.findall(head)[-1],)
    return tuple(dict.fromkeys(_IDENTIFIER.findall(text)))[:8]


def in_code(file: CodeFile, line: int, name: str) -> bool:
    """Whether ``name`` stands on ``line`` as code: an identifier, or text outside of comments."""
    for location, text in file.parsed.identifiers():
        if text == name and location.start_line == line:
            return True
    lines = split_lines(file.parsed.source.expose())
    if not 1 <= line <= len(lines):
        return False
    aside = (*file.parsed.comments(), *(item.location for item in file.parsed.string_literals()))
    return any(
        not any(_holds(place, line, match.start() + 1) for place in aside)
        for match in re.finditer(rf"(?<![\w$]){re.escape(name)}(?![\w$])", lines[line - 1])
    )


def _holds(place: Location, line: int, column: int) -> bool:
    if not place.start_line <= line <= place.end_line:
        return False
    after = line > place.start_line or place.start_col is None or column >= place.start_col
    before = line < place.end_line or place.end_col is None or column <= place.end_col
    return after and before


class PathView:
    """The functions one finding runs through, and what a named call or guard does in them."""

    def __init__(
        self, candidate: Candidate, code: ScanCode, spots: Iterable[tuple[str, int, str]]
    ) -> None:
        self._candidate = candidate
        self._place = candidate.primary_location
        self._steps = candidate.taint_path.steps if candidate.taint_path is not None else ()
        properties = dict(candidate.properties)
        self._guards = {int(n) for n in properties.get("taint.guards", "").split(",") if n}
        # a path that was cut does not list every step on it
        self._partial = not self._steps or "taint.path_trimmed" in properties
        spots = list(spots)
        self._index = code.index(
            [
                self._place.path,
                *(step.location.path for step in self._steps),
                *(path for path, _, _ in spots),
                *(path for name in {name for _, _, name in spots} for path in code.defining(name)),
            ]
        )
        self._code = code
        self._bindings: dict[str, Binding] = {}
        self._flows: dict[FunctionKey, FunctionFlow | None] = {}
        self._kinds = kinds_of(candidate)
        self._contexts = self._sink_contexts()

    # --- functions ---------------------------------------------------------------------------

    def _binding(self, path: str) -> Binding:
        if path not in self._bindings:
            self._bindings[path] = self._code.binding(self._index, path)
        return self._bindings[path]

    def _function_at(self, path: str, line: int) -> IRFunction | None:
        """The innermost function around a line; the module body when there is none."""
        module = self._index.modules.get(path)
        if module is None:
            return None
        around = [
            function
            for function in module.functions
            if function.location.start_line <= line <= function.location.end_line
            and (path, function.qualname) in self._index.functions
        ]
        return min(
            around,
            key=lambda f: (f.location.end_line - f.location.start_line, -f.location.start_line),
            default=None,
        )

    def _flow(self, path: str, function: IRFunction) -> FunctionFlow | None:
        """``function`` seen from where the value leaves it; ``None`` when no value gets there."""
        key = (path, function.qualname)
        if key not in self._flows:
            place = self._leaves(path, function)
            sites = [] if place is None else self._statements(path, function, place)
            inside = [step.location for step in self._inside(path, function)]
            self._flows[key] = (
                FunctionFlow(
                    function,
                    sites,
                    outside=self._outside(path),
                    enters=[(at.path, at.start_line, at.start_col) for at in inside[:1]],
                )
                if sites
                else None
            )
        return self._flows[key]

    def _inside(self, path: str, function: IRFunction) -> list[TaintStep]:
        """The steps of the reported path in ``function``, without the dangerous call."""
        return [
            step
            for step in self._steps[:-1]
            if step.location.path == path
            and (owner := self._function_at(path, step.location.start_line)) is not None
            and owner.qualname == function.qualname
        ]

    def _outside(self, path: str, given: frozenset[str] = frozenset()) -> Outside:
        """Whether a statement or a name is a source of the catalogues, or one of ``given``."""
        binding = self._binding(path)

        def is_source(item: Stmt | Place) -> bool:
            if isinstance(item, Place):
                return item.base in given or binding.source_for_place(item) is not None
            return isinstance(item, Call) and binding.source_for_call(item) is not None

        return is_source

    def _leaves(self, path: str, function: IRFunction) -> Location | None:
        """The dangerous line of ``function``: the sink, else the last step of the path in it."""
        for place in (self._place, *(step.location for step in reversed(self._steps))):
            if place.path == path:
                owner = self._function_at(path, place.start_line)
                if owner is not None and owner.qualname == function.qualname:
                    return place
        return None

    def _statements(self, path: str, function: IRFunction, place: Location) -> list[Site]:
        """The sink calls at ``place``; without one, the last statement that is there."""
        there = [
            (Site(block.id, index), stmt)
            for block in function.blocks
            for index, stmt in enumerate(block.stmts)
            if (where := getattr(stmt, "location", None)) is not None
            and where.start_line <= place.end_line
            and place.start_line <= where.end_line
            and not isinstance(stmt, Branch)
        ]
        binding = self._binding(path)
        sinks = [
            site
            for site, stmt in there
            if isinstance(stmt, Call)
            and any(match.kind in self._kinds for match in binding.sinks_for(stmt))
        ]
        return sinks or [site for site, _ in there[-1:]]

    def _on_path(self) -> list[tuple[str, FunctionFlow]]:
        """Every function the finding runs through."""
        places = [self._place, *(step.location for step in self._steps)]
        found: dict[FunctionKey, tuple[str, FunctionFlow]] = {}
        for place in places:
            function = self._function_at(place.path, place.start_line)
            flow = None if function is None else self._flow(place.path, function)
            if function is not None and flow is not None:
                found[place.path, function.qualname] = (place.path, flow)
        return list(found.values())

    def _sink_contexts(self) -> frozenset[str]:
        """The contexts a sanitiser has to cover, as the catalogues name them."""
        found: set[str] = set()
        function = self._function_at(self._place.path, self._place.start_line)
        flow = None if function is None else self._flow(self._place.path, function)
        if flow is not None:
            for site in flow.targets:
                stmt = flow.at(site)
                if isinstance(stmt, Call):
                    found |= {
                        match.context
                        for match in self._binding(self._place.path).sinks_for(stmt)
                        if match.kind in self._kinds and match.context is not None
                    }
        return frozenset(found) or contexts_of(self._kinds)

    # --- the named thing ---------------------------------------------------------------------

    def judge(self, path: str, line: int, name: str) -> _Judged:
        """What ``name`` on ``line`` does for the value of the finding."""
        file = self._code.file(path)
        if file is None or file.language not in LANGUAGES or not self._kinds:
            return _OPEN
        function = self._function_at(path, line)
        if function is None or not function.is_analysed:
            return _OPEN
        if not self._on_path():
            return _OPEN  # the function with the finding was too large or too slow to lower
        named = _named(function, line, name)
        flow = self._flow(path, function)
        if flow is None or (not named and function.name == name):
            return self._through(path, function, [stmt for _, stmt in named])
        return min((self._protects(path, flow, *item) for item in named), default=_OFF_PATH)

    def _through(self, path: str, function: IRFunction, named: list[Stmt]) -> _Judged:
        """The named thing is inside a helper: what counts is where the path calls the helper."""
        key = (path, function.qualname)
        cleans = self._any_cleans(path, named) if named else None
        found = [_OFF_PATH]
        for place, flow in self._on_path():
            for block in flow.function.blocks:
                for index, stmt in enumerate(block.stmts):
                    if not isinstance(stmt, Call) or last_segment(stmt.callee.text) not in {
                        function.name,
                        f"new {function.name}",
                    }:
                        continue
                    target = self._index.target(stmt, place, flow.function)
                    if target is not None and target.key == key:
                        site = Site(block.id, index)
                        found.append(self._protects(place, flow, site, stmt, cleans=cleans))
        return min(found)

    def _any_cleans(self, path: str, stmts: list[Stmt]) -> bool | None:
        answers = [self._listed(path, stmt) for stmt in stmts if isinstance(stmt, Call)]
        known = [answer for answer in answers if answer is not None]
        return any(known) if known else None

    def _protects(
        self,
        path: str,
        flow: FunctionFlow,
        site: Site,
        stmt: Stmt,
        *,
        cleans: bool | None = None,
    ) -> _Judged:
        """Whether one statement of a function on the path keeps the value from doing harm."""
        found = self._judged(path, flow, site, stmt, cleans)
        if found is not _GOOD:
            return found
        ours = self._ours(path, flow)
        still_open = [origin for origin in ours if not self._is_closed(path, flow, origin)]
        if not still_open:
            return found
        return _OFF_PATH if len(still_open) == len(ours) else _PARTIAL

    def _judged(
        self, path: str, flow: FunctionFlow, site: Site, stmt: Stmt, cleans: bool | None
    ) -> _Judged:
        """What the statement does for something that the dangerous call receives."""
        gates = [gate for gate in flow.rejects(site) if self._counts(gate, path, flow)]
        if any(self._tells(path, flow, gate) for gate in gates):
            return _GOOD
        otherwise = _UNPROVEN if gates else _OFF_PATH
        if not isinstance(stmt, Call):
            return otherwise
        body = self._body(path, flow.function, stmt)
        if body is not None and self._is_heeded(flow, site) and _raises(body[1]):
            if self._refuses(*body, flow, site, by_nothing=False):
                return _GOOD
            otherwise = _UNPROVEN
        if not self._passed(flow, site, stmt):
            return otherwise
        if cleans is None:
            cleans = self._cleans(path, flow, site, stmt)
        if cleans is None:
            return _UNPROVEN
        return _GOOD if cleans else _WRONG_KIND

    def _tells(self, path: str, flow: FunctionFlow, gate: Gate) -> bool:
        reader = Reader(self._binding(path).words, flow, gate.site, self._contexts)
        return reader.tells(gate.branch.condition, holds=gate.holds)

    @staticmethod
    def _is_heeded(flow: FunctionFlow, site: Site) -> bool:
        """Whether an exception that the call at ``site`` raises about the value stops the rest."""
        return flow.about(site) and flow.always(site) and not flow.swallowed(site)

    def _cleans(self, path: str, flow: FunctionFlow, site: Site, call: Call) -> bool | None:
        """Whether what ``call`` returns is harmless; ``None`` when nothing says so."""
        listed = self._listed(path, call)
        body = self._body(path, flow.function, call) if listed is None else None
        if body is None:
            return listed
        if self._refuses(*body, flow, site, by_nothing=True):
            return True
        inside = self._any_cleans(body[0], list(calls_of(body[1])))
        return None if inside and not self._gives_back_clean(*body, flow, site, call) else inside

    def _gives_back_clean(
        self, path: str, body: IRFunction, caller: FunctionFlow, site: Site, call: Call
    ) -> bool:
        """Whether the value leaves ``body`` only through a sanitiser that is right for the call.

        A function can clean the value for its log and return it as it was.
        """
        names = receiving(call, body, _asks(caller.reads_value, site))
        if not names:
            return True  # it comes in by another way than an argument: nobody can say
        flow = FunctionFlow(body, ())
        return not any(
            origin.name in names
            for block in body.blocks
            for index, stmt in enumerate(block.stmts)
            if isinstance(stmt, Return)
            for origin in flow.origins.of(
                reads_of(stmt),
                Site(block.id, index),
                cleans=lambda _, inner: bool(self._listed(path, inner)),
            )
        )

    # --- every value of the finding ----------------------------------------------------------

    def _ours(self, path: str, flow: FunctionFlow) -> list[Origin]:
        """The values the finding is about, as ``flow`` receives them.

        A path says where its value comes from: the statement of the source, or the parameter it
        enters by. Several members of that source can reach the call, and all of them count. For a
        finding without a path every value that is not known to be harmless counts.
        """
        function = flow.function
        read = {
            origin
            for site in flow.targets
            for origin in flow.origins.of(self._dangerous(path, flow, site), site)
        }
        if not self._partial:
            steps = self._inside(path, function)
            first = self._steps.index(steps[0]) if steps else len(self._steps) - 1
            entry = _ENTERS_AT.search(self._steps[first - 1].note or "") if first else None
            if entry is not None and int(entry[1]) < len(function.params):
                name = function.params[int(entry[1])]
                whole = Origin(name, (), Site(0, -1), "parameter")
                return _distinct({one for one in read if one.name == name} or {whole})
            if steps:
                at = steps[0].location
                start = (at.path, at.start_line, at.start_col)
                found = {one for one in read if start_of(flow.at(one.site)) == start}
                found = found or flow.taken_at(start)
                if found:
                    return _distinct(found)
        return _distinct({one for one in read if self._may_be_open(path, function, one, read)})

    def _may_be_open(
        self, path: str, function: IRFunction, origin: Origin, read: set[Origin]
    ) -> bool:
        """Whether ``origin`` can hold anything, as far as the function says."""
        if origin.kind != "parameter":
            return origin.kind == "outside"
        if function.method_of is not None and origin.name in _SELF:
            return False
        if any(one.name == origin.name and one.kind == "outside" for one in read):
            return False  # another member of the request, which no catalogue lists
        types = self._binding(path).words.types
        written = next(
            (item.annotation for item in function.signature if item.name == origin.name), None
        )
        narrow = narrowed_contexts(written, types) if written and not origin.steps else frozenset()
        return not (narrow & self._contexts)

    def _dangerous(self, path: str, flow: FunctionFlow, site: Site) -> list[Place]:
        """What the call at ``site`` reads where a value does harm."""
        stmt = flow.at(site)
        if not isinstance(stmt, Call):
            return reads_of(stmt)
        everything = [*stmt.args, *(value for _, value in stmt.kwargs)]
        values: list[Expr] = []
        matches = [m for m in self._binding(path).sinks_for(stmt) if m.kind in self._kinds]
        for match in matches:
            values += [value for key, value in stmt.kwargs if key in match.entry.kwargs]
            if match.entry.receiver:
                values += [] if stmt.receiver is None else [stmt.receiver]
            elif match.arg is not None:
                values += stmt.args[match.arg : match.arg + 1]
            elif not match.entry.kwargs:
                values += everything
        if not matches:
            values = self._handed_on(path, flow.function, stmt)
        return [place for value in values or everything for place in places_in(value)]

    def _handed_on(self, path: str, function: IRFunction, call: Call) -> list[Expr]:
        """The argument by which the reported value goes into the project function ``call`` runs."""
        body = self._body(path, function, call)
        entry = next(
            (
                found
                for step in self._steps
                if _same(step.location, call.location)
                and (found := _ENTERS_AT.search(step.note or "")) is not None
            ),
            None,
        )
        if body is None or entry is None or int(entry[1]) >= len(body[1].params):
            return []
        name = body[1].params[int(entry[1])]
        index = _positional(body[1]).index(name) if name in _positional(body[1]) else -1
        named = [value for key, value in call.kwargs if key == name]
        return named or ([] if index < 0 else list(call.args[index : index + 1]))

    def _is_closed(self, path: str, flow: FunctionFlow, origin: Origin) -> bool:
        """Whether something keeps ``origin`` from doing harm: a sanitiser, or a check."""

        def cleans(site: Site, call: Call) -> bool:
            return bool(self._cleans(path, flow, site, call))

        def reads(*, cleaned: bool) -> bool:
            return any(
                origin.same(one)
                for site in flow.targets
                for one in flow.origins.of(
                    self._dangerous(path, flow, site), site, cleans=cleans if cleaned else None
                )
            )

        if reads(cleaned=False) and not reads(cleaned=True):
            return True
        view = flow.only(origin)
        if any(self._tells(path, view, gate) for gate, _ in view.gates):
            return True
        for block in flow.function.blocks:
            for index, stmt in enumerate(block.stmts):
                body = self._body(path, flow.function, stmt) if isinstance(stmt, Call) else None
                site = Site(block.id, index)
                if (
                    body is not None
                    and _raises(body[1])
                    and self._is_heeded(view, site)
                    and self._refuses(*body, view, site, by_nothing=False)
                ):
                    return True
        return False

    def _refuses(
        self, path: str, body: IRFunction, caller: FunctionFlow, site: Site, *, by_nothing: bool
    ) -> bool:
        """Whether ``body``, called at ``site``, can refuse the value it is given for what it is.

        It refuses by raising and, with ``by_nothing``, also by returning nothing or a constant,
        which counts only where the value that is used is the one it returns.
        """
        returns = [
            (Site(block.id, index), stmt)
            for block in body.blocks
            for index, stmt in enumerate(block.stmts)
            if isinstance(stmt, Return)
        ]
        ends = [
            site
            for site, stmt in returns
            if not by_nothing or not (stmt.value is None or isinstance(stmt.value, Const))
        ]
        call = caller.at(site)
        if not ends or not isinstance(call, Call):
            return False
        names = receiving(call, body, _asks(caller.reads_value, site))
        if not names:
            return False
        chosen = receiving(call, body, _asks(caller.from_outside, site)) - names
        flow = FunctionFlow(body, ends, value=names, outside=self._outside(path, chosen))
        return any(self._tells(path, flow, gate) for gate, _ in flow.gates)

    def _passed(self, flow: FunctionFlow, site: Site, call: Call) -> bool:
        """Whether the value goes through ``call`` on its way to the dangerous one."""
        if site in flow.targets or any(_same(step.location, call.location) for step in self._steps):
            return True
        return self._partial and flow.feeds(site) and flow.always(site)

    def _counts(self, gate: Gate, path: str, flow: FunctionFlow) -> bool:
        """Whether a guard is about the value: the taint engine saw it, or it reads the value."""
        place = gate.branch.location
        listed = place is not None and place.start_line in self._guards
        if listed and self._inside(path, flow.function):  # the engine gives lines without a file
            return True
        # the answer of ``is_safe(value)`` holds no taint, so the engine does not list that guard
        return any(flow.reads_value(read, gate.site) for read in reads_of(gate.branch))

    def _listed(self, path: str, call: Call) -> bool | None:
        """Whether a catalogue says ``call`` covers the sink; ``None`` when none lists it."""
        binding = self._binding(path)
        entry = binding.sanitiser_for(call) or binding.binder_for(call)
        if entry is not None:
            covers = frozenset(entry.covers)
        elif call.receiver is None and (
            call.callee.symbol is None
            or call.callee.symbol.startswith(("builtins.", "globalThis."))
        ):
            narrowing = NARROWING.get(last_segment(call.callee.text))
            if narrowing is None:
                return None
            covers = narrowing.clears
        else:
            return None
        return ANY_CONTEXT in covers or bool(covers & self._contexts)

    def _body(self, path: str, function: IRFunction, call: Call) -> tuple[str, IRFunction] | None:
        """The project function ``call`` runs, when it can be told."""
        target = self._index.target(call, path, function)
        body = None if target is None else self._index.functions.get(target.key)
        return None if target is None or body is None else (target.key[0], body)


def _named(function: IRFunction, line: int, name: str) -> list[tuple[Site, Stmt]]:
    """The calls and the conditions on ``line`` that use ``name``."""
    found: list[tuple[Site, Stmt]] = []
    for block in function.blocks:
        for index, stmt in enumerate(block.stmts):
            if isinstance(stmt, Call):
                known = last_segment(stmt.callee.text) == name or any(
                    place is not None and place.base == name
                    for place in (stmt.receiver, stmt.result)
                )
            elif isinstance(stmt, Branch):
                known = any(
                    place.base == name or f".{name}" in place.steps for place in reads_of(stmt)
                )
            else:
                continue
            where = stmt.location
            if known and where is not None and where.start_line <= line <= where.end_line:
                found.append((Site(block.id, index), stmt))
    return found


def _same(one: Location, other: Location) -> bool:
    return (one.path, one.start_line, one.start_col, one.end_line, one.end_col) == (
        other.path,
        other.start_line,
        other.start_col,
        other.end_line,
        other.end_col,
    )


def _distinct(origins: set[Origin]) -> list[Origin]:
    """One of each value, however often it is read."""
    return list({(item.name, item.steps): item for item in sorted(origins, key=repr)}.values())


def _asks(holds: Callable[[Place, Site], bool], site: Site) -> Callable[[Expr], bool]:
    """Whether an argument of the call at ``site`` holds the value that ``holds`` is about."""
    return lambda expr: any(holds(place, site) for place in places_in(expr))


def _positional(function: IRFunction) -> list[str]:
    """The parameters that the arguments of a call fill, without the object it is called on."""
    names = list(function.params)
    return (
        names[1:] if function.method_of is not None and names[:1] in (["self"], ["cls"]) else names
    )


def _raises(function: IRFunction) -> bool:
    """Whether the function has a ``raise`` of its own that leaves it."""
    return any(
        isinstance(stmt, Raise) and stmt.handler is None
        for block in function.blocks
        for stmt in block.stmts
    )


__all__ = ["PathView", "Rationale", "Shown", "check_rationale", "in_code", "kinds_of", "names_in"]
