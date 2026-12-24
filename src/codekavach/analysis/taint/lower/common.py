"""What the language lowerings share: the context, the block builder and small helpers (E17-01).

Owning epic: E17. A lowering walks a tree-sitter tree and drives a ``FunctionBuilder`` that
numbers blocks in source order, hoists nested calls into temporaries so every ``Call`` is its own
statement, and enforces the node, block and time caps. It does not fold constants, drop dead code,
reorder anything or resolve names beyond the symbol table: when in doubt it emits ``Unknown``.
"""

import re
import time
from collections.abc import Collection, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Final

from tree_sitter import Node

from codekavach.analysis.taint.ir import (
    ANY_INDEX,
    MAX_SHAPE,
    MAX_SIGNATURE,
    TERMINATORS,
    Assign,
    Branch,
    Call,
    CalleeRef,
    Const,
    Expr,
    Goto,
    IRBlock,
    IRClass,
    IRImport,
    Place,
    Raise,
    Return,
    Stmt,
    Unknown,
)
from codekavach.config.models.taint import TaintSettings
from codekavach.core.models import Language, Location
from codekavach.parsing.imports import ImportRef
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.symbols import SymbolTable

CLOCK_EVERY: Final = 256
MAX_TEXT: Final = 512
NAME_NODES: Final = frozenset({"identifier", "shorthand_property_identifier", "name"})
RECEIVERS: Final = frozenset({"self", "cls", "this"})
CALL_NODES: Final = frozenset(
    {"call", "call_expression", "method_invocation", "invocation_expression"}
)
NEVER_RETURN: Final = frozenset(
    {
        "flask.abort", "werkzeug.exceptions.abort", "sys.exit", "os._exit",  # Python
        "process.exit", "process.abort",  # Node
        "panic", "os.Exit", "log.Fatal", "log.Fatalf", "log.Fatalln", "log.Panic", "log.Panicf",
        "log.Panicln", "runtime.Goexit",  # Go
        "System.exit", "java.lang.System.exit",  # Java
        "Environment.Exit", "System.Environment.Exit", "Environment.FailFast",
        "System.Environment.FailFast",  # C#
    }
)  # fmt: skip
"""Library functions that raise or end the program: nothing behind such a call runs."""
_FIRST_NAME: Final = re.compile(r"(?:new )?[\w$]{1,200}")
_METHOD_NAME: Final = re.compile(r"\.[\w$]{1,200}\Z")


class Skip(Exception):  # noqa: N818 - control flow, not an error condition
    """A function is too big or took too long: it is recorded as skipped, with ``reason``."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def aliases_of(symbols: SymbolTable, language: Language) -> dict[str, str]:
    """Local name to qualified dotted name, from the symbol table's imports.

    ``import a.b`` binds ``a``, which stands for ``a`` and not for ``a.b``. The default import of
    a JavaScript package (``import cp from 'child_process'``) stands for the package.
    """
    found: dict[str, str] = {}
    for ref in symbols.imports:
        if not ref.bound:
            continue
        module = ref.module.removeprefix("node:")
        member = ref.imported
        if binds_first_segment(ref):
            module = ref.bound
        whole = member in (None, "*") or (
            member == "default" and language is not Language.PYTHON and not module.startswith(".")
        )
        found[ref.bound] = module if whole else f"{module}.{member}"
    return found


def binds_first_segment(ref: ImportRef) -> bool:
    """Whether ``ref`` is Python's ``import a.b``, which binds only ``a``."""
    return ref.imported is None and ref.alias is None and ref.module.startswith(f"{ref.bound}.")


def imports_of(symbols: SymbolTable) -> list[IRImport]:
    """The imports of the file with module and member apart, for resolution across files."""
    found: list[IRImport] = []
    for ref in symbols.imports:
        if ref.bound is None and ref.imported != "*":
            continue
        module = ref.bound if ref.bound and binds_first_segment(ref) else ref.module
        found.append(
            IRImport(bound=ref.bound, module=module.removeprefix("node:"), member=ref.imported)
        )
    return found


def _shortened(callee: str) -> str:
    """A callee too long to keep, such as a chain of calls: its first name and its method."""
    first, method = _FIRST_NAME.match(callee), _METHOD_NAME.search(callee)
    tail = method[0] if method is not None else ""
    return f"{first[0] if first is not None else ''}(...){tail}"[:MAX_TEXT]


@dataclass(slots=True)
class Context:
    """Per-file state: where nodes are, how names resolve and how much work is allowed."""

    parsed: ParsedFile
    symbols: SymbolTable
    settings: TaintSettings
    language: Language
    aliases: dict[str, str] = field(default_factory=dict)
    imports: list[IRImport] = field(default_factory=list)
    classes: dict[str, IRClass] = field(default_factory=dict)
    bindings: dict[str, str] = field(default_factory=dict)
    type_aliases: dict[str, str] = field(default_factory=dict)
    named_calls: dict[str, str] = field(default_factory=dict)
    _names: dict[int, frozenset[str]] | None = None
    deadline: float = 0.0
    _locations: dict[tuple[int, int], Location] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.aliases = aliases_of(self.symbols, self.language)
        self.imports = imports_of(self.symbols)
        self.deadline = time.monotonic() + self.settings.timeout_seconds

    def loc(self, node: Node) -> Location:
        """The location of ``node``, built once per span."""
        return self.span(node.start_byte, node.end_byte)

    def span(self, start: int, end: int) -> Location:
        """The location of the text between two offsets, built once per span."""
        key = (start, end)
        found = self._locations.get(key)
        if found is None:
            index = self.parsed.line_index
            assert index is not None  # noqa: S101 - a parsed tree always has its line index
            found = index.location(self.parsed.path, start, end)
            self._locations[key] = found
        return found

    @staticmethod
    def text(node: Node | None) -> str:
        """The source text of ``node``."""
        return "" if node is None or node.text is None else node.text.decode("utf-8", "replace")

    def clip(self, node: Node | None) -> str | None:
        """The text of an annotation or default, or ``None`` when absent or too long to matter."""
        text = self.text(node).strip()
        return text if 0 < len(text) <= MAX_SIGNATURE else None

    def callee(self, node: Node | None, text: str | None = None) -> CalleeRef:
        """A callee reference: its text and, when its head is imported, the dotted symbol."""
        raw = text if text is not None else self.text(node)
        if len(raw) > MAX_TEXT:
            raw = _shortened(raw)
        head, dot, rest = raw.partition(".")
        target = self.aliases.get(head)
        symbol = None if target is None else target + (dot + rest if dot else "")
        if symbol is not None and len(symbol) > MAX_TEXT:
            symbol = _shortened(symbol)
        return CalleeRef(text=raw, symbol=symbol)

    def names_used(self, function: Node, functions: frozenset[str]) -> frozenset[str]:
        """The identifiers in ``function`` and the functions inside it (``functions``: types)."""
        if self._names is None:
            assert self.parsed.tree is not None  # noqa: S101 - there is a node, so there is a tree
            self._names = _names_by_function(self.parsed.tree.root_node, functions)
        return self._names.get(function.id, frozenset())

    def shape(self, literal: str) -> str:
        """The part of a string literal kept as its shape."""
        return literal[:MAX_SHAPE]


def mentions_of(
    node: Node, ctx: Context, identifier_types: frozenset[str], limit: int = 64
) -> tuple[Place, ...]:
    """The distinct bare names a node mentions, in source order (for ``Unknown``)."""
    seen: dict[str, None] = {}
    stack = [node]
    while stack and len(seen) < limit:
        current = stack.pop()
        if current.type in identifier_types:
            seen.setdefault(ctx.text(current), None)
        else:
            stack.extend(reversed(current.children))
    return tuple(Place(base=name) for name in seen if name)


class FunctionBuilder:
    """Collects the blocks of one function; ids are handed out in source order."""

    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.blocks: list[list[Stmt]] = [[]]
        self.closed: set[int] = set()
        self.current = 0
        self.handlers: list[int] = []
        self.loops: list[tuple[int, int]] = []
        self.nodes = 0
        self.annotations: dict[str, str] = {}
        self.destructured: dict[str, str] = {}
        self._temps = 0

    # --- budget ------------------------------------------------------------------------------

    def tick(self, amount: int = 1) -> None:
        """Count ``amount`` nodes; raise ``Skip`` past the node cap or the deadline."""
        before = self.nodes
        self.nodes += amount
        if self.nodes > self.ctx.settings.max_function_nodes:
            raise Skip("max_function_nodes")
        if (
            self.nodes // CLOCK_EVERY != before // CLOCK_EVERY
            and time.monotonic() > self.ctx.deadline
        ):
            raise Skip("timeout")

    # --- blocks ------------------------------------------------------------------------------

    def new_block(self) -> int:
        """A fresh empty block; its id is the next number."""
        if len(self.blocks) >= self.ctx.settings.max_blocks:
            raise Skip("max_blocks")
        self.blocks.append([])
        return len(self.blocks) - 1

    def switch(self, block: int) -> None:
        """Continue emitting into ``block``."""
        self.current = block

    @property
    def handler(self) -> int | None:
        """The innermost ``try`` dispatch block, if emitting inside one."""
        return self.handlers[-1] if self.handlers else None

    def try_entry(self) -> tuple[int, int]:
        """Where a ``try`` body starts: the open block and the statement position in it."""
        if self.current in self.closed:
            self.current = self.new_block()
        return self.current, len(self.blocks[self.current])

    def reach_handler(self, entry: tuple[int, int], dispatch: int) -> None:
        """Make the handlers reachable when nothing in the ``try`` body leads to them.

        Calls and raises carry the exception edge. An attribute read or an operator can raise
        too, so a body with neither is split off and gets the edge from its start.
        """
        if any(
            isinstance(stmt, Call | Raise) and stmt.handler == dispatch
            for block in self.blocks
            for stmt in block
        ):
            return
        block, position = entry
        body = self.new_block()
        self.blocks[body] = self.blocks[block][position:]
        self.blocks[block] = [
            *self.blocks[block][:position],
            Branch(condition=Unknown(reason="may raise"), then_block=dispatch, else_block=body),
        ]
        if block in self.closed:
            self.closed.add(body)
        self.closed.add(block)
        if self.current == block:
            self.current = body

    def emit(self, stmt: Stmt) -> None:
        """Append ``stmt``; a closed block is replaced by a fresh unreachable one first."""
        self.tick()
        if self.current in self.closed:
            self.current = self.new_block()
        self.blocks[self.current].append(stmt)
        if isinstance(stmt, TERMINATORS):
            self.closed.add(self.current)

    def end_after(self, statement: Node) -> None:
        """Leave the function after a statement that is nothing but a call that never returns.

        ``if p not in ALLOWED: abort(400)`` turns the request away as ``raise`` does. A call inside
        a larger expression (``ok || process.exit(1)``) may not run, so it does not count.
        """
        if statement.type not in CALL_NODES or self.current in self.closed:
            return
        last = self.blocks[self.current][-1] if self.blocks[self.current] else None
        if not isinstance(last, Call):
            return
        name = (last.callee.symbol or last.callee.text).removeprefix("*.")
        if name in NEVER_RETURN:
            self.emit(Raise(handler=self.handler, location=last.location))

    def goto(self, target: int) -> None:
        """Jump to ``target`` unless the block already ends."""
        if self.current not in self.closed:
            self.emit(Goto(target=target))

    def temp(self) -> Place:
        """A fresh compiler temporary."""
        self._temps += 1
        return Place(base=f"$t{self._temps}")

    def finish(self, anchor: Node) -> tuple[IRBlock, ...]:
        """Close the open block with an implicit return and freeze the blocks."""
        if self.current not in self.closed:
            self.emit(Return(implicit=True, location=self.ctx.loc(anchor)))
        for index, stmts in enumerate(self.blocks):
            if not stmts or not isinstance(stmts[-1], TERMINATORS):
                self.blocks[index] = [*stmts, Return(implicit=True)]
        return tuple(IRBlock(id=i, stmts=tuple(s)) for i, s in enumerate(self.blocks))


MAX_CAPTURED: Final = 32
STATUS_DIGITS: Final = 3


def _names_by_function(root: Node, functions: frozenset[str]) -> dict[int, frozenset[str]]:
    """The identifiers below each function node, from one walk of the file."""
    found: dict[int, frozenset[str]] = {}
    open_functions: list[set[str]] = [set()]
    stack: list[tuple[Node, bool]] = [(root, False)]
    while stack:
        node, leaving = stack.pop()
        if leaving:
            names = open_functions.pop()
            found[node.id] = frozenset(names)
            open_functions[-1] |= names
            continue
        if node.type in NAME_NODES and node.text is not None:
            open_functions[-1].add(node.text.decode("utf-8", "replace"))
        if node.type in functions:
            open_functions.append(set())
            stack.append((node, True))
        stack.extend((child, False) for child in node.named_children)
    return found


def captured_names(
    used: frozenset[str], bound: Collection[str], params: Sequence[str]
) -> tuple[str, ...]:
    """The variables of the enclosing function an inner one uses, without its own parameters."""
    names = used.intersection(bound).difference(params, RECEIVERS)
    return tuple(sorted(names)[:MAX_CAPTURED])


def variables_of(
    params: Iterable[str], captured: Iterable[str], blocks: Iterable[IRBlock]
) -> frozenset[str]:
    """The names a function binds: parameters, captured variables and assigned ones."""
    found = {*params, *captured}
    for block in blocks:
        for stmt in block.stmts:
            target = stmt.target if isinstance(stmt, Assign) else None
            target = stmt.result if isinstance(stmt, Call) else target
            if target is not None and not target.steps and not target.base.startswith("$"):
                found.add(target.base)
    return frozenset(found)


def walk(node: Node) -> Iterator[Node]:
    """Every node of the subtree, parents first."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def has_error(node: Node) -> bool:
    """Whether the subtree holds a syntax error."""
    return node.has_error


def const_of(kind: str, shape: str | None = None) -> Const:
    """A literal of ``kind`` (``str``, ``int``, ``bool``, ``none``, ``regex`` or ``other``)."""
    return Const(kind=kind, shape=shape)  # type: ignore[arg-type]


def number_const(text: str) -> Const:
    """A number; its value is kept only when it can be an HTTP status."""
    status = len(text) == STATUS_DIGITS and text.isdecimal() and "1" <= text[0] <= "5"
    return const_of("int", text if status else None)


def index_const(value: Expr, text: str) -> Expr:
    """The index of a subscript: a small number keeps its value (``a[0]`` is not ``a[1]``)."""
    number = isinstance(value, Const) and value.kind == "int"
    return const_of("int", text) if number and len(text) <= 3 and text.isdecimal() else value


def function_const(qualname: str) -> Const:
    """A function used as a value, lowered under ``qualname``."""
    return Const(kind="function", name=qualname[:1024])


def unknown(node: Node, ctx: Context, identifier_types: frozenset[str], reason: str) -> Unknown:
    """The conservative node for a construct this lowering does not express."""
    return Unknown(
        mentions=mentions_of(node, ctx, identifier_types), reason=reason, location=ctx.loc(node)
    )


def is_place(value: Expr) -> bool:
    """Whether ``value`` is a ``Place``."""
    return isinstance(value, Place)


def with_step(place: Place, step: str, ctx: Context) -> Place:
    """``place`` extended by one step, cut at ``taint.max_access_path``."""
    return place.extend(step, ctx.settings.max_access_path)


def any_index(place: Place, ctx: Context) -> Place:
    """``place[*]``."""
    return with_step(place, ANY_INDEX, ctx)
