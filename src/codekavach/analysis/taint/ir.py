"""A small, language-neutral intermediate representation for taint analysis (E17-01).

Owning epic: E17. ``docs/ARCHITECTURE.md`` section 2 makes tree-sitter the only parsing layer: it
gives syntax, with no name resolution and no types. Taint analysis needs explicit assignments,
calls, returns and branches, so each function is lowered into the nodes below, grouped in basic
blocks. The representation is deliberately small and must not grow into a compiler IR: anything a
lowering cannot express becomes ``Unknown`` and is treated conservatively.

Statements (one per instruction, the last of a block is a terminator): ``Assign``, ``Call``,
``Return``, ``Branch``, ``Loop``, ``Goto``, ``Raise``, ``Unknown``. Expressions: ``Place``,
``Const``, ``Op`` and ``Unknown``. ``Phi`` is analysis machinery created by ``defuse``, never by a
lowering, and never part of a path shown to a reader.

Everything here is client data (symbols, literals, locations): ``DATA_CLASSIFICATION`` is
``RAW`` and nothing in this package may be reachable from ``codekavach.llm`` (invariant I2).
``Const.shape`` keeps the skeleton of a string, not its text.
"""

from typing import ClassVar, Final, Literal

from pydantic import Field

from codekavach.core.models import DataClassification, KavachModel, Location

ANY_INDEX: Final = "[*]"
MAX_SHAPE: Final = 1000
MAX_SIGNATURE: Final = 300
UNKNOWN_FUNCTION: Final = "<unknown>"
MODULE_FUNCTION: Final = "<module>"

ConstKind = Literal["str", "int", "bool", "none", "regex", "function", "other"]
OpStyle = Literal[
    "concat", "fstring", "format", "template", "binary", "unary", "compare", "bool", "collection"
]


class _IRModel(KavachModel):
    """Base of every node: frozen, raw client data."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW


class Place(_IRModel):
    """A bounded access path: a base symbol and attribute or index steps.

    A step is ``.name`` or ``[*]`` (any index). ``truncated`` marks a path cut at
    ``taint.max_access_path``; a truncated path matches any extension of itself, which errs
    towards false positives rather than false negatives.
    """

    op: Literal["place"] = "place"
    base: str
    steps: tuple[str, ...] = ()
    truncated: bool = False

    @property
    def text(self) -> str:
        """The path as written, ``a.b[*]``; a truncated path ends in ``...``."""
        return self.base + "".join(self.steps) + ("..." if self.truncated else "")

    def extend(self, step: str, limit: int) -> "Place":
        """This path one step longer, or this path marked truncated when it is at ``limit``."""
        if self.truncated:
            return self
        if len(self.steps) >= limit:
            return self.model_copy(update={"truncated": True})
        return self.model_copy(update={"steps": (*self.steps, step)})

    def related(self, other: "Place") -> bool:
        """Whether one path is a prefix of the other (the pair can denote the same storage)."""
        if self.base != other.base:
            return False
        shared = min(len(self.steps), len(other.steps))
        return self.steps[:shared] == other.steps[:shared]

    def strong(self) -> bool:
        """Whether an assignment to this path replaces what it held (no unknown index, no cut)."""
        return not self.truncated and ANY_INDEX not in self.steps


class Const(_IRModel):
    """A literal. ``shape`` is the skeleton of a string (its text with values blanked).

    For a number that can be an HTTP status it is the number, and for a truth value ``true`` or
    ``false``: whether a function can turn a request away depends on them.

    ``name`` is the qualified name a ``function`` (a callback or a lambda) was lowered under.
    """

    op: Literal["const"] = "const"
    kind: ConstKind
    shape: str | None = Field(default=None, max_length=MAX_SHAPE)
    name: str | None = Field(default=None, max_length=1024)


class Op(_IRModel):
    """A value computed from ``operands``: string building, arithmetic, a collection literal."""

    op: Literal["op"] = "op"
    operator: str
    style: OpStyle
    operands: tuple["Expr", ...] = ()

    @property
    def is_string(self) -> bool:
        """True for concatenation, f-strings, formatting and templates."""
        return self.style in {"concat", "fstring", "format", "template"}


class Unknown(_IRModel):
    """A construct the lowering does not express. Conservative: it defines and uses ``mentions``."""

    op: Literal["unknown"] = "unknown"
    mentions: tuple[Place, ...] = ()
    reason: str = ""
    location: Location | None = None


Expr = Place | Const | Op | Unknown
Op.model_rebuild()


class CalleeRef(_IRModel):
    """What a call names: the resolved dotted symbol when the symbol table gives one."""

    text: str = Field(max_length=512)
    symbol: str | None = Field(default=None, max_length=512)


class Assign(_IRModel):
    """``target = value``."""

    op: Literal["assign"] = "assign"
    target: Place
    value: Expr
    location: Location


class Call(_IRModel):
    """A call. ``handler`` is the first block of the enclosing ``try`` handlers, if any.

    ``defines`` marks the place where an inner function or callback is written: its qualified name.
    The callback is taken to run there, with the variables it uses of the function around it. When
    such a call has a ``result``, that is what the callback returns, made of ``args`` if its code is
    not known.
    """

    op: Literal["call"] = "call"
    callee: CalleeRef
    args: tuple[Expr, ...] = ()
    kwargs: tuple[tuple[str, Expr], ...] = ()
    result: Place | None = None
    receiver: Place | None = None
    handler: int | None = None
    defines: str | None = Field(default=None, max_length=1024)
    location: Location


class Return(_IRModel):
    """``return value``; ``implicit`` for the fall-off-the-end return a lowering adds."""

    op: Literal["return"] = "return"
    value: Expr | None = None
    implicit: bool = False
    location: Location | None = None


class Branch(_IRModel):
    """Two-way conditional; a terminator."""

    op: Literal["branch"] = "branch"
    condition: Expr
    then_block: int
    else_block: int
    location: Location | None = None


class Loop(_IRModel):
    """A loop header: ``body_block`` while the loop runs, ``exit_block`` when it ends."""

    op: Literal["loop"] = "loop"
    header_block: int
    body_block: int
    exit_block: int
    location: Location | None = None


class Goto(_IRModel):
    """An unconditional jump; a loop's back edge is a ``Goto`` to its header."""

    op: Literal["goto"] = "goto"
    target: int


class Raise(_IRModel):
    """``raise`` or ``throw``; flows to the handler, or leaves the function."""

    op: Literal["raise"] = "raise"
    value: Expr | None = None
    handler: int | None = None
    location: Location | None = None


class Phi(_IRModel):
    """Where several definitions of ``place`` meet. Created by ``defuse`` only."""

    op: Literal["phi"] = "phi"
    place: Place
    block: int
    sources: tuple[int, ...] = ()


Stmt = Assign | Call | Return | Branch | Loop | Goto | Raise | Unknown
TERMINATORS: Final = (Return, Branch, Loop, Goto, Raise)


class IRBlock(_IRModel):
    """Straight-line statements ending in a terminator. Ids are assigned in source order."""

    id: int
    stmts: tuple[Stmt, ...] = ()


class IRParam(_IRModel):
    """What the signature says about one parameter: its annotation, default and decorators.

    ``position`` is the index of the argument it takes its value from, which several names share
    when a JavaScript parameter is a pattern (``({ query, body: { id } }, res)``); ``member`` is
    then the path of the member the name holds (``query``, ``body.id``), or empty when unknown.
    """

    name: str = Field(max_length=512)
    annotation: str | None = Field(default=None, max_length=MAX_SIGNATURE)
    default: str | None = Field(default=None, max_length=MAX_SIGNATURE)
    decorators: tuple[str, ...] = ()
    rest: bool = False
    keywords: bool = False  # ``**kwargs``: holds every keyword argument without a parameter
    position: int = Field(default=0, ge=0)
    member: str | None = Field(default=None, max_length=512)


class IRClass(_IRModel):
    """One class: its qualified name, the bases as written and the types its fields declare.

    A TypeScript interface is one too: it has fields and no functions, and ``bases`` are the
    interfaces it extends. ``implements`` are the interfaces a class says it implements.

    ``abstract`` are the methods it declares without a body, as an interface does, and
    ``library_fields`` the fields whose type is a library class, with its qualified name.

    ``decorators`` are as written, and ``settings`` are the names a Python class body gives a value
    and that value as written (``permission_classes = [IsAuthenticated]``).
    """

    name: str = Field(max_length=1024)
    bases: tuple[str, ...] = ()
    implements: tuple[str, ...] = ()
    fields: tuple[tuple[str, str], ...] = ()
    abstract: tuple[str, ...] = ()
    library_fields: tuple[tuple[str, str], ...] = ()
    decorators: tuple[str, ...] = ()
    settings: tuple[tuple[str, str], ...] = ()
    location: Location | None = None


class IRImport(_IRModel):
    """One import as the file states it: ``bound`` names ``member`` of ``module``.

    ``member`` is ``None`` for the module itself and ``*`` for a namespace or wildcard import; a
    wildcard binds no name. A JavaScript re-export binds a path below ``module.exports``.
    """

    bound: str | None = None
    module: str
    member: str | None = None


class IRFunction(_IRModel):
    """One lowered function, method, lambda or the module body.

    ``signature`` describes the parameters in the order of ``params``; ``annotations`` holds the
    declared types of local places; ``destructured`` maps a name bound by ``const { a: b } = value``
    to the member it takes (empty when it is not a direct one) unless the value it is assigned says
    so itself; ``method_of`` is the class a method belongs to. ``captured`` are the variables of the
    enclosing function that an inner function uses.

    ``library_types`` gives, for a language that declares types, the qualified library type of a
    parameter, a variable or a field (``r`` is a ``net/http.Request``), which the catalogue names.
    A type whose package the file does not settle starts with ``*.``. ``hidden`` marks a method
    that only its own class can call, which no framework does.
    """

    name: str = Field(max_length=512)
    qualname: str = Field(max_length=1024)
    params: tuple[str, ...] = ()
    decorators: tuple[str, ...] = ()
    signature: tuple[IRParam, ...] = ()
    annotations: tuple[tuple[str, str], ...] = ()
    destructured: tuple[tuple[str, str], ...] = ()
    returns: str | None = Field(default=None, max_length=MAX_SIGNATURE)
    method_of: str | None = Field(default=None, max_length=1024)
    captured: tuple[str, ...] = ()
    library_types: tuple[tuple[str, str], ...] = ()
    hidden: bool = False
    location: Location
    blocks: tuple[IRBlock, ...] = ()
    node_count: int = 0
    degraded_reason: str | None = None
    skipped_reason: str | None = None

    @property
    def is_analysed(self) -> bool:
        """False for a function the size caps skipped."""
        return self.skipped_reason is None


class IRModule(_IRModel):
    """The lowered functions of one file, in source order, the module body first.

    ``classes``, ``imports`` and ``bindings`` are what a caller in another file needs to find a
    function through this one. A binding says that one dotted name of the file stands for another
    (``module.exports.run`` for ``run``). ``type_aliases`` are the names a Python file gives to an
    annotation (``SessionDep = Annotated[Session, Depends(get_session)]``) and ``named_calls`` the
    names of its module body given to a call (``UserDep = Depends(get_user)``), as written.
    ``package`` is the package or namespace a Java, C# or PHP file declares.
    """

    path: str
    language: str
    lowering_version: str
    package: str = ""
    functions: tuple[IRFunction, ...] = ()
    aliases: tuple[tuple[str, str], ...] = ()
    classes: tuple[IRClass, ...] = ()
    imports: tuple[IRImport, ...] = ()
    bindings: tuple[tuple[str, str], ...] = ()
    type_aliases: tuple[tuple[str, str], ...] = ()
    named_calls: tuple[tuple[str, str], ...] = ()
    degraded_reason: str | None = None

    def function(self, qualname: str) -> IRFunction | None:
        """The function with this qualified name, or ``None``."""
        return next((f for f in self.functions if f.qualname == qualname), None)
