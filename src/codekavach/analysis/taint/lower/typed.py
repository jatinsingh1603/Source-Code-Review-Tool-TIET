"""What the lowerings of Java, C#, Go and PHP share (E17-01).

Owning epic: E17. These languages say what a value is: a parameter, a field and most variables
have a declared type. A lowering reads those types as far as one file shows them and writes the
library method a call runs into ``CalleeRef.symbol`` (``java.sql.Statement.executeQuery`` for
``conn.createStatement().executeQuery(sql)``), so a catalogue entry matches the class it names and
not every method of that name. What a value of a class of the project does is left to
``project.py``, which sees the other files.

A type is *qualified* when its imports settle where it comes from. A type that only a wildcard
import can explain is written ``*.Statement``, and ``catalogue.py`` accepts it for any library
class of that name unless the project defines one. A class of the file itself keeps its own name.

Each language describes its expressions through ``read_shape`` in a common vocabulary (a name, a
member, a call, a new object and so on), and this module turns the shapes into places, types and
calls. Statements that differ only in their node names go through ``branch``, ``loop``, ``cases``
and ``attempt``. A conversion to a declared number, boolean, date or UUID is written as a call to
``int``, which ``vocabulary.py`` knows. Anything else is ``Unknown``.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import ClassVar, Final, Literal, NamedTuple

from tree_sitter import Node

from codekavach.analysis.taint.ir import (
    Assign,
    Branch,
    Call,
    Const,
    Expr,
    IRBlock,
    IRClass,
    IRFunction,
    IRModule,
    IRParam,
    Loop,
    Op,
    OpStyle,
    Place,
    Raise,
    Return,
    Unknown,
)
from codekavach.analysis.taint.lower.common import (
    MAX_TEXT,
    Context,
    FunctionBuilder,
    Skip,
    any_index,
    captured_names,
    const_of,
    function_const,
    index_const,
    unknown,
    variables_of,
    with_step,
)
from codekavach.analysis.taint.vocabulary import vocabulary_of
from codekavach.config.models.taint import TaintSettings
from codekavach.core.models import Language, Location
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.symbols import SymbolTable

MAX_NAME: Final = 1024
MAX_TYPE_DEPTH: Final = 32
CONSTRUCTOR: Final = "constructor"
MODULE: Final = "<module>"
SELF: Final = "this"
SUPER: Final = "super"
NARROW: Final = "int"
COMPARISONS: Final = frozenset(
    {"==", "===", "!=", "!==", "<", ">", "<=", ">=", "<>", "<=>", "&&", "||", "and", "or", "xor"}
)
"""Operators whose result is a truth value or a sign, never text of an operand."""

Kind = Literal["name", "self", "super", "member", "call", "new", "cast", "index", "wrap", "text"]


class Shape(NamedTuple):
    """An expression in the common vocabulary; the fields a kind does not use are empty."""

    kind: Kind
    node: Node | None = None  # the object of a member, call or index; the inner expression
    name: str = ""  # the name, the member, the method or the type as written
    args: Sequence[Node] = ()


@dataclass(slots=True)
class ClassFacts:
    """What one class of the file declares; types are as written."""

    name: str
    bases: list[str] = field(default_factory=list)
    fields: dict[str, str] = field(default_factory=dict)
    methods: dict[str, str] = field(default_factory=dict)
    abstract: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Pending:
    """A function that is still to be lowered."""

    node: Node
    qualname: str
    name: str
    owner: str | None = None  # the class it belongs to
    outer: "TypedLowerer | None" = None
    decorators: tuple[str, ...] = ()
    hidden: bool = False
    elements: tuple[str, ...] = ()  # parameters the enclosing function fills with an element
    prelude: Callable[["TypedLowerer"], None] | None = None  # runs before the body
    given: tuple[tuple[str, str], ...] = ()  # name and type of the parameters of generated code
    result: Place | None = None  # where the enclosing function takes what it returns


@dataclass(slots=True)
class Unit:
    """One file: its context, its package, its classes and the functions still to lower."""

    ctx: Context
    package: str = ""
    classes: dict[str, ClassFacts] = field(default_factory=dict)
    short: dict[str, str] = field(default_factory=dict)  # a simple class name -> qualified one
    queue: list[Pending] = field(default_factory=list)
    taken: dict[str, int] = field(default_factory=dict)
    globals: dict[str, str] = field(default_factory=dict)  # variables of the file -> their type
    reassigned: set[str] = field(default_factory=set)  # variables that are written more than once
    shapes: dict[int, "Shape | None"] = field(default_factory=dict)  # by the id of the node

    def facts(self, qualname: str) -> ClassFacts:
        """The class ``qualname``, registered when it is new."""
        qualname = qualname[:MAX_NAME]
        found = self.classes.setdefault(qualname, ClassFacts(qualname))
        self.short.setdefault(qualname.rsplit(".", 1)[-1], qualname)
        return found

    def unique(self, qualname: str) -> str:
        """``qualname``, numbered from the second method of the same name on (an overload)."""
        qualname = qualname[:MAX_NAME]
        count = self.taken[qualname] = self.taken.get(qualname, 0) + 1
        return qualname if count == 1 else f"{qualname}~{count}"


def simple(type_name: str) -> str:
    """The last name of a qualified type."""
    return type_name.replace("/", ".").rsplit(".", 1)[-1]


class TypedLowerer:
    """Lowers one function; a language subclasses it with its grammar and its library."""

    functions: ClassVar[frozenset[str]] = frozenset()
    """The node types of functions, for the names an inner function uses."""
    identifiers: ClassVar[frozenset[str]] = frozenset({"identifier"})
    trivia: ClassVar[frozenset[str]] = frozenset({"comment"})
    returns: ClassVar[Mapping[tuple[str, str], str]] = {}
    """The type a library method returns, by the simple name of its class (empty for a function
    without one). A value may also be a call chain such as ``x.y.Response.getWriter``."""
    members: ClassVar[Mapping[tuple[str, str], str]] = {}
    """The type of a public field or property of a library class."""
    language: ClassVar[Language]
    text_type: ClassVar[str] = ""
    """The type of a string literal."""
    fluent: ClassVar[frozenset[str]] = frozenset()
    """Methods of text builders: they change their object and return it."""
    element_methods: ClassVar[frozenset[str]] = frozenset()
    """Methods that call the function they are given with an element of their object."""

    def __init__(self, unit: Unit, pending: Pending | None = None) -> None:
        self.unit = unit
        self.ctx = unit.ctx
        self.numbers = vocabulary_of(self.language.value).numbers
        self.pending = pending
        self.b = FunctionBuilder(unit.ctx)
        self.scope = pending.qualname if pending is not None else ""
        self.outer = pending.outer if pending is not None else None
        self.owner = pending.owner if pending is not None else None
        self.local: dict[str, str] = {}
        self.returned: str | None = None
        self.bound: frozenset[str] = frozenset()
        self.derived: dict[str, str] = {}  # members of library objects -> their type
        self._used_dest = False
        self._inner = 0
        self.choices = 0  # how many branches the statement being lowered is inside

    # --- what a language supplies ------------------------------------------------------------

    def read_shape(self, node: Node) -> Shape | None:
        """``node`` in the common vocabulary, or ``None`` for any other expression."""
        raise NotImplementedError

    def qualify(self, written: str) -> str:
        """The qualified name of a type as written."""
        raise NotImplementedError

    def package_of(self, name: str) -> str | None:
        """What a name that is no variable qualifies: a class, or an imported package."""
        raise NotImplementedError

    def statement(self, node: Node) -> None:
        """Lower one statement."""
        raise NotImplementedError

    def other(self, node: Node, dest: Place | None) -> Expr:
        """Lower an expression that has no shape."""
        raise NotImplementedError

    def signature(self, node: Node) -> tuple[IRParam, ...]:
        """The parameters of a function, declared as variables on the way."""
        raise NotImplementedError

    def body(self, node: Node) -> None:
        """Lower the body of a function."""
        raise NotImplementedError

    def return_type(self, node: Node) -> str | None:
        """The declared result type of a function, as written."""
        raise NotImplementedError

    def free_name(self, name: str) -> Place:
        """The place of a name that is neither a variable nor a class."""
        return Place(base=name)

    def free_call(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        """A call without an object: a function, or a method of the class it is written in."""
        args = self.arguments(shape.args)
        return self.emit_call(node, shape.name, args, dest=dest, symbol=self.free_symbol(shape))

    def free_symbol(self, shape: Shape) -> str | None:
        """The library function a call without an object runs."""
        return self.ctx.aliases.get(shape.name)

    def argument(self, node: Node) -> Expr:
        """One argument of a call."""
        return self.expr(node)

    def rewrite(
        self, symbol: str | None, shape: Shape, args: tuple[Expr, ...], receiver: Place | None
    ) -> tuple[str | None, tuple[Expr, ...]]:
        """A last look at what a call runs, once its arguments are known."""
        return symbol, args

    def after_call(self, node: Node, shape: Shape, result: Expr) -> Expr:
        """What the call expression is worth; here arguments the callee fills are written."""
        return result

    # --- names and types ---------------------------------------------------------------------

    def shape(self, node: Node) -> Shape | None:
        """``read_shape``, once per node: its value, its type and its name all ask for it."""
        known = self.unit.shapes
        if node.id not in known:
            known[node.id] = self.read_shape(node)
        return known[node.id]

    def declare(self, name: str, written: str | None) -> None:
        """Bring the variable ``name`` into scope with the type it is declared with."""
        if not name:
            return
        self.local[name] = self.qualify(written) if written else ""
        if written:
            self.b.annotations.setdefault(name, written[:300])

    def variable(self, name: str) -> str | None:
        """The type of the variable ``name`` (empty when unknown); ``None``: no such variable."""
        run: TypedLowerer | None = self
        while run is not None:
            if name in run.local:
                return run.local[name]
            run = run.outer
        written = self.unit.globals.get(name)
        return self.qualify(written) if written is not None else None

    def class_facts(self) -> ClassFacts | None:
        """The class this function is written in."""
        run: TypedLowerer | None = self
        while run is not None:
            if run.owner is not None:
                return self.unit.classes.get(run.owner)
            run = run.outer
        return None

    def own_field(self, name: str) -> bool:
        """Whether the class this function is written in declares the field ``name``."""
        facts = self.class_facts()
        return facts is not None and name in facts.fields

    def member_type(self, owner: str, name: str) -> str:
        """The type of the field ``name`` of an object of type ``owner``."""
        facts = self.unit.classes.get(owner)
        if facts is not None:
            written = facts.fields.get(name)
            return self.qualify(written) if written else ""
        return self.members.get((simple(owner), name), "")

    def result_type(self, owner: str, method: str) -> str:
        """The type a method of ``owner`` returns."""
        facts = self.unit.classes.get(owner)
        if facts is not None and method in facts.methods:
            written = facts.methods[method]
            return self.qualify(written) if written else ""
        return self.returns.get((simple(owner), method), "")

    def type_of(self, node: Node | None, depth: int = 0) -> str:  # noqa: PLR0911
        """The qualified type of an expression, or an empty string when the file does not say."""
        shape = self.shape(node) if node is not None and depth < MAX_TYPE_DEPTH else None
        if shape is None:
            return ""
        if shape.kind == "name":
            known = self.variable(shape.name)
            if known is not None:
                return known
            facts = self.class_facts()
            if facts is not None and shape.name in facts.fields:
                return self.member_type(facts.name, shape.name)
            return self.implicit(shape.name)
        if shape.kind == "self":
            return self.owner_type()
        if shape.kind == "member":
            owner = self.type_of(shape.node, depth + 1) or self.static_owner(shape.node) or ""
            return self.member_type(owner, shape.name) if owner else ""
        if shape.kind == "call":
            if shape.node is None:
                return self.free_type(shape)
            owner = self.type_of(shape.node, depth + 1)
            if not owner:
                owner = self.static_owner(shape.node) or ""
            return self.result_type(owner, shape.name) if owner else ""
        if shape.kind == "new":
            return self.new_type(shape)
        if shape.kind == "cast":
            return self.qualify(shape.name) if shape.name else ""
        if shape.kind == "wrap":
            return self.type_of(shape.node, depth + 1)
        return self.text_type if shape.kind == "text" else ""

    def new_type(self, shape: Shape) -> str:
        """The type of a new object."""
        return self.qualify(shape.name) if shape.name else ""

    def implicit(self, name: str) -> str:
        """The type of a name a framework's base class provides."""
        return ""

    def free_type(self, shape: Shape) -> str:
        """The type a call without an object returns."""
        facts = self.class_facts()
        if facts is not None and shape.name in facts.methods:
            return self.result_type(facts.name, shape.name)
        return self.returns.get(("", shape.name), "")

    def owner_type(self) -> str:
        """The type of the object a method works on."""
        facts = self.class_facts()
        return facts.name if facts is not None else ""

    def static_owner(self, node: Node | None) -> str | None:
        """The class or package an expression names, when it is no value."""
        shape = self.shape(node) if node is not None else None
        if shape is None or shape.kind not in {"name", "member"}:
            return None
        if shape.kind == "name":
            if self.variable(shape.name) is not None or self.own_field(shape.name):
                return None
            return None if self.implicit(shape.name) else self.package_of(shape.name)
        written = self.dotted(node)
        return self.full_name(written) if written else None

    def full_name(self, written: str) -> str | None:
        """The class a dotted name such as ``java.lang.Runtime`` or ``Outer.Inner`` names."""
        return None

    def dotted(self, node: Node | None) -> str:
        """``a.b.C`` when ``node`` is only names and none of them is a variable."""
        names: list[str] = []
        while node is not None:
            shape = self.shape(node)
            if shape is None or shape.kind not in {"name", "member"}:
                return ""
            names.append(shape.name)
            if shape.kind == "name":
                if self.variable(shape.name) is not None or self.own_field(shape.name):
                    return ""
                break
            node = shape.node
        return ".".join(reversed(names))

    def symbol_of(self, owner: str, method: str) -> str:
        """The library method behind ``method`` of a value of type ``owner``."""
        facts = self.unit.classes.get(owner)
        seen = 0
        while facts is not None and method not in facts.methods and seen < MAX_TYPE_DEPTH:
            base = next(iter(facts.bases), "")
            if not base:
                break
            owner = self.qualify(base)
            facts = self.unit.classes.get(owner)
            seen += 1
        return f"{owner}.{method}"

    def spell(self, node: Node | None, depth: int = 0) -> str:  # noqa: PLR0911
        """A receiver as a reader would name it, without the arguments of its calls."""
        shape = self.shape(node) if node is not None and depth < MAX_TYPE_DEPTH else None
        if shape is None:
            return "(...)"
        if shape.kind in {"self", "super"}:
            return SELF if shape.kind == "self" else SUPER
        if shape.kind == "name":
            return shape.name
        if shape.kind == "wrap":
            return self.spell(shape.node, depth + 1)
        if shape.kind == "new":
            return f"new {simple(shape.name.partition('<')[0])}()"
        if shape.kind == "index":
            return f"{self.spell(shape.node, depth + 1)}[...]"
        if shape.kind in {"member", "call"}:
            head = f"{self.spell(shape.node, depth + 1)}." if shape.node is not None else ""
            return f"{head}{shape.name}{'()' if shape.kind == 'call' else ''}"
        return "(...)"

    # --- expressions -------------------------------------------------------------------------

    def expr(self, node: Node, dest: Place | None = None) -> Expr:  # noqa: PLR0911
        """The value of ``node``; a call may put it straight into ``dest`` (``_used_dest``)."""
        self.b.tick()
        shape = self.shape(node)
        if shape is None or shape.kind == "text":
            return self.other(node, dest)
        if shape.kind in {"name", "self", "super", "member"}:
            return self.place_of(node)
        if shape.kind == "call":
            return self.call(node, shape, dest)
        if shape.kind == "new":
            return self.construct(node, shape, dest)
        if shape.kind == "index":
            return self.subscript(node, shape, dest)
        if shape.kind == "cast" and shape.node is not None:
            value = self.expr(shape.node, dest)
            return self.narrowed(value, shape.name, node)
        if shape.node is not None:
            return self.expr(shape.node, dest)
        return const_of("other")

    def value(self, node: Node | None) -> Expr:
        """``expr`` for an optional node."""
        return self.expr(node) if node is not None else const_of("other")

    def place_of(self, node: Node | None) -> Place:  # noqa: PLR0911
        """The place an expression denotes; a computed value goes to a temporary first."""
        shape = self.shape(node) if node is not None else None
        if shape is not None:
            if shape.kind == "self":
                return Place(base=SELF)
            if shape.kind == "super":
                return Place(base=SUPER)
            if shape.kind == "name":
                return self.name_place(shape.name)
            if shape.kind == "member":
                place = with_step(self.place_of(shape.node), f".{shape.name}", self.ctx)
                held = self.type_of(node)
                if held:
                    self.derived.setdefault(place.text, held)
                return place
            if shape.kind == "wrap":
                return self.place_of(shape.node)
        if node is None:
            return self.b.temp()
        value = self.expr(node)
        if isinstance(value, Place):
            return value
        temp = self.b.temp()
        self.b.emit(Assign(target=temp, value=value, location=self.ctx.loc(node)))
        return temp

    def name_place(self, name: str) -> Place:
        """A variable, a field of the class written without ``this``, or something else."""
        if self.variable(name) is None:
            if self.own_field(name):
                return Place(base=SELF, steps=(f".{name}",))
            if self.package_of(name) is None:
                return self.free_name(name)
        return Place(base=name)

    def arguments(self, nodes: Sequence[Node]) -> tuple[Expr, ...]:
        """The arguments of a call, in order, without those given by name."""
        return tuple(
            self.argument(node)
            for node in nodes
            if node.type not in self.trivia and not self.argument_name(node)
        )

    def keywords(self, nodes: Sequence[Node]) -> tuple[tuple[str, Expr], ...]:
        """The arguments of a call that are given by name."""
        return tuple(
            (name[:MAX_TEXT], self.argument(node))
            for node in nodes
            if node.type not in self.trivia and (name := self.argument_name(node))
        )

    def argument_name(self, node: Node) -> str:
        """The name an argument is given by (``f(limit: 3)``), or an empty string."""
        return ""

    def call(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        """A call of a method, a function of a package or a function without an object."""
        if shape.node is None:
            return self.after_call(node, shape, self.free_call(node, shape, dest))
        owner = self.static_owner(shape.node)
        receiver: Place | None = None
        inner = self.shape(shape.node)
        if owner is not None:
            symbol: str | None = self.symbol_of(owner, shape.name)
        else:
            receiver = self.place_of(shape.node)
            held = self.type_of(shape.node)
            if inner is not None and inner.kind == "super":
                held = self.super_type()
            symbol = self.symbol_of(held, shape.name) if held else None
        text = f"{self.spell(shape.node)}.{shape.name}"
        if receiver is not None and shape.name in self.element_methods:
            args = tuple(self.element_argument(a, receiver) for a in shape.args)
        else:
            args = self.arguments(shape.args)
        named = self.keywords(shape.args)
        symbol, args = self.rewrite(symbol, shape, args, receiver)
        if receiver is not None and self.is_fluent(shape):
            self.emit_call(node, text, args, receiver=receiver, symbol=symbol, discard=True)
            return receiver
        result = self.emit_call(
            node, text, args, receiver=receiver, dest=dest, symbol=symbol, kwargs=named
        )
        return self.after_call(node, shape, result)

    def super_type(self) -> str:
        """The library class a call to ``super`` reaches, if the base is one."""
        facts = self.class_facts()
        base = next(iter(facts.bases), "") if facts is not None else ""
        return self.qualify(base) if base else ""

    def is_fluent(self, shape: Shape) -> bool:
        """Whether a method changes its object and returns it, as a text builder does."""
        return shape.name in self.fluent

    def emit_call(
        self,
        node: Node,
        text: str,
        args: tuple[Expr, ...],
        *,
        receiver: Place | None = None,
        dest: Place | None = None,
        symbol: str | None = None,
        discard: bool = False,
        kwargs: tuple[tuple[str, Expr], ...] = (),
    ) -> Expr:
        """Emit one call and return the place of its result."""
        result = None if discard else (dest if dest is not None else self.b.temp())
        if dest is not None and not discard:
            self._used_dest = True
        callee = self.ctx.callee(None, text).model_copy(
            update={"symbol": symbol if symbol is None else symbol[:MAX_TEXT]}
        )
        self.b.emit(
            Call(
                callee=callee,
                args=args,
                kwargs=kwargs,
                result=result,
                receiver=receiver,
                handler=self.b.handler,
                location=self.place_in_chain(node),
            )
        )
        return result if result is not None else const_of("none")

    def place_in_chain(self, node: Node) -> Location:
        """Where a call is: from its method name on when the chain began on an earlier line."""
        held = node.child_by_field_name("function") or node
        name = held.child_by_field_name("name") or held.child_by_field_name("field")
        if name is None or name.start_point.row <= node.start_point.row:
            return self.ctx.loc(node)
        return self.ctx.span(name.start_byte, node.end_byte)

    def construct(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        """``new Name(...)``."""
        args = self.arguments(shape.args)
        name = shape.name.partition("<")[0].strip()
        symbol = self.qualify(name) if name else None
        symbol, args = self.rewrite(symbol, shape, args, None)
        named = self.keywords(shape.args)
        return self.emit_call(node, f"new {name}", args, dest=dest, symbol=symbol, kwargs=named)

    def subscript(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        """``base[index]``: a call to ``base.__getitem__``, as in the other lowerings."""
        base = self.place_of(shape.node)
        args = self.arguments(shape.args)
        if len(args) == 1 and len(shape.args) == 1:
            args = (index_const(args[0], self.ctx.text(shape.args[0])),)
        text = f"{self.spell(shape.node)}.__getitem__"
        return self.emit_call(node, text, args, receiver=base, dest=dest)

    def concat(self, lhs: Expr, rhs: Expr, operator: str = "+") -> Expr:
        """Text put together; nested concatenations are flattened."""
        parts: list[Expr] = []
        for side in (lhs, rhs):
            if isinstance(side, Op) and side.style == "concat":
                parts.extend(side.operands)
            else:
                parts.append(side)
        return Op(operator=operator, style="concat", operands=tuple(parts))

    def binary(self, operator: str, lhs: Expr, rhs: Expr, plus: str = "+") -> Expr:
        """``lhs operator rhs``; ``plus`` is the operator that joins text."""
        if operator == plus:
            return self.concat(lhs, rhs, plus)
        style: OpStyle = "compare" if operator in COMPARISONS else "binary"
        return Op(operator=operator, style=style, operands=(lhs, rhs))

    def unary(self, node: Node) -> Expr:
        """``!a``, ``-a``, ``a++``; only the first says what a test of ``a`` means."""
        negates = bool(node.children) and node.children[0].type == "!"
        operands = tuple(self.expr(part) for part in children(node))
        return Op(operator="!" if negates else node.type, style="unary", operands=operands)

    def choice(self, options: Sequence[Node | None]) -> Expr:
        """A conditional expression: one of its values, never the condition."""
        values = tuple(self.expr(option) for option in options if option is not None)
        return Op(operator="?:", style="bool", operands=values)

    def collection(self, nodes: Sequence[Node]) -> Expr:
        """A literal that holds the values of ``nodes``."""
        values = tuple(self.expr(node) for node in nodes if node.type not in self.trivia)
        return Op(operator="array", style="collection", operands=values)

    @staticmethod
    def pair(name: str, value: Expr) -> Op:
        """One member of an object literal."""
        return Op(operator="pair", style="collection", operands=(const_of("str", name), value))

    def narrowed(self, value: Expr, written: str | None, anchor: Node) -> Expr:
        """``value`` converted to a declared type that holds no text, or ``value`` itself."""
        if written is None or isinstance(value, Const) or not self.is_numeric(written):
            return value
        result = self.b.temp()
        self.narrow_into(result, value, anchor)
        return result

    def narrow_into(self, target: Place, value: Expr, anchor: Node) -> None:
        """Store ``value`` as a number."""
        self.b.emit(
            Call(
                callee=self.ctx.callee(None, NARROW).model_copy(update={"symbol": None}),
                args=(value,),
                result=target,
                handler=self.b.handler,
                location=self.ctx.loc(anchor),
            )
        )

    def is_numeric(self, written: str) -> bool:
        """Whether a declared type holds no text."""
        return simple(written.strip().strip("?")) in self.numbers

    def lambda_value(
        self,
        node: Node,
        elements: tuple[str, ...] = (),
        qualname: str | None = None,
        result: Place | None = None,
    ) -> Expr:
        """A function written as a value; it is taken to run where it is written.

        ``elements`` are parameters this function has given a value under the same name, and
        ``result`` takes what the function returns for them.
        """
        self._inner += 1
        name = qualname or f"{self.scope}.<callback{self._inner}>".lstrip(".")
        self.queue_inner(Pending(node, name, "callback", elements=elements, result=result))
        return function_const(name)

    def queue_inner(self, pending: Pending) -> None:
        """Queue a function written in this one."""
        pending.qualname = self.unit.unique(pending.qualname)
        self.unit.queue.append(pending)
        if not self.scope and not pending.elements and pending.result is None:
            return  # what a callback written outside every function is given, nobody here says
        pending.outer = self
        self.b.emit(
            Call(
                callee=self.ctx.callee(None, pending.name[:MAX_TEXT]).model_copy(
                    update={"symbol": None}
                ),
                args=tuple(Place(base=name) for name in pending.elements if pending.result),
                result=pending.result,
                defines=pending.qualname,
                handler=self.b.handler,
                location=self.ctx.loc(pending.node),
            )
        )

    def element_argument(self, node: Node, receiver: Place) -> Expr:
        """An argument of ``items.forEach(x -> ...)``: ``x`` is an element of ``items``."""
        names = self.lambda_names(node)
        if not names:
            return self.argument(node)
        for name in names:
            element = self.any_element(receiver)
            self.b.emit(Assign(target=Place(base=name), value=element, location=self.ctx.loc(node)))
        return self.lambda_value(node, elements=names)

    def any_element(self, place: Place) -> Place:
        """Any element of a collection."""
        return any_index(place, self.ctx)

    def lambda_names(self, node: Node) -> tuple[str, ...]:
        """The parameters of ``node`` when it is a function written as a value."""
        return ()

    # --- statements --------------------------------------------------------------------------

    def statements(self, nodes: Sequence[Node]) -> None:
        """Lower statements in order."""
        for node in nodes:
            if node.type not in self.trivia:
                self.statement(node)

    def unmodelled(self, node: Node) -> None:
        """A statement this lowering does not express."""
        self.b.emit(unknown(node, self.ctx, self.identifiers, node.type))

    def store(self, value: Node, dest: Place, anchor: Node, declared: str | None = None) -> None:
        """Assign the value of a node to a place."""
        if declared is not None and self.is_numeric(declared):
            result = self.expr(value)
            if not isinstance(result, Const):
                self.narrow_into(dest, result, anchor)
                return
            self.assign(dest, result, anchor)
            return
        self._used_dest = False
        result = self.expr(value, dest)
        used, self._used_dest = self._used_dest, False
        if not used or result != dest:
            self.assign(dest, result, anchor)

    def assign(self, dest: Place, value: Expr, anchor: Node) -> None:
        """Assign an already lowered value to a place."""
        self.b.emit(Assign(target=dest, value=value, location=self.ctx.loc(anchor)))

    def local_variable(
        self, name: str, declared: str | None, value: Node | None, anchor: Node
    ) -> None:
        """A declaration with its value; without a declared type the value says what it is."""
        inferred = self.type_of(value) if value is not None else ""
        if value is not None:
            self.store(value, Place(base=name), anchor, declared)
        self.declare(name, declared)
        held = self.local.get(name)
        if held and inferred.startswith(f"{held}."):
            self.local[name] = inferred  # the value says more than the declaration
        if declared is None:
            self.local[name] = inferred
            made = self.made_type(value)
            if made:
                self.b.annotations.setdefault(name, made[:300])

    def made_type(self, value: Node | None) -> str:
        """The class of ``value`` as written, when it is a new object."""
        shape = self.shape(value) if value is not None else None
        while shape is not None and shape.kind == "wrap" and shape.node is not None:
            shape = self.shape(shape.node)
        return shape.name if shape is not None and shape.kind == "new" else ""

    def branch(
        self,
        node: Node,
        condition: Expr,
        then: Callable[[], None],
        otherwise: Callable[[], None] | None = None,
    ) -> None:
        """``if``: both arms join again after it."""
        then_block, else_block, join = self.b.new_block(), self.b.new_block(), self.b.new_block()
        self.b.emit(
            Branch(
                condition=condition,
                then_block=then_block,
                else_block=else_block,
                location=self.ctx.loc(node),
            )
        )
        self.choices += 1
        self.b.switch(then_block)
        then()
        self.b.goto(join)
        self.b.switch(else_block)
        if otherwise is not None:
            otherwise()
        self.choices -= 1
        self.b.goto(join)
        self.b.switch(join)

    def loop(self, node: Node, test: Callable[[], None] | None, body: Callable[[], None]) -> None:
        """A loop: ``test`` runs in its header and ``body`` once per turn."""
        header, body_block, exit_block = self.b.new_block(), self.b.new_block(), self.b.new_block()
        self.b.goto(header)
        self.b.switch(header)
        if test is not None:
            test()
        self.b.emit(
            Loop(
                header_block=header,
                body_block=body_block,
                exit_block=exit_block,
                location=self.ctx.loc(node),
            )
        )
        self.b.switch(body_block)
        self.b.loops.append((header, exit_block))
        body()
        self.b.loops.pop()
        self.b.goto(header)
        self.b.switch(exit_block)

    def jump(self, which: int) -> None:
        """``continue`` (0) or ``break`` (1) of the loop or switch around it."""
        if self.b.loops:
            self.b.goto(self.b.loops[-1][which])

    def cases(self, bodies: Sequence[Callable[[], None]], *, falls: bool, complete: bool) -> None:
        """A switch: ``falls`` when a case runs into the next, ``complete`` when one is taken."""
        end = self.b.new_block()
        header = self.b.loops[-1][0] if self.b.loops else end
        self.b.loops.append((header, end))
        blocks = [self.b.new_block() for _ in bodies]
        for index, block in enumerate(blocks):
            last = index == len(blocks) - 1
            if last and complete:
                self.b.goto(block)
                break
            nxt = end if last else self.b.new_block()
            self.b.emit(Branch(condition=Unknown(reason="case"), then_block=block, else_block=nxt))
            if not last:
                self.b.switch(nxt)
        if not blocks:
            self.b.goto(end)
        self.choices += 1
        for index, (body, block) in enumerate(zip(bodies, blocks, strict=True)):
            self.b.switch(block)
            body()
            self.b.goto(blocks[index + 1] if falls and index + 1 < len(blocks) else end)
        self.choices -= 1
        self.b.loops.pop()
        self.b.switch(end)

    def attempt(
        self,
        body: Callable[[], None],
        handlers: Sequence[Callable[[], None]],
        final: Callable[[], None] | None = None,
    ) -> None:
        """``try``: every handler can run after any call of the body."""
        dispatch = self.b.new_block() if handlers else None
        after = self.b.new_block()
        if dispatch is not None:
            entry = self.b.try_entry()
            self.b.handlers.append(dispatch)
            body()
            self.b.handlers.pop()
            self.b.reach_handler(entry, dispatch)
        else:
            body()
        self.b.goto(after)
        if dispatch is not None:
            self.b.switch(dispatch)
            self.cases_then(handlers, after)
        self.b.switch(after)
        if final is not None:
            final()

    def cases_then(self, handlers: Sequence[Callable[[], None]], after: int) -> None:
        """Run one of ``handlers`` and go on at ``after``."""
        for index, handler in enumerate(handlers):
            if index == len(handlers) - 1:
                handler()
                self.b.goto(after)
                return
            here, nxt = self.b.new_block(), self.b.new_block()
            self.b.emit(Branch(condition=Unknown(reason="case"), then_block=here, else_block=nxt))
            self.b.switch(here)
            handler()
            self.b.goto(after)
            self.b.switch(nxt)

    def give_back(self, node: Node, value: Node | None) -> None:
        """``return``; a function declared to return a number returns no text."""
        result = self.expr(value) if value is not None else None
        if result is not None:
            result = self.narrowed(result, self.returned, node)
        self.b.emit(Return(value=result, location=self.ctx.loc(node)))

    def raise_(self, node: Node, value: Node | None) -> None:
        """``throw``."""
        result = self.expr(value) if value is not None else None
        self.b.emit(Raise(value=result, handler=self.b.handler, location=self.ctx.loc(node)))

    # --- functions ---------------------------------------------------------------------------

    def library_types(self) -> tuple[tuple[str, str], ...]:
        """The places of this function whose type is a library class, with that type."""
        found: dict[str, str] = dict(self.derived)
        run: TypedLowerer | None = self
        while run is not None:
            for name, held in run.local.items():
                found.setdefault(name, held)
            run = run.outer
        facts = self.class_facts()
        for name in facts.fields if facts is not None else ():
            found.setdefault(f"{SELF}.{name}", self.member_type(facts.name, name) if facts else "")
        found |= {name: held for name, held in self.implicit_types().items() if name not in found}
        return tuple(sorted((n, t) for n, t in found.items() if is_library(t)))

    def implicit_types(self) -> Mapping[str, str]:
        """The names a framework's base class provides, with their types."""
        return {}

    def module(self, root: Node) -> IRFunction:
        """The statements of the file that are in no function."""
        try:
            self.statements(root.named_children)
            blocks, skipped = self.b.finish(root), None
        except Skip as stop:
            blocks, skipped = (), stop.reason
        self.bound = variables_of((), (), blocks)
        return IRFunction(
            name=MODULE,
            qualname=MODULE,
            annotations=tuple(self.b.annotations.items()),
            library_types=self.library_types(),
            location=self.ctx.loc(root),
            blocks=blocks,
            node_count=self.b.nodes,
            skipped_reason=skipped,
            degraded_reason="syntax errors in the file" if root.has_error else None,
        )

    def function(self) -> IRFunction:
        """The function this lowerer was made for."""
        assert self.pending is not None  # noqa: S101 - made for one pending function
        pending, node = self.pending, self.pending.node
        self.returned = self.return_type(node)
        blocks: tuple[IRBlock, ...] = ()
        skipped = None
        signature = tuple(
            param for param in self.signature(node) if param.name not in pending.elements
        )
        try:
            if pending.prelude is not None:
                pending.prelude(self)
            self.body(node)
            blocks = self.b.finish(node)
        except Skip as stop:
            skipped = stop.reason
        params = tuple(param.name for param in signature)
        captured: tuple[str, ...] = ()
        if self.outer is not None:
            used = self.ctx.names_used(node, self.functions)
            captured = captured_names(used, self.outer.bound, params)
        self.bound = variables_of(params, captured, blocks)
        returned = self.returned
        return IRFunction(
            name=pending.name[:512],
            qualname=pending.qualname,
            params=params,
            captured=captured,
            decorators=pending.decorators,
            signature=signature,
            annotations=tuple(self.b.annotations.items()),
            returns=returned if returned and len(returned) <= 300 else None,
            method_of=pending.owner,
            library_types=self.library_types(),
            hidden=pending.hidden,
            location=self.ctx.loc(node),
            blocks=blocks,
            node_count=self.b.nodes,
            skipped_reason=skipped,
            degraded_reason="syntax error in the function" if node.has_error else None,
        )


class TypedLowering:
    """Lowers a parsed file of a language that declares types."""

    language: ClassVar[Language]
    version: str = "6"
    grammar_version: str
    lowerer: ClassVar[type[TypedLowerer]]

    def __init__(self, settings: TaintSettings | None = None) -> None:
        self.settings = settings or TaintSettings()
        from codekavach.parsing.loader import grammar_version  # noqa: PLC0415

        self.grammar_version = grammar_version(self.language)

    def collect(self, unit: Unit, root: Node) -> None:
        """Read the package, the classes and their members before any body is lowered."""
        raise NotImplementedError

    def _class(self, unit: Unit, facts: ClassFacts) -> IRClass:
        qualify = self.lowerer(unit).qualify
        held = ((name, qualify(written)) for name, written in facts.fields.items() if written)
        return IRClass(
            name=facts.name,
            bases=tuple(facts.bases),
            fields=tuple((n, t[:300]) for n, t in facts.fields.items() if t),
            abstract=tuple(facts.abstract),
            library_fields=tuple((name, t[:300]) for name, t in held if is_library(t)),
        )

    def lower(self, parsed: ParsedFile, symbols: SymbolTable) -> IRModule:
        """The functions of ``parsed``, the module body first; never raises on odd code."""
        if parsed.tree is None:
            return IRModule(
                path=parsed.path,
                language=self.language.value,
                lowering_version=self.version,
                degraded_reason="no syntax tree",
            )
        ctx = Context(parsed, symbols, self.settings, self.language)
        unit = Unit(ctx)
        root = parsed.tree.root_node
        self.collect(unit, root)
        functions = [self.lowerer(unit).module(root)]
        while unit.queue:
            functions.append(self.lowerer(unit, unit.queue.pop(0)).function())
        return IRModule(
            path=parsed.path,
            language=self.language.value,
            lowering_version=self.version,
            package=unit.package,
            functions=tuple(functions),
            aliases=tuple(sorted(ctx.aliases.items())),
            classes=tuple(self._class(unit, facts) for facts in unit.classes.values()),
            imports=tuple(ctx.imports),
            degraded_reason="syntax errors in the file" if root.has_error else None,
        )


SHELLS: Final = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh",
     "env", "sudo", "ssh", "python", "python3", "perl", "ruby", "node", "php", "eval", "xargs"}
)  # fmt: skip
"""Programs that run what their arguments say."""


def command_line(args: tuple[Expr, ...]) -> tuple[Expr, ...]:
    """The arguments of a process call that decide what runs.

    A program that is not a shell gets its other arguments as they are, so they start nothing.
    """
    listed = args
    if len(args) == 1 and isinstance(args[0], Op) and args[0].operator == "array":
        listed = args[0].operands
    first = next(iter(listed), None)
    if not isinstance(first, Const) or first.kind != "str" or len(listed) < 2:
        return args
    program = (first.shape or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return args if program in SHELLS else (first,)


def is_library(type_name: str) -> bool:
    """Whether a qualified type names a package, as every library class does."""
    return "." in type_name or "/" in type_name


def children(node: Node | None, *kinds: str) -> list[Node]:
    """The named children of ``node``, or only those of the given types."""
    if node is None:
        return []
    return [c for c in node.named_children if not kinds or c.type in kinds]


def child(node: Node | None, *kinds: str) -> Node | None:
    """The first named child of one of the given types."""
    return next(iter(children(node, *kinds)), None)
