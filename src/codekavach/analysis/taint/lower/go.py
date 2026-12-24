"""The Go lowering (E17-01).

Owning epic: E17. Functions, methods, struct and interface types, function literals, ``:=``,
assignment, calls, composite literals, conversions, ``if``, ``switch``, type switches, ``select``,
the forms of ``for``, ``go``, ``defer`` and ``return``. A method takes its receiver as its first
parameter. A package is named by its import path (``net/http``, without a major version), so
``r.FormValue`` of ``r *http.Request`` is ``net/http.Request.FormValue``.

A call with several results gives them all to the first variable and to every other one that is
not an error or a flag. A call that fills its argument (``json.Unmarshal(data, &order)``) is
written as an assignment to that variable. ``goto`` and ``fallthrough`` are not followed.
"""

import re
from collections.abc import Callable
from typing import ClassVar, Final

from tree_sitter import Node

from codekavach.analysis.taint.ir import Const, Expr, IRImport, IRParam, Op, Place, Return
from codekavach.analysis.taint.lower.common import const_of, unknown, with_step
from codekavach.analysis.taint.lower.typed import (
    Pending,
    Shape,
    TypedLowerer,
    TypedLowering,
    Unit,
    child,
    children,
    command_line,
)
from codekavach.core.models import Language

WRITER: Final = "net/http.ResponseWriter"
PRINTERS: Final = frozenset({"fmt.Fprintf", "fmt.Fprint", "fmt.Fprintln", "io.WriteString"})
"""Functions that write their other arguments to the first."""
FILLERS: Final = frozenset(
    {"Decode", "Unmarshal", "Bind", "BindJSON", "BindQuery", "BindUri", "BindXML", "BindYAML",
     "BindHeader", "BindWith", "ShouldBind", "ShouldBindJSON", "ShouldBindQuery", "ShouldBindUri",
     "ShouldBindXML", "ShouldBindYAML", "ShouldBindHeader", "ShouldBindWith", "MustBindWith",
     "ShouldBindBodyWith", "BodyParser", "QueryParser", "ParamsParser", "ReqHeaderParser",
     "UnmarshalStrict", "ReadJSON"}
)  # fmt: skip
"""Methods that write what they read into the variable they are given."""
NOT_TYPES: Final = ("[", "map[", "func", "chan", "<-", "interface", "struct", "...")
BUILTIN: Final = frozenset(
    {"string", "error", "any", "bool", "byte", "rune", "int", "int8", "int16", "int32", "int64",
     "uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "float32", "float64", "complex64",
     "complex128", "comparable"}
)  # fmt: skip
SIDE_RESULTS: Final = frozenset({"err", "ok", "found", "exists", "error"})
_VERSION: Final = re.compile(r"/v\d+(?=/|$)|\.v\d+$")
_POINTER: Final = re.compile(r"^[*&\s]+")


def library(path: str) -> str:
    """An import path without its major version, which the code never writes."""
    return _VERSION.sub("", path)


def plain(written: str) -> str:
    """A type without its pointer marks and type arguments."""
    name = _POINTER.sub("", written.strip())
    return name if name.startswith(NOT_TYPES) else name.partition("[")[0]


CLIENT_KEYS: Final = frozenset({"net/url.Values", "net/http.Header"})
"""Maps of which the client chooses the keys as well."""


class GoLowerer(TypedLowerer):
    """Lowers one Go function, method or function literal."""

    language: ClassVar = Language.GO
    functions: ClassVar = frozenset({"function_declaration", "method_declaration", "func_literal"})
    trivia: ClassVar = frozenset(
        {"comment", "package_clause", "import_declaration", "function_declaration",
         "method_declaration", "empty_statement", ";", "fallthrough_statement"}
    )  # fmt: skip
    returns: ClassVar = {
        ("sql", "Open"): "database/sql.DB",
        ("sql", "OpenDB"): "database/sql.DB",
        ("DB", "Begin"): "database/sql.Tx",
        ("DB", "BeginTx"): "database/sql.Tx",
        ("DB", "Conn"): "database/sql.Conn",
        ("DB", "Prepare"): "database/sql.Stmt",
        ("DB", "PrepareContext"): "database/sql.Stmt",
        ("Tx", "Prepare"): "database/sql.Stmt",
        ("Tx", "PrepareContext"): "database/sql.Stmt",
        ("sqlx", "Open"): "github.com/jmoiron/sqlx.DB",
        ("sqlx", "Connect"): "github.com/jmoiron/sqlx.DB",
        ("sqlx", "MustConnect"): "github.com/jmoiron/sqlx.DB",
        ("gorm", "Open"): "gorm.io/gorm.DB",
        **{
            ("DB", name): "gorm.io/gorm.DB"
            for name in ("Where", "Order", "Model", "Table", "Select", "Session", "Debug", "Joins",
                         "WithContext", "Group", "Limit", "Offset", "Preload", "Not", "Or")
        },
        ("pgx", "Connect"): "github.com/jackc/pgx.Conn",
        ("pgxpool", "New"): "github.com/jackc/pgx/pgxpool.Pool",
        ("Conn", "Begin"): "github.com/jackc/pgx.Tx",
        ("Pool", "Begin"): "github.com/jackc/pgx.Tx",
        ("http", "NewRequest"): "net/http.Request",
        ("http", "NewRequestWithContext"): "net/http.Request",
        ("exec", "Command"): "os/exec.Cmd",
        ("exec", "CommandContext"): "os/exec.Cmd",
        ("json", "NewDecoder"): "encoding/json.Decoder",
        ("URL", "Query"): "net/url.Values",
        ("url", "Parse"): "net/url.URL",
        ("template", "New"): "html/template.Template",
        ("template", "Must"): "html/template.Template",
        ("Template", "Funcs"): "html/template.Template",
    }  # fmt: skip
    members: ClassVar = {
        ("Request", "URL"): "net/url.URL",
        ("Request", "Header"): "net/http.Header",
        ("Request", "Form"): "net/url.Values",
        ("Request", "PostForm"): "net/url.Values",
        ("Context", "Request"): "net/http.Request",
        ("Context", "Writer"): WRITER,
        ("http", "DefaultClient"): "net/http.Client",
    }

    # --- names and types ---------------------------------------------------------------------

    def read_shape(self, node: Node) -> Shape | None:  # noqa: PLR0911, PLR0912
        kind = node.type
        text = self.ctx.text
        field = node.child_by_field_name
        if kind in {"identifier", "type_identifier", "package_identifier"}:
            return Shape("name", None, text(node))
        if kind in {"selector_expression", "qualified_type"}:
            owner = field("operand") or field("package")
            return Shape("member", owner, text(field("field") or field("name")))
        if kind == "call_expression":
            function, args = field("function"), children(field("arguments"))
            if function is not None and function.type == "selector_expression":
                name = text(function.child_by_field_name("field"))
                return Shape("call", function.child_by_field_name("operand"), name, args)
            if function is None or function.type != "identifier":
                return None
            name = text(function)
            if name == "string" and args:
                return Shape("cast", args[0], name)
            return Shape("call", None, name, args)
        if kind in {"type_conversion_expression", "type_assertion_expression"}:
            return Shape("cast", field("operand"), text(field("type")))
        if kind == "composite_literal":
            return Shape("new", None, text(field("type")), children(field("body")))
        if kind == "unary_expression":
            marked = text(node)[:1] in {"&", "*"} or text(node).startswith("<-")
            return Shape("wrap", field("operand")) if marked else None
        if kind == "index_expression":
            index = field("index")
            return Shape("index", field("operand"), "", [index] if index is not None else [])
        if kind == "slice_expression":
            return Shape("wrap", field("operand"))
        if kind in {"parenthesized_expression", "literal_element", "variadic_argument"}:
            return Shape("wrap", child(node))
        if kind in {"interpreted_string_literal", "raw_string_literal"}:
            return Shape("text")
        return None

    def qualify(self, written: str) -> str:
        name = plain(written)
        if not name or name in BUILTIN or name.startswith(NOT_TYPES):
            return ""
        head, dot, rest = name.partition(".")
        if not dot:
            return name  # a type of this package
        path = self.ctx.aliases.get(head)
        return f"{path}.{rest}" if path is not None else ""

    def is_numeric(self, written: str) -> bool:
        return plain(written).rpartition(".")[2] in self.numbers and not written.startswith("[")

    def package_of(self, name: str) -> str | None:
        return self.ctx.aliases.get(name)

    def free_type(self, shape: Shape) -> str:
        if shape.name == "new" and shape.args:
            return self.qualify(self.ctx.text(shape.args[0]))
        written = self.unit.globals.get(f"{shape.name}()")
        return self.qualify(written) if written else ""

    # --- calls -------------------------------------------------------------------------------

    def free_call(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        if shape.name == "append":
            return self.collection(shape.args)
        if shape.name in {"new", "make"}:
            return const_of("other")
        return self.emit_call(node, shape.name, self.arguments(shape.args), dest=dest)

    def argument(self, node: Node) -> Expr:
        value = self.expr(node)
        if node.type != "variadic_argument":
            return value
        return Op(operator="...", style="collection", operands=(value,))

    def rewrite(
        self, symbol: str | None, shape: Shape, args: tuple[Expr, ...], receiver: Place | None
    ) -> tuple[str | None, tuple[Expr, ...]]:
        """Writing to a response through ``fmt`` is a write of the response."""
        if symbol in PRINTERS and shape.args and self.type_of(shape.args[0]) == WRITER:
            return f"{WRITER}.Write", args[1:]
        if symbol == "os/exec.Command":
            return symbol, command_line(args)
        if symbol == "os/exec.CommandContext":
            return "os/exec.Command", command_line(args[1:])
        return symbol, args

    def call(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        filled = self.filled(shape) if shape.name in FILLERS else None
        if filled is None:
            return super().call(node, shape, dest)
        super().call(node, shape, filled)
        self._used_dest = False
        return const_of("other")  # what is left is the error

    def filled(self, shape: Shape) -> Place | None:
        """The variable a decoding method writes to."""
        for item in reversed(shape.args):
            inner = item
            if inner.type == "unary_expression" and self.ctx.text(inner).startswith("&"):
                inner = inner.child_by_field_name("operand") or inner
            found = self.shape(inner)
            if found is not None and found.kind in {"name", "member"}:
                return self.place_of(inner)
        return None

    def construct(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        """A composite literal, member by member."""
        operands: list[Expr] = []
        listed = plain(shape.name).startswith(NOT_TYPES)
        for item in shape.args:
            if item.type in self.trivia:
                continue
            key, value = item.child_by_field_name("key"), item.child_by_field_name("value")
            if item.type != "keyed_element" or key is None or value is None:
                operands.append(self.element(item))
                continue
            named = self.ctx.text(key).strip('"`')
            operands.append(self.pair(named, self.element(value)))
        if listed and not any(isinstance(o, Op) and o.operator == "pair" for o in operands):
            return Op(operator="array", style="collection", operands=tuple(operands))
        return Op(operator="object", style="collection", operands=tuple(operands))

    def element(self, node: Node) -> Expr:
        """One value of a composite literal; an inner literal may leave out its type."""
        inner = child(node) if node.type == "literal_element" else node
        if inner is None:
            return const_of("other")
        if inner.type == "literal_value":
            return self.construct(inner, Shape("new", None, "", children(inner)), None)
        return self.expr(inner)

    def other(self, node: Node, dest: Place | None) -> Expr:  # noqa: PLR0911
        kind = node.type
        text = self.ctx.text(node)
        if kind in {"interpreted_string_literal", "raw_string_literal", "rune_literal"}:
            return const_of("str", self.ctx.shape(text.strip("\"`'")))
        if kind in {"true", "false"}:
            return const_of("bool")
        if kind == "nil":
            return const_of("none")
        if kind.endswith("_literal") and kind != "func_literal":
            return const_of("int")
        if kind == "binary_expression":
            lhs = self.value(node.child_by_field_name("left"))
            rhs = self.value(node.child_by_field_name("right"))
            return self.binary(self.ctx.text(node.child_by_field_name("operator")), lhs, rhs)
        if kind == "unary_expression":
            return self.unary(node)
        if kind == "func_literal":
            return self.lambda_value(node)
        if kind == "call_expression":  # a literal or another computed function that is called
            self.value(node.child_by_field_name("function"))
            args = self.arguments(children(node.child_by_field_name("arguments")))
            return self.emit_call(node, "(...)", args, dest=dest)
        if kind.endswith("_type"):
            return const_of("other")
        return unknown(node, self.ctx, self.identifiers, kind)

    # --- statements --------------------------------------------------------------------------

    def statement(self, node: Node) -> None:
        handler = _STATEMENTS.get(node.type)
        if handler is not None:
            handler(self, node)
        elif node.type not in self.trivia:
            self.unmodelled(node)

    def block(self, node: Node | None) -> None:
        """The statements of a block or of any other node that only holds statements."""
        self.statements(children(node))

    def evaluate_all(self, node: Node) -> None:
        """An expression used as a statement, or a call made by ``go`` and ``defer``."""
        for item in children(node):
            self.expr(item)
            if node.type == "expression_statement":  # not one that ``defer`` puts off
                self.b.end_after(item)

    def send(self, node: Node) -> None:
        """``channel <- value``."""
        channel = with_step(self.place_of(node.child_by_field_name("channel")), "[*]", self.ctx)
        self.store(node.child_by_field_name("value") or node, channel, node)

    def assignment(self, node: Node) -> None:
        left = children(node.child_by_field_name("left"))
        right = children(node.child_by_field_name("right"))
        operator = self.ctx.text(node.child_by_field_name("operator"))
        declares = node.type == "short_var_declaration"
        if operator not in {"", "="} and left and right:
            target = self.target(left[0])
            value = self.binary(operator.removesuffix("="), target, self.expr(right[0]))
            self.assign(target, value, node)
            return
        if len(left) == len(right):
            for taker, given in zip(left, right, strict=True):
                self.put(taker, given, node, declares=declares)
        elif len(right) == 1:
            self.spread(left, right[0], node, declares=declares)

    def put(self, target: Node, value: Node, node: Node, *, declares: bool) -> None:
        """``target = value`` or ``target := value``."""
        name = self.ctx.text(target)
        if name == "_":
            self.expr(value)
        elif declares and target.type == "identifier":
            self.local_variable(name, None, value, node)
        else:
            self.store(value, self.target(target), node)

    def spread(self, targets: list[Node], value: Node, node: Node, *, declares: bool) -> None:
        """``a, err := f()``: the first variable takes the result, an error or flag nothing."""
        found = self.shape(value)
        if found is not None and found.kind == "index" and len(targets) == 2:
            self.looked_up(targets, value, found, node, declares=declares)
            return
        first = self.ctx.text(targets[0])
        if first == "_":
            result = self.expr(value)
        elif declares and targets[0].type == "identifier":
            self.local_variable(first, None, value, node)
            result = Place(base=first)
        else:
            result = self.target(targets[0])
            self.store(value, result, node)
        for target in targets[1:]:
            name = self.ctx.text(target)
            if name == "_":
                continue
            if declares:
                self.declare(name, None)
            taken = const_of("other") if name in SIDE_RESULTS else result
            self.assign(self.target(target), taken, node)

    def looked_up(
        self, targets: list[Node], value: Node, found: Shape, node: Node, *, declares: bool
    ) -> None:
        """``item, ok := items[key]``: ``ok`` says whether the key is one of the listed ones."""
        self.put(targets[0], value, node, declares=declares)
        name = self.ctx.text(targets[1])
        if name == "_":
            return
        if declares:
            self.declare(name, None)
        taker = self.target(targets[1])
        text = f"{self.spell(found.node)}.__contains__"
        receiver = self.place_of(found.node)
        self.emit_call(value, text, self.arguments(found.args), receiver=receiver, dest=taker)

    def target(self, node: Node) -> Place:
        """The place an assignment writes."""
        shape = self.shape(node)
        if shape is not None and shape.kind == "index":
            for index in shape.args:
                self.expr(index)
            return with_step(self.place_of(shape.node), "[*]", self.ctx)
        return self.place_of(node)

    def declarations(self, node: Node) -> None:
        specs = [
            spec
            for item in children(node)
            for spec in ([item] if item.type.endswith("_spec") else children(item))
        ]
        for spec in specs:
            names = spec.children_by_field_name("name")
            written = self.ctx.text(spec.child_by_field_name("type")) or None
            values = children(spec.child_by_field_name("value"))
            if len(values) == 1 and len(names) > 1:
                self.spread(names, values[0], spec, declares=True)
                continue
            for index, name in enumerate(names):
                value = values[index] if index < len(values) else None
                self.local_variable(self.ctx.text(name), written, value, spec)

    def return_statement(self, node: Node) -> None:
        listed = child(node)
        nodes = children(listed) if listed is not None and listed.type == "expression_list" else []
        if listed is not None and not nodes:
            nodes = [listed]
        declared = self.result_types()
        values: list[Expr] = []
        for index, item in enumerate(nodes):
            value = self.expr(item)
            written = declared[index] if index < len(declared) else None
            if written == "error" or isinstance(value, Const):
                continue
            values.append(self.narrowed(value, written, item))
        result: Expr | None = values[0] if values else None
        if len(values) > 1:
            result = Op(operator="array", style="collection", operands=tuple(values))
        self.b.emit(Return(value=result, location=self.ctx.loc(node)))

    def result_types(self) -> list[str]:
        """The declared types of the results of this function."""
        node = self.pending.node if self.pending is not None else None
        result = node.child_by_field_name("result") if node is not None else None
        if result is None:
            return []
        if result.type != "parameter_list":
            return [self.ctx.text(result)]
        found = []
        for item in children(result, "parameter_declaration"):
            count = max(1, len(item.children_by_field_name("name")))
            found += [self.ctx.text(item.child_by_field_name("type"))] * count
        return found

    def if_statement(self, node: Node) -> None:
        initial = node.child_by_field_name("initializer")
        if initial is not None:
            self.statement(initial)
        otherwise = node.child_by_field_name("alternative")
        self.branch(
            node,
            self.value(node.child_by_field_name("condition")),
            lambda: self.statements(children(node.child_by_field_name("consequence"))),
            (lambda: self.statement(otherwise)) if otherwise is not None else None,
        )

    def for_statement(self, node: Node) -> None:
        body = node.child_by_field_name("body")
        clause = next((c for c in children(node) if c != body and c.type not in self.trivia), None)
        if clause is not None and clause.type == "range_clause":
            self.range_loop(node, clause, body)
            return
        condition = clause
        update = None
        if clause is not None and clause.type == "for_clause":
            initial = clause.child_by_field_name("initializer")
            if initial is not None:
                self.statement(initial)
            condition = clause.child_by_field_name("condition")
            update = clause.child_by_field_name("update")

        def run() -> None:
            self.statements(children(body))
            if update is not None:
                self.statement(update)

        def test() -> None:
            self.value(condition)

        self.loop(node, test, run)

    def range_loop(self, node: Node, clause: Node, body: Node | None) -> None:
        """``for key, value := range items``: the value is an element, the key a position."""
        right = clause.child_by_field_name("right")
        items = self.place_of(right)
        targets = children(clause.child_by_field_name("left"))
        declares = ":=" in self.ctx.text(clause)
        keyed = self.type_of(right) in CLIENT_KEYS

        def run() -> None:
            for index, target in enumerate(targets):
                name = self.ctx.text(target)
                if name == "_":
                    continue
                if declares:
                    self.declare(name, None)
                value: Expr = with_step(items, "[*]", self.ctx)
                if index == 0 and not keyed and len(targets) > 1:
                    value = const_of("other")
                self.assign(self.target(target), value, node)
            self.statements(children(body))

        self.loop(node, None, run)

    def switch(self, node: Node) -> None:
        initial = node.child_by_field_name("initializer")
        if initial is not None:
            self.statement(initial)
        value = node.child_by_field_name("value")
        held = self.expr(value) if value is not None else const_of("other")
        for alias in children(node.child_by_field_name("alias")):
            name = self.ctx.text(alias)
            self.declare(name, None)
            self.assign(Place(base=name), held, node)
        listed = children(
            node, "expression_case", "type_case", "default_case", "communication_case"
        )

        def arm(case: Node) -> Callable[[], None]:
            skipped = {c.id for c in case.children_by_field_name("value")}
            skipped |= {c.id for c in case.children_by_field_name("type")}

            def run() -> None:
                communication = case.child_by_field_name("communication")
                if communication is not None:
                    self.receive(communication)
                self.statements(
                    [c for c in children(case) if c.id not in skipped and c != communication]
                )

            return run

        complete = any(case.type == "default_case" for case in listed)
        self.cases([arm(case) for case in listed], falls=False, complete=complete)

    def receive(self, node: Node) -> None:
        """``case value := <-channel`` of a ``select``."""
        if node.type != "receive_statement":
            self.statement(node)
            return
        left = children(node.child_by_field_name("left"))
        right = node.child_by_field_name("right")
        if left and right is not None:
            self.spread(left, right, node, declares=":=" in self.ctx.text(node))

    # --- functions ---------------------------------------------------------------------------

    def return_type(self, node: Node) -> str | None:
        written = next(iter(self.result_types()), "")
        return plain(written) or None

    def signature(self, node: Node) -> tuple[IRParam, ...]:
        found: list[IRParam] = []
        for holder in (
            node.child_by_field_name("receiver"),
            node.child_by_field_name("parameters"),
        ):
            for item in children(holder, "parameter_declaration", "variadic_parameter_declaration"):
                written = self.ctx.text(item.child_by_field_name("type"))
                rest = item.type == "variadic_parameter_declaration"
                names = [self.ctx.text(n) for n in item.children_by_field_name("name")] or ["_"]
                for name in names:
                    self.local[name] = "" if rest else self.qualify(written)
                    found.append(
                        IRParam(
                            name=name,
                            annotation=plain(written)[:300] or None,
                            rest=rest,
                            position=len(found),
                        )
                    )
        return tuple(found)

    def body(self, node: Node) -> None:
        self.statements(children(node.child_by_field_name("body")))


_STATEMENTS: Final[dict[str, Callable[[GoLowerer, Node], object]]] = {
    "block": GoLowerer.block,
    "statement_list": GoLowerer.block,
    "expression_statement": GoLowerer.evaluate_all,
    "short_var_declaration": GoLowerer.assignment,
    "assignment_statement": GoLowerer.assignment,
    "var_declaration": GoLowerer.declarations,
    "const_declaration": GoLowerer.declarations,
    "return_statement": GoLowerer.return_statement,
    "if_statement": GoLowerer.if_statement,
    "for_statement": GoLowerer.for_statement,
    "expression_switch_statement": GoLowerer.switch,
    "type_switch_statement": GoLowerer.switch,
    "select_statement": GoLowerer.switch,
    "go_statement": GoLowerer.evaluate_all,
    "defer_statement": GoLowerer.evaluate_all,
    "send_statement": GoLowerer.send,
    "inc_statement": lambda *_: None,
    "dec_statement": lambda *_: None,
    "break_statement": lambda lowerer, _: lowerer.jump(1),
    "continue_statement": lambda lowerer, _: lowerer.jump(0),
    "labeled_statement": lambda lowerer, node: lowerer.statements(children(node)[1:]),
    "type_declaration": lambda *_: None,
}
"""How each statement is lowered, by its node type."""


class GoLowering(TypedLowering):
    """Lowers a parsed Go file."""

    language: ClassVar[Language] = Language.GO
    lowerer: ClassVar = GoLowerer

    def collect(self, unit: Unit, root: Node) -> None:
        """The imports by the name the code uses, then types, variables and functions."""
        ctx = unit.ctx
        named = [(ref.bound, ref) for ref in ctx.symbols.imports if ref.bound]
        ctx.aliases = {bound: library(ref.module) for bound, ref in named}
        ctx.imports = [IRImport(bound=bound, module=ref.module) for bound, ref in named]
        for node in children(root):
            if node.type == "type_declaration":
                for spec in children(node, "type_spec", "type_alias"):
                    self.collect_type(unit, spec)
            elif node.type == "var_declaration":
                self.collect_variables(unit, node)
        for node in children(root, "function_declaration", "method_declaration"):
            self.collect_function(unit, node)

    @staticmethod
    def collect_type(unit: Unit, spec: Node) -> None:
        """A struct with its fields, or an interface with its methods."""
        text = unit.ctx.text
        facts = unit.facts(text(spec.child_by_field_name("name")))
        made = spec.child_by_field_name("type")
        if made is None:
            return
        if made.type == "struct_type":
            for item in children(child(made, "field_declaration_list"), "field_declaration"):
                written = plain(text(item.child_by_field_name("type")))
                names = [text(name) for name in item.children_by_field_name("name")]
                if not names:  # an embedded type gives its fields and methods
                    facts.bases.append(written)
                for name in names or [written.rpartition(".")[2]]:
                    facts.fields[name] = written
        elif made.type == "interface_type":
            for item in children(made):
                named = item.child_by_field_name("name")
                if item.type == "method_elem" and named is not None:
                    facts.abstract.append(text(named))
                elif item.type == "type_elem":
                    facts.bases.append(text(item))

    @staticmethod
    def collect_variables(unit: Unit, node: Node) -> None:
        """The variables of the package with a declared type."""
        text = unit.ctx.text
        for item in children(node):
            for spec in [item] if item.type == "var_spec" else children(item, "var_spec"):
                written = spec.child_by_field_name("type")
                if written is not None:
                    for name in spec.children_by_field_name("name"):
                        unit.globals[text(name)] = text(written)

    @staticmethod
    def collect_function(unit: Unit, node: Node) -> None:
        """Queue a function or method and keep what it returns."""
        text = unit.ctx.text
        name = text(node.child_by_field_name("name"))
        receiver = child(node.child_by_field_name("receiver"), "parameter_declaration")
        owner = plain(text(receiver.child_by_field_name("type"))) if receiver is not None else None
        result = node.child_by_field_name("result")
        if result is not None and result.type == "parameter_list":
            result = child(result, "parameter_declaration")
            result = result.child_by_field_name("type") if result is not None else None
        returned = plain(text(result))
        if owner:
            unit.facts(owner).methods[name] = returned
        elif returned:
            unit.globals[f"{name}()"] = returned
        qualname = f"{owner}.{name}" if owner else name
        unit.queue.append(Pending(node, unit.unique(qualname), name, owner=owner or None))


__all__ = ["GoLowering"]
