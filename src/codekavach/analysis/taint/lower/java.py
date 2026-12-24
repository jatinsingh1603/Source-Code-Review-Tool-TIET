"""The Java lowering (E17-01).

Owning epic: E17. Classes, interfaces, enums and records with their methods, constructors, field
initialisers and static blocks; local variables, assignment, calls, ``new``, lambdas, method
references, ``if``, ``switch`` in both forms, the loops, ``try`` with resources and ``return``.
Receiver types come from the declarations of parameters, variables and fields, and from the small
table of what well-known library methods return. A name that is no variable is a field of the
class; a call without an object is a method of the class or a static import. Everything else is
``Unknown``.
"""

import re
from collections.abc import Callable
from typing import ClassVar, Final

from tree_sitter import Node

from codekavach.analysis.taint.ir import Assign, Expr, IRParam, Op, Place, Return
from codekavach.analysis.taint.lower.common import const_of, unknown, with_step
from codekavach.analysis.taint.lower.typed import (
    CONSTRUCTOR,
    SELF,
    SUPER,
    ClassFacts,
    Pending,
    Shape,
    TypedLowerer,
    TypedLowering,
    Unit,
    child,
    children,
    command_line,
    simple,
)
from codekavach.core.models import Language

CLASS_NODES: Final = frozenset(
    {"class_declaration", "interface_declaration", "enum_declaration", "record_declaration",
     "annotation_type_declaration"}
)  # fmt: skip
CLASS_BODIES: Final = frozenset(
    {"class_body", "interface_body", "enum_body", "annotation_type_body"}
)
JAVA_LANG: Final = frozenset(
    {"Object", "String", "StringBuilder", "StringBuffer", "Math", "System", "Runtime", "Process",
     "ProcessBuilder", "Class", "ClassLoader", "Thread", "Runnable", "Integer", "Long", "Short",
     "Byte", "Double", "Float", "Boolean", "Character", "Number", "Iterable", "Enum", "Record",
     "Exception", "RuntimeException", "IllegalArgumentException", "IllegalStateException",
     "Throwable", "Error", "CharSequence", "Void"}
)  # fmt: skip
WRITER: Final = "jakarta.servlet.http.HttpServletResponse.getWriter"
WEB_CLIENT: Final = "org.springframework.web.reactive.function.client.WebClient"
REST_CLIENT: Final = "org.springframework.web.client.RestClient"
BUILDERS: Final = frozenset({"StringBuilder", "StringBuffer", "StringJoiner"})
YAML: Final = "org.yaml.snakeyaml.Yaml"
HARDENED: Final = "Hardened"
"""Ends the type of a parser that is configured so that its input can do no harm."""
SETTERS: Final = frozenset({"setFeature", "setAttribute", "setProperty"})
NO_ENTITIES: Final = re.compile(
    r"disallow-doctype-decl\W* true\Z|ACCESS_EXTERNAL_DTD \"\"\Z"
    r"|(?:SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES) (?:Boolean\.FALSE|false)\Z"
)
"""The settings that stop an XML parser from reading external entities, with their value."""
ON_RECEIVER: Final = frozenset(
    {("URL", "openStream"), ("URL", "openConnection"), ("URL", "getContent"), ("File", "delete"),
     ("File", "createNewFile"), ("File", "mkdir"), ("File", "mkdirs"), ("File", "listFiles")}
)  # fmt: skip
"""Methods whose dangerous input is the object itself; it is written as their argument."""


class JavaLowerer(TypedLowerer):
    """Lowers one Java method, constructor or lambda."""

    language: ClassVar = Language.JAVA
    functions: ClassVar = frozenset(
        {"method_declaration", "constructor_declaration", "lambda_expression"}
    )
    trivia: ClassVar = frozenset(
        {"line_comment", "block_comment", "import_declaration", "package_declaration", ";",
         "break_statement_label"}
    )  # fmt: skip
    text_type: ClassVar = "java.lang.String"
    _yield: Place | None = None  # where ``yield`` puts the value of a switch
    fluent: ClassVar = frozenset({"append", "insert"})
    element_methods: ClassVar = frozenset(
        {"forEach", "map", "flatMap", "filter", "anyMatch", "allMatch", "noneMatch", "ifPresent",
         "peek", "mapToObj", "removeIf", "replaceAll"}
    )  # fmt: skip
    returns: ClassVar = {
        ("Connection", "createStatement"): "java.sql.Statement",
        ("Connection", "prepareStatement"): "java.sql.PreparedStatement",
        ("Connection", "prepareCall"): "java.sql.CallableStatement",
        ("DataSource", "getConnection"): "java.sql.Connection",
        ("DriverManager", "getConnection"): "java.sql.Connection",
        ("Runtime", "getRuntime"): "java.lang.Runtime",
        ("HttpServletResponse", "getWriter"): WRITER,
        ("HttpServletResponse", "getOutputStream"): WRITER,
        ("ServletResponse", "getWriter"): WRITER,
        ("ServletResponse", "getOutputStream"): WRITER,
        ("DocumentBuilderFactory", "newInstance"): "javax.xml.parsers.DocumentBuilderFactory",
        ("DocumentBuilderFactory", "newDocumentBuilder"): "javax.xml.parsers.DocumentBuilder",
        ("SAXParserFactory", "newInstance"): "javax.xml.parsers.SAXParserFactory",
        ("SAXParserFactory", "newSAXParser"): "javax.xml.parsers.SAXParser",
        ("XMLInputFactory", "newInstance"): "javax.xml.stream.XMLInputFactory",
        ("XMLInputFactory", "newFactory"): "javax.xml.stream.XMLInputFactory",
        ("XPathFactory", "newInstance"): "javax.xml.xpath.XPathFactory",
        ("XPathFactory", "newXPath"): "javax.xml.xpath.XPath",
        ("ScriptEngineManager", "getEngineByName"): "javax.script.ScriptEngine",
        ("HttpClient", "newHttpClient"): "java.net.http.HttpClient",
        ("HttpRequest", "newBuilder"): "java.net.http.HttpRequest.Builder",
        ("URI", "create"): "java.net.URI",
        ("URI", "toURL"): "java.net.URL",
        ("Path", "of"): "java.nio.file.Path",
        ("Path", "resolve"): "java.nio.file.Path",
        ("Path", "toFile"): "java.io.File",
        ("Paths", "get"): "java.nio.file.Path",
        ("EntityManager", "unwrap"): "org.hibernate.Session",
        ("SessionFactory", "openSession"): "org.hibernate.Session",
        ("SessionFactory", "getCurrentSession"): "org.hibernate.Session",
        ("WebClient", "create"): WEB_CLIENT,
        **{
            ("WebClient", verb): f"{WEB_CLIENT}.RequestHeadersUriSpec"
            for verb in ("get", "post", "put", "patch", "delete", "head", "options", "method")
        },
        **{
            ("RestClient", verb): f"{REST_CLIENT}.RequestHeadersUriSpec"
            for verb in ("get", "post", "put", "patch", "delete", "head", "options", "method")
        },
        ("RestClient", "create"): REST_CLIENT,
        ("String", "format"): "java.lang.String",
        ("StringBuilder", "toString"): "java.lang.String",
    }

    # --- names and types ---------------------------------------------------------------------

    def read_shape(self, node: Node) -> Shape | None:  # noqa: PLR0911
        kind = node.type
        text = self.ctx.text
        if kind in {"identifier", "type_identifier"}:
            return Shape("name", None, text(node))
        if kind == "this":
            return Shape("self")
        if kind == "super":
            return Shape("super")
        if kind in {"field_access", "scoped_identifier", "scoped_type_identifier"}:
            owner = node.child_by_field_name("object") or node.child_by_field_name("scope")
            name = node.child_by_field_name("field") or node.child_by_field_name("name")
            if owner is None or name is None or name.type == "this":
                return Shape("self") if name is not None and name.type == "this" else None
            return Shape("member", owner, text(name))
        if kind == "method_invocation":
            return Shape(
                "call",
                node.child_by_field_name("object"),
                text(node.child_by_field_name("name")),
                children(node.child_by_field_name("arguments")),
            )
        if kind == "object_creation_expression":
            made = text(node.child_by_field_name("type"))
            return Shape("new", None, made, children(node.child_by_field_name("arguments")))
        if kind == "cast_expression":
            return Shape(
                "cast", node.child_by_field_name("value"), text(node.child_by_field_name("type"))
            )
        if kind == "array_access":
            index = node.child_by_field_name("index")
            return Shape("index", node.child_by_field_name("array"), "", [index] if index else [])
        if kind == "parenthesized_expression":
            return Shape("wrap", child(node))
        return Shape("text") if kind == "string_literal" else None

    def qualify(self, written: str) -> str:  # noqa: PLR0911 - one return per scope
        """Explicit imports first, then ``java.lang``, a wildcard import and the own package."""
        name = written.partition("<")[0].strip()
        if not name or written.rstrip().endswith("]") or name == "var":
            return ""
        head, dot, rest = name.partition(".")
        if head in self.unit.short:
            inner = self.unit.short[head]
            return self.unit.short.get(rest, f"{inner}.{rest}") if dot else inner
        if head in self.ctx.aliases:
            return self.ctx.aliases[head] + dot + rest
        if dot and head[:1].islower():
            return name
        if head in JAVA_LANG:
            return f"java.lang.{name}"
        if any(item.bound is None and item.member == "*" for item in self.ctx.imports):
            return f"*.{name}"
        return f"{self.unit.package}.{name}" if self.unit.package else name

    def package_of(self, name: str) -> str | None:
        return self.qualify(name) or None if name[:1].isupper() else None

    def full_name(self, written: str) -> str | None:
        last = written.rsplit(".", 1)[-1]
        if not last[:1].isupper() or last.isupper():
            return None
        return self.qualify(written) or None

    def free_name(self, name: str) -> Place:
        """A name that is no variable is a field, here or in a base class."""
        return Place(base=SELF, steps=(f".{name}",))

    def free_symbol(self, shape: Shape) -> str | None:
        return self.ctx.aliases.get(shape.name)

    def free_call(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        args = self.arguments(shape.args)
        facts = self.class_facts()
        imported = self.ctx.aliases.get(shape.name)
        if facts is None or (imported is not None and shape.name not in facts.methods):
            return self.emit_call(node, shape.name, args, dest=dest, symbol=imported)
        owner = facts.name
        while owner and shape.name not in getattr(self.unit.classes.get(owner), "methods", {}):
            owner = owner.rpartition(".")[0]
        if owner and owner != facts.name:  # a method of the class around this one
            symbol = f"{owner}.{shape.name}"
            return self.emit_call(node, symbol, args, dest=dest, symbol=symbol)
        symbol = self.symbol_of(facts.name, shape.name)
        text = f"{SELF}.{shape.name}"
        return self.emit_call(node, text, args, receiver=Place(base=SELF), dest=dest, symbol=symbol)

    def is_fluent(self, shape: Shape) -> bool:
        held = simple(self.type_of(shape.node))
        return shape.name in self.fluent and (
            held in BUILDERS or (not held and shape.name == "append")
        )

    def rewrite(
        self, symbol: str | None, shape: Shape, args: tuple[Expr, ...], receiver: Place | None
    ) -> tuple[str | None, tuple[Expr, ...]]:
        if receiver is not None and symbol is not None:
            owner = simple(symbol.rpartition(".")[0])
            if (owner, shape.name) in ON_RECEIVER:
                return symbol, (receiver, *args)
        if symbol in {"java.lang.ProcessBuilder", "java.lang.Runtime.exec"}:
            return symbol, command_line(args)
        return symbol, args

    def new_type(self, shape: Shape) -> str:
        """A YAML reader made with ``SafeConstructor`` builds no objects: another type to a sink."""
        made = super().new_type(shape)
        first = self.shape(shape.args[0]) if made == YAML and shape.args else None
        safe = first is not None and first.kind == "new" and simple(first.name) == "SafeConstructor"
        return f"{made}.{HARDENED}" if safe else made

    def after_call(self, node: Node, shape: Shape, result: Expr) -> Expr:
        """``factory.setFeature("...disallow-doctype-decl", true)`` makes an XML factory safe."""
        held = self.shape(shape.node) if shape.name in SETTERS and shape.node else None
        if held is None or held.kind != "name" or self.choices:  # it may not be called at all
            return result
        written = " ".join(self.ctx.text(argument) for argument in shape.args)
        known = self.local.get(held.name)
        if known and HARDENED not in known and NO_ENTITIES.search(written):
            self.local[held.name] = f"{known}.{HARDENED}"
        return result

    def construct(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        """``new``; the methods of an anonymous class can use the variables around it."""
        body = child(node, "class_body")
        if body is not None:
            self._inner += 1
            name = f"{self.scope}.<anonymous{self._inner}>".lstrip(".")
            facts = self.unit.facts(name)
            facts.bases.append(shape.name)
            collect_members(self.unit, facts, body, self)
        return super().construct(node, shape, dest)

    # --- expressions without a shape ---------------------------------------------------------

    def other(self, node: Node, dest: Place | None) -> Expr:  # noqa: PLR0911, PLR0912
        kind = node.type
        text = self.ctx.text(node)
        if kind == "string_literal":
            return const_of("str", self.ctx.shape(text.strip('"')))
        if kind == "character_literal":
            return const_of("str", self.ctx.shape(text.strip("'")))
        if kind.endswith("_literal") or kind in {"true", "false"}:
            return const_of(
                {"true": "bool", "false": "bool", "null_literal": "none"}.get(
                    kind, "other" if kind == "class_literal" else "int"
                )
            )
        if kind == "binary_expression":
            lhs = self.value(node.child_by_field_name("left"))
            rhs = self.value(node.child_by_field_name("right"))
            return self.binary(self.ctx.text(node.child_by_field_name("operator")), lhs, rhs)
        if kind in {"unary_expression", "update_expression"}:
            return self.unary(node)
        if kind == "ternary_expression":
            self.value(node.child_by_field_name("condition"))
            return self.choice(
                [node.child_by_field_name("consequence"), node.child_by_field_name("alternative")]
            )
        if kind == "assignment_expression":
            return self.assignment(node)
        if kind == "instanceof_expression":
            return self.instance_test(node)
        if kind == "lambda_expression":
            return self.lambda_value(node)
        if kind == "method_reference":
            return self.reference(node)
        if kind == "switch_expression":
            return self.switch(node, wanted=True)
        if kind == "array_creation_expression":
            made = node.child_by_field_name("value")
            return self.collection(children(made)) if made is not None else const_of("other")
        if kind == "array_initializer":
            return self.collection(children(node))
        return unknown(node, self.ctx, self.identifiers, kind)

    def assignment(self, node: Node) -> Expr:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        operator = self.ctx.text(node.child_by_field_name("operator"))
        if left is None or right is None:
            return unknown(node, self.ctx, self.identifiers, "assignment")
        target = self.target(left)
        if operator == "=":
            self.store(right, target, node)
        else:
            value = self.binary(operator.removesuffix("="), target, self.expr(right))
            self.assign(target, value, node)
        return target

    def target(self, node: Node) -> Place:
        """The place an assignment writes."""
        if node.type == "array_access":
            array = self.place_of(node.child_by_field_name("array"))
            self.value(node.child_by_field_name("index"))
            return with_step(array, "[*]", self.ctx)
        return self.place_of(node)

    def instance_test(self, node: Node) -> Expr:
        """``value instanceof Type name`` also makes ``name`` stand for the value."""
        left, name = node.child_by_field_name("left"), node.child_by_field_name("name")
        pattern = child(node, "type_pattern")
        value = self.value(left)
        bound = name if name is not None else child(pattern, "identifier")
        written = node.child_by_field_name("right") or child(pattern)
        if bound is not None:
            self.declare(self.ctx.text(bound), self.ctx.text(written) or None)
            self.assign(Place(base=self.ctx.text(bound)), value, node)
        return Op(operator="==", style="compare", operands=(value, const_of("other")))

    def reference(self, node: Node) -> Expr:
        """``this::save`` as a value: the method it names, when it is one of this class."""
        parts = children(node)
        names = [self.ctx.text(part) for part in parts]
        if len(names) == 2 and parts[0].type in {"this", "identifier"}:
            facts = self.class_facts()
            if facts is not None and names[0] in {SELF, simple(facts.name)}:
                return Place(base=SELF, steps=(f".{names[1]}",))
        return const_of("other")

    def lambda_names(self, node: Node) -> tuple[str, ...]:
        if node.type != "lambda_expression":
            return ()
        return tuple(name for name, _ in self.lambda_parameters(node))

    def lambda_parameters(self, node: Node) -> list[tuple[str, str | None]]:
        """The parameters of a lambda and the types it gives them."""
        holder = node.child_by_field_name("parameters")
        if holder is None:
            return []
        if holder.type == "identifier":
            return [(self.ctx.text(holder), None)]
        found: list[tuple[str, str | None]] = []
        for param in children(holder):
            named = param.child_by_field_name("name")
            written = self.ctx.text(param.child_by_field_name("type"))
            found.append((self.ctx.text(named or param), written or None))
        return found

    # --- statements --------------------------------------------------------------------------

    def statement(self, node: Node) -> None:
        handler = _STATEMENTS.get(node.type)
        if handler is not None:
            handler(self, node)
        elif node.type in CLASS_NODES:
            if self.scope:  # the classes of the file itself were read before
                collect_class(self.unit, node, f"{self.scope}.", self)
        elif node.type not in self.trivia:
            self.unmodelled(node)

    def block(self, node: Node | None) -> None:
        """The statements of a block or of any other node that only holds statements."""
        self.statements(children(node))

    def evaluate_all(self, node: Node) -> None:
        """An expression used as a statement."""
        for item in children(node):
            self.expr(item)
            self.b.end_after(item)

    def if_statement(self, node: Node) -> None:
        self.branch(
            node,
            self.value(node.child_by_field_name("condition")),
            lambda: self.optional(node.child_by_field_name("consequence")),
            lambda: self.optional(node.child_by_field_name("alternative")),
        )

    def while_statement(self, node: Node) -> None:
        self.loop(
            node,
            lambda: self.evaluate(node.child_by_field_name("condition")),
            lambda: self.optional(node.child_by_field_name("body")),
        )

    def optional(self, node: Node | None) -> None:
        """A statement that may be missing."""
        if node is not None and node.type not in self.trivia:
            self.statement(node)

    def evaluate(self, node: Node | None) -> None:
        """An expression whose value is not used."""
        if node is not None:
            self.expr(node)

    def declaration(self, node: Node) -> None:
        written = self.ctx.text(node.child_by_field_name("type"))
        for item in children(node, "variable_declarator"):
            name = self.ctx.text(item.child_by_field_name("name"))
            declared = None if written == "var" else written
            self.local_variable(name, declared, item.child_by_field_name("value"), item)

    def do_statement(self, node: Node) -> None:
        def body() -> None:
            self.optional(node.child_by_field_name("body"))
            self.evaluate(node.child_by_field_name("condition"))

        self.loop(node, None, body)

    def for_statement(self, node: Node) -> None:
        for item in node.children_by_field_name("init"):
            if item.type == "local_variable_declaration":
                self.declaration(item)
            else:
                self.expr(item)

        def body() -> None:
            self.optional(node.child_by_field_name("body"))
            for item in node.children_by_field_name("update"):
                self.evaluate(item)

        self.loop(node, lambda: self.evaluate(node.child_by_field_name("condition")), body)

    def for_each(self, node: Node) -> None:
        items = self.place_of(node.child_by_field_name("value"))
        name = self.ctx.text(node.child_by_field_name("name"))
        written = self.ctx.text(node.child_by_field_name("type"))
        self.declare(name, None if written == "var" else written)

        def body() -> None:
            element = with_step(items, "[*]", self.ctx)
            value = self.narrowed(element, written, node)
            self.assign(Place(base=name), value, node)
            self.optional(node.child_by_field_name("body"))

        self.loop(node, None, body)

    def switch(self, node: Node, *, wanted: bool) -> Expr:
        """``switch`` as a statement or, when its value is ``wanted``, as an expression."""
        self.evaluate(node.child_by_field_name("condition"))
        result = self.b.temp() if wanted else None
        outer, self._yield = self._yield, result
        groups = children(
            node.child_by_field_name("body"), "switch_block_statement_group", "switch_rule"
        )
        arrows = any(group.type == "switch_rule" for group in groups)
        default = any(
            self.ctx.text(label).startswith("default")
            for group in groups
            for label in children(group, "switch_label")
        )

        def arm(group: Node) -> Callable[[], None]:
            def run() -> None:
                for part in children(group):
                    if part.type in {"switch_label", *self.trivia}:
                        continue
                    if arrows and result is not None and part.type == "expression_statement":
                        inner = child(part)
                        if inner is not None:
                            self.assign(result, self.expr(inner), part)
                        continue
                    self.statement(part)

            return run

        self.cases([arm(group) for group in groups], falls=not arrows, complete=default or wanted)
        self._yield = outer
        return result if result is not None else const_of("none")

    def yielded(self, node: Node) -> None:
        inner = child(node)
        target = self._yield
        if inner is None:
            return
        value = self.expr(inner)
        if target is not None:
            self.assign(target, value, node)
        self.jump(1)

    def try_statement(self, node: Node) -> None:
        def body() -> None:
            for item in children(node.child_by_field_name("resources"), "resource"):
                name = item.child_by_field_name("name")
                if name is None:
                    continue
                written = self.ctx.text(item.child_by_field_name("type"))
                declared = None if written == "var" else written
                value = item.child_by_field_name("value")
                self.local_variable(self.ctx.text(name), declared, value, item)
            self.optional(node.child_by_field_name("body"))

        def caught(clause: Node) -> Callable[[], None]:
            def run() -> None:
                param = child(clause, "catch_formal_parameter")
                name = self.ctx.text(param.child_by_field_name("name")) if param else ""
                if name:
                    self.declare(name, None)
                    self.assign(Place(base=name), const_of("other"), clause)
                self.optional(clause.child_by_field_name("body"))

            return run

        final = child(node, "finally_clause")
        self.attempt(
            body,
            [caught(clause) for clause in children(node, "catch_clause")],
            (lambda: self.statements(children(final))) if final is not None else None,
        )

    def delegate(self, node: Node) -> None:
        """``super(...)`` and ``this(...)`` in a constructor."""
        args = self.arguments(children(node.child_by_field_name("arguments")))
        if self.ctx.text(node.child_by_field_name("constructor")) == SUPER:
            symbol = self.super_type() or None
            self.emit_call(node, SUPER, args, discard=True, symbol=symbol)
        else:
            own = Place(base=SELF)
            text = f"{SELF}.{CONSTRUCTOR}"
            self.emit_call(node, text, args, receiver=own, discard=True, symbol=text)

    # --- functions ---------------------------------------------------------------------------

    def return_type(self, node: Node) -> str | None:
        return self.ctx.text(node.child_by_field_name("type")) or None

    def signature(self, node: Node) -> tuple[IRParam, ...]:
        if self.pending is not None and self.pending.given:
            for name, kind in self.pending.given:
                self.declare(name, kind)
            return tuple(
                IRParam(name=name, annotation=kind[:300] or None, position=position)
                for position, (name, kind) in enumerate(self.pending.given)
            )
        if node.type == "lambda_expression":
            found = []
            for position, (name, written) in enumerate(self.lambda_parameters(node)):
                self.declare(name, written)
                found.append(IRParam(name=name, annotation=written, position=position))
            return tuple(found)
        params: list[IRParam] = []
        holder = node.child_by_field_name("parameters")
        for param in children(holder, "formal_parameter", "spread_parameter"):
            named = param.child_by_field_name("name")
            if named is None:
                named = (child(param, "variable_declarator") or param).child_by_field_name("name")
            written = self.ctx.text(param.child_by_field_name("type"))
            rest = param.type == "spread_parameter"
            if rest:
                kinds = [
                    c for c in children(param) if c.type not in {"modifiers", "variable_declarator"}
                ]
                written = self.ctx.text(kinds[0]) if kinds else ""
            name = self.ctx.text(named)
            self.declare(name, f"{written}[]" if rest else written)
            params.append(
                IRParam(
                    name=name,
                    annotation=written[:300] or None,
                    decorators=annotations(self.unit, param),
                    rest=rest,
                    position=len(params),
                )
            )
        return tuple(params)

    def body(self, node: Node) -> None:
        if node.type in CLASS_BODIES:
            return
        if node.type == "record_declaration":
            for param in children(node.child_by_field_name("parameters"), "formal_parameter"):
                name = self.ctx.text(param.child_by_field_name("name"))
                target = Place(base=SELF, steps=(f".{name}",))
                self.b.emit(
                    Assign(target=target, value=Place(base=name), location=self.ctx.loc(param))
                )
            return
        body = node.child_by_field_name("body")
        if body is None:
            return
        if node.type == "lambda_expression" and body.type != "block":
            self.give_back(node, body)
            return
        self.statements(children(body))


_STATEMENTS: Final[dict[str, Callable[[JavaLowerer, Node], object]]] = {
    "block": JavaLowerer.block,
    "constructor_body": JavaLowerer.block,
    "expression_statement": JavaLowerer.evaluate_all,
    "local_variable_declaration": JavaLowerer.declaration,
    "return_statement": lambda lowerer, node: lowerer.give_back(node, child(node)),
    "yield_statement": JavaLowerer.yielded,
    "throw_statement": lambda lowerer, node: lowerer.raise_(node, child(node)),
    "if_statement": JavaLowerer.if_statement,
    "while_statement": JavaLowerer.while_statement,
    "do_statement": JavaLowerer.do_statement,
    "for_statement": JavaLowerer.for_statement,
    "enhanced_for_statement": JavaLowerer.for_each,
    "switch_expression": lambda lowerer, node: lowerer.switch(node, wanted=False),
    "try_statement": JavaLowerer.try_statement,
    "try_with_resources_statement": JavaLowerer.try_statement,
    "break_statement": lambda lowerer, _: lowerer.jump(1),
    "continue_statement": lambda lowerer, _: lowerer.jump(0),
    "labeled_statement": lambda lowerer, node: lowerer.statements(children(node)[1:]),
    "synchronized_statement": lambda lowerer, node: lowerer.block(node.child_by_field_name("body")),
    "assert_statement": lambda *_: None,
    "explicit_constructor_invocation": JavaLowerer.delegate,
}
"""How each statement is lowered, by its node type."""


def annotations(unit: Unit, node: Node) -> tuple[str, ...]:
    """The annotations of a declaration, without the ``@``."""
    return tuple(
        unit.ctx.text(item).lstrip("@")[:512]
        for item in children(child(node, "modifiers"), "annotation", "marker_annotation")
    )


def collect_class(
    unit: Unit, node: Node, prefix: str = "", outer: JavaLowerer | None = None
) -> None:
    """Register a class with everything in it and queue its methods."""
    text = unit.ctx.text
    facts = unit.facts(prefix + text(node.child_by_field_name("name")))
    superclass = child(node.child_by_field_name("superclass"))
    if superclass is not None:
        facts.bases.append(text(superclass))
    for holder in (node.child_by_field_name("interfaces"), child(node, "extends_interfaces")):
        for listed in children(holder, "type_list"):
            facts.bases.extend(text(item) for item in children(listed))
    if node.type == "record_declaration":
        for param in children(node.child_by_field_name("parameters"), "formal_parameter"):
            name = text(param.child_by_field_name("name"))
            facts.fields[name] = text(param.child_by_field_name("type"))
        unit.queue.append(
            Pending(
                node, unit.unique(f"{facts.name}.{CONSTRUCTOR}"), CONSTRUCTOR, owner=facts.name,
                hidden=True,
            )
        )  # fmt: skip
    if node.type == "enum_declaration":
        facts.bases.append("Enum")
    body = node.child_by_field_name("body")
    if body is not None:
        collect_members(unit, facts, body, outer)
    unit.queue.extend(generated(unit, facts, node))


WITH_GETTERS: Final = frozenset({"Data", "Value", "Getter"})
WITH_SETTERS: Final = frozenset({"Data", "Setter"})
"""The annotations with which Lombok writes the getters and setters of the fields."""


def generated(unit: Unit, facts: ClassFacts, node: Node) -> list[Pending]:
    """The accessors that are not written out: those of a record, and those Lombok adds."""
    found: list[Pending] = []
    written = frozenset(facts.methods)
    if node.type == "record_declaration":
        for param in children(node.child_by_field_name("parameters"), "formal_parameter"):
            name = unit.ctx.text(param.child_by_field_name("name"))
            found.append(_getter(facts, param, name, name))
    of_class = _simple_names(unit, node)
    for member in children(node.child_by_field_name("body"), "field_declaration"):
        named = of_class | _simple_names(unit, member)
        modifiers = unit.ctx.text(child(member, "modifiers")).split()
        if "static" in modifiers or named.isdisjoint(WITH_GETTERS | WITH_SETTERS):
            continue
        for item in children(member, "variable_declarator"):
            name = unit.ctx.text(item.child_by_field_name("name"))
            truth = facts.fields.get(name) == "boolean"
            stem = name[2:] if truth and re.match(r"is[A-Z]", name) else name[:1].upper() + name[1:]
            if not named.isdisjoint(WITH_GETTERS):
                getter = f"{'is' if truth else 'get'}{stem}"
                found.append(_getter(facts, member, name, getter))
            if not named.isdisjoint(WITH_SETTERS) and "final" not in modifiers:
                found.append(_setter(facts, member, name, f"set{stem}"))
    wanted = [pending for pending in found if pending.name not in written]
    for pending in wanted:
        pending.qualname = unit.unique(pending.qualname)
    return wanted


def _simple_names(unit: Unit, node: Node) -> frozenset[str]:
    """The names of the annotations of a declaration, without package and arguments."""
    written = annotations(unit, node)
    return frozenset(name.partition("(")[0].rsplit(".", 1)[-1] for name in written)


def _getter(facts: ClassFacts, node: Node, field: str, name: str) -> Pending:
    facts.methods.setdefault(name, facts.fields.get(field, ""))

    def run(lowerer: TypedLowerer) -> None:
        value = Place(base=SELF, steps=(f".{field}",))
        lowerer.b.emit(Return(value=value, location=lowerer.ctx.loc(node)))

    return Pending(node, f"{facts.name}.{name}", name, owner=facts.name, hidden=True, prelude=run)


def _setter(facts: ClassFacts, node: Node, field: str, name: str) -> Pending:
    def run(lowerer: TypedLowerer) -> None:
        target = Place(base=SELF, steps=(f".{field}",))
        value = Place(base=field)
        lowerer.b.emit(Assign(target=target, value=value, location=lowerer.ctx.loc(node)))

    given = ((field, facts.fields.get(field, "")),)
    return Pending(
        node, f"{facts.name}.{name}", name, owner=facts.name, hidden=True, prelude=run, given=given
    )


def collect_members(  # noqa: PLR0912 - one branch per kind of member
    unit: Unit, facts: ClassFacts, body: Node, outer: JavaLowerer | None = None
) -> None:
    """The fields, methods, nested classes and initialisers of a class body."""
    text = unit.ctx.text
    members = children(body)
    for holder in children(body, "enum_body_declarations"):
        members.extend(children(holder))
    starts: list[Node] = []
    methods: list[Pending] = []
    for member in members:
        modifiers = text(child(member, "modifiers"))
        if member.type in {"field_declaration", "constant_declaration"}:
            written = text(member.child_by_field_name("type"))
            for item in children(member, "variable_declarator"):
                facts.fields[text(item.child_by_field_name("name"))] = written
                if item.child_by_field_name("value") is not None:
                    starts.append(item)
        elif member.type in {"static_initializer", "block"}:
            starts.append(member)
        elif member.type in CLASS_NODES:
            collect_class(unit, member, f"{facts.name}.", outer)
        elif member.type in {"method_declaration", "constructor_declaration"}:
            made = member.type == "constructor_declaration"
            name = CONSTRUCTOR if made else text(member.child_by_field_name("name"))
            if not made:
                facts.methods.setdefault(name, text(member.child_by_field_name("type")))
            if member.child_by_field_name("body") is None:
                facts.abstract.append(name)
                continue
            methods.append(
                Pending(
                    member,
                    f"{facts.name}.{name}",
                    name,
                    owner=facts.name,
                    decorators=annotations(unit, member),
                    hidden=made or "private" in modifiers.split(),
                )
            )
    if starts:
        methods.insert(0, _initialiser(facts, body, starts))
    for pending in methods:
        if outer is not None:  # an anonymous or local class sees the variables around it
            outer.queue_inner(pending)
        else:
            pending.qualname = unit.unique(pending.qualname)
            unit.queue.append(pending)


def _initialiser(facts: ClassFacts, body: Node, starts: list[Node]) -> Pending:
    """The field initialisers and static blocks of a class, as one function."""

    def run(lowerer: TypedLowerer) -> None:
        for item in starts:
            if item.type != "variable_declarator":
                lowerer.statements(children(child(item, "block") or item))
                continue
            name = lowerer.ctx.text(item.child_by_field_name("name"))
            value = item.child_by_field_name("value")
            if value is not None:
                place = Place(base=SELF, steps=(f".{name}",))
                lowerer.store(value, place, item, facts.fields.get(name))

    return Pending(
        body, f"{facts.name}.<init>", "<init>", owner=facts.name, hidden=True, prelude=run
    )


class JavaLowering(TypedLowering):
    """Lowers a parsed Java file."""

    language: ClassVar[Language] = Language.JAVA
    lowerer: ClassVar = JavaLowerer

    def collect(self, unit: Unit, root: Node) -> None:
        """The package, then the names of all classes, then what is in them."""
        package = child(root, "package_declaration")
        if package is not None:
            unit.package = unit.ctx.text(child(package, "scoped_identifier", "identifier"))
        for node in children(root):
            if node.type in CLASS_NODES:
                register_names(unit, node)
        for node in children(root):
            if node.type in CLASS_NODES:
                collect_class(unit, node)


def register_names(unit: Unit, node: Node, prefix: str = "") -> None:
    """Make the class names of the file known before any type is qualified."""
    name = prefix + unit.ctx.text(node.child_by_field_name("name"))
    unit.facts(name)
    for member in children(node.child_by_field_name("body")):
        if member.type in CLASS_NODES:
            register_names(unit, member, f"{name}.")


__all__ = ["JavaLowering"]
