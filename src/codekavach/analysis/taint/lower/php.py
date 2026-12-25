"""The PHP lowering (E17-01).

Owning epic: E17. Functions, classes, traits and enums with their methods, closures and arrow
functions, assignment and destructuring, calls of every form, ``new``, interpolated strings and
here-documents, ``if``, ``switch``, ``match``, the loops, ``try`` and ``return``. ``$name`` is
written ``name`` and both ``->`` and ``::`` are dots, so ``$request->input('q')`` calls ``input``
of ``request``. What the language itself writes or runs is a call too: ``echo``, ``print``,
``include`` in all its forms and the backtick operator (``shell_exec``).

Types come from parameters, properties (their declaration, ``@var`` or what the constructor stores
in them), ``new`` and the returns of a few library methods. PHP looks a function up in the namespace
of the file and then globally, without regard to case, so a library function is written in lower
case. A few of them decide by their arguments what they do (``curl_setopt``, ``filter_var``,
``header``); ``FUNCTIONS`` has a rule for each. Variable variables, ``extract`` and calls of a
computed method name are not followed.
"""

import re
from collections.abc import Callable, Sequence
from typing import ClassVar, Final

from tree_sitter import Node

from codekavach.analysis.taint.ir import (
    MAX_SHAPE,
    Assign,
    Const,
    Expr,
    IRImport,
    IRParam,
    Op,
    Place,
)
from codekavach.analysis.taint.lower.common import Context, const_of, unknown, with_step
from codekavach.analysis.taint.lower.typed import (
    CONSTRUCTOR,
    NARROW,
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
from codekavach.analysis.taint.strings import conversions
from codekavach.core.models import Language

CLOSURES: Final = frozenset({"anonymous_function", "arrow_function"})
KEY: Final = re.compile(r"[A-Za-z_][\w-]*")
INDEXED: Final = "subscript_expression"
VAR: Final = re.compile(r"@var\s+(?P<type>[\w\\|?]+)")
CLASS_NODES: Final = frozenset(
    {"class_declaration", "interface_declaration", "trait_declaration", "enum_declaration"}
)
INCLUDES: Final = frozenset(
    {"include_expression", "include_once_expression", "require_expression",
     "require_once_expression"}
)  # fmt: skip
CALLABLE: Final = "callable"
PRIMITIVE: Final = frozenset(
    {"string", "int", "float", "bool", "array", "callable", "iterable", "mixed", "void", "null",
     "never", "object", "false", "true", "self", "static"}
)  # fmt: skip
WITH_CALLBACK: Final = {
    "array_map": (0, 1), "array_filter": (1, 0), "array_walk": (1, 0), "usort": (1, 0),
}  # fmt: skip
"""Functions that call an argument with each element of another: (function, elements)."""
ENDS_REQUEST: Final = frozenset({"abort", "dd", "die", "wp_die", "wp_send_json_error"})
"""Functions that do not return."""
WRAPPED: Final = frozenset({"argument", "array_element_initializer", "parenthesized_expression"})
"""What can stand around a value without changing it."""
FILLS: Final = {"parse_str": (0, 1), "preg_match": (1, 2), "preg_match_all": (1, 2)}
"""Functions that store what they read of one argument in another: (read, written)."""
TEXT_PARTS: Final = ("string_content", "escape_sequence", "nowdoc_body")
"""What the text of a string without variables is made of."""
CHECKED_FILTERS: Final = re.compile(
    r"\bFILTER_VALIDATE_(?:INT|FLOAT|BOOLEAN|BOOL|IP|MAC)\b|\bFILTER_SANITIZE_NUMBER_INT\b"
)
"""The filters of ``filter_var`` and ``filter_input`` that let no text through."""
ESCAPING_FILTERS: Final = re.compile(
    r"\bFILTER_SANITIZE_(?:SPECIAL_CHARS|FULL_SPECIAL_CHARS|STRING)\b"
)
EXTERNAL_ENTITIES: Final = re.compile(r"\bLIBXML_(?:NOENT|DTDLOAD|DTDATTR)\b")
"""The options with which the XML parsers of PHP read external entities; by default they do not."""
NUMERIC_KINDS: Final = frozenset("bdeEfFgGhHouxX")
"""The conversions of ``sprintf`` that print their argument as a number, whatever it was."""
XML_READERS: Final = frozenset(
    {"simplexml_load_string", "simplexml_load_file", "loadXML", "load", "XML"}
)
SUPERGLOBALS: Final = frozenset({"_GET", "_POST", "_REQUEST", "_COOKIE"})
"""Arrays of which the client chooses the keys as well."""
UPLOAD_FACTS: Final = frozenset({"tmp_name", "size", "error"})
"""The keys of an entry of ``$_FILES`` that the server fills."""
SERVER_INPUT: Final = re.compile(
    r"HTTP_|REQUEST_URI|QUERY_STRING|PHP_SELF|PATH_INFO|ORIG_PATH_INFO|PHP_AUTH_"
)
"""The keys of ``$_SERVER`` that the client fills."""
REQUEST: Final = "Illuminate.Http.Request"
SYMFONY_REQUEST: Final = "Symfony.Component.HttpFoundation.Request"
BUILDER: Final = "Illuminate.Database.Query.Builder"
DBAL: Final = "Doctrine.DBAL.Connection"
WORDPRESS: Final = {"$wpdb": "*.wpdb"}
"""Variables of WordPress that every plug-in takes with ``global``."""
ELOQUENT: Final = "Illuminate.Database.Eloquent.Builder"
MODEL_QUERIES: Final = frozenset(
    {"newQuery", "newModelQuery", "query", "where", "whereIn", "with", "withCount", "withTrashed"}
)
"""Static methods with which a query for a Laravel model begins (``Order::query()``)."""
CONTROLLERS: Final = "App.Http.Controllers"
"""Where Laravel looks for a handler written as ``'UserController@show'``."""
RAW_QUERIES: Final = frozenset(
    {"whereRaw", "orWhereRaw", "selectRaw", "orderByRaw", "havingRaw", "groupByRaw", "fromQuery"}
)
"""Query methods a Laravel model passes on from a static call (``User::whereRaw``)."""


class PhpLowerer(TypedLowerer):
    """Lowers one PHP function, method or closure."""

    language: ClassVar = Language.PHP
    functions: ClassVar = frozenset(
        {"function_definition", "method_declaration", "anonymous_function", "arrow_function"}
    )
    identifiers: ClassVar = frozenset({"name"})
    trivia: ClassVar = frozenset(
        {"comment", "php_tag", "text", "text_interpolation", "empty_statement",
         "namespace_use_declaration", "function_definition", "const_declaration",
         "function_static_declaration", "goto_statement", "named_label_statement", "?>",
         "declare_statement"}
    )  # fmt: skip
    element_methods: ClassVar = frozenset({"each", "map", "filter", "flatMap", "reject"})
    returns: ClassVar = {
        ("", "request"): REQUEST,
        ("", "mysqli_connect"): "*.mysqli",
        ("PDO", "prepare"): "*.PDOStatement",
        ("mysqli", "prepare"): "*.mysqli_stmt",
        ("DB", "connection"): "Illuminate.Database.Connection",
        ("DB", "table"): BUILDER,
        ("Connection", "table"): BUILDER,
        ("Request", "file"): "Illuminate.Http.UploadedFile",
        ("FileBag", "get"): "Symfony.Component.HttpFoundation.File.UploadedFile",
        ("", "redirect"): "Illuminate.Routing.Redirector",
        ("", "response"): "Illuminate.Contracts.Routing.ResponseFactory",
        ("Request", "createFromGlobals"): SYMFONY_REQUEST,
        ("RequestStack", "getCurrentRequest"): SYMFONY_REQUEST,
        ("RequestStack", "getMainRequest"): SYMFONY_REQUEST,
        ("ManagerRegistry", "getConnection"): DBAL,
        ("EntityManagerInterface", "getConnection"): DBAL,
        ("EntityManager", "getConnection"): DBAL,
        ("ManagerRegistry", "getManager"): "Doctrine.ORM.EntityManagerInterface",
        ("EntityManagerInterface", "createQueryBuilder"): "Doctrine.ORM.QueryBuilder",
        ("EntityManager", "createQueryBuilder"): "Doctrine.ORM.QueryBuilder",
        ("Connection", "createQueryBuilder"): "Doctrine.DBAL.Query.QueryBuilder",
        ("ResponseInterface", "getBody"): "Psr.Http.Message.ResponseInterface.getBody",
    }  # fmt: skip
    chained: ClassVar = frozenset({BUILDER, ELOQUENT, "Doctrine.ORM.QueryBuilder",
                                   "Doctrine.DBAL.Query.QueryBuilder"})  # fmt: skip
    """Query builders: each of their methods returns the builder, or a value from the database."""

    # --- names and types ---------------------------------------------------------------------

    def read_shape(self, node: Node) -> Shape | None:  # noqa: PLR0911, PLR0912
        kind = node.type
        text = self.ctx.text
        field = node.child_by_field_name
        if kind == "variable_name":
            return self.variable_shape(text(node).lstrip("$"))
        if kind in {"name", "qualified_name", "relative_name"}:
            return Shape("name", None, text(node))
        if kind == "relative_scope":
            return Shape("super" if text(node) == "parent" else "self")
        if kind in {"member_access_expression", "nullsafe_member_access_expression"}:
            name = field("name")
            if name is None or name.type != "name":
                return None
            return Shape("member", field("object"), text(name))
        if kind == "scoped_property_access_expression":
            return Shape("member", field("scope"), text(field("name")).lstrip("$"))
        if kind == "class_constant_access_expression":
            parts = children(node)
            if len(parts) != 2 or text(parts[1]) == "class":
                return None
            return Shape("member", parts[0], text(parts[1]))
        if kind in {"member_call_expression", "nullsafe_member_call_expression"}:
            name, args = field("name"), children(field("arguments"), "argument")
            named = text(name) if name is not None and name.type == "name" else "(...)"
            return Shape("call", field("object"), named, args)
        if kind == "scoped_call_expression":
            name, args = field("name"), children(field("arguments"), "argument")
            named = text(name) if name is not None and name.type == "name" else "(...)"
            return Shape("call", field("scope"), named, args)
        if kind == "function_call_expression":
            function, args = field("function"), children(field("arguments"), "argument")
            if function is None or function.type not in {"name", "qualified_name"}:
                return None
            return Shape("call", None, text(function).rsplit("\\", 1)[-1], args)
        if kind == "object_creation_expression":
            made = child(node, "name", "qualified_name", "relative_scope")
            return Shape("new", None, text(made), children(child(node, "arguments"), "argument"))
        if kind == "subscript_expression":
            parts = children(node)
            key = self.constant_key(parts)
            if key:  # ``$row['name']`` is the member that ``['name' => ...]`` writes
                return Shape("member", parts[0], key)
            return Shape("index", parts[0], "", parts[1:]) if parts else None
        if kind == "cast_expression":
            return Shape("cast", field("value"), text(field("type")))
        if kind in {"parenthesized_expression", "error_suppression_expression", "argument",
                    "clone_expression", "by_ref", "variadic_unpacking"}:  # fmt: skip
            return Shape("wrap", next(reversed(children(node)), None))
        return Shape("text") if kind == "string" else None

    def constant_key(self, parts: list[Node]) -> str:
        """The key of ``$row['name']`` when it is written out and only the client can fill it."""
        if len(parts) != 2 or parts[1].type != "string":
            return ""
        key = self.ctx.text(parts[1]).strip("'")
        filled = self.ctx.text(parts[0])
        if filled == "$_SERVER" and SERVER_INPUT.match(key) is None:
            return ""
        if filled.startswith("$_FILES[") and key in UPLOAD_FACTS:
            return ""
        return key if KEY.fullmatch(key) else ""

    def any_element(self, place: Place) -> Place:
        """An array has named members too, so one of them unknown is the array itself."""
        return place

    def variable_shape(self, name: str) -> Shape:
        """A variable; PHP declares none, so the first use brings it into scope."""
        if name == SELF:
            return Shape("self")
        if self.variable(name) is None:
            self.local[name] = ""
        return Shape("name", None, name)

    def variable(self, name: str) -> str | None:
        """A closure sees the variables around it, a function none of those of the file."""
        run: TypedLowerer | None = self
        while run is not None:
            if name in run.local:
                return run.local[name]
            run = run.outer
        return None

    def qualify(self, written: str) -> str:
        """A class by its ``use`` import, else in the namespace of the file."""
        name = declared(written)
        if "." in name or name == CALLABLE:  # a name ``plain`` has read already
            return name
        if not name or name.lower() in PRIMITIVE - {"self", "static"}:
            return ""
        if name in {"self", "static"}:
            return self.owner_type()
        if name.startswith("\\"):
            dotted = name[1:].replace("\\", ".")
            return dotted if "." in dotted else f"*.{dotted}"
        head, slash, rest = name.partition("\\")
        below = f".{rest}".replace("\\", ".") if slash else ""
        if head in self.ctx.aliases:
            found = self.ctx.aliases[head] + below
        elif not slash and head in self.unit.short:
            return self.unit.short[head]
        else:
            found = ".".join(part for part in (self.unit.package, head) if part) + below
        return found if "." in found else f"*.{found}"

    def package_of(self, name: str) -> str | None:
        return self.qualify(name) or None if name[:1].isupper() or "\\" in name else None

    def spell(self, node: Node | None, depth: int = 0) -> str:
        return super().spell(node, depth).replace("\\", ".")

    def free_type(self, shape: Shape) -> str:
        written = self.unit.globals.get(f"{shape.name}()")
        return self.qualify(written) if written else self.returns.get(("", shape.name), "")

    def returns_own(self, owner: str, method: str) -> bool:
        """Whether a class of this file or a library class says what ``method`` returns."""
        facts = self.unit.classes.get(owner)
        own = facts is not None and method in facts.methods
        return own or (simple(owner), method) in self.returns

    def result_type(self, owner: str, method: str) -> str:
        if owner in self.chained:
            return owner
        if method in MODEL_QUERIES and not self.returns_own(owner, method):
            return ELOQUENT
        return super().result_type(owner, method)

    # --- calls -------------------------------------------------------------------------------

    def argument_name(self, node: Node) -> str:
        return self.ctx.text(node.child_by_field_name("name"))

    def free_call(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        """A function: one of the project keeps its name, any other is a library function."""
        own = f"{shape.name}()" in self.unit.globals
        name = shape.name.lower()
        if not own and name in WITH_CALLBACK and len(shape.args) > 1:
            return self.with_callback(node, name, shape, dest)
        first = self.inner(shape.args[0]) if shape.args else None
        if (
            name in {"isset", "empty"}
            and first is not None
            and first.type == INDEXED
            and (not self.constant_key(children(first)))
        ):
            return self.is_listed(node, first)
        args, named = self.arguments(shape.args), self.keywords(shape.args)
        if not own and name in {"sprintf", "printf"}:
            args = self.converted(node, args)
        if own:
            return self.emit_call(node, shape.name, args, dest=dest, kwargs=named)
        rule = FUNCTIONS.get(name)
        symbol = rule(self, args, shape.args) if rule is not None else name
        if symbol == NARROW:
            return self.emit_call(node, NARROW, args[:1], dest=dest)
        symbol = symbol or f"{name}.harmless"
        result = self.emit_call(node, shape.name, args, dest=dest, symbol=symbol, kwargs=named)
        self.fill(node, name, args)
        if name in ENDS_REQUEST:
            self.raise_(node, None)
        return result

    def converted(self, node: Node, args: tuple[Expr, ...]) -> tuple[Expr, ...]:
        """The arguments of ``sprintf``: what ``%d`` stands for is turned into a number."""
        first = args[0] if args else None
        if not isinstance(first, Const) or first.shape is None or len(first.shape) >= MAX_SHAPE:
            return args
        if any(isinstance(item, Op) and item.operator == "..." for item in args):
            return args
        kinds: dict[int, set[str]] = {}
        for _, kind, at in conversions(first.shape):
            kinds.setdefault(at, set()).add(kind)
        return tuple(
            self.emit_call(node, NARROW, (item,))
            if kinds.get(at) and kinds[at] <= NUMERIC_KINDS and not isinstance(item, Const)
            else item
            for at, item in enumerate(args)
        )

    def with_callback(self, node: Node, name: str, shape: Shape, dest: Place | None) -> Expr:
        """``array_map('intval', $ids)``: the function is called with each element."""
        at, over = WITH_CALLBACK[name]
        shape = shape._replace(args=self.in_order(shape.args, callback=at))
        given = self.inner(shape.args[at])
        if name == "array_map":
            mapped = self.mapped(node, given, shape.args[over:], dest)
            if mapped is not None:
                return mapped
        items = self.place_of(shape.args[over])
        called = self.other(given, None) if given.type in {"string", "encapsed_string"} else None
        if isinstance(called, Const) and (called.shape or "").isidentifier():
            function = str(called.shape).lower()
            element = self.any_element(items)
            result = self.emit_call(node, function, (element,), dest=dest, symbol=function)
            return result if name == "array_map" else items
        made = self.element_argument(given, items)
        return self.emit_call(node, name, (items, made), dest=dest, symbol=name)

    def in_order(self, args: Sequence[Node], callback: int) -> list[Node]:
        """The function and the array of a call, also when they are given by name."""
        named = {name: arg for arg in args if (name := self.argument_name(arg))}
        found = [arg for arg in args if not self.argument_name(arg)]
        names = ("callback", "array") if callback == 0 else ("array", "callback")
        found.extend(named[name] for name in names if name in named)
        return found if len(found) == len(args) else list(args)

    def elements_for(self, given: Node, arrays: Sequence[Node]) -> list[tuple[str, Expr]]:
        """What each parameter of the function ``given`` holds of the elements of ``arrays``.

        ``fn(...$rest)`` takes all that are left, and ``...$arrays`` can stand for any of them.
        """
        elements: list[Expr] = [self.any_element(self.place_of(array)) for array in arrays]
        spread = [child(array, "variadic_unpacking") is not None for array in arrays]
        first = spread.index(True) if True in spread else len(arrays)
        found: list[tuple[str, Expr]] = []
        for at, param in enumerate(children(given.child_by_field_name("parameters"))):
            if param.type not in {"simple_parameter", "variadic_parameter"}:
                continue
            taken = elements[at : at + 1] if at < first else elements[first:]
            if param.type == "variadic_parameter":
                taken = elements[min(at, first) :]
            if taken:
                value = taken[0]
                if len(taken) > 1 or param.type == "variadic_parameter":
                    value = Op(operator="[]", style="collection", operands=tuple(taken))
                found.append((self.ctx.text(param.child_by_field_name("name")).lstrip("$"), value))
        return found

    def mapped(
        self, node: Node, given: Node, arrays: Sequence[Node], dest: Place | None
    ) -> Expr | None:
        """The array of what ``given`` returns for the elements of ``arrays``.

        ``None`` when it is neither written here, held by a variable nor named with ``name(...)``
        or ``[$object, 'name']``.
        """
        if given.type in CLOSURES:
            elements = self.elements_for(given, arrays)
            params = [name for name, _ in elements]
            # a parameter hides the variable of the same name, which keeps its value
            hidden = [
                (Place(base=n), self.b.temp()) for n in params if self.variable(n) is not None
            ]
            for place, kept in hidden:
                self.assign(kept, place, given)
            for name, element in elements:
                self.assign(Place(base=name), element, given)
            result = self.b.temp()
            self.lambda_value(given, elements=tuple(params), result=result)
            for place, kept in hidden:
                self.assign(place, kept, given)
            return result
        shape = self.shape(given)
        reference = child(given.child_by_field_name("arguments"), "variadic_placeholder")
        called = self.ctx.text(given).lstrip("$")
        written_here = f"{self.scope}.{called}".lstrip(".") in self.unit.taken
        if given.type == "variable_name" and (written_here or self.is_callable(given)):
            return self.call_held(node, called, tuple(map(self.argument, arrays)), dest)
        pair = [self.inner(item) for item in children(given)]
        if given.type == "array_creation_expression" and len(pair) == 2:  # ``[$this, 'clean']``
            owner, method = pair[0], self.ctx.text(pair[1]).strip("'\"")
            if owner.type == "class_constant_access_expression":  # ``Order::class``
                owner = children(owner)[0]
            if owner.type != "string" and pair[1].type == "string" and method.isidentifier():
                return self.call(node, Shape("call", owner, method, arrays), dest)
        if reference is not None and shape is not None:
            return self.call(node, shape._replace(args=tuple(arrays)), dest)
        return None

    def call_held(self, node: Node, name: str, args: tuple[Expr, ...], dest: Place | None) -> Expr:
        """``$clean($id)``: what the function returns, or any other the variable can hold."""
        result = self.emit_call(node, name, args, dest=dest)
        if f"{self.scope}.{name}".lstrip(".") not in self.unit.reassigned:
            return result
        other = self.emit_call(node, "(...)", args)
        return Op(operator="?:", style="bool", operands=(result, other))

    def rewrite(
        self, symbol: str | None, shape: Shape, args: tuple[Expr, ...], receiver: Place | None
    ) -> tuple[str | None, tuple[Expr, ...]]:
        """What a call of a method or constructor runs, where its arguments decide it."""
        if receiver is None and shape.node is not None and shape.name in RAW_QUERIES:
            return f"{BUILDER}.{shape.name}", args  # a model passes them on to its query builder
        if symbol == "Symfony.Component.Process.Process":
            return symbol, command_line(args)
        if shape.name in XML_READERS and not self.mentions(shape.args, EXTERNAL_ENTITIES):
            owner = (symbol or "").rpartition(".")[0]
            if owner in {"*.DOMDocument", "*.XMLReader"}:
                return f"{symbol}.harmless", args
        return symbol, args

    def mentions(self, nodes: Sequence[Node], wanted: re.Pattern[str]) -> bool:
        """Whether the text of an argument has an option."""
        return any(wanted.search(self.ctx.text(node)) for node in nodes)

    def call(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        if shape.node is not None and self.ctx.text(shape.node).rpartition("\\")[2] == "Route":
            return self.route(node, shape)
        if shape.name == "__construct" and shape.node is not None:
            args = self.arguments(shape.args)
            symbol = self.super_type() or None
            return self.emit_call(node, SUPER, args, discard=True, symbol=symbol)
        return super().call(node, shape, dest)

    def route(self, node: Node, shape: Shape) -> Expr:
        """``Route::get('/orders/{id}', [Orders::class, 'show'])`` of Laravel."""
        args = tuple(
            self.argument(item) if index == 0 else self.element_or_handler(item)
            for index, item in enumerate(shape.args)
        )
        return self.emit_call(node, f"Route.{shape.name}", args)

    def fill(self, node: Node, name: str, args: tuple[Expr, ...]) -> None:
        """Functions that write to a variable they are given."""
        if name == "array_push" and args and isinstance(args[0], Place):
            held = some_member(args[0])
            for value in args[1:]:
                self.assign(held, value, node)
        source, target = FILLS.get(name, (0, 0))
        if target and len(args) > target:
            filled = args[target]
            if isinstance(filled, Place):
                self.assign(filled, args[source], node)

    def construct(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        made = child(node, "anonymous_class")
        if made is not None:
            self._inner += 1
            name = f"{self.scope}.<anonymous{self._inner}>".lstrip(".")
            collect_class(self.unit, made, name, self)
            args = self.arguments(children(child(made, "arguments"), "argument"))
            return self.emit_call(node, "new class", args, dest=dest)
        if not shape.name:  # ``new $name``
            return const_of("other")
        args = self.arguments(shape.args)
        name = shape.name.lstrip("\\").replace("\\", ".")
        symbol, args = self.rewrite(self.qualify(shape.name), shape, args, None)
        named = self.keywords(shape.args)
        return self.emit_call(node, f"new {name}", args, dest=dest, symbol=symbol, kwargs=named)

    def argument(self, node: Node) -> Expr:
        value = self.expr(node)
        if child(node, "variadic_unpacking") is None:
            return value
        return Op(operator="...", style="collection", operands=(value,))

    def subscript(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        """``$_SERVER`` and ``$_FILES`` hold what the server set next to what the client sent."""
        if shape.node is not None and shape.args:
            of, key = self.ctx.text(shape.node), self.ctx.text(shape.args[0]).strip("'\"")
            if of == "$_SERVER" and not key.startswith("$") and SERVER_INPUT.match(key) is None:
                return const_of("other")
            if of.startswith("$_FILES[") and key in UPLOAD_FACTS:
                return const_of("other")
        return super().subscript(node, shape, dest)

    def inner(self, node: Node) -> Node:
        """An argument without the nodes around it."""
        while node.type in WRAPPED and node.named_children:
            node = node.named_children[-1]  # behind the name of the argument, if it has one
        return node

    def lambda_names(self, node: Node) -> tuple[str, ...]:
        node = self.inner(node)
        if node.type not in CLOSURES:
            return ()
        return tuple(
            self.ctx.text(param.child_by_field_name("name")).lstrip("$")
            for param in children(node.child_by_field_name("parameters"))
        )[:1]

    def element_argument(self, node: Node, receiver: Place) -> Expr:
        return super().element_argument(self.inner(node), receiver)

    # --- expressions without a shape ---------------------------------------------------------

    def other(self, node: Node, dest: Place | None) -> Expr:  # noqa: PLR0911, PLR0912
        kind = node.type
        field = node.child_by_field_name
        if kind in {"string", "nowdoc"}:
            text = "".join(map(self.ctx.text, children(node, *TEXT_PARTS)))
            return const_of("str", self.ctx.shape(text))
        if kind in {"encapsed_string", "heredoc", "shell_command_expression"}:
            value = self.interpolated(field("value") or node)
            if kind != "shell_command_expression":
                return value
            return self.emit_call(node, "shell_exec", (value,), dest=dest, symbol="shell_exec")
        if kind in {"integer", "float", "boolean", "null"}:
            return const_of({"boolean": "bool", "null": "none"}.get(kind, "int"))
        if kind == "binary_expression":
            return self.operation(node)
        if kind in {"unary_op_expression", "update_expression"}:
            return self.unary(node)
        if kind == "conditional_expression":
            condition = self.value(field("condition"))
            if field("body") is None:  # ``$a ?: $b``
                operands = (condition, self.value(field("alternative")))
                return Op(operator="?:", style="bool", operands=operands)
            return self.choice([field("body"), field("alternative")])
        if kind in {"assignment_expression", "reference_assignment_expression"}:
            return self.assignment(node)
        if kind == "augmented_assignment_expression":
            return self.augmented(node)
        if kind == "array_creation_expression":
            return self.array(node)
        if kind in CLOSURES:
            return self.lambda_value(node)
        if kind == "match_expression":
            return self.match(node)
        if kind == "print_intrinsic":
            args = tuple(self.expr(part) for part in children(node))
            self.emit_call(node, "print", args, discard=True, symbol="print")
            return const_of("int")
        if kind in INCLUDES:
            args = tuple(self.expr(part) for part in children(node))
            text = kind.removesuffix("_expression")
            return self.emit_call(node, text, args, dest=dest, symbol="include")
        if kind == "throw_expression":
            self.raise_(node, child(node))
            return const_of("none")
        if kind == "sequence_expression":
            values = [self.expr(part) for part in children(node)]
            return values[-1] if values else const_of("other")
        if kind == "yield_expression":
            return self.collection(children(child(node, "array_element_initializer")))
        if kind == "function_call_expression":  # a function held by a variable
            args = self.arguments(children(field("arguments"), "argument"))
            place = self.place_of(field("function"))
            if not self.is_callable(field("function")):
                self.emit_call(
                    node, "call_user_func", (place,), discard=True, symbol="call_user_func"
                )
            return self.call_held(node, place.text[:200], args, dest)
        if kind == "dynamic_variable_name":
            return const_of("other")
        if kind == "class_constant_access_expression":
            return const_of("other")
        return unknown(node, self.ctx, self.identifiers, kind)

    def is_callable(self, node: Node | None) -> bool:
        """Whether a value that is called is a function object, not text that names a function."""
        if node is None or node.type not in {"variable_name", INDEXED}:
            return True  # what a call returns, or a property a constructor set
        return simple(self.type_of(node)) in {"Closure", CALLABLE}

    def is_listed(self, node: Node, listed: Node) -> Expr:
        """``isset($allowed[$key])`` says whether the key is one of the listed ones."""
        base, *index = children(listed)
        args = tuple(self.expr(part) for part in index)
        text = f"{self.spell(base)}.__contains__"
        return self.emit_call(node, text, args, receiver=self.place_of(base))

    def interpolated(self, node: Node) -> Expr:
        """A string with variables in it."""
        operands: list[Expr] = []
        for part in children(node):
            if part.type in TEXT_PARTS:
                operands.append(const_of("str", self.ctx.shape(self.ctx.text(part))))
            elif part.type not in {"heredoc_start", "heredoc_end"}:
                operands.append(self.expr(part))
        if all(isinstance(value, Const) for value in operands):
            text = "".join(v.shape or "" for v in operands if isinstance(v, Const))
            return const_of("str", self.ctx.shape(text))
        return Op(operator='"', style="fstring", operands=tuple(operands))

    def operation(self, node: Node) -> Expr:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        operator = self.ctx.text(node.child_by_field_name("operator"))
        if operator == "instanceof":
            return Op(operator="==", style="compare", operands=(self.value(left),))
        if operator == "??":
            return self.choice([left, right])
        return self.binary(operator, self.value(left), self.value(right), plus=".")

    def assignment(self, node: Node) -> Expr:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or right is None:
            return unknown(node, self.ctx, self.identifiers, "assignment")
        if left.type in {"list_literal", "array_creation_expression"}:
            value = self.place_of(right)
            self.destructure(left, value, node)
            return value
        if left.type == "variable_name":
            name = self.ctx.text(left).lstrip("$")
            held = self.type_of(right)
            full = f"{self.scope}.{name}".lstrip(".")
            if full in self.unit.taken or self.variable(name) is not None:
                self.unit.reassigned.add(full)
            if self.inner(right).type in CLOSURES:  # known by the name of its variable
                made = self.lambda_value(right, qualname=f"{self.scope}.{name}".lstrip("."))
                self.assign(self.place_of(left), made, node)
            else:
                self.store(right, self.place_of(left), node)
            self.local[name] = held or self.local.get(name, "")
            if not self.scope and self.local[name]:
                self.unit.globals.setdefault(f"${name}", self.local[name])
            written = self.made_type(right)
            if written:
                self.b.annotations.setdefault(name, plain(written)[:300])
            return Place(base=name)
        target = self.target(left)
        self.store(right, target, node)
        return target

    def destructure(self, pattern: Node, value: Place, node: Node) -> None:
        """``[$a, 'k' => $b] = $value``: each name takes an element."""
        element = self.any_element(value)
        for part in children(pattern):
            inner = children(part)[-1] if part.type == "array_element_initializer" else part
            if inner.type == "variable_name":
                self.assign(self.place_of(inner), element, node)
            elif inner.type in {"list_literal", "array_creation_expression"}:
                self.destructure(inner, element, node)

    def augmented(self, node: Node) -> Expr:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        operator = self.ctx.text(node.child_by_field_name("operator")).removesuffix("=")
        if left is None or right is None:
            return unknown(node, self.ctx, self.identifiers, "augmented")
        target = self.target(left)
        value = self.expr(right)
        if operator == "??":
            self.assign(target, Op(operator="?:", style="bool", operands=(target, value)), node)
        else:
            self.assign(target, self.binary(operator, target, value, plus="."), node)
        return target

    def target(self, node: Node) -> Place:
        """The place an assignment writes."""
        parts = children(node)
        if node.type == INDEXED and not self.constant_key(parts):
            for index in parts[1:]:
                self.expr(index)
            return some_member(self.place_of(parts[0]))
        return self.place_of(node)

    def array(self, node: Node) -> Expr:
        """An array; ``[Orders::class, 'show']`` is the method it names."""
        items = children(node, "array_element_initializer")
        handler = self.handler(items)
        if handler is not None:
            return handler
        operands: list[Expr] = []
        for item in items:
            parts = children(item)
            if len(parts) == 2:
                key = self.expr(parts[0])
                named = (key.shape or "") if isinstance(key, Const) else ""
                operands.append(self.pair(named, self.expr(parts[1])))
            elif parts:
                operands.append(self.expr(parts[0]))
        keyed = any(isinstance(o, Op) and o.operator == "pair" for o in operands)
        operator = "object" if keyed else "array"
        return Op(operator=operator, style="collection", operands=tuple(operands))

    def handler(self, items: list[Node]) -> Place | None:
        if len(items) != 2:
            return None
        first, second = child(items[0]), child(items[1])
        if first is None or second is None or second.type not in {"string", "encapsed_string"}:
            return None
        method = self.ctx.text(second).strip("'\"")
        held = self.class_named(first) if method.isidentifier() else None
        return with_step(held, f".{method}", self.ctx) if held is not None else None

    def class_named(self, node: Node) -> Place | None:
        """The class ``Orders::class`` names."""
        written = self.ctx.text(node)
        if node.type != "class_constant_access_expression" or not written.endswith("::class"):
            return None
        names = written.removesuffix("::class").lstrip("\\").split("\\")
        return Place(base=names[0], steps=tuple(f".{name}" for name in names[1:]))

    def element_or_handler(self, node: Node) -> Expr:
        """The last argument of a route: a class that is called, or ``'Orders@show'``."""
        inner = self.inner(node)
        held = self.class_named(inner)
        if held is not None:
            return with_step(held, ".__invoke", self.ctx)
        value = self.expr(node)
        name, at, method = (
            (value.shape or "").partition("@") if isinstance(value, Const) else ("",) * 3
        )
        if not at or not method.isidentifier():
            return value
        names = [*CONTROLLERS.split("."), *name.split("\\"), method]
        return Place(base=names[0], steps=tuple(f".{part}" for part in names[1:]))

    def match(self, node: Node) -> Expr:
        self.value(node.child_by_field_name("condition"))
        arms = children(node.child_by_field_name("body"))
        return self.choice([arm.child_by_field_name("return_expression") for arm in arms])

    # --- statements --------------------------------------------------------------------------

    def statement(self, node: Node) -> None:
        handler = _STATEMENTS.get(node.type)
        if handler is not None:
            handler(self, node)
        elif node.type not in self.trivia and node.type not in CLASS_NODES:
            self.unmodelled(node)

    def inside(self, node: Node) -> None:
        """The statements of a block."""
        self.statements(children(node))

    def while_statement(self, node: Node) -> None:
        self.loop(
            node,
            lambda: self.evaluate(node.child_by_field_name("condition")),
            lambda: self.block(node.child_by_field_name("body")),
        )

    def take_globals(self, node: Node) -> None:
        """``global $db;`` brings a variable of a file into scope, with the type it has here."""
        for item in children(node, "variable_name"):
            written = self.ctx.text(item)
            self.local[written.lstrip("$")] = WORDPRESS.get(written) or self.unit.globals.get(
                written, ""
            )

    def expression_statement(self, node: Node) -> None:
        """An expression; after ``<?=`` its value is written to the page."""
        before = node.prev_sibling
        if before is not None and before.type == "text_interpolation":
            before = (before.children or [before])[-1]
        inner = child(node)
        if inner is None:
            return
        value = self.expr(inner)
        if before is not None and before.type == "php_tag" and self.ctx.text(before) == "<?=":
            self.emit_call(node, "echo", (value,), discard=True, symbol="echo")

    def echo(self, node: Node) -> None:
        parts = children(node)
        if len(parts) == 1 and parts[0].type == "sequence_expression":
            parts = children(parts[0])
        args = tuple(self.expr(part) for part in parts)
        self.emit_call(node, "echo", args, discard=True, symbol="echo")

    def leave(self, node: Node) -> None:
        """``exit($text)`` prints the text and ends the script."""
        args = tuple(self.expr(part) for part in children(node))
        if args:
            self.emit_call(node, "exit", args, discard=True, symbol="exit")
        self.raise_(node, None)

    def evaluate(self, node: Node | None) -> None:
        """An expression whose value is not used."""
        if node is not None:
            self.expr(node)

    def block(self, node: Node | None) -> None:
        """A statement that may be missing."""
        if node is not None and node.type not in self.trivia:
            self.statement(node)

    def if_statement(self, node: Node) -> None:
        others = node.children_by_field_name("alternative")

        def otherwise(rest: list[Node]) -> None:
            if not rest:
                return
            part = rest[0]
            if part.type == "else_if_clause":
                self.branch(
                    part,
                    self.value(part.child_by_field_name("condition")),
                    lambda: self.block(part.child_by_field_name("body")),
                    lambda: otherwise(rest[1:]),
                )
            else:
                self.block(part.child_by_field_name("body"))

        self.branch(
            node,
            self.value(node.child_by_field_name("condition")),
            lambda: self.block(node.child_by_field_name("body")),
            lambda: otherwise(others),
        )

    def do_statement(self, node: Node) -> None:
        def body() -> None:
            self.block(node.child_by_field_name("body"))
            self.evaluate(node.child_by_field_name("condition"))

        self.loop(node, None, body)

    def for_statement(self, node: Node) -> None:
        self.evaluate(node.child_by_field_name("initialize"))

        def body() -> None:
            for part in node.children_by_field_name("body"):
                self.block(part)
            self.evaluate(node.child_by_field_name("update"))

        self.loop(node, lambda: self.evaluate(node.child_by_field_name("condition")), body)

    def for_each(self, node: Node) -> None:
        parts = [p for p in children(node) if p != node.child_by_field_name("body")]
        items = self.place_of(parts[0]) if parts else self.b.temp()
        names = children(parts[1]) if len(parts) > 1 and parts[1].type == "pair" else parts[1:]
        taken = names[-1] if names else None
        key = names[0] if len(names) > 1 and items.base in SUPERGLOBALS else None
        while taken is not None and taken.type == "by_ref":
            taken = child(taken)

        def body() -> None:
            element = self.any_element(items)
            if key is not None:
                self.assign(self.place_of(key), element, node)
            if taken is not None and taken.type == "list_literal":
                self.destructure(taken, element, node)
            elif taken is not None:
                self.assign(self.place_of(taken), element, node)
            self.block(node.child_by_field_name("body"))

        self.loop(node, None, body)

    def switch(self, node: Node) -> None:
        self.evaluate(node.child_by_field_name("condition"))
        listed = children(node.child_by_field_name("body"), "case_statement", "default_statement")

        def arm(case: Node) -> Callable[[], None]:
            value = case.child_by_field_name("value")
            return lambda: self.statements([c for c in children(case) if c != value])

        complete = any(case.type == "default_statement" for case in listed)
        self.cases([arm(case) for case in listed], falls=True, complete=complete)

    def try_statement(self, node: Node) -> None:
        def caught(clause: Node) -> Callable[[], None]:
            def run() -> None:
                name = clause.child_by_field_name("name")
                if name is not None:
                    self.assign(self.place_of(name), const_of("other"), clause)
                self.block(clause.child_by_field_name("body"))

            return run

        final = child(node, "finally_clause")
        self.attempt(
            lambda: self.block(node.child_by_field_name("body")),
            [caught(clause) for clause in children(node, "catch_clause")],
            (lambda: self.block(final.child_by_field_name("body"))) if final is not None else None,
        )

    # --- functions ---------------------------------------------------------------------------

    def return_type(self, node: Node) -> str | None:
        written = plain(self.ctx.text(node.child_by_field_name("return_type")))
        return (self.owner or None) if written in {"self", "static"} else (written or None)

    def signature(self, node: Node) -> tuple[IRParam, ...]:
        params: list[IRParam] = []
        for param in children(
            node.child_by_field_name("parameters"),
            "simple_parameter",
            "variadic_parameter",
            "property_promotion_parameter",
        ):
            name = self.ctx.text(param.child_by_field_name("name")).lstrip("$&")
            written = self.ctx.text(param.child_by_field_name("type"))
            self.local[name] = self.qualify(written) if written else ""
            params.append(
                IRParam(
                    name=name,
                    annotation=plain(written)[:300] or None,
                    default=self.ctx.clip(param.child_by_field_name("default_value")),
                    decorators=attributes(self.unit, param),
                    rest=param.type == "variadic_parameter",
                    position=len(params),
                )
            )
        return tuple(params)

    def body(self, node: Node) -> None:
        for param in children(
            node.child_by_field_name("parameters"), "simple_parameter", "variadic_parameter"
        ):
            if self.is_numeric(self.ctx.text(param.child_by_field_name("type"))):
                # PHP converts what is passed for ``int $id``, or refuses the call
                given = Place(base=self.ctx.text(param.child_by_field_name("name")).lstrip("$&"))
                self.narrow_into(given, given, param)
        for param in children(
            node.child_by_field_name("parameters"), "property_promotion_parameter"
        ):
            name = self.ctx.text(param.child_by_field_name("name")).lstrip("$")
            field = Place(base=SELF, steps=(f".{name}",))
            self.b.emit(Assign(target=field, value=Place(base=name), location=self.ctx.loc(param)))
        body = node.child_by_field_name("body")
        if body is None:
            return
        if node.type == "arrow_function":
            self.give_back(node, body)
            return
        self.statements(children(body))


_STATEMENTS: Final[dict[str, Callable[[PhpLowerer, Node], object]]] = {
    "compound_statement": PhpLowerer.inside,
    "colon_block": PhpLowerer.inside,
    "namespace_definition": lambda lowerer, node: lowerer.statements(
        children(node.child_by_field_name("body"))
    ),
    "expression_statement": PhpLowerer.expression_statement,
    "echo_statement": PhpLowerer.echo,
    "exit_statement": PhpLowerer.leave,
    "return_statement": lambda lowerer, node: lowerer.give_back(node, child(node)),
    "if_statement": PhpLowerer.if_statement,
    "while_statement": PhpLowerer.while_statement,
    "do_statement": PhpLowerer.do_statement,
    "for_statement": PhpLowerer.for_statement,
    "foreach_statement": PhpLowerer.for_each,
    "switch_statement": PhpLowerer.switch,
    "try_statement": PhpLowerer.try_statement,
    "break_statement": lambda lowerer, _: lowerer.jump(1),
    "continue_statement": lambda lowerer, _: lowerer.jump(0),
    "global_declaration": PhpLowerer.take_globals,
    "unset_statement": lambda *_: None,
}
"""How each statement is lowered, by its node type."""


def _header(lowerer: PhpLowerer, args: tuple[Expr, ...], _: Sequence[Node]) -> str:
    """Only a ``Location`` sends the browser somewhere; PHP refuses a line break in a header."""
    first = next(iter(args), None)
    leading = first.operands[0] if isinstance(first, Op) and first.operands else first
    text = (leading.shape or "") if isinstance(leading, Const) else ""
    return "header" if text.lower().startswith("location") else ""


def _filter(lowerer: PhpLowerer, args: tuple[Expr, ...], nodes: Sequence[Node]) -> str:
    if lowerer.mentions(nodes, CHECKED_FILTERS):
        return NARROW
    return "htmlspecialchars" if lowerer.mentions(nodes, ESCAPING_FILTERS) else "filter_var"


def _filter_input(lowerer: PhpLowerer, args: tuple[Expr, ...], nodes: Sequence[Node]) -> str:
    checked = lowerer.mentions(nodes, CHECKED_FILTERS)
    if checked or not lowerer.mentions(nodes[:1], re.compile("INPUT_(?:GET|POST|COOKIE|SERVER)")):
        return ""
    escaped = lowerer.mentions(nodes, ESCAPING_FILTERS)
    return "filter_input.escaped" if escaped else "filter_input"


def _unserialize(lowerer: PhpLowerer, args: tuple[Expr, ...], nodes: Sequence[Node]) -> str:
    closed = re.compile(r"allowed_classes['\"]\s*=>\s*(?:false|\[\s*\])", re.IGNORECASE)
    return "" if lowerer.mentions(nodes, closed) else "unserialize"


def _curl_setopt(lowerer: PhpLowerer, args: tuple[Expr, ...], nodes: Sequence[Node]) -> str:
    return "curl_setopt" if lowerer.mentions(nodes[1:2], re.compile(r"\bCURLOPT_URL\b")) else ""


def _file_get_contents(lowerer: PhpLowerer, args: tuple[Expr, ...], _: Sequence[Node]) -> str:
    first = next(iter(args), None)
    body = isinstance(first, Const) and first.shape == "php://input"
    return "file_get_contents.input" if body else "file_get_contents"


def _pg_query(lowerer: PhpLowerer, args: tuple[Expr, ...], _: Sequence[Node]) -> str:
    return "pg_query" if len(args) > 1 else "pg_query.default"


def _simplexml(lowerer: PhpLowerer, args: tuple[Expr, ...], nodes: Sequence[Node]) -> str:
    return "simplexml_load_string" if lowerer.mentions(nodes, EXTERNAL_ENTITIES) else ""


def _request(lowerer: PhpLowerer, args: tuple[Expr, ...], _: Sequence[Node]) -> str:
    return "request.value" if args else "request"


Rule = Callable[[PhpLowerer, tuple[Expr, ...], Sequence[Node]], str]
FUNCTIONS: Final[dict[str, Rule]] = {
    "header": _header,
    "filter_var": _filter,
    "filter_input": _filter_input,
    "unserialize": _unserialize,
    "curl_setopt": _curl_setopt,
    "die": lambda *_: "exit",
    "file_get_contents": _file_get_contents,
    "pg_query": _pg_query,
    "request": _request,
    "simplexml_load_string": _simplexml,
}
"""Functions whose arguments say which library function the catalogue means, or none (empty)."""


def some_member(place: Place) -> Place:
    """The place ``$list[] = $x`` and ``$row[$key] = $x`` write: any member of the array."""
    return place.model_copy(update={"truncated": True})


def declared(written: str) -> str:
    """The first type of a declaration, without ``?`` and ``|null``."""
    options = [part.strip().lstrip("?") for part in written.split("|")]
    return next((part for part in options if part and part.lower() != "null"), "")


def plain(written: str) -> str:
    """A type as a dotted name."""
    return declared(written).lstrip("\\").replace("\\", ".")


def documented(unit: Unit, member: Node) -> str:
    """The type a ``@var`` comment gives a property."""
    before = member.prev_named_sibling
    found = VAR.search(unit.ctx.text(before)) if before is not None else None
    return declared(found["type"]) if found is not None else ""


def read_constructor(unit: Unit, facts: ClassFacts, node: Node) -> None:
    """The types of properties without one, from ``$this->db = $db`` and ``= new PDO()``."""
    text = unit.ctx.text
    given = {
        text(param.child_by_field_name("name")): declared(text(param.child_by_field_name("type")))
        for param in children(node.child_by_field_name("parameters"), "simple_parameter")
    }
    for param in children(node.child_by_field_name("parameters"), "property_promotion_parameter"):
        named = text(param.child_by_field_name("name")).lstrip("$")
        facts.fields[named] = declared(text(param.child_by_field_name("type")))
    for statement in children(node.child_by_field_name("body"), "expression_statement"):
        made = child(statement, "assignment_expression")
        target = made.child_by_field_name("left") if made is not None else None
        value = made.child_by_field_name("right") if made is not None else None
        if target is None or value is None or target.type != "member_access_expression":
            continue
        name = text(target.child_by_field_name("name"))
        if text(target.child_by_field_name("object")) != "$this" or facts.fields.get(name):
            continue
        written = given.get(text(value), "")
        if value.type == "object_creation_expression":
            written = text(child(value, "name", "qualified_name"))
        facts.fields[name] = written


def attributes(unit: Unit, node: Node) -> tuple[str, ...]:
    """The ``#[...]`` attributes of a declaration."""
    return tuple(
        unit.ctx.text(item).lstrip("\\")[:512]
        for group in children(node.child_by_field_name("attributes"), "attribute_group")
        for item in children(group, "attribute")
    )


def collect_bases(unit: Unit, facts: ClassFacts, node: Node) -> None:
    """The class and the interfaces a class names."""
    text = unit.ctx.text
    for clause in children(node, "base_clause", "class_interface_clause"):
        for item in children(clause):
            written = text(item)
            if written.startswith("\\") and "\\" not in written[1:]:
                unit.ctx.aliases.setdefault(written[1:], written[1:])  # a class of no namespace
            facts.bases.append(plain(written))


def collect_class(unit: Unit, node: Node, name: str, outer: PhpLowerer | None = None) -> None:
    """Register a class, trait, interface or enum and queue its methods."""
    text = unit.ctx.text
    facts = unit.facts(name)
    if node.type == "enum_declaration":
        facts.bases.append("Enum")
    collect_bases(unit, facts, node)
    methods: list[Pending] = []
    for member in children(node.child_by_field_name("body")):
        if member.type == "use_declaration":
            facts.bases.extend(plain(text(i)) for i in children(member, "name", "qualified_name"))
        elif member.type == "property_declaration":
            written = declared(text(member.child_by_field_name("type"))) or documented(unit, member)
            for item in children(member, "property_element"):
                facts.fields[text(item.child_by_field_name("name")).lstrip("$")] = written
        elif member.type == "method_declaration":
            methods.extend(collect_method(unit, facts, member))
    for pending in methods:
        if pending.name == CONSTRUCTOR:
            read_constructor(unit, facts, pending.node)
        if outer is not None:
            outer.queue_inner(pending)
        else:
            pending.qualname = unit.unique(pending.qualname)
            unit.queue.append(pending)


def collect_method(unit: Unit, facts: ClassFacts, member: Node) -> list[Pending]:
    """Register one method; one without a body is only declared."""
    text = unit.ctx.text
    modifiers = {text(item) for item in children(member) if item.type.endswith("_modifier")}
    named = text(member.child_by_field_name("name"))
    method = CONSTRUCTOR if named == "__construct" else named
    written = declared(text(member.child_by_field_name("return_type")))
    facts.methods.setdefault(method, facts.name if written in {"self", "static"} else written)
    if member.child_by_field_name("body") is None:
        facts.abstract.append(method)
        return []
    called = not named.startswith("__") or named == "__invoke"
    return [
        Pending(
            member,
            f"{facts.name}.{method}",
            method,
            owner=facts.name,
            decorators=attributes(unit, member),
            hidden=not called or not modifiers.isdisjoint({"private", "protected"}),
        )
    ]


class PhpLowering(TypedLowering):
    """Lowers a parsed PHP file."""

    language: ClassVar[Language] = Language.PHP
    lowerer: ClassVar = PhpLowerer

    def collect(self, unit: Unit, root: Node) -> None:
        """The namespace, the imports, then the classes and functions of the file."""
        ctx = unit.ctx
        ctx.aliases, ctx.imports = {}, []
        plain_names = _names_of_no_namespace(ctx, root)
        for ref in ctx.symbols.imports:
            if ref.bound:
                known = ref.module == ref.imported and ref.imported in plain_names
                module = "" if known else ref.module.strip("\\").replace("\\", ".")
                target = ".".join(part for part in (module, ref.imported) if part)
                ctx.aliases[ref.bound] = target
                ctx.imports.append(IRImport(bound=ref.bound, module=module, member=ref.imported))
        found: list[Node] = []
        for node in children(root):
            if node.type == "namespace_definition":
                name = ctx.text(node.child_by_field_name("name")).replace("\\", ".")
                unit.package = unit.package or name
                found.extend(children(node.child_by_field_name("body")))
            else:
                found.append(node)
        for node in _declarations(found):
            name = ctx.text(node.child_by_field_name("name"))
            if node.type in CLASS_NODES:
                unit.facts(name)
            else:
                written = ctx.text(node.child_by_field_name("return_type"))
                unit.globals[f"{name}()"] = declared(written)
        for node in _declarations(found):
            name = ctx.text(node.child_by_field_name("name"))
            if node.type in CLASS_NODES:
                collect_class(unit, node, name)
            else:
                unit.queue.append(Pending(node, unit.unique(name), name))


def _names_of_no_namespace(ctx: Context, root: Node) -> set[str]:
    r"""What ``use PDO;`` names: the import table gives it the form of ``use PDO\PDO;``."""
    scopes = [root, *(child(n, "compound_statement") for n in children(root))]
    return {
        ctx.text(clause.named_children[0]).lstrip("\\")
        for scope in scopes
        for use in children(scope, "namespace_use_declaration")
        for clause in children(use, "namespace_use_clause")
        if clause.named_children
    }


def _declarations(nodes: list[Node]) -> list[Node]:
    """The classes and functions among ``nodes``, also inside ``if (!function_exists(...))``."""
    found = []
    for node in nodes:
        if node.type in {*CLASS_NODES, "function_definition"}:
            found.append(node)
        elif node.type == "if_statement":
            found.extend(_declarations(children(node.child_by_field_name("body"))))
    return found


__all__ = ["PhpLowering"]
