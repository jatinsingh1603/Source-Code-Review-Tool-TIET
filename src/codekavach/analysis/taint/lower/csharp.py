"""The C# lowering (E17-01).

Owning epic: E17. Classes, structs, records, interfaces and enums with their methods, constructors
(also the ones written after the class name), properties, field initialisers and local functions;
top-level statements; local variables, assignment, calls, ``new`` with initialisers, lambdas, query
expressions, interpolated strings, ``if`` with patterns, ``switch`` in both forms, the loops,
``using``, ``try`` and ``return``. Everything else is ``Unknown``.

A ``using`` names a namespace and not a class, so a type that the file does not declare is written
``*.SqlCommand``, unless an alias or a full name says where it is. A property is a field: writing
one that runs something (``command.CommandText = sql``) is a call of ``set_CommandText`` as well.
Methods that a library adds to another class (``FromSqlRaw`` of Entity Framework, ``Query`` of
Dapper) are named after the class that defines them. A controller has the members of its base class
(``Request``, ``Response``) without declaring them.
"""

import re
from collections.abc import Callable, Mapping, Sequence
from typing import ClassVar, Final

from tree_sitter import Node

from codekavach.analysis.taint.ir import Const, Expr, IRParam, Op, Place, Unknown
from codekavach.analysis.taint.lower.common import const_of, unknown, with_step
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
from codekavach.core.models import Language

CLASS_NODES: Final = frozenset(
    {"class_declaration", "interface_declaration", "struct_declaration", "record_declaration",
     "enum_declaration"}
)  # fmt: skip
NAMESPACES: Final = frozenset({"namespace_declaration", "file_scoped_namespace_declaration"})
KEYWORD_TYPES: Final = {
    "string": "String", "object": "Object", "int": "Int32", "long": "Int64", "bool": "Boolean",
    "decimal": "Decimal", "double": "Double", "float": "Single", "char": "Char", "byte": "Byte",
    "short": "Int16", "uint": "UInt32", "ulong": "UInt64", "ushort": "UInt16", "sbyte": "SByte",
}  # fmt: skip
WRAPPERS: Final = frozenset({"Task", "ValueTask", "ActionResult", "Lazy", "Nullable", "IOptions"})
"""Generic types that stand for the value they hold: awaiting or reading it changes nothing."""
NUMERIC_CLASSES: Final = frozenset(
    {*KEYWORD_TYPES.values(), "Guid", "DateTime", "DateTimeOffset", "TimeSpan", "DateOnly",
     "TimeOnly", "Version", "IPAddress", "Enum"} - {"String", "Object", "Char"}
)  # fmt: skip
CONVERTERS: Final = re.compile(r"To(?:U?Int|Double|Decimal|Boolean|DateTime|Single|S?Byte)\w*")
"""The methods of ``Convert`` whose result is no text."""
BUILDERS: Final = frozenset({"StringBuilder"})
ROOTS: Final = frozenset({"System", "Microsoft", "Newtonsoft", "Dapper", "Npgsql", "MySql"})
"""How a full name begins that is written out in the code (``System.IO.File.Delete``)."""
CONTROLLER_BASES: Final = ("Controller", "ControllerBase", "PageModel", "Page", "UserControl")
CONTROLLER_MEMBERS: Final = {
    "Request": "*.HttpRequest",
    "Response": "*.HttpResponse",
    "HttpContext": "*.HttpContext",
    "Context": "*.HttpContext",
    "Server": "*.HttpServerUtility",
    "Url": "*.IUrlHelper",
}
"""What a controller or a page takes from its base class."""
EXTENSIONS: Final = {
    **dict.fromkeys(
        ("FromSqlRaw", "FromSqlInterpolated", "FromSql"),
        "Microsoft.EntityFrameworkCore.RelationalQueryableExtensions",
    ),
    **dict.fromkeys(
        ("ExecuteSqlRaw", "ExecuteSqlRawAsync", "ExecuteSqlInterpolated", "SqlQueryRaw",
         "ExecuteSqlInterpolatedAsync"),
        "Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions",
    ),
    **dict.fromkeys(
        ("ExecuteSqlCommand", "ExecuteSqlCommandAsync"), "System.Data.Entity.Database"
    ),
}  # fmt: skip
"""Methods that one library adds to many classes and whose names no other library uses."""
DAPPER: Final = re.compile(
    r"(?:Query(?:First|Single)?(?:OrDefault)?|QueryMultiple|QueryUnbuffered|Execute(?:Scalar|Reader)?)"
    r"(?:Async)?"
)
SETTERS: Final = frozenset(
    {"CommandText", "Arguments", "FileName", "InnerHtml", "InnerText", "Text", "SelectCommand",
     "Filter", "Content", "XPath"}
)  # fmt: skip
"""Properties of library classes that run, show or open what is stored in them."""
STATIC_MEMBERS: Final = {
    "Console": re.compile(r"Write|WriteLine|ReadLine|ReadKey|Read"),
    "File": re.compile(r"(?:Read|Write|Append)All\w+|OpenRead|OpenText|OpenWrite|Delete|Exists"),
    "Math": re.compile(r"Abs|Max|Min|Round|Floor|Ceiling|Sqrt|Pow|Clamp"),
    "Path": re.compile(r"Combine|Join|GetFileName\w*|GetExtension|GetFullPath|GetTempPath"),
}
"""Which class a bare call means when a file has several ``using static``."""
PATTERN_NAMES: Final = frozenset({"declaration_pattern", "var_pattern", "recursive_pattern"})
READS_ENTITIES: Final = re.compile(
    r"XmlUrlResolver|DtdProcessing\.Parse\b|(?:ProhibitDtd|EnableDtd)\s*=\s*false"
)
"""The settings with which the XML readers of .NET follow external entities; by default they do
not."""
WITH_TYPES: Final = re.compile(r"TypeNameHandling\.(?!None\b)\w+")
"""The setting with which Json.NET builds the class that the text names."""
HTML_TYPE: Final = re.compile(r"text/html|MediaTypeNames\.Text\.Html", re.IGNORECASE)
FORMATTABLE: Final = frozenset(
    {"FromSql", "ExecuteSql", "ExecuteSqlAsync", "SqlQuery", "ExecuteSqlCommand",
     "ExecuteSqlCommandAsync"}
)  # fmt: skip
"""Methods of Entity Framework Core that read an interpolated string as text with parameters."""
XML_READERS: Final = {
    "XmlDocument": frozenset({"Load", "LoadXml"}),
    "XmlReader": frozenset({"Create"}),
}
ANSWERS: Final = frozenset({*CONTROLLER_BASES, "Results", "TypedResults"})
"""Classes with a method ``Content`` that answers with a text of a given type."""
HARMLESS: Final = "harmless"
REQUESTS: Final = frozenset({"HttpRequest", "HttpRequestBase"})
"""Classes whose ``request["name"]`` reads the query, the form, the cookies or the server."""
KEY: Final = re.compile(r"[A-Za-z_]\w{0,63}")
COUNTS: Final = frozenset({"Length", "Count", "LongLength", "HasValue", "ContentLength"})
"""Properties of library classes that hold a number or a truth value."""
BOUND: Final = re.compile(r"BindProperty|SupplyParameterFromQuery|FromQuery|FromForm|FromRoute")
"""The attributes of a property that the framework fills from the request."""
HANDLER: Final = re.compile(r"On(?:Get|Post|Put|Patch|Delete)\w*")
"""The methods of a Razor page that answer a request."""


class CSharpLowerer(TypedLowerer):
    """Lowers one C# method, constructor, accessor, local function or lambda."""

    language: ClassVar = Language.CSHARP
    functions: ClassVar = frozenset(
        {"method_declaration", "constructor_declaration", "lambda_expression",
         "anonymous_method_expression", "local_function_statement"}
    )  # fmt: skip
    trivia: ClassVar = frozenset(
        {"comment", "using_directive", "extern_alias_directive", "empty_statement",
         "global_attribute", "preproc_region", "preproc_endregion", "preproc_pragma",
         "preproc_nullable", "preproc_line", "delegate_declaration", "goto_statement"}
    )  # fmt: skip
    text_type: ClassVar = "System.String"
    fluent: ClassVar = frozenset({"Append", "AppendLine", "AppendFormat", "AppendJoin", "Insert"})
    element_methods: ClassVar = frozenset(
        {"Select", "SelectMany", "Where", "ForEach", "ForEachAsync", "Any", "All", "First",
         "FirstOrDefault", "Single", "SingleOrDefault", "OrderBy", "ConvertAll", "FindAll"}
    )  # fmt: skip
    returns: ClassVar = {
        ("SqlConnection", "CreateCommand"): "*.SqlCommand",
        ("IDbConnection", "CreateCommand"): "*.IDbCommand",
        ("DbConnection", "CreateCommand"): "*.DbCommand",
        ("SqliteConnection", "CreateCommand"): "*.SqliteCommand",
        ("NpgsqlConnection", "CreateCommand"): "*.NpgsqlCommand",
        ("MySqlConnection", "CreateCommand"): "*.MySqlCommand",
        ("IHttpClientFactory", "CreateClient"): "*.HttpClient",
        ("WebRequest", "Create"): "*.WebRequest",
        ("Process", "Start"): "*.Process",
        ("DbContext", "Set"): "*.DbSet",
        ("HttpRequest", "ReadFormAsync"): "*.IFormCollection",
    }  # fmt: skip
    members: ClassVar = {
        ("HttpContext", "Request"): "*.HttpRequest",
        ("HttpContext", "Response"): "*.HttpResponse",
        ("HttpListenerContext", "Request"): "*.HttpListenerRequest",
        ("IHttpContextAccessor", "HttpContext"): "*.HttpContext",
        ("ControllerContext", "HttpContext"): "*.HttpContext",
        ("HttpRequest", "Form"): "*.IFormCollection",
        ("IFormCollection", "Files"): "*.IFormFileCollection",
        ("Process", "StartInfo"): "*.ProcessStartInfo",
        ("DbContext", "Database"): "*.DatabaseFacade",
        ("SqlCommand", "Parameters"): "*.SqlParameterCollection",
        ("SqlDataAdapter", "SelectCommand"): "*.SqlCommand",
    }  # fmt: skip

    # --- names and types ---------------------------------------------------------------------

    def read_shape(self, node: Node) -> Shape | None:  # noqa: PLR0911, PLR0912
        kind = node.type
        text = self.ctx.text
        field = node.child_by_field_name
        if kind in {"this", "base"}:
            return Shape("self" if kind == "this" else "super")
        if kind == "identifier":
            return Shape("name", None, text(node))
        if kind == "predefined_type":
            return Shape("name", None, KEYWORD_TYPES.get(text(node), text(node)))
        if kind == "generic_name":
            return Shape("name", None, bare(text(node)))
        if kind in {"member_access_expression", "qualified_name"}:
            owner = field("expression") or field("qualifier")
            return Shape("member", owner, bare(text(field("name"))))
        if kind == "conditional_access_expression":
            return self.conditional(node)
        if kind == "invocation_expression":
            return self.invocation(node)
        if kind == "object_creation_expression":
            args = children(field("arguments"), "argument")
            return Shape("new", None, text(field("type")), args)
        if kind == "implicit_object_creation_expression":
            args = children(child(node, "argument_list"), "argument")
            return Shape("new", None, self.wanted_type(node), args)
        if kind == "cast_expression":
            return Shape("cast", field("value"), text(field("type")))
        if kind == "as_expression":
            return Shape("cast", field("left"), text(field("right")))
        if kind == "element_access_expression":
            member = self.request_member(node)
            if member:
                return Shape("member", field("expression"), member)
            return Shape("index", field("expression"), "", children(field("subscript"), "argument"))
        if kind == "alias_qualified_name":  # ``global::System``
            return Shape("name", None, text(field("name")))
        if kind in {"await_expression", "parenthesized_expression", "argument", "ref_expression",
                    "checked_expression", "spread_element", "expression_element",
                    "collection_element", "arrow_expression_clause"}:  # fmt: skip
            return Shape("wrap", value_in(node))
        if kind == "postfix_unary_expression" and text(node).endswith("!"):
            return Shape("wrap", value_in(node))
        if kind == "declaration_expression":  # ``out var name``
            return Shape("name", None, text(field("name")))
        return Shape("text") if kind in TEXTS else None

    def request_member(self, node: Node) -> str:
        """The member that ``Request["name"]`` or ``Request.Query["name"]`` reads, if written out.

        The values of one request are told apart, so a test of one does not count for another.
        """
        base = node.child_by_field_name("expression")
        if base is None:
            return ""
        if simple(self.type_of(base)) in REQUESTS:
            return "Item"
        shape = self.shape(base)
        if shape is None or shape.kind != "member":
            return ""
        keys = children(node.child_by_field_name("subscript"), "argument")
        key = literal(self.ctx.text(keys[0])) if len(keys) == 1 else ""
        written = len(keys) == 1 and child(keys[0], *TEXTS) is not None
        held = simple(self.type_of(shape.node)) in REQUESTS
        return key if written and held and KEY.fullmatch(key) else ""

    def conditional(self, node: Node) -> Shape | None:
        """``a?.b`` and ``a?["b"]`` read like ``a.b`` and ``a["b"]``."""
        owner = node.child_by_field_name("condition")
        bound = child(node, "member_binding_expression")
        if bound is not None:
            return Shape("member", owner, bare(self.ctx.text(bound.child_by_field_name("name"))))
        listed = child(node, "element_binding_expression")
        return Shape("index", owner, "", children(listed, "argument")) if listed else None

    def invocation(self, node: Node) -> Shape | None:
        """A call; the arguments of ``a?.b(c)`` stand outside of the conditional access."""
        function = node.child_by_field_name("function")
        args = children(node.child_by_field_name("arguments"), "argument")
        if function is None:
            return None
        if function.type in {"identifier", "generic_name"}:
            return Shape("call", None, bare(self.ctx.text(function)), args)
        held = self.shape(function)
        if held is not None and held.kind == "member":
            return Shape("call", held.node, held.name, args)
        return None

    def wanted_type(self, node: Node) -> str:
        """The type of ``new(...)``, from the declaration it initialises."""
        holder = node.parent
        while holder is not None and holder.type in {"variable_declarator", "equals_value_clause"}:
            holder = holder.parent
        if holder is None:
            return ""
        if holder.type == "assignment_expression":
            return self.type_of(holder.child_by_field_name("left"))
        if holder.type == "return_statement":
            return self.returned or ""
        if holder.type in {"variable_declaration", "property_declaration"}:
            return self.ctx.text(holder.child_by_field_name("type"))
        return ""

    def qualify(self, written: str) -> str:  # noqa: PLR0911 - one return per scope
        """The classes of the file first, then an alias, then a name that some ``using`` explains.

        ``Task<Order>`` is an ``Order``: what is awaited or unwrapped is the value.
        """
        name = unwrapped(written)
        if not name or name in {"var", "dynamic", "void"} or written.rstrip(" ?").endswith("]"):
            return ""
        if name.startswith("*."):
            return name
        head, dot, rest = name.removeprefix("global::").partition(".")
        if head in KEYWORD_TYPES:
            return f"System.{KEYWORD_TYPES[head]}"
        if head in self.unit.short:
            inner = self.unit.short[head]
            return self.unit.short.get(rest, f"{inner}.{rest}") if dot else inner
        if head in self.ctx.aliases:
            return self.ctx.aliases[head] + dot + rest
        if head in KEYWORD_TYPES.values() and not dot:
            return f"System.{head}"
        return f"{head}{dot}{rest}" if dot else f"*.{head}"

    def package_of(self, name: str) -> str | None:
        if not name[:1].isupper() or self.implicit(name) or self.is_method(name):
            return None
        return self.qualify(name) or None

    def is_method(self, name: str) -> bool:
        """Whether a name without a call is a method of the class, given as a value."""
        facts = self.class_facts()
        return facts is not None and name in facts.methods

    def full_name(self, written: str) -> str | None:
        head = written.partition(".")[0]
        if head in self.unit.short or head in self.ctx.aliases:
            return self.qualify(written)
        return written if head in ROOTS and written.rpartition(".")[2][:1].isupper() else None

    def free_name(self, name: str) -> Place:
        """A name that is no variable is a member of the class, here or in a base class."""
        if self.class_facts() is None or self.implicit(name):  # statements outside of a class
            return Place(base=name)
        return Place(base=SELF, steps=(f".{name}",))

    def arguments(self, nodes: Sequence[Node]) -> tuple[Expr, ...]:
        """The arguments of a call; ``out var name`` declares a variable of the method."""
        for node in nodes:
            self.declare_in(value_in(node))
        return super().arguments(nodes)

    def place_of(self, node: Node | None) -> Place:
        self.declare_in(node)
        return super().place_of(node)

    def declare_in(self, node: Node | None) -> None:
        """Make the name of ``out var name`` or ``(string a, var b) = ...`` a variable."""
        if node is not None and node.type == "declaration_expression":
            self.local.setdefault(self.ctx.text(node.child_by_field_name("name")), "")

    def implicit(self, name: str) -> str:
        held = CONTROLLER_MEMBERS.get(name, "")
        return held if held and self.in_controller() and not self.own_field(name) else ""

    def implicit_types(self) -> Mapping[str, str]:
        return {name: self.implicit(name) for name in CONTROLLER_MEMBERS if self.implicit(name)}

    def in_controller(self) -> bool:
        """Whether the class, or a base class of it, is a controller or a page by its name."""
        facts = self.class_facts()
        names = [facts.name, *facts.bases] if facts is not None else []
        return any(bare(name).endswith(CONTROLLER_BASES) for name in names)

    def member_type(self, owner: str, name: str) -> str:
        if name in {"Result", "Value"} and (simple(owner), name) not in self.members:
            facts = self.unit.classes.get(owner)
            if facts is None or name not in facts.fields:
                return owner  # ``task.Result`` and ``lazy.Value`` are what ``qualify`` names
        return super().member_type(owner, name)

    def expr(self, node: Node, dest: Place | None = None) -> Expr:
        shape = self.shape(node)
        if shape is not None and shape.kind == "member" and shape.name in COUNTS:
            facts = self.unit.classes.get(self.type_of(shape.node))
            if facts is None or shape.name not in facts.fields:
                return const_of("int")
        return super().expr(node, dest)

    # --- calls -------------------------------------------------------------------------------

    def argument_name(self, node: Node) -> str:
        return self.ctx.text(node.child_by_field_name("name")) if node.type == "argument" else ""

    def is_fluent(self, shape: Shape) -> bool:
        held = simple(self.type_of(shape.node))
        return shape.name in self.fluent and (
            held in BUILDERS or (not held and shape.name.startswith("Append"))
        )

    def call(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        owner = simple(self.static_owner(shape.node) or "") if shape.node is not None else ""
        if self.converts(owner, shape):
            args = self.arguments(shape.args[-1:] if owner == "Enum" else shape.args[:1])
            return self.emit_call(node, NARROW, args, dest=dest)
        if shape.name == "ConfigureAwait" and shape.node is not None:
            return self.expr(shape.node, dest)
        if shape.name == "ToString" and shape.node is not None and self.is_number(shape.node):
            return self.emit_call(node, NARROW, (self.expr(shape.node),), dest=dest)
        return super().call(node, shape, dest)

    @staticmethod
    def converts(owner: str, shape: Shape) -> bool:
        """Whether a call gives a number, a date or an identifier made of the text it reads."""
        if owner == "Convert":
            return CONVERTERS.fullmatch(shape.name) is not None
        return owner in NUMERIC_CLASSES and shape.name.startswith("Parse")

    def is_number(self, node: Node) -> bool:
        """Whether an expression is declared to hold no text."""
        shape = self.shape(node)
        counted = shape is not None and shape.kind == "member" and shape.name in COUNTS
        return counted or simple(self.type_of(node)) in NUMERIC_CLASSES

    def free_call(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        """A local function, a delegate, a method of the class or one of a ``using static``."""
        if shape.name == "nameof":
            return const_of("str")
        args, named = self.arguments(shape.args), self.keywords(shape.args)
        facts = self.class_facts()
        if self.variable(shape.name) is not None:
            return self.emit_call(node, shape.name, args, dest=dest, kwargs=named)
        methods = facts.methods if facts is not None else {}
        if shape.name not in methods:
            taken = self.static_member(shape.name)
            if taken or facts is None:
                symbol = f"{taken}.{shape.name}" if taken else None
                return self.emit_call(
                    node, shape.name, args, dest=dest, symbol=symbol, kwargs=named
                )
            owner = facts.name.rpartition(".")[0]
            while owner and shape.name not in getattr(self.unit.classes.get(owner), "methods", {}):
                owner = owner.rpartition(".")[0]
            if owner:  # a method of the class around this one
                symbol = f"{owner}.{shape.name}"
                return self.emit_call(node, symbol, args, dest=dest, symbol=symbol, kwargs=named)
        symbol = self.symbol_of(facts.name if facts is not None else "", shape.name)
        symbol, args = self.rewrite(symbol, shape, args, None)
        text, own = f"{SELF}.{shape.name}", Place(base=SELF)
        return self.emit_call(
            node, text, args, receiver=own, dest=dest, symbol=symbol, kwargs=named
        )

    def static_member(self, name: str) -> str:
        """The class of a ``using static`` that a bare call means."""
        classes = [cls for cls in self.unit.globals.get(STATIC, "").split() if cls]
        for cls in classes:
            known = STATIC_MEMBERS.get(simple(cls))
            if known is not None and known.fullmatch(name):
                return cls
        rest = [cls for cls in classes if simple(cls) not in STATIC_MEMBERS]
        return rest[0] if len(rest) == 1 and not self.in_controller() else ""

    def rewrite(
        self, symbol: str | None, shape: Shape, args: tuple[Expr, ...], receiver: Place | None
    ) -> tuple[str | None, tuple[Expr, ...]]:
        """What a call runs, where its name or its arguments decide it."""
        name = shape.name
        owner = simple((symbol or "").rpartition(".")[0])
        made = simple(symbol or "") if shape.kind == "new" else ""
        if made == "ProcessStartInfo" or (owner, name) == ("Process", "Start"):
            listed = len(args) > 1 and isinstance(args[1], Op) and args[1].operator == "array"
            symbol = f"{symbol}.{HARMLESS}" if self.is_harmless(owner, made, shape) else symbol
            return symbol, command_line(args) if listed else args
        if self.takes_formattable(shape):
            return f"{owner}.{name}.{HARMLESS}", args
        added = self.added_by(name) if shape.kind == "call" else ""
        if added:
            return f"{added}.{name}", args
        used = self.uses("Dapper")
        queried = owner.endswith("Connection") or (
            symbol is None and (used or name.startswith("Query"))
        )
        if receiver is not None and queried and DAPPER.fullmatch(name):
            return f"Dapper.SqlMapper.{name}", args
        if symbol is not None and self.is_harmless(owner, made, shape):
            return f"{symbol}.{HARMLESS}", args
        return symbol, args

    def uses(self, namespace: str) -> bool:
        """Whether the file has a ``using`` for ``namespace``."""
        return namespace in self.unit.globals.get(USING, "").split()

    def added_by(self, name: str) -> str:
        """The class that adds the method ``name`` to classes of other libraries."""
        if name == "SqlQuery" and self.uses("System.Data.Entity"):
            return "System.Data.Entity.Database"
        return EXTENSIONS.get(name, "")

    def takes_formattable(self, shape: Shape) -> bool:
        """Whether an interpolated string goes to the database as text with parameters.

        ``FromSql($"...{x}")`` of Entity Framework Core binds ``x``. The earlier Entity Framework
        has methods of the same names that take the finished text.
        """
        first = value_in(shape.args[0]) if shape.args else None
        return (
            shape.name in FORMATTABLE
            and first is not None
            and first.type == "interpolated_string_expression"
            and not self.uses("System.Data.Entity")
        )

    def is_harmless(self, owner: str, made: str, shape: Shape) -> bool:
        """Whether a library call does what a catalogue entry fears only with another setting."""
        name = shape.name
        if (owner, name) == ("Process", "Start") and len(shape.args) == 1:
            return self.type_of(shape.args[0]).endswith(".ProcessStartInfo")  # its members count
        if made in {"StreamReader", "StreamWriter"}:
            return not self.is_path(shape.args)
        if made == "XmlTextReader" or (owner in XML_READERS and name in XML_READERS[owner]):
            return not self.mentions(READS_ENTITIES)
        if (owner, name) == ("JsonConvert", "DeserializeObject"):
            return not self.mentions(WITH_TYPES)
        if name in {"Content", "Text"} and owner in ANSWERS:
            return not any(HTML_TYPE.search(self.ctx.text(item)) for item in shape.args)
        return False

    def mentions(self, wanted: re.Pattern[str]) -> bool:
        """Whether the class around this function has a setting anywhere."""
        holder = self.pending.node if self.pending is not None else None
        while holder is not None and holder.type not in CLASS_NODES and holder.parent is not None:
            holder = holder.parent
        return holder is not None and wanted.search(self.ctx.text(holder)) is not None

    def is_path(self, nodes: Sequence[Node]) -> bool:
        """Whether the first argument is the text of a path and not a stream."""
        first = value_in(nodes[0]) if nodes else None
        if first is None:
            return False
        shape = self.shape(first)
        combined = shape is not None and shape.kind == "call" and shape.name == "Combine"
        text = first.type in {*TEXTS, "interpolated_string_expression", "binary_expression"}
        return combined or text or self.type_of(first) == self.text_type

    def after_call(self, node: Node, shape: Shape, result: Expr) -> Expr:
        """``TryGetValue(key, out var value)`` and ``TryParse(text, out var number)``."""
        for item in shape.args:
            if not self.ctx.text(item).startswith("out "):
                continue
            target = value_in(item)
            if target is None or self.ctx.text(target) == "_":
                continue
            place = self.place_of(target)
            if target.type == "declaration_expression":
                written = self.ctx.text(target.child_by_field_name("type"))
                self.declare(place.base, None if written == "var" else written)
            owner = simple(self.static_owner(shape.node) or "")
            if shape.name.startswith("TryParse") and owner in NUMERIC_CLASSES:
                self.assign(place, const_of("int"), node)
            elif shape.name.startswith("TryGet") and shape.node is not None:
                self.assign(place, self.place_of(shape.node), node)
            elif isinstance(result, Place):
                self.assign(place, result, node)
        return result

    def construct(self, node: Node, shape: Shape, dest: Place | None) -> Expr:
        """``new Order(...) { Name = value }``: the initialiser writes the members."""
        made = super().construct(node, shape, dest)
        listed = child(node, "initializer_expression")
        if listed is not None and isinstance(made, Place):
            self.initialise(made, listed, self.qualify(shape.name) if shape.name else "")
        return made

    def initialise(self, target: Place, listed: Node, held: str) -> None:
        """The members and elements between the braces after ``new``."""
        for item in children(listed):
            left = item.child_by_field_name("left")
            right = item.child_by_field_name("right")
            if item.type != "assignment_expression" or left is None or right is None:
                self.assign(with_step(target, "[*]", self.ctx), self.expr(item), item)
                continue
            if left.type != "identifier":  # ``["key"] = value``
                self.assign(with_step(target, "[*]", self.ctx), self.expr(right), item)
                continue
            name = self.ctx.text(left)
            place = with_step(target, f".{name}", self.ctx)
            if right.type == "initializer_expression":
                self.initialise(place, right, "")
                continue
            value = self.expr(right)
            self.assign(place, value, item)
            self.set_property(item, target, held, name, value)

    def set_property(self, node: Node, owner: Place, held: str, name: str, value: Expr) -> None:
        """Writing a property of a library object that uses the value is a call.

        The type can be missing: another part of the class may declare the object.
        """
        if name not in SETTERS or held in self.unit.classes:
            return
        if name == "Content" and not self.mentions(HTML_TYPE):
            return
        text, symbol = f"{owner.text}.set_{name}", f"{held}.set_{name}" if held else None
        self.emit_call(node, text, (value,), receiver=owner, discard=True, symbol=symbol)

    # --- expressions without a shape ---------------------------------------------------------

    def other(self, node: Node, dest: Place | None) -> Expr:  # noqa: PLR0911, PLR0912
        kind = node.type
        field = node.child_by_field_name
        if kind in TEXTS:
            return const_of("str", self.ctx.shape(literal(self.ctx.text(node))))
        if kind == "interpolated_string_expression":
            return self.interpolated(node)
        if kind.endswith("_literal"):
            return const_of({"boolean_literal": "bool", "null_literal": "none"}.get(kind, "int"))
        if kind == "binary_expression":
            return self.operation(node)
        if kind in {"prefix_unary_expression", "postfix_unary_expression"}:
            return self.unary(node)
        if kind == "conditional_expression":
            self.value(field("condition"))
            return self.choice([field("consequence"), field("alternative")])
        if kind == "assignment_expression":
            return self.assignment(node)
        if kind == "is_pattern_expression":
            value = self.value(field("expression"))
            self.bind(field("pattern"), value, node)
            return Op(operator="is", style="compare", operands=(value,))
        if kind == "is_expression":
            return Op(operator="is", style="compare", operands=(self.value(field("left")),))
        if kind in {"lambda_expression", "anonymous_method_expression"}:
            return self.lambda_value(node)
        if kind == "switch_expression":
            return self.switch_value(node)
        if kind in {"anonymous_object_creation_expression", "with_expression"}:
            return self.members_of(node)
        if kind in {"implicit_array_creation_expression", "array_creation_expression"}:
            return self.collection(children(child(node, "initializer_expression")))
        if kind in {"initializer_expression", "collection_expression", "tuple_expression"}:
            return self.collection(children(node))
        if kind == "query_expression":
            return self.query(node)
        if kind == "throw_expression":
            self.raise_(node, child(node))
            return const_of("none")
        if kind == "invocation_expression":  # what a call or an element returns is called
            args = self.arguments(children(field("arguments"), "argument"))
            place = self.place_of(field("function"))
            return self.emit_call(node, place.text[:200], args, dest=dest)
        if kind in {"typeof_expression", "sizeof_expression", "default_expression"}:
            return const_of("other")
        return unknown(node, self.ctx, self.identifiers, kind)

    def interpolated(self, node: Node) -> Expr:
        """``$"...{value:format}..."``."""
        operands: list[Expr] = []
        for part in children(node, "string_content", "interpolation", "escape_sequence"):
            if part.type != "interpolation":
                operands.append(const_of("str", self.ctx.shape(self.ctx.text(part))))
                continue
            held = next((c for c in children(part) if c.type not in INTERPOLATION_PARTS), None)
            if held is None:
                continue
            number = child(part, "interpolation_format_clause") and self.is_number(held)
            operands.append(const_of("int") if number else self.expr(held))
        if all(isinstance(value, Const) for value in operands):
            text = "".join(v.shape or "" for v in operands if isinstance(v, Const))
            return const_of("str", self.ctx.shape(text))
        return Op(operator="$", style="fstring", operands=tuple(operands))

    def operation(self, node: Node) -> Expr:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        operator = self.ctx.text(node.child_by_field_name("operator"))
        if operator == "??":
            return self.choice([left, right])
        return self.binary(operator, self.value(left), self.value(right))

    def assignment(self, node: Node) -> Expr:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        operator = self.ctx.text(node.child_by_field_name("operator"))
        if left is None or right is None:
            return unknown(node, self.ctx, self.identifiers, "assignment")
        if left.type == "tuple_expression":
            value = self.place_of(right)
            self.spread([value_in(part) for part in children(left)], value, node)
            return value
        target = self.target(left)
        if operator == "=":
            self.store(right, target, node)
        elif operator == "??=":
            value_of = Op(operator="?:", style="bool", operands=(target, self.expr(right)))
            self.assign(target, value_of, node)
        else:
            joined = self.binary(operator.removesuffix("="), target, self.expr(right))
            self.assign(target, joined, node)
        held = self.shape(left)
        if held is not None and held.kind == "member" and held.node is not None:
            owner = self.type_of(held.node)
            self.set_property(node, self.place_of(held.node), owner, held.name, target)
        return target

    def spread(self, names: Sequence[Node | None], value: Place, node: Node) -> None:
        """``var (a, b) = value``: each name takes an element."""
        for name in names:
            if name is None or self.ctx.text(name) == "_":
                continue
            place = self.place_of(name)
            if name.type in {"identifier", "declaration_expression"} and not place.steps:
                self.local.setdefault(place.base, "")
            self.assign(place, with_step(value, "[*]", self.ctx), node)

    def target(self, node: Node) -> Place:
        """The place an assignment writes."""
        shape = self.shape(node)
        if shape is not None and shape.kind == "index":
            base = self.place_of(shape.node)
            for index in shape.args:
                self.expr(index)
            return with_step(base, "[*]", self.ctx)
        return self.place_of(node)

    def bind(self, pattern: Node | None, value: Expr, node: Node) -> None:
        """``is string name`` and ``is { Length: > 3 } name`` name the value they test."""
        if pattern is None:
            return
        if pattern.type in PATTERN_NAMES:
            name = self.ctx.text(pattern.child_by_field_name("name"))
            if name:
                written = self.ctx.text(pattern.child_by_field_name("type"))
                self.declare(name, None if written in {"", "var"} else written)
                self.assign(Place(base=name), self.narrowed(value, written or None, node), node)
        for part in children(pattern):
            self.bind(part, value, node)

    def members_of(self, node: Node) -> Expr:
        """``new { a, B = c }`` and ``old with { B = c }``."""
        operands: list[Expr] = []
        holder = child(node, "with_initializer") or node
        parts = [part for part in holder.children if part.type != "comment"]
        for index, part in enumerate(parts):
            if part.type == "with_initializer" or not part.is_named:
                continue
            if index + 1 < len(parts) and parts[index + 1].type == "=":
                continue  # the name of the member that comes next
            named = parts[index - 2] if index > 1 and parts[index - 1].type == "=" else part
            held = self.shape(named)
            name = held.name if held is not None and held.kind in {"name", "member"} else ""
            operands.append(self.pair(name, self.expr(part)) if name else self.expr(part))
        return Op(operator="object", style="collection", operands=tuple(operands))

    def query(self, node: Node) -> Expr:
        """``from item in items where ... select item``."""
        sources: list[Expr] = []
        for clause in children(node):
            if clause.type in {"from_clause", "join_clause"}:
                name = self.ctx.text(clause.child_by_field_name("name"))
                parts = [c for c in children(clause) if c.type != "type"]
                source = next((c for c in reversed(parts) if self.ctx.text(c) != name), None)
                if source is None:
                    continue
                place = self.place_of(source)
                sources.append(place)
                self.declare(name, None)
                self.assign(Place(base=name), with_step(place, "[*]", self.ctx), clause)
            elif clause.type == "let_clause" and len(children(clause)) > 1:
                name, value = self.ctx.text(children(clause)[0]), children(clause)[-1]
                self.declare(name, None)
                self.assign(Place(base=name), self.expr(value), clause)
            elif clause.type == "select_clause":
                sources = [self.value(child(clause))]
            else:
                for part in children(clause):
                    self.expr(part)
        return Op(operator="array", style="collection", operands=tuple(sources))

    def switch_value(self, node: Node) -> Expr:
        """``value switch { "a" => 1, _ => other }``: the value of one of the arms."""
        parts = children(node)
        tested = self.value(parts[0]) if parts else const_of("other")
        values: list[Expr] = []
        for arm in children(node, "switch_expression_arm"):
            inner = [part for part in children(arm) if part.type != "when_clause"]
            if len(inner) < 2:
                continue
            self.bind(inner[0], tested, arm)
            if inner[-1].type != "throw_expression":  # it is not thrown in every case
                values.append(self.expr(inner[-1]))
        return Op(operator="?:", style="bool", operands=tuple(values))

    def lambda_names(self, node: Node) -> tuple[str, ...]:
        inner = value_in(node) if node.type == "argument" else node
        if inner is None or inner.type != "lambda_expression":
            return ()
        return tuple(name for name, _ in self.lambda_parameters(inner))

    def element_argument(self, node: Node, receiver: Place) -> Expr:
        inner = value_in(node) if node.type == "argument" else node
        return super().element_argument(inner if inner is not None else node, receiver)

    def lambda_parameters(self, node: Node) -> list[tuple[str, str | None]]:
        """The parameters of a lambda and the types it gives them."""
        holder = node.child_by_field_name("parameters")
        if holder is None:
            return []
        if holder.type != "parameter_list":
            return [(self.ctx.text(holder), None)]
        return [
            (
                self.ctx.text(param.child_by_field_name("name")),
                self.ctx.text(param.child_by_field_name("type")) or None,
            )
            for param in children(holder, "parameter")
        ]

    # --- statements --------------------------------------------------------------------------

    def statement(self, node: Node) -> None:
        handler = _STATEMENTS.get(node.type)
        if handler is not None:
            handler(self, node)
        elif node.type not in self.trivia and node.type not in {*CLASS_NODES, *NAMESPACES}:
            self.unmodelled(node)

    def statements(self, nodes: Sequence[Node]) -> None:
        """A local function can be called before the line that declares it."""
        for node in nodes:
            held = child(node) if node.type == "global_statement" else node
            if held is not None and held.type == "local_function_statement":
                self.local.setdefault(self.ctx.text(held.child_by_field_name("name")), "")
        super().statements(nodes)

    def block(self, node: Node | None) -> None:
        """The statements of a block or of any other node that only holds statements."""
        self.statements([part for part in children(node) if is_statement(part)])

    def evaluate_all(self, node: Node) -> None:
        """An expression used as a statement."""
        for item in children(node):
            self.expr(item)
            self.b.end_after(item)

    def evaluate(self, node: Node | None) -> None:
        """An expression whose value is not used."""
        if node is not None:
            self.expr(node)

    def optional(self, node: Node | None) -> None:
        """A statement that may be missing."""
        if node is not None and node.type not in self.trivia:
            self.statement(node)

    def give(self, node: Node) -> None:
        """``return``, also of ``this``."""
        self.give_back(node, value_in(node))

    def yielded(self, node: Node) -> None:
        """``yield return``: the function gives the value back and goes on."""
        inner = child(node)
        if inner is not None:
            self.branch(node, Unknown(reason="yield"), lambda: self.give_back(node, inner))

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

    def do_statement(self, node: Node) -> None:
        def body() -> None:
            self.optional(node.child_by_field_name("body"))
            self.evaluate(node.child_by_field_name("condition"))

        self.loop(node, None, body)

    def declarations(self, node: Node) -> None:
        """The variables of a declaration, an ``using`` or a ``for``."""
        for declaration in children(node, "variable_declaration"):
            self.declaration(declaration)

    def declaration(self, node: Node) -> None:
        written = self.ctx.text(node.child_by_field_name("type"))
        declared = None if written == "var" else written
        for item in children(node, "variable_declarator"):
            value = initial(item)
            taken = child(item, "tuple_pattern")
            if taken is not None:
                if value is not None:
                    for part in children(taken):
                        self.local.setdefault(self.ctx.text(part), "")
                    self.spread(children(taken), self.place_of(value), item)
                continue
            name = self.ctx.text(item.child_by_field_name("name"))
            if value is not None and value.type == "lambda_expression":
                self.declare(name, None)  # known by the name of its variable
                made = self.lambda_value(value, qualname=f"{self.scope}.{name}".lstrip("."))
                self.assign(Place(base=name), made, item)
                continue
            self.local_variable(name, declared, value, item)

    def for_statement(self, node: Node) -> None:
        for item in node.children_by_field_name("initializer"):
            if item.type == "variable_declaration":
                self.declaration(item)
            else:
                self.expr(item)

        def body() -> None:
            self.optional(node.child_by_field_name("body"))
            for item in node.children_by_field_name("update"):
                self.evaluate(item)

        self.loop(node, lambda: self.evaluate(node.child_by_field_name("condition")), body)

    def for_each(self, node: Node) -> None:
        items = self.place_of(node.child_by_field_name("right"))
        left = node.child_by_field_name("left")
        written = self.ctx.text(node.child_by_field_name("type"))
        names = children(left) if left is not None and left.type == "tuple_pattern" else [left]
        for name in names:
            self.declare(self.ctx.text(name), None if written in {"", "var"} else written)

        def body() -> None:
            element = with_step(items, "[*]", self.ctx)
            for name in names:
                value = self.narrowed(element, written or None, node)
                if name is not None:
                    self.assign(Place(base=self.ctx.text(name)), value, node)
            self.optional(node.child_by_field_name("body"))

        self.loop(node, None, body)

    def switch(self, node: Node) -> None:
        tested = self.value(node.child_by_field_name("value"))
        sections = children(node.child_by_field_name("body"), "switch_section")

        def arm(section: Node) -> Callable[[], None]:
            def run() -> None:
                for part in children(section):
                    if not is_statement(part):
                        self.bind(part, tested, section)
                self.block(section)

            return run

        complete = any(part.type == "default" for s in sections for part in s.children)
        self.cases([arm(section) for section in sections], falls=False, complete=complete)

    def using(self, node: Node) -> None:
        """``using (resource) { }`` and ``fixed (...) { }``."""
        body = node.child_by_field_name("body") or child(node, "block")
        self.declarations(node)
        for part in children(node):
            if part != body and part.type != "variable_declaration":
                self.expr(part)
        self.optional(body)

    def try_statement(self, node: Node) -> None:
        def caught(clause: Node) -> Callable[[], None]:
            def run() -> None:
                param = child(clause, "catch_declaration")
                name = self.ctx.text(param.child_by_field_name("name")) if param else ""
                if name:
                    self.declare(name, None)
                    self.assign(Place(base=name), const_of("other"), clause)
                self.optional(clause.child_by_field_name("body"))

            return run

        final = child(node, "finally_clause")
        self.attempt(
            lambda: self.optional(node.child_by_field_name("body")),
            [caught(clause) for clause in children(node, "catch_clause")],
            (lambda: self.block(final)) if final is not None else None,
        )

    def local_function(self, node: Node) -> None:
        """A function in a function; it sees the variables around it."""
        name = self.ctx.text(node.child_by_field_name("name"))
        self.local.setdefault(name, "")
        self.queue_inner(Pending(node, f"{self.scope}.{name}".lstrip("."), name))

    # --- functions ---------------------------------------------------------------------------

    def return_type(self, node: Node) -> str | None:
        written = node.child_by_field_name("returns") or node.child_by_field_name("type")
        if node.type == "accessor_declaration" or node.type in CLASS_NODES:
            return None
        return unwrapped(self.ctx.text(written)) or None

    def signature(self, node: Node) -> tuple[IRParam, ...]:
        if node.type == "accessor_declaration":
            self.declare("value", None)
            return (IRParam(name="value", position=0),) if accessor(self.ctx.text(node)) else ()
        holder = node.child_by_field_name("parameters") or child(node, "parameter_list")
        if node.type == "lambda_expression" and (holder is None or holder.type != "parameter_list"):
            names = self.lambda_parameters(node)
            for name, _ in names:
                self.declare(name, None)
            return tuple(IRParam(name=name, position=i) for i, (name, _) in enumerate(names))
        params: list[IRParam] = []
        listed = [(param, False) for param in children(holder, "parameter")]
        if holder is not None and holder.child_by_field_name("name") is not None:
            listed.append((holder, True))  # ``params string[] rest`` has no node of its own
        for param, rest in listed:
            name = self.ctx.text(param.child_by_field_name("name"))
            written = self.ctx.text(param.child_by_field_name("type"))
            self.declare(name, written or None)
            params.append(
                IRParam(
                    name=name,
                    annotation=written[:300] or None,
                    decorators=() if rest else attributes(self.unit, param),
                    rest=rest,
                    position=len(params),
                )
            )
        return tuple(params)

    def body(self, node: Node) -> None:
        if node.type in CLASS_NODES:  # ``_initialiser`` says what it does
            return
        first = child(node, "constructor_initializer")
        if first is not None:
            self.delegate(first)
        body = node.child_by_field_name("body") or child(node, "arrow_expression_clause")
        if body is None:
            body = child(node, "block")
        if body is None or node.type == "declaration_list":
            return
        if body.type == "block":
            self.statements(children(body))
            return
        inner = value_in(body) if body.type == "arrow_expression_clause" else body
        if node.type == "accessor_declaration" and accessor(self.ctx.text(node)):
            self.evaluate(inner)
        else:
            self.give_back(node, inner)

    def delegate(self, node: Node) -> None:
        """``: base(...)`` and ``: this(...)`` of a constructor."""
        args = self.arguments(children(child(node, "argument_list"), "argument"))
        if any(part.type == "base" for part in node.children):
            symbol = self.super_type() or None
            self.emit_call(node, SUPER, args, discard=True, symbol=symbol)
        else:
            text, own = f"{SELF}.{CONSTRUCTOR}", Place(base=SELF)
            self.emit_call(node, text, args, receiver=own, discard=True, symbol=text)


STATIC: Final = "using static"
"""The key under which a unit keeps the classes of its ``using static`` directives."""
USING: Final = "using"
"""The key under which a unit keeps the namespaces the file uses."""
CONDITIONAL: Final = frozenset({"preproc_if", "preproc_else", "preproc_elif"})
TEXTS: Final = frozenset(
    {"string_literal", "verbatim_string_literal", "raw_string_literal", "character_literal"}
)
INTERPOLATION_PARTS: Final = frozenset(
    {"interpolation_brace", "interpolation_format_clause", "interpolation_alignment_clause"}
)

_STATEMENTS: Final[dict[str, Callable[[CSharpLowerer, Node], object]]] = {
    "block": CSharpLowerer.block,
    "global_statement": CSharpLowerer.block,
    "checked_statement": CSharpLowerer.block,
    "unsafe_statement": CSharpLowerer.block,
    "labeled_statement": CSharpLowerer.block,
    "preproc_if": CSharpLowerer.block,
    "preproc_else": CSharpLowerer.block,
    "preproc_elif": CSharpLowerer.block,
    "expression_statement": CSharpLowerer.evaluate_all,
    "local_declaration_statement": CSharpLowerer.declarations,
    "local_function_statement": CSharpLowerer.local_function,
    "return_statement": CSharpLowerer.give,
    "yield_statement": CSharpLowerer.yielded,
    "throw_statement": lambda lowerer, node: lowerer.raise_(node, child(node)),
    "if_statement": CSharpLowerer.if_statement,
    "while_statement": CSharpLowerer.while_statement,
    "do_statement": CSharpLowerer.do_statement,
    "for_statement": CSharpLowerer.for_statement,
    "foreach_statement": CSharpLowerer.for_each,
    "switch_statement": CSharpLowerer.switch,
    "using_statement": CSharpLowerer.using,
    "fixed_statement": CSharpLowerer.using,
    "lock_statement": CSharpLowerer.using,
    "try_statement": CSharpLowerer.try_statement,
    "break_statement": lambda lowerer, _: lowerer.jump(1),
    "continue_statement": lambda lowerer, _: lowerer.jump(0),
}
"""How each statement is lowered, by its node type."""


# --- reading declarations --------------------------------------------------------------------


def is_statement(node: Node) -> bool:
    """Whether a node is a statement, next to the labels and conditions of its parent."""
    return node.type in _STATEMENTS or node.type.endswith("_statement") or node.type == "ERROR"


def listed_in(holder: Node | None, *kinds: str) -> list[Node]:
    """The parts of a file, a namespace or a class, also those between ``#if`` and ``#endif``."""
    found: list[Node] = []
    for part in children(holder):
        if part.type in CONDITIONAL:
            found.extend(listed_in(part, *kinds))
        elif not kinds or part.type in kinds:
            found.append(part)
    return found


def value_in(node: Node) -> Node | None:
    """The expression a node wraps; ``this`` and ``base`` have no node of their own kind."""
    found = children(node)
    if found:
        return found[-1]
    return next((part for part in node.children if part.type in {"this", "base"}), None)


def initial(node: Node) -> Node | None:
    """The value after ``=`` in a declaration."""
    after = False
    for part in node.children:
        if after and part.type != "comment":
            return value_in(part) if part.type == "equals_value_clause" else part
        after = after or part.type == "="
    return None


def bare(written: str) -> str:
    """A name without its type arguments."""
    return written.partition("<")[0].strip()


def unwrapped(written: str) -> str:
    """A type without ``?``, its type arguments and the wrappers around the value itself."""
    name = written.strip().rstrip("?")
    while "<" in name and bare(name).rpartition(".")[2] in WRAPPERS and name.endswith(">"):
        name = name.partition("<")[2][:-1].strip().rstrip("?")
    if name.endswith("]"):
        return name
    return "" if simple(bare(name)) in {"Task", "ValueTask"} else bare(name)


def literal(text: str) -> str:
    """The text between the quotes of ``"a"``, ``@"a"`` and ``\"\"\"a\"\"\"``."""
    return text.lstrip("@$").strip('"' if '"' in text[:3] else "'")


_TAKES_VALUE: Final = re.compile(r"\A(?!\s)[\w\s]*?\b(?:set|init)\b")
"""``set`` or ``init`` after nothing but words, which are its modifiers."""


def accessor(text: str) -> bool:
    """Whether an accessor takes a value (``set`` and ``init``)."""
    return _TAKES_VALUE.match(text) is not None


def attributes(unit: Unit, node: Node) -> tuple[str, ...]:
    """The attributes of a declaration, ``HttpGet("orders/{id}")``."""
    return tuple(
        unit.ctx.text(item)[:512]
        for listed in children(node, "attribute_list")
        for item in children(listed, "attribute")
    )


def modifiers(unit: Unit, node: Node) -> set[str]:
    """``public``, ``static`` and the like."""
    return {unit.ctx.text(item) for item in children(node, "modifier")}


def collect_class(unit: Unit, node: Node, prefix: str = "") -> None:
    """Register a class with everything in it and queue its methods."""
    text = unit.ctx.text
    facts = unit.facts(prefix + text(node.child_by_field_name("name")))
    for item in children(child(node, "base_list")):
        named = item if item.type != "primary_constructor_base_type" else child(item)
        if item.type != "argument_list":
            facts.bases.append(text(named))
    if node.type == "enum_declaration":
        facts.bases.append("Enum")
        return
    given = children(child(node, "parameter_list"), "parameter")
    for param in given:
        name = text(param.child_by_field_name("name"))
        facts.fields[name] = text(param.child_by_field_name("type"))
    made = collect_members(unit, facts, node, given)
    for pending in made:
        pending.qualname = unit.unique(pending.qualname)
        unit.queue.append(pending)


def collect_members(unit: Unit, facts: ClassFacts, node: Node, given: list[Node]) -> list[Pending]:
    """The functions of a class; its fields are noted and its inner classes registered.

    ``given`` are the parameters after the class name. They make a constructor, which the whole
    class sees and which runs what the fields start with.
    """
    body = node.child_by_field_name("body")
    interface = node.type == "interface_declaration"
    made: list[Pending] = []
    starts: list[tuple[str, Node, Node]] = []
    for member in listed_in(body):
        if member.type == "field_declaration":
            collect_fields(unit, facts, member, starts)
        elif member.type == "property_declaration":
            made.extend(collect_property(unit, facts, member, starts))
        elif member.type in CLASS_NODES:
            collect_class(unit, member, f"{facts.name}.")
        elif member.type in {"method_declaration", "constructor_declaration"}:
            made.extend(collect_method(unit, facts, member, interface=interface))
    filled = bound_properties(unit, body)
    for pending in made if filled else ():
        if HANDLER.fullmatch(pending.name):
            pending.prelude = _fill(filled)
    if given or starts:
        made.insert(0, _initialiser(facts, node, given, starts))
    return made


def collect_fields(
    unit: Unit, facts: ClassFacts, node: Node, starts: list[tuple[str, Node, Node]]
) -> None:
    """The fields of one declaration, and what they start with."""
    for declaration in children(node, "variable_declaration"):
        written = unit.ctx.text(declaration.child_by_field_name("type"))
        for item in children(declaration, "variable_declarator"):
            name, value = unit.ctx.text(item.child_by_field_name("name")), initial(item)
            facts.fields[name] = written
            if value is not None:
                starts.append((name, value, item))


def collect_property(
    unit: Unit, facts: ClassFacts, node: Node, starts: list[tuple[str, Node, Node]]
) -> list[Pending]:
    """A property: a field of its type, with the code of its accessors."""
    name = unit.ctx.text(node.child_by_field_name("name"))
    facts.fields[name] = unit.ctx.text(node.child_by_field_name("type"))
    value = node.child_by_field_name("value")
    if value is not None:
        held = value_in(value) if value.type == "arrow_expression_clause" else value
        if held is not None:
            starts.append((name, held, node))
    found = []
    for item in children(node.child_by_field_name("accessors"), "accessor_declaration"):
        if item.child_by_field_name("body") is None and child(item) is None:
            continue
        kind = f"{'set' if accessor(unit.ctx.text(item)) else 'get'}_{name}"
        found.append(Pending(item, f"{facts.name}.{kind}", kind, owner=facts.name, hidden=True))
    return found


def collect_method(unit: Unit, facts: ClassFacts, node: Node, *, interface: bool) -> list[Pending]:
    """Register one method; one without a body is only declared."""
    text = unit.ctx.text
    built = node.type == "constructor_declaration"
    name = CONSTRUCTOR if built else text(node.child_by_field_name("name"))
    if not built:
        facts.methods.setdefault(name, text(node.child_by_field_name("returns")))
    if node.child_by_field_name("body") is None and child(node, "arrow_expression_clause") is None:
        if "extern" not in modifiers(unit, node) and "partial" not in modifiers(unit, node):
            facts.abstract.append(name)
        return []
    marks = attributes(unit, node)
    public = interface or "public" in modifiers(unit, node)
    fixed = "static" in modifiers(unit, node)
    hidden = built or fixed or not public or any(mark.startswith("NonAction") for mark in marks)
    owner = facts.name
    return [Pending(node, f"{owner}.{name}", name, owner=owner, decorators=marks, hidden=hidden)]


def bound_properties(unit: Unit, body: Node | None) -> list[tuple[str, str, Node]]:
    """The properties of a page that the framework fills from the request, with their types."""
    return [
        (
            unit.ctx.text(member.child_by_field_name("name")),
            unit.ctx.text(member.child_by_field_name("type")),
            member,
        )
        for member in listed_in(body, "property_declaration")
        if any(BOUND.match(mark) for mark in attributes(unit, member))
    ]


def _fill(bound: list[tuple[str, str, Node]]) -> Callable[[TypedLowerer], None]:
    """What the framework does before it calls a page handler."""

    def run(lowerer: TypedLowerer) -> None:
        for name, written, node in bound:
            sent = Place(base="Request", steps=(".Form", "[*]"))
            target = Place(base=SELF, steps=(f".{name}",))
            lowerer.assign(target, lowerer.narrowed(sent, written, node), node)

    return run


def _initialiser(
    facts: ClassFacts, node: Node, given: list[Node], starts: list[tuple[str, Node, Node]]
) -> Pending:
    """What runs first: the parameters after the class name, then the fields that have a value."""

    def run(lowerer: TypedLowerer) -> None:
        for param in given:
            name = lowerer.ctx.text(param.child_by_field_name("name"))
            lowerer.assign(Place(base=SELF, steps=(f".{name}",)), Place(base=name), param)
        for name, value, item in starts:
            lowerer.store(value, Place(base=SELF, steps=(f".{name}",)), item, facts.fields[name])

    name = CONSTRUCTOR if given else "<init>"
    owner = facts.name
    return Pending(node, f"{owner}.{name}", name, owner=owner, hidden=True, prelude=run)


class CSharpLowering(TypedLowering):
    """Lowers a parsed C# file."""

    language: ClassVar[Language] = Language.CSHARP
    lowerer: ClassVar = CSharpLowerer

    def collect(self, unit: Unit, root: Node) -> None:
        """The namespace, then the names of all classes, then what is in them."""
        inside = [node.child_by_field_name("body") for node in children(root, *NAMESPACES)]
        usings = [n for part in (root, *inside) for n in listed_in(part, "using_directive")]
        unit.globals[STATIC] = " ".join(
            unit.ctx.text(value_in(node)).removeprefix("global::")
            for node in usings
            if any(part.type == "static" for part in node.children)
        )
        unit.globals[USING] = " ".join(unit.ctx.text(value_in(node)) for node in usings)
        found = _declarations(unit, root)
        for node in found:
            register_names(unit, node)
        for node in found:
            collect_class(unit, node)


def _declarations(unit: Unit, holder: Node, around: str = "") -> list[Node]:
    """The classes of a file, also in its namespaces; the first namespace names the file."""
    found: list[Node] = []
    for node in listed_in(holder):
        if node.type in CLASS_NODES:
            found.append(node)
        elif node.type in NAMESPACES:
            name = unit.ctx.text(node.child_by_field_name("name"))
            name = f"{around}.{name}" if around else name
            unit.package = unit.package or name
            found.extend(_declarations(unit, node.child_by_field_name("body") or node, name))
    return found


def register_names(unit: Unit, node: Node, prefix: str = "") -> None:
    """Make the class names of the file known before any type is qualified."""
    name = prefix + unit.ctx.text(node.child_by_field_name("name"))
    unit.facts(name)
    for member in listed_in(node.child_by_field_name("body")):
        if member.type in CLASS_NODES:
            register_names(unit, member, f"{name}.")


__all__ = ["CSharpLowering"]
