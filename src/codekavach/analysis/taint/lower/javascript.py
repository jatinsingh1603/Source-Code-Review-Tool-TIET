"""The JavaScript and TypeScript lowering (E17-01).

Owning epic: E17. Functions, arrow functions, methods, ``var``/``let``/``const`` with
destructuring, assignment, member and index access, calls and ``new``, template strings,
concatenation, ``return``, ``throw``, ``if``, ``while``, ``do``, ``for``, ``for..of``/``in``,
``switch`` and ``try``. Callback arguments that are functions are queued as functions of their own,
named ``<outer>.<callback>`` in source order. A function assigned to a name, a property of an
object literal, ``module.exports``, a prototype or a class field takes the name of that place, so a
caller can find it. Anything else is ``Unknown``.

What a file exports is lowered to names below ``module.exports`` for CommonJS and ES modules alike:
``export function run`` binds ``module.exports.run`` to ``run``, ``export default`` binds
``module.exports.default`` and ``exports.x`` is ``module.exports.x``.

As in the Python lowering, an index read is a call to ``<base>.__getitem__``.
"""

from collections.abc import Callable, Sequence
from typing import ClassVar, Final

from tree_sitter import Node

from codekavach.analysis.taint.ir import (
    ANY_INDEX,
    Assign,
    Branch,
    Call,
    CalleeRef,
    Expr,
    IRClass,
    IRFunction,
    IRImport,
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
    number_const,
    unknown,
    variables_of,
    with_step,
)
from codekavach.config.models.taint import TaintSettings
from codekavach.core.models import Language
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.symbols import SymbolTable

VERSION: Final = "10"
IDENTIFIERS: Final = frozenset({"identifier", "shorthand_property_identifier"})
FUNCTION_TYPES: Final = frozenset(
    {
        "function_declaration",
        "function_expression",
        "function",
        "arrow_function",
        "method_definition",
        "generator_function_declaration",
        "generator_function",
    }
)
TRIVIA: Final = frozenset(
    {
        "comment",
        "import_statement",
        "empty_statement",
        "type_alias_declaration",
        "enum_declaration",
    }
)
PATTERNS: Final = frozenset({"object_pattern", "array_pattern"})
WRAPPERS: Final = frozenset(
    {
        "parenthesized_expression",
        "non_null_expression",
        "as_expression",
        "satisfies_expression",
        "instantiation_expression",
    }
)
CLASS_TYPES: Final = frozenset({"class_declaration", "abstract_class_declaration", "class"})
FIELD_TYPES: Final = frozenset({"public_field_definition", "field_definition"})
PARAMETER_PROPERTY: Final = frozenset({"accessibility_modifier", "readonly", "override_modifier"})
EXPORTS: Final = "module.exports"
MAX_NAME: Final = 1024


def _dotted_place(qualname: str) -> Place | None:
    """The place a qualified name such as ``module.exports.users`` stands for."""
    base, *names = qualname.split(".")
    return Place(base=base, steps=tuple(f".{n}" for n in names)) if all((base, *names)) else None


def unwrap(node: Node) -> Node:
    """``node`` without the parentheses, assertions and type arguments around it."""
    while node.type in WRAPPERS and node.named_children:
        node = node.named_children[0]
    return node


class _Pending:
    def __init__(
        self,
        node: Node,
        qualname: str,
        decorators: tuple[str, ...] = (),
        outer: "_Lowerer | None" = None,
    ) -> None:
        self.node = node
        self.outer = outer  # the function it is written in, whose variables it can use
        self.qualname = qualname[:MAX_NAME]  # an object key may be any string
        self.decorators = decorators


class JavaScriptLowering:
    """Lowers a parsed JavaScript or TypeScript file."""

    language: ClassVar[Language] = Language.JAVASCRIPT
    version: str = VERSION
    grammar_version: str

    def __init__(
        self, settings: TaintSettings | None = None, language: Language | None = None
    ) -> None:
        self.settings = settings or TaintSettings()
        self._language = language or Language.JAVASCRIPT
        from codekavach.parsing.loader import grammar_version  # noqa: PLC0415

        self.grammar_version = grammar_version(self._language)

    def lower(self, parsed: ParsedFile, symbols: SymbolTable) -> IRModule:
        """The functions of ``parsed``, the module body first; never raises on odd code."""
        if parsed.tree is None:
            return IRModule(
                path=parsed.path,
                language=self._language.value,
                lowering_version=VERSION,
                degraded_reason="no syntax tree",
            )
        ctx = Context(parsed, symbols, self.settings, self._language)
        root = parsed.tree.root_node
        queue: list[_Pending] = []
        functions = [_Lowerer(ctx, queue).module(root)]
        while queue:
            functions.append(_Lowerer(ctx, queue).function(queue.pop(0)))
        return IRModule(
            path=parsed.path,
            language=self._language.value,
            lowering_version=VERSION,
            functions=tuple(functions),
            aliases=tuple(sorted(ctx.aliases.items())),
            classes=tuple(ctx.classes.values()),
            imports=tuple(ctx.imports),
            bindings=tuple(ctx.bindings.items()),
            degraded_reason="syntax errors in the file" if root.has_error else None,
        )


class _Lowerer:
    def __init__(self, ctx: Context, queue: list[_Pending]) -> None:
        self.ctx = ctx
        self.queue = queue
        self.b = FunctionBuilder(ctx)
        self.scope = ""
        self._used_dest = False
        self._callbacks = 0
        self.bound: frozenset[str] = frozenset()  # filled when the function is finished

    def queue_inner(self, node: Node, qualname: str) -> None:
        """Queue a function written in this one; it is taken to run where it is written."""
        if not self.scope:
            self.queue.append(_Pending(node, qualname))
            return
        self.queue.append(_Pending(node, qualname, outer=self))
        name = self.ctx.text(node.child_by_field_name("name")) or "callback"
        self.b.emit(
            Call(
                callee=CalleeRef(text=name[:MAX_TEXT]),
                defines=qualname[:MAX_NAME],
                handler=self.b.handler,
                location=self.ctx.loc(node),
            )
        )

    def module(self, root: Node) -> IRFunction:
        try:
            self.statements(root.named_children)
            blocks, skipped = self.b.finish(root), None
        except Skip as stop:
            blocks, skipped = (), stop.reason
        return IRFunction(
            name="<module>",
            qualname="<module>",
            annotations=tuple(self.b.annotations.items()),
            destructured=tuple(self.b.destructured.items()),
            location=self.ctx.loc(root),
            blocks=blocks,
            node_count=self.b.nodes,
            skipped_reason=skipped,
            degraded_reason="syntax errors in the file" if root.has_error else None,
        )

    def function(self, pending: _Pending) -> IRFunction:
        node = pending.node
        self.scope = pending.qualname
        name = (
            self.ctx.text(node.child_by_field_name("name")) or pending.qualname.rsplit(".", 1)[-1]
        )
        signature = self.signature(node)
        owner = pending.qualname.rpartition(".")[0]
        blocks: tuple = ()  # type: ignore[type-arg]
        skipped = None
        try:
            self.parameter_properties(node)
            body = node.child_by_field_name("body")
            if body is not None and body.type == "statement_block":
                self.statements(body.named_children)
            elif body is not None:
                self.b.emit(Return(value=self.expr(body), location=self.ctx.loc(node)))
            blocks = self.b.finish(node)
        except Skip as stop:
            skipped = stop.reason
        params = tuple(param.name for param in signature)
        captured: tuple[str, ...] = ()
        if pending.outer is not None:
            used = self.ctx.names_used(node, FUNCTION_TYPES)
            captured = captured_names(used, pending.outer.bound, params)
        self.bound = variables_of(params, captured, blocks)
        return IRFunction(
            name=name,
            qualname=pending.qualname,
            params=params,
            captured=captured,
            decorators=pending.decorators,
            signature=signature,
            annotations=tuple(self.b.annotations.items()),
            destructured=tuple(self.b.destructured.items()),
            returns=self.annotation(node.child_by_field_name("return_type")),
            method_of=owner if owner in self.ctx.classes else self.constructor_of(pending),
            location=self.ctx.loc(node),
            blocks=blocks,
            node_count=self.b.nodes,
            skipped_reason=skipped,
            degraded_reason="syntax error in the function" if node.has_error else None,
        )

    def constructor_of(self, pending: _Pending) -> str | None:
        """The class a plain function constructs when methods were added to its prototype."""
        return pending.qualname if pending.qualname in self.ctx.classes else None

    def annotation(self, node: Node | None) -> str | None:
        """A type annotation without its colon."""
        text = self.ctx.clip(node)
        return None if text is None else text.removeprefix(":").strip() or None

    def parameter_nodes(self, node: Node) -> list[Node]:
        """The formal parameters of a function; ``x => ...`` has one without a list."""
        holder = node.child_by_field_name("parameters")
        single = node.child_by_field_name("parameter")
        found = list(holder.named_children) if holder is not None else []
        return [n for n in [*found, *([single] if single else [])] if n.type != "comment"]

    def signature(self, node: Node) -> tuple[IRParam, ...]:
        """The names the parameters bind, in order, with annotation, default and decorators."""
        found: list[IRParam] = []
        for position, param in enumerate(self.parameter_nodes(node)):
            pattern = param.child_by_field_name("pattern") or param
            default = param.child_by_field_name("value")
            bound = pattern
            if pattern.type == "assignment_pattern":
                default = pattern.child_by_field_name("right")
                bound = pattern.child_by_field_name("left") or pattern
            taken = self.member_paths(bound)
            decorators = tuple(
                self.ctx.text(child).lstrip("@")
                for child in param.named_children
                if child.type == "decorator"
            )
            found.extend(
                IRParam(
                    name=name,
                    annotation=self.annotation(param.child_by_field_name("type")),
                    default=self.ctx.clip(default),
                    decorators=decorators,
                    rest=pattern.type == "rest_pattern",
                    position=position,
                    member=taken.get(name, "")[:512] if bound.type in PATTERNS else None,
                )
                for name in self.pattern_names(pattern)
            )
        return tuple(found)

    def parameter_properties(self, node: Node) -> None:
        """TypeScript's ``constructor(private svc: Svc)`` declares and assigns ``this.svc``."""
        for param in self.parameter_nodes(node):
            pattern = param.child_by_field_name("pattern")
            if pattern is None or pattern.type != "identifier":
                continue
            if not any(child.type in PARAMETER_PROPERTY for child in param.children):
                continue
            name = self.ctx.text(pattern)
            field = Place(base="this", steps=(f".{name}",))
            declared = self.annotation(param.child_by_field_name("type"))
            if declared is not None:
                self.b.annotations[field.text] = declared
            self.b.emit(Assign(target=field, value=Place(base=name), location=self.ctx.loc(param)))

    def pattern_names(self, node: Node) -> list[str]:
        return [self.ctx.text(found) for found in self.pattern_nodes(node)]

    def pattern_nodes(self, node: Node) -> list[Node]:
        """The identifiers a pattern binds."""
        if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
            return [node]
        if node.type in {"assignment_pattern", "object_assignment_pattern"}:
            left = node.child_by_field_name("left")  # the default is an expression, not a name
            return self.pattern_nodes(left) if left is not None else []
        found: list[Node] = []
        for child in node.named_children:
            if child.type in {"type_annotation", "comment"}:
                continue
            found.extend(self.pattern_nodes(child))
        return found

    def members_taken(self, pattern: Node) -> dict[str, str]:
        """The names an object pattern binds to a direct member: ``{ a, b: c, d = 1 }``."""
        found: dict[str, str] = {}
        for child in pattern.named_children if pattern.type == "object_pattern" else ():
            target = child.child_by_field_name("value") if child.type == "pair_pattern" else child
            names = self.pattern_names(target) if target is not None else []
            direct = target is not None and target.type not in {*PATTERNS, "rest_pattern"}
            if direct and len(names) == 1:
                renamed = child.type == "pair_pattern"
                found[names[0]] = self.key_of(child) if renamed else names[0]
        return found

    def member_paths(self, pattern: Node, below: str = "") -> dict[str, str]:
        """``members_taken`` through nested patterns: ``{ body: { q } }`` gives ``body.q``."""
        found = {name: f"{below}{key}" for name, key in self.members_taken(pattern).items() if key}
        for child in pattern.named_children if pattern.type == "object_pattern" else ():
            value = child.child_by_field_name("value") if child.type == "pair_pattern" else None
            if value is not None and value.type == "assignment_pattern":
                value = value.child_by_field_name("left")
            key = self.key_of(child) if value is not None else ""
            if key and value is not None and value.type == "object_pattern":
                found |= self.member_paths(value, f"{below}{key}.")
        return found

    # --- statements --------------------------------------------------------------------------

    def statements(self, nodes: Sequence[Node]) -> None:
        for node in nodes:
            self.statement(node)

    def statement(self, node: Node) -> None:
        kind = node.type
        if kind in TRIVIA:
            return
        handler: Callable[[Node], object] | None = {
            "expression_statement": self.expression_statement,
            "lexical_declaration": self.declaration,
            "variable_declaration": self.declaration,
            "return_statement": self.return_statement,
            "throw_statement": self.throw_statement,
            "if_statement": self.if_statement,
            "while_statement": self.while_statement,
            "do_statement": self.do_statement,
            "for_statement": self.for_statement,
            "for_in_statement": self.for_in_statement,
            "switch_statement": self.switch_statement,
            "try_statement": self.try_statement,
            "break_statement": lambda n: self.jump(1),
            "continue_statement": lambda n: self.jump(0),
            "statement_block": lambda n: self.statements(n.named_children),
            "function_declaration": self.defer_function,
            "generator_function_declaration": self.defer_function,
            "class_declaration": self.class_declaration,
            "abstract_class_declaration": self.class_declaration,
            "interface_declaration": self.interface_declaration,
            "export_statement": self.export_statement,
            "labeled_statement": lambda n: self.statements(n.named_children[1:]),
        }.get(kind)
        if handler is None:
            self.b.emit(unknown(node, self.ctx, IDENTIFIERS, kind))
            return
        handler(node)

    def jump(self, which: int) -> None:
        if self.b.loops:
            self.b.goto(self.b.loops[-1][which])

    def defer_function(self, node: Node) -> None:
        name = self.ctx.text(node.child_by_field_name("name"))
        self.queue_inner(node, f"{self.scope}.{name}" if self.scope else name)

    def class_declaration(self, node: Node) -> None:
        name = self.ctx.text(node.child_by_field_name("name"))
        self.class_body(node, f"{self.scope}.{name}" if self.scope else name)

    def class_body(self, node: Node, qualname: str) -> None:
        """Register the class ``qualname`` and queue its methods and function-valued fields."""
        qualname = qualname[:MAX_NAME]
        body = node.child_by_field_name("body")
        members = list(body.named_children) if body is not None else []
        fields: list[tuple[str, str]] = []
        decorators: list[str] = []
        for member in members:
            if member.type == "decorator":
                decorators.append(self.ctx.text(member).lstrip("@"))
                continue
            name = self.ctx.text(
                member.child_by_field_name("name") or member.child_by_field_name("property")
            )
            if member.type == "method_definition":
                self.queue.append(_Pending(member, f"{qualname}.{name}", tuple(decorators)))
            elif member.type in FIELD_TYPES:
                value = member.child_by_field_name("value")
                value = unwrap(value) if value is not None else None
                declared = self.annotation(member.child_by_field_name("type"))
                if value is not None and value.type in FUNCTION_TYPES:
                    self.queue.append(_Pending(value, f"{qualname}.{name}", tuple(decorators)))
                elif declared is None and value is not None and value.type == "new_expression":
                    declared = self.ctx.clip(value.child_by_field_name("constructor"))
                if declared is not None:
                    fields.append((name, declared))
            decorators.clear()
        self.ctx.classes[qualname] = IRClass(
            name=qualname,
            bases=self.class_bases(node),
            implements=self.class_interfaces(node),
            decorators=self.class_decorators(node),
            location=self.ctx.loc(node),
            fields=tuple(fields),
        )

    def interface_declaration(self, node: Node) -> None:
        """Register an interface: what it extends and the declared types of its fields."""
        name = self.ctx.text(node.child_by_field_name("name"))
        qualname = (f"{self.scope}.{name}" if self.scope else name)[:MAX_NAME]
        extended = next((c for c in node.named_children if c.type == "extends_type_clause"), None)
        body = node.child_by_field_name("body")
        fields = [
            (self.ctx.text(member.child_by_field_name("name")), declared)
            for member in (body.named_children if body is not None else ())
            if member.type == "property_signature"
            and (declared := self.annotation(member.child_by_field_name("type"))) is not None
        ]
        described = IRClass(
            name=qualname,
            bases=tuple(self.ctx.text(n) for n in extended.named_children) if extended else (),
            fields=tuple(fields),
        )
        self.ctx.classes.setdefault(qualname, described)  # a class may have the same name

    def class_decorators(self, node: Node) -> tuple[str, ...]:
        """The decorators of a class; those of an exported class stand before ``export``."""
        holders = [node]
        if node.parent is not None and node.parent.type == "export_statement":
            holders.insert(0, node.parent)
        found = [c for holder in holders for c in holder.named_children if c.type == "decorator"]
        return tuple(self.ctx.text(item).lstrip("@").strip() for item in found)

    def class_interfaces(self, node: Node) -> tuple[str, ...]:
        """The interfaces a TypeScript class says it implements, as written."""
        heritage = next((c for c in node.named_children if c.type == "class_heritage"), None)
        found = heritage.named_children if heritage is not None else ()
        clause = next((c for c in found if c.type == "implements_clause"), None)
        return () if clause is None else tuple(self.ctx.text(n) for n in clause.named_children)

    def class_bases(self, node: Node) -> tuple[str, ...]:
        """What the class extends, as written; interfaces have no code to inherit."""
        heritage = next((c for c in node.named_children if c.type == "class_heritage"), None)
        if heritage is None:
            return ()
        clause = next((c for c in heritage.named_children if c.type == "extends_clause"), None)
        if clause is not None:
            return tuple(self.ctx.text(n) for n in clause.children_by_field_name("value"))
        return tuple(
            self.ctx.text(n) for n in heritage.named_children if n.type != "implements_clause"
        )

    def export_statement(self, node: Node) -> None:
        """An ES module export, recorded as a binding or import below ``module.exports``."""
        source = node.child_by_field_name("source")
        if source is not None:
            self.re_export(node, self.string_value(source))
            return
        clause = next((c for c in node.named_children if c.type == "export_clause"), None)
        if clause is not None:
            for spec in clause.named_children:
                name = self.ctx.text(spec.child_by_field_name("name"))
                alias = self.ctx.text(spec.child_by_field_name("alias"))
                self.ctx.bindings[f"{EXPORTS}.{alias or name}"] = name
            return
        value = node.child_by_field_name("value")
        if value is not None:
            self.store(value, Place(base="module", steps=(".exports", ".default")), node)
            return
        if any(child.type == "=" for child in node.children) and node.named_children:
            # TypeScript's ``export = Service``
            self.store(node.named_children[-1], Place(base="module", steps=(".exports",)), node)
            return
        declaration = node.child_by_field_name("declaration")
        if declaration is None:
            self.statements([c for c in node.named_children if c.type != "decorator"])
            return
        default = any(child.type == "default" for child in node.children)
        for name in self.declared_names(declaration):
            self.ctx.bindings[f"{EXPORTS}.{'default' if default else name}"] = name
        self.statement(declaration)

    def re_export(self, node: Node, module: str) -> None:
        """``export { a as b } from``, ``export * from`` and ``export * as ns from``."""
        for child in node.named_children:
            if child.type == "export_clause":
                for spec in child.named_children:
                    name = self.ctx.text(spec.child_by_field_name("name"))
                    alias = self.ctx.text(spec.child_by_field_name("alias"))
                    self.exported_import(alias or name, module, name)
            elif child.type == "namespace_export":
                self.exported_import(self.ctx.text(child.named_children[0]), module, "*")
        if any(child.type == "*" for child in node.children):
            self.exported_import("*", module, "*")

    def exported_import(self, name: str, module: str, member: str) -> None:
        self.ctx.imports.append(IRImport(bound=f"{EXPORTS}.{name}", module=module, member=member))

    def declared_names(self, node: Node) -> list[str]:
        """The names a declaration introduces."""
        if node.type in {"lexical_declaration", "variable_declaration"}:
            return [
                name
                for declarator in node.named_children
                if declarator.type == "variable_declarator"
                and (target := declarator.child_by_field_name("name")) is not None
                for name in self.pattern_names(target)
            ]
        name = self.ctx.text(node.child_by_field_name("name"))
        return [name] if name else []

    def string_value(self, node: Node) -> str:
        return "".join(self.ctx.text(c) for c in node.named_children if c.type == "string_fragment")

    def named_value(self, value: Node, dest: Place, anchor: Node) -> bool:
        """Lower a function, class or object literal under the name of the place it is stored in.

        False when ``value`` is none of these and is an ordinary expression to assign.
        """
        if ANY_INDEX in dest.steps or dest.truncated or dest.base.startswith("$"):
            return False
        value = unwrap(value)
        qualname = self.stored_name(dest)
        if value.type in FUNCTION_TYPES:
            self.queue_inner(value, qualname)
            self.b.emit(
                Assign(
                    target=dest,
                    value=function_const(qualname),
                    location=self.ctx.loc(anchor),
                )
            )
            return True
        if value.type == "class":
            self.class_body(value, qualname)
            return True
        if value.type == "object":
            self._used_dest = True
            self.b.emit(
                Assign(
                    target=dest,
                    value=self.object_literal(value, qualname),
                    location=self.ctx.loc(anchor),
                )
            )
            return True
        if dest.base == "module" and value.type == "identifier":
            self.ctx.bindings[qualname] = self.ctx.text(value)
        return False

    def stored_name(self, dest: Place) -> str:
        """The qualified name of a function stored in ``dest``."""
        text = dest.text
        owner, dot, method = text.rpartition(".")
        if owner.endswith(".prototype"):
            owner = owner.removesuffix(".prototype")
            self.ctx.classes.setdefault(owner, IRClass(name=owner))
            return f"{owner}.{method}"
        if owner == "this" and dot:
            holder = self.scope.rpartition(".")[0]
            if holder in self.ctx.classes:
                return f"{holder}.{method}"
        if dest.base == "module" or not self.scope:
            return text
        return f"{self.scope}.{text}"

    def object_literal(self, node: Node, prefix: str) -> Expr:
        """An object literal; with a ``prefix`` its functions and members get names below it."""
        operands: list[Expr] = []
        for child in node.named_children:
            if child.type == "method_definition":
                name = self.ctx.text(child.child_by_field_name("name"))
                self.queue_inner(child, f"{prefix}.{name}")
                operands.append(self.member(name, function_const(f"{prefix}.{name}")))
                continue
            if child.type == "spread_element" and child.named_children:
                self.spread(child.named_children[0], prefix)
            value = child.child_by_field_name("value") if child.type == "pair" else None
            if child.type == "shorthand_property_identifier":
                name = self.ctx.text(child)
                self.ctx.bindings.setdefault(f"{prefix}.{name}", name)
                operands.append(self.member(name, Place(base=name)))
            elif value is not None:
                name = self.key_of(child)
                operands.append(self.member(name, self.property_value(value, f"{prefix}.{name}")))
            else:
                operands.append(self.expr(child))
        return Op(operator="object", style="collection", operands=tuple(operands))

    def property_value(self, value: Node, qualname: str) -> Expr:
        value = unwrap(value)
        if value.type in FUNCTION_TYPES:
            self.queue_inner(value, qualname)
            return function_const(qualname)
        if value.type == "class":
            self.class_body(value, qualname)
            return const_of("other", "class")
        if value.type == "object":
            return self.object_literal(value, qualname)
        if value.type in {"identifier", "member_expression"}:
            self.ctx.bindings.setdefault(qualname, self.ctx.text(value))
        required = self.required(value)
        if required is not None:  # { users: require('./users') }
            self.ctx.imports.append(
                IRImport(bound=qualname, module=required[0], member=required[1])
            )
        dest = _dotted_place(qualname)
        if dest is None or value.type != "new_expression":
            return self.expr(value)
        self._used_dest = False
        return self.expr(value, dest=dest)

    def package_member(self, node: Node) -> str | None:
        """What an expression names of an installed package: ``child_process.exec``.

        Read are ``require('child_process').exec``, a member of an imported name, and either of
        them given to ``promisify``, whose result takes the same arguments.
        """
        names: list[str] = []
        while node.type == "member_expression":
            names.append(self.ctx.text(node.child_by_field_name("property")))
            node = unwrap(node.child_by_field_name("object") or node)
        head = self.ctx.aliases.get(self.ctx.text(node)) if node.type == "identifier" else None
        if node.type == "call_expression":
            callee = self.ctx.text(node.child_by_field_name("function"))
            arguments = node.child_by_field_name("arguments")
            first = arguments.named_children[:1] if arguments is not None else []
            if callee.rpartition(".")[2] == "promisify" and first and not names:
                return self.package_member(first[0])
            required = self.required(node)
            head = required[0].removeprefix("node:") if required is not None else None
        if not head or head.startswith("."):
            return None
        symbol = ".".join((head, *reversed(names)))
        return symbol if len(symbol) <= MAX_TEXT else None

    def required(self, node: Node) -> tuple[str, str | None] | None:
        """The module and member of ``require('./x')`` or ``require('./x').member``."""
        member = None
        if node.type == "member_expression":
            member = self.ctx.text(node.child_by_field_name("property"))
            node = node.child_by_field_name("object") or node
        arguments = node.child_by_field_name("arguments")
        first = arguments.named_children[:1] if arguments is not None else []
        callee = self.ctx.text(node.child_by_field_name("function"))
        if node.type != "call_expression" or callee != "require" or not first:
            return None
        return (self.string_value(first[0]), member) if first[0].type == "string" else None

    def spread(self, value: Node, prefix: str) -> None:
        """``...require('./x')`` and ``...other`` make the members of another object ours."""
        if value.type == "identifier":
            self.ctx.bindings.setdefault(f"{prefix}.*", self.ctx.text(value))
            return
        required = self.required(value)
        if required is not None and required[1] is None and prefix == EXPORTS:
            self.exported_import("*", required[0], "*")

    @staticmethod
    def member(name: str, value: Expr) -> Op:
        return Op(operator="pair", style="collection", operands=(const_of("str", name), value))

    def key_of(self, pair: Node) -> str:
        """The key of an object-literal pair; a computed key is empty."""
        key = pair.child_by_field_name("key")
        if key is None or key.type == "computed_property_name":
            return ""
        return self.string_value(key) if key.type == "string" else self.ctx.text(key)

    def declaration(self, node: Node) -> None:
        for declarator in node.named_children:
            if declarator.type != "variable_declarator":
                continue
            name, value = (
                declarator.child_by_field_name("name"),
                declarator.child_by_field_name("value"),
            )
            declared = self.annotation(declarator.child_by_field_name("type"))
            if name is not None and name.type == "identifier" and declared is not None:
                self.b.annotations.setdefault(self.ctx.text(name), declared)
            if name is None or value is None:
                continue
            if not self.scope and name.type == "identifier":  # const run = promisify(cp.exec)
                symbol = self.package_member(unwrap(value))
                if symbol is not None:
                    self.ctx.aliases.setdefault(self.ctx.text(name), symbol)
            self.assign_into(name, value, declarator)

    def assign_into(self, target: Node, value: Node, anchor: Node) -> None:
        if target.type in PATTERNS:
            result = self.expr(value)
            members = self.member_paths(target)
            for bound in self.pattern_nodes(target):
                name = self.ctx.text(bound)
                taken = result
                if name in members and isinstance(taken, Place):
                    for member in members[name].split("."):
                        taken = with_step(taken, f".{member}", self.ctx)
                else:
                    self.b.destructured[name] = self.members_taken(target).get(name, "")
                # each name at its own place in the file: they are different values of one source
                self.b.emit(
                    Assign(target=Place(base=name), value=taken, location=self.ctx.loc(bound))
                )
            return
        self.store(value, self.target_place(target), anchor)

    def store(self, value: Node, dest: Place, anchor: Node) -> None:
        """Assign ``value`` to ``dest``; a function or class takes the name of that place."""
        if self.named_value(value, dest, anchor):
            return
        self._used_dest = False
        result = self.expr(value, dest=dest)
        if not self._used_dest:
            self.b.emit(Assign(target=dest, value=result, location=self.ctx.loc(anchor)))

    def target_place(self, node: Node) -> Place:
        if node.type == "identifier":
            return Place(base=self.ctx.text(node))
        if node.type == "member_expression":
            prop = self.ctx.text(node.child_by_field_name("property"))
            owner = self.place_of(node.child_by_field_name("object"))
            if owner == Place(base="exports"):
                owner = Place(base="module", steps=(".exports",))
            return with_step(owner, "." + prop, self.ctx)
        if node.type == "subscript_expression":
            index = node.child_by_field_name("index")
            if index is not None:
                self.expr(index, discard=True)
            return any_index(self.place_of(node.child_by_field_name("object")), self.ctx)
        if (
            node.type in {"parenthesized_expression", "non_null_expression", "as_expression"}
            and node.named_children
        ):
            return self.target_place(node.named_children[0])
        return self.b.temp()

    def return_statement(self, node: Node) -> None:
        children = node.named_children
        self.b.emit(
            Return(value=self.expr(children[0]) if children else None, location=self.ctx.loc(node))
        )

    def expression_statement(self, node: Node) -> None:
        for item in node.named_children:
            self.expr(item, discard=True)
            self.b.end_after(item)

    def throw_statement(self, node: Node) -> None:
        children = node.named_children
        self.b.emit(
            Raise(
                value=self.expr(children[0]) if children else None,
                handler=self.b.handler,
                location=self.ctx.loc(node),
            )
        )

    def if_statement(self, node: Node) -> None:
        condition = node.child_by_field_name("condition")
        cond = self.expr(condition) if condition is not None else const_of("other")
        then_block, else_block, join = self.b.new_block(), self.b.new_block(), self.b.new_block()
        self.b.emit(
            Branch(
                condition=cond,
                then_block=then_block,
                else_block=else_block,
                location=self.ctx.loc(node),
            )
        )
        self.b.switch(then_block)
        consequence = node.child_by_field_name("consequence")
        if consequence is not None:
            self.statement(consequence)
        self.b.goto(join)
        self.b.switch(else_block)
        alternative = node.child_by_field_name("alternative")
        if alternative is not None:
            self.statements(alternative.named_children)
        self.b.goto(join)
        self.b.switch(join)

    def open_loop(self, node: Node) -> tuple[int, int, int]:
        header, body_block, exit_block = self.b.new_block(), self.b.new_block(), self.b.new_block()
        self.b.goto(header)
        self.b.switch(header)
        return header, body_block, exit_block

    def close_header(self, node: Node, header: int, body_block: int, exit_block: int) -> None:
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

    def end_loop(self, header: int, exit_block: int) -> None:
        self.b.loops.pop()
        self.b.goto(header)
        self.b.switch(exit_block)

    def while_statement(self, node: Node) -> None:
        header, body_block, exit_block = self.open_loop(node)
        condition = node.child_by_field_name("condition")
        if condition is not None:
            self.expr(condition, discard=True)
        self.close_header(node, header, body_block, exit_block)
        body = node.child_by_field_name("body")
        if body is not None:
            self.statement(body)
        self.end_loop(header, exit_block)

    def do_statement(self, node: Node) -> None:
        header, body_block, exit_block = self.open_loop(node)
        self.close_header(node, header, body_block, exit_block)
        body = node.child_by_field_name("body")
        if body is not None:
            self.statement(body)
        condition = node.child_by_field_name("condition")
        if condition is not None:
            self.expr(condition, discard=True)
        self.end_loop(header, exit_block)

    def for_statement(self, node: Node) -> None:
        initializer = node.child_by_field_name("initializer")
        if initializer is not None:
            self.statement(initializer)
        header, body_block, exit_block = self.open_loop(node)
        condition = node.child_by_field_name("condition")
        if condition is not None and condition.type != "empty_statement":
            for child in condition.named_children or [condition]:
                self.expr(child, discard=True)
        self.close_header(node, header, body_block, exit_block)
        body = node.child_by_field_name("body")
        if body is not None:
            self.statement(body)
        increment = node.child_by_field_name("increment")
        if increment is not None:
            self.expr(increment, discard=True)
        self.end_loop(header, exit_block)

    def for_in_statement(self, node: Node) -> None:
        right, left = node.child_by_field_name("right"), node.child_by_field_name("left")
        iterable = self.expr(right) if right is not None else const_of("other")
        header, body_block, exit_block = self.open_loop(node)
        self.close_header(node, header, body_block, exit_block)
        if left is not None:
            item = (
                any_index(iterable, self.ctx)
                if isinstance(iterable, Place)
                else Op(operator="iter", style="collection", operands=(iterable,))
            )
            for name in self.pattern_names(left):
                self.b.emit(
                    Assign(target=Place(base=name), value=item, location=self.ctx.loc(node))
                )
        body = node.child_by_field_name("body")
        if body is not None:
            self.statement(body)
        self.end_loop(header, exit_block)

    def switch_statement(self, node: Node) -> None:
        value = node.child_by_field_name("value")
        if value is not None:
            self.expr(value, discard=True)
        body = node.child_by_field_name("body")
        cases = list(body.named_children) if body is not None else []
        end = self.b.new_block()
        self.b.loops.append((end, end))
        blocks = [self.b.new_block() for _ in cases]
        for index, block in enumerate(blocks):
            nxt = self.b.new_block() if index < len(blocks) - 1 else end
            self.b.emit(Branch(condition=Unknown(reason="case"), then_block=block, else_block=nxt))
            if nxt != end:
                self.b.switch(nxt)
        if not blocks:
            self.b.goto(end)
        for index, (case, block) in enumerate(zip(cases, blocks, strict=True)):
            self.b.switch(block)
            self.statements(case.children_by_field_name("body"))
            self.b.goto(blocks[index + 1] if index + 1 < len(blocks) else end)
        self.b.loops.pop()
        self.b.switch(end)

    def try_statement(self, node: Node) -> None:
        body = node.child_by_field_name("body")
        catch = node.child_by_field_name("handler")
        final = node.child_by_field_name("finalizer")
        dispatch = self.b.new_block() if catch is not None else None
        final_block = self.b.new_block() if final is not None else None
        after = self.b.new_block()
        join = final_block if final_block is not None else after
        entry = None
        if dispatch is not None:
            entry = self.b.try_entry()
            self.b.handlers.append(dispatch)
        if body is not None:
            self.statements(body.named_children)
        if dispatch is not None and entry is not None:
            self.b.handlers.pop()
            self.b.reach_handler(entry, dispatch)
        self.b.goto(join)
        if dispatch is not None and catch is not None:
            self.b.switch(dispatch)
            param = catch.child_by_field_name("parameter")
            if param is not None:
                for name in self.pattern_names(param):
                    self.b.emit(
                        Assign(
                            target=Place(base=name),
                            value=const_of("other"),
                            location=self.ctx.loc(catch),
                        )
                    )
            catch_body = catch.child_by_field_name("body")
            if catch_body is not None:
                self.statements(catch_body.named_children)
            self.b.goto(join)
        if final_block is not None and final is not None:
            self.b.switch(final_block)
            final_body = final.child_by_field_name("body") or final
            self.statements(final_body.named_children)
            self.b.goto(after)
        self.b.switch(after)

    # --- expressions -------------------------------------------------------------------------

    def place_of(self, node: Node | None) -> Place:
        if node is None:
            return self.b.temp()
        if node.type in {"identifier", "this", "super"}:
            return Place(base=self.ctx.text(node))
        if node.type == "member_expression":
            prop = self.ctx.text(node.child_by_field_name("property"))
            return with_step(
                self.place_of(node.child_by_field_name("object")), "." + prop, self.ctx
            )
        if (
            node.type in {"parenthesized_expression", "non_null_expression", "as_expression"}
            and node.named_children
        ):
            return self.place_of(node.named_children[0])
        value = self.expr(node)
        if isinstance(value, Place):
            return value
        temp = self.b.temp()
        self.b.emit(Assign(target=temp, value=value, location=self.ctx.loc(node)))
        return temp

    def expr(self, node: Node, dest: Place | None = None, discard: bool = False) -> Expr:  # noqa: PLR0911, PLR0912
        self.b.tick()
        kind = node.type
        if kind in {"identifier", "this", "super", "member_expression"}:
            return self.place_of(node)
        if kind in {"call_expression", "new_expression"}:
            return self.call(node, dest, discard)
        if kind == "subscript_expression":
            return self.subscript(node, dest)
        if kind == "string":
            return const_of(
                "str",
                self.ctx.shape(
                    "".join(
                        self.ctx.text(c) for c in node.named_children if c.type == "string_fragment"
                    )
                ),
            )
        if kind == "template_string":
            return self.template(node)
        if kind == "number":
            return number_const(self.ctx.text(node))
        if kind in {"true", "false"}:
            return const_of("bool", kind)
        if kind in {"null", "undefined"}:
            return const_of("none")
        if kind == "regex":
            return const_of("regex", self.ctx.shape(self.ctx.text(node)))
        if kind == "binary_expression":
            return self.binary(node)
        if kind == "assignment_expression":
            return self.assignment(node)
        if kind == "augmented_assignment_expression":
            return self.augmented(node)
        if kind in {
            "parenthesized_expression",
            "await_expression",
            "non_null_expression",
            "as_expression",
            "spread_element",
            "satisfies_expression",
        }:
            inner = node.named_children
            return self.expr(inner[0], dest, discard) if inner else const_of("other")
        if kind in {"ternary_expression", "unary_expression", "update_expression"}:
            negates = kind == "unary_expression" and node.children[0].type == "!"
            return Op(
                operator="!" if negates else kind,
                style="bool" if kind == "ternary_expression" else "unary",
                operands=tuple(self.expr(c) for c in node.named_children),
            )
        if kind == "object":
            return self.plain_object(node)
        if kind == "array":
            return Op(
                operator=kind,
                style="collection",
                operands=tuple(self.expr(c) for c in node.named_children),
            )
        if kind == "shorthand_property_identifier":
            return Place(base=self.ctx.text(node))
        if kind in FUNCTION_TYPES:
            self._callbacks += 1
            qualname = f"{self.scope}.<callback{self._callbacks}>".lstrip(".")
            self.queue_inner(node, qualname)
            return function_const(qualname)
        if kind == "sequence_expression":
            last: Expr = const_of("other")
            for child in node.named_children:
                last = self.expr(child, discard=True)
            return last
        if kind in {"comment", "type_annotation"}:
            return const_of("other")
        return unknown(node, self.ctx, IDENTIFIERS, kind)

    def plain_object(self, node: Node) -> Expr:
        """An object literal that is not stored under a name: ``{ text: sql, values }``."""
        operands: list[Expr] = []
        for child in node.named_children:
            if child.type == "pair":
                value = child.child_by_field_name("value")
                operands.append(
                    self.member(
                        self.key_of(child),
                        self.expr(value) if value is not None else const_of("other"),
                    )
                )
            elif child.type == "shorthand_property_identifier":
                name = self.ctx.text(child)
                operands.append(self.member(name, Place(base=name)))
            elif child.type == "method_definition":
                self._callbacks += 1
                qualname = f"{self.scope}.<callback{self._callbacks}>".lstrip(".")
                self.queue_inner(child, qualname)
            else:
                operands.append(self.expr(child))
        return Op(operator="object", style="collection", operands=tuple(operands))

    def assignment(self, node: Node) -> Expr:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or right is None:
            return unknown(node, self.ctx, IDENTIFIERS, "assignment")
        self.assign_into(left, right, node)
        return self.target_place(left) if left.type not in PATTERNS else const_of("other")

    def augmented(self, node: Node) -> Expr:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or right is None:
            return unknown(node, self.ctx, IDENTIFIERS, "augmented")
        place = self.target_place(left)
        operator = self.ctx.text(node.child_by_field_name("operator")).removesuffix("=")
        self.b.emit(
            Assign(
                target=place,
                location=self.ctx.loc(node),
                value=Op(
                    operator=operator,
                    style="concat" if operator == "+" else "binary",
                    operands=(place, self.expr(right)),
                ),
            )
        )
        return place

    def call(self, node: Node, dest: Place | None, discard: bool) -> Expr:
        function = node.child_by_field_name("function") or node.child_by_field_name("constructor")
        arguments = node.child_by_field_name("arguments")
        function = unwrap(function) if function is not None else None
        receiver = None
        named = None  # the member a call such as ``service["run"]()`` names
        if function is not None and function.type in {"member_expression", "subscript_expression"}:
            receiver = self.place_of(function.child_by_field_name("object"))
        if function is not None and function.type == "subscript_expression":
            named = function.child_by_field_name("index")
            if named is not None and named.type != "string":
                self.expr(named)
                named = None
        if function is not None and function.type in {*FUNCTION_TYPES, "call_expression"}:
            self.expr(function)  # an immediately invoked function, or ``make(value)()``
        if arguments is not None and arguments.type == "template_string":
            args = self.tagged_arguments(arguments)
        else:
            args = tuple(
                self.argument(a)
                for a in (arguments.named_children if arguments is not None else [])
                if a.type != "comment"
            )
        result = None if discard else (dest if dest is not None else self.b.temp())
        if dest is not None and not discard:
            self._used_dest = True
        text = self.ctx.text(function)
        if receiver is not None and named is not None:
            text = f"{receiver.text}.{self.string_value(named)}"
        if node.type == "new_expression":
            text = "new " + text
        callee = self.ctx.callee(function, text)
        if callee.symbol is None and function is not None and node.type == "call_expression":
            callee = callee.model_copy(update={"symbol": self.package_member(function)})
        self.b.emit(
            Call(
                callee=callee,
                args=args,
                result=result,
                receiver=receiver,
                handler=self.b.handler,
                location=self.ctx.loc(node),
            )
        )
        return result if result is not None else const_of("none")

    def argument(self, node: Node) -> Expr:
        """An argument of a call; ``...values`` stays marked as unpacked."""
        value = self.expr(node)
        if node.type != "spread_element":
            return value
        return Op(operator="...", style="collection", operands=(value,))

    def tagged_arguments(self, node: Node) -> tuple[Expr, ...]:
        """The arguments a tagged template passes: the literal parts, then each substitution."""
        shape = self.ctx.shape(self.string_value(node))
        values = [
            self.expr(child.named_children[0])
            for child in node.named_children
            if child.type == "template_substitution" and child.named_children
        ]
        return (const_of("str", shape), *values)

    def subscript(self, node: Node, dest: Place | None) -> Expr:
        base = self.place_of(node.child_by_field_name("object"))
        index = node.child_by_field_name("index")
        args = (index_const(self.expr(index), self.ctx.text(index)),) if index is not None else ()
        result = dest if dest is not None else self.b.temp()
        if dest is not None:
            self._used_dest = True
        self.b.emit(
            Call(
                callee=self.ctx.callee(None, f"{base.text}.__getitem__"),
                args=args,
                result=result,
                receiver=base,
                handler=self.b.handler,
                location=self.ctx.loc(node),
            )
        )
        return result

    def template(self, node: Node) -> Expr:
        operands: list[Expr] = []
        substituted = False
        for child in node.named_children:
            if child.type == "string_fragment":
                operands.append(const_of("str", self.ctx.shape(self.ctx.text(child))))
            elif child.type == "template_substitution":
                substituted = True
                inner = child.named_children
                operands.append(self.expr(inner[0]) if inner else const_of("other"))
        if not substituted:
            return const_of(
                "str",
                self.ctx.shape(
                    "".join(
                        self.ctx.text(c) for c in node.named_children if c.type == "string_fragment"
                    )
                ),
            )
        return Op(operator="`", style="template", operands=tuple(operands))

    def binary(self, node: Node) -> Expr:
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        operator = self.ctx.text(node.child_by_field_name("operator"))
        if left is None or right is None:
            return unknown(node, self.ctx, IDENTIFIERS, "binary")
        lhs, rhs = self.expr(left), self.expr(right)
        if operator == "+":
            parts: list[Expr] = []
            for side in (lhs, rhs):
                if isinstance(side, Op) and side.style == "concat":
                    parts.extend(side.operands)
                else:
                    parts.append(side)
            return Op(operator="+", style="concat", operands=tuple(parts))
        style: OpStyle = (
            "compare" if operator in {"==", "===", "!=", "!==", "<", ">", "<=", ">="} else "binary"
        )
        return Op(operator=operator, style=style, operands=(lhs, rhs))


__all__ = ["JavaScriptLowering"]
