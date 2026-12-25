"""What a condition says about a value once it let the value through (issue 247, evidence check).

Owning epic: E23. A branch in front of a dangerous call is a guard only when passing it says
something about what the value *is*. ``if name is None: return`` keeps the program from the call for
a missing value, and every hostile text passes it. ``tells`` reads the condition of a branch in the
sense in which the program goes on to the call:

* the value equals something, or is found in a list: that settles what it can be, unless whoever
  sends the value also sends what it is compared with;
* the value begins or ends with something: that settles where an address goes and in which directory
  a file is, and nothing about the rest of a query, a command or a page;
* a function that is given the value decided: ``fullmatch(pattern, name)``, ``is_safe(name)``. Its
  answer is taken for a check in both senses, because a pattern can describe good or bad text;
* the value is there, is text, has a length, differs from one constant or is missing from a list:
  this says nothing about the rest of the values, so it is not a guard.

What the condition is made of but cannot be read here counts as not a guard. The worst that follows
is that a person looks at a dismissal that was right.
"""

from collections.abc import Callable
from typing import Final, Protocol

from codekavach.analysis.taint.defuse import Site
from codekavach.analysis.taint.ir import Call, Const, Expr, IRFunction, Op, Place
from codekavach.analysis.taint.strings import last_segment
from codekavach.analysis.taint.vocabulary import Vocabulary

_AND: Final = frozenset({"and", "&&"})
_OR: Final = frozenset({"or", "||"})
_NOT: Final = frozenset({"not", "!"})
_SAME: Final = frozenset({"==", "===", "is", "in"})
_OTHER: Final = frozenset({"!=", "!==", "is not", "not in", "<>"})
_TYPED_NUMBERS: Final = frozenset({"number", "bigint", "boolean"})

_MEASURES: Final = frozenset(
    {
        "len",
        "length",
        "size",
        "count",
        "Count",
        "Length",
        "sizeof",
        "strlen",
        "mb_strlen",
        "byteLength",
    }
)
_ABOUT_PRESENCE: Final = frozenset(
    {
        *_MEASURES,
        *("isinstance", "issubclass", "hasattr", "callable", "type", "bool", "Boolean", "any"),
        *("isset", "empty", "is_null", "is_string", "is_array", "is_object", "gettype", "strval"),
        *("isEmpty", "isBlank", "isNotEmpty", "isNotBlank", "isPresent", "hasText", "hasLength"),
        *("nonNull", "isNull", "isArray", "isString", "hasOwnProperty", "Trim", "TrimSpace"),
        *("IsNullOrEmpty", "IsNullOrWhiteSpace", "GetType", "Any"),
        *("strpos", "stripos", "mb_strpos", "strstr", "str_contains", "substr_count", "instanceof"),
    }
)
"""Functions that tell whether a value is there, which type it has, how long it is or whether a
text is somewhere in it."""
_FINDS: Final = frozenset(
    {
        *("equals", "equalsIgnoreCase", "Equals", "EqualFold", "SequenceEqual", "compare_digest"),
        *("includes", "contains", "Contains", "ContainsKey", "containsKey", "__contains__", "has"),
        *("in_array", "array_key_exists", "array_search", "__getitem__"),
        *("indexOf", "IndexOf", "findIndex"),
    }
)
"""Functions that compare a value with others: only a positive answer settles what it is."""
_BEGINS: Final = frozenset(
    {"startswith", "startsWith", "StartsWith", "HasPrefix", "str_starts_with", "hasPrefix"}
)
_ENDS: Final = frozenset(
    {"endswith", "endsWith", "EndsWith", "HasSuffix", "str_ends_with", "hasSuffix"}
)
"""Functions that look at one end of a text."""

_MATCHES: Final = frozenset(
    {
        *("fullmatch", "match", "search", "test", "matches", "exec", "preg_match", "IsMatch"),
        *("MatchString", "matchAll", "findall", "find"),
    }
)
"""Functions that hold a text against a pattern."""

_LEAVES: Final = frozenset(
    {
        *("sys.exit", "os._exit", "os.abort", "builtins.exit", "builtins.quit", "exit", "quit"),
        *("flask.abort", "werkzeug.exceptions.abort", "quart.abort", "bottle.abort", "abort"),
        *("process.exit", "process.abort", "os.Exit", "log.Fatal", "log.Fatalf", "log.Fatalln"),
        *("panic", "System.exit", "java.lang.System.exit"),
        *("Environment.Exit", "System.Environment.Exit"),
    }
)


def leaves(call: Call) -> bool:
    """Whether ``call`` ends the function: ``abort(400)``, ``sys.exit()``, ``panic(...)``."""
    if call.handler is not None:  # what it raises is caught here
        return False
    if call.callee.symbol is not None:
        return call.callee.symbol in _LEAVES
    return call.callee.text in _LEAVES


class View(Protocol):
    """What the reader asks about a place at one statement; ``flow.FunctionFlow`` answers it."""

    def reads_value(self, place: Place, site: Site) -> bool:
        """Whether ``place`` holds the value or something made from it."""
        ...

    def is_value(self, place: Place, site: Site) -> bool:
        """Whether ``place`` is what the dangerous statement reads."""
        ...

    def from_outside(self, place: Place, site: Site) -> bool:
        """Whether ``place`` holds something else that comes from outside."""
        ...

    def defined(self, place: Place, site: Site) -> list[tuple[Expr | Call, Site]]:
        """What ``place`` was given, and where; empty when that is not in this function."""
        ...


class Reader:
    """Reads a condition that stands at ``site``; ``contexts``: where the value is dangerous."""

    def __init__(
        self, words: Vocabulary, view: View, site: Site, contexts: frozenset[str] = frozenset()
    ) -> None:
        self._words = words
        self._view = view
        self._site = site
        self._contexts = contexts

    def _is_value(self, place: Place) -> bool:
        return self._view.is_value(place, self._site)

    def _given(self, place: Place) -> list[tuple[Expr | Call, "Reader"]]:
        """What ``place`` was given, each with a reader for the statement that gave it."""
        return [
            (item, Reader(self._words, self._view, site, self._contexts))
            for item, site in self._view.defined(place, self._site)
        ]

    def tells(self, condition: Expr, *, holds: bool, depth: int = 8) -> bool:
        """Whether ``condition`` being ``holds`` says what the value is, not only that it is."""
        if isinstance(condition, Place):
            return depth > 0 and self._place(condition, holds, depth)
        if depth <= 0 or not isinstance(condition, Op):
            return False
        if condition.style == "compare" and len(condition.operands) == 2:
            return self._compare(condition, holds, depth)
        if condition.operator in _NOT and condition.operands:
            return self.tells(condition.operands[0], holds=not holds, depth=depth - 1)
        parts = [self.tells(part, holds=holds, depth=depth - 1) for part in condition.operands]
        # ``a and b`` being true says both; being false it says one of them, nobody knows which
        if condition.operator in (_AND if holds else _OR):
            return any(parts)
        return condition.operator in _AND | _OR and bool(parts) and all(parts)

    def _place(self, place: Place, holds: bool, depth: int) -> bool:
        """``if checked:`` says what the function said that ``checked`` came from."""
        if self._is_value(place):
            return False  # the value is there, and that is all
        given = self._given(place)
        return bool(given) and all(
            there.accepts(item, holds)
            if isinstance(item, Call)
            else there.tells(item, holds=holds, depth=depth - 1)
            for item, there in given
        )

    def accepts(self, call: Call, holds: bool) -> bool:
        """Whether the answer ``holds`` of ``call``, which stands here, says what the value is."""
        name = last_segment(call.callee.text)
        if name in _ABOUT_PRESENCE or name in self._words.strings or name in self._words.reads:
            return False
        given = [*call.args, *(value for _, value in call.kwargs)]
        if name in _FINDS | _BEGINS | _ENDS | _MATCHES and any(
            self._is_open(item) for item in (*given, call.receiver) if item is not None
        ):
            return False
        in_arguments = any(self._reads(item) for item in given)
        in_receiver = call.receiver is not None and self._reads(call.receiver)
        if name in _BEGINS | _ENDS:
            settled = {"url", "path"} if name in _BEGINS else {"url"}
            return holds and bool(settled & self._contexts) and (in_arguments or in_receiver)
        if name in _FINDS:
            return holds and (in_arguments or (in_receiver and name.lower().startswith("equal")))
        return in_arguments or in_receiver

    def _compare(self, condition: Op, holds: bool, depth: int) -> bool:
        left, right = condition.operands
        operator = condition.operator
        same = operator in _SAME | _OTHER and (operator in _SAME) is holds
        if self._is_open(left) or self._is_open(right):
            return False
        if operator in {"in", "not in"}:
            return same and self._reads(left) and not self._reads(right)
        for value, other in ((left, right), (right, left)):
            if _is_constant(other):
                if operator in _SAME | _OTHER:
                    return self._equals(value, other, same, depth)
                # ``ALLOWED.indexOf(name) > -1``; otherwise an order says nothing about a text
                return self._found(value, holds=(operator in {">", ">="}) is holds)
        return same and (self._settles(left, None) or self._settles(right, None))

    def _equals(self, value: Expr, other: Expr, same: bool, depth: int) -> bool:
        """What it says that ``value`` is, or is not, ``other``, which is a literal."""
        kind = other.kind if isinstance(other, Const) else ""
        shape = other.shape if isinstance(other, Const) else None
        if kind == "none":
            return self.tells(value, holds=not same, depth=depth - 1)
        if kind == "bool":
            known = shape in {"true", "false"}
            return known and self.tells(value, holds=same is (shape == "true"), depth=depth - 1)
        if isinstance(value, Op) and value.style == "unary":  # ``typeof value``
            return same and shape in _TYPED_NUMBERS
        if self._found(value, holds=not same):
            return True
        return same and self._settles(value, other)

    def _found(self, value: Expr, *, holds: bool) -> bool:
        """``holds``: the search in ``value`` found something, whose answer is a position."""
        if not isinstance(value, Place) or self._is_value(value):
            return False
        given = self._given(value)
        return bool(given) and all(
            isinstance(item, Call)
            and last_segment(item.callee.text) in {"indexOf", "IndexOf", "findIndex"}
            and there.accepts(item, holds)
            for item, there in given
        )

    def _settles(self, value: Expr, other: Expr | None) -> bool:
        """Whether it settles the value that ``value`` equals ``other``."""
        if isinstance(other, Const) and other.kind == "str" and not other.shape:
            return False
        if not self._reads(value):
            return False
        if isinstance(value, Place):
            if value.steps and value.steps[-1].lstrip(".") in _MEASURES:
                return False
            calls = [item for item, _ in self._given(value) if isinstance(item, Call)]
            if any(last_segment(call.callee.text) in _ABOUT_PRESENCE for call in calls):
                return False
        return True

    def _is_open(self, expr: Expr) -> bool:
        """Whether ``expr`` holds something else that whoever sends the value can choose."""
        if isinstance(expr, Place):
            return self._view.from_outside(expr, self._site)
        return isinstance(expr, Op) and any(self._is_open(item) for item in expr.operands)

    def _reads(self, expr: Expr) -> bool:
        if isinstance(expr, Place):
            return self._view.reads_value(expr, self._site)
        return isinstance(expr, Op) and any(self._reads(item) for item in expr.operands)


def _is_constant(expr: Expr) -> bool:
    """A literal, also a negative number."""
    if isinstance(expr, Op) and expr.style == "unary":
        return all(isinstance(item, Const) for item in expr.operands)
    return isinstance(expr, Const)


def receiving(call: Call, body: IRFunction, about: Callable[[Expr], bool]) -> frozenset[str]:
    """The parameters of ``body`` that ``call`` gives the value to."""
    names = list(body.params)
    if body.method_of is not None and names[:1] in (["self"], ["cls"]):
        names = names[1:]
    found = {name for name, value in zip(names, call.args, strict=False) if about(value)}
    return frozenset(found | {name for name, value in call.kwargs if about(value)})


__all__ = ["Reader", "View", "leaves", "receiving"]
