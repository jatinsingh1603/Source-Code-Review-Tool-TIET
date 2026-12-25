"""In which order Python asks the base classes of a view (E17).

Owning epic: E17. A mixin such as ``LoginRequiredMixin`` guards a view in its ``dispatch`` and then
asks the next class. ``View.dispatch`` calls the handler and asks nobody, so a mixin that stands
after it guards nothing. ``Bases.order`` is the method resolution order of a class (C3), over the
classes of the project and the names of the library classes they extend.
"""

from dataclasses import dataclass
from typing import Final

from codekavach.analysis.taint.project import FunctionKey, ProjectIndex, calls_of, names_in

MAX_CLASSES: Final = 64  # most classes put in order for one view
ROOTS: Final = frozenset({"View", "APIView", "MethodView", "Resource"})
"""Library classes whose ``dispatch`` ends with the handler."""
DISPATCH: Final = ("dispatch", "dispatch_request")

Node = tuple[str, str]  # the file and name of a class, or an empty file for one of a library


@dataclass(frozen=True, slots=True)
class Step:
    """One class of the order: how its subclasses write it, and whether it asks nobody after it."""

    node: Node
    written: frozenset[tuple[str, str]]
    settles: bool


class Bases:
    """Reads the bases of the classes of one project."""

    def __init__(self, index: ProjectIndex) -> None:
        self.index = index
        self._written: dict[Node, set[tuple[str, str]]] = {}
        self._orders: dict[Node, list[Node]] = {}

    def order(self, view: FunctionKey) -> list[Step] | None:
        """The classes in the order they are asked; ``None`` when Python would refuse them."""
        found = self._merged(view, ())
        if found is None:
            return None
        return [
            Step(node, frozenset(self._written.get(node, ())), self._settles(node))
            for node in found
        ]

    def _settles(self, node: Node) -> bool:
        if not node[0]:
            return node[1] in ROOTS
        for name in DISPATCH:
            function = self.index.functions.get((node[0], f"{node[1]}.{name}"))
            if function is not None:
                return not any(call.callee.text.startswith("super") for call in calls_of(function))
        return False

    def _merged(self, node: Node, above: tuple[Node, ...]) -> list[Node] | None:
        known = self._orders.get(node)
        if known is not None:
            return known
        if node in above or len(self._orders) >= MAX_CLASSES:
            return None
        bases = list(dict.fromkeys(self._bases(node)))
        orders = []
        for base in bases:
            order = self._merged(base, (*above, node))
            if order is None:
                return None
            orders.append(list(order))
        waiting = [*orders, bases]
        found = [node]
        while waiting := [order for order in waiting if order]:
            head = next(
                (o[0] for o in waiting if not any(o[0] in other[1:] for other in waiting)), None
            )
            if head is None:
                return None
            found.append(head)
            waiting = [[item for item in order if item != head] for order in waiting]
        self._orders[node] = found
        return found

    def _bases(self, node: Node) -> list[Node]:
        path, name = node
        if not path:
            return _of_library(name)
        lineage = self.index.lineage(path, name)
        found: list[Node] = []
        for text in lineage[0][1].bases if lineage else ():
            names = names_in(text.partition("[")[0].partition("(")[0])
            if names is None:
                continue
            entity = self.index.resolve(names, path)
            of_project = entity is not None and entity.kind == "class"
            base = (entity.path, entity.name) if entity and of_project else ("", names[-1])
            self._written.setdefault(base, set()).add((path, ".".join(names)))
            found.append(base)
        return found


def _of_library(name: str) -> list[Node]:
    """What a view class of a library extends, as far as the order of ``dispatch`` needs it."""
    if name in {"APIView", "MethodView"}:
        return [("", "View")]
    if name.endswith(("APIView", "ViewSet")):
        return [("", "APIView")]
    if name == "Resource":
        return [("", "MethodView")]
    return [("", "View")] if name.endswith("View") and name != "View" else []


__all__ = ["DISPATCH", "Bases", "Step"]
