"""No command, option or route of the product stands for code that does not exist.

Commands and routes reach other packages by name at run time (``load_backend``, ``run_backend`` and
``importlib.import_module``), so a misspelt or planned name is seen by no type checker. These tests
read every such call from the source, and import what it names.
"""

import ast
import importlib
from collections.abc import Iterator
from pathlib import Path

import pytest

import codekavach
from codekavach.cli.app import LAZY_COMMANDS

SOURCE = Path(codekavach.__file__).parent
# The wrapper of ``eval_cmd`` that fills in the module, and the modules that pass names on.
WRAPPED = {"_run": "codekavach.eval"}
DEFINITIONS = {"backends.py", "deferred.py"}


def _constants(tree: ast.Module) -> dict[str, ast.expr]:
    """Names of a module that are assigned once, with their values."""
    found: dict[str, list[ast.expr]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value:
            found.setdefault(node.target.id, []).append(node.value)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    found.setdefault(target.id, []).append(node.value)
                elif isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple):
                    for name, value in zip(target.elts, node.value.elts, strict=True):
                        if isinstance(name, ast.Name):
                            found.setdefault(name.id, []).append(value)
    return {name: values[0] for name, values in found.items() if len(values) == 1}


def _words(node: ast.expr, constants: dict[str, ast.expr]) -> list[str]:
    """The strings an argument stands for; a name nobody can read off the source fails."""
    if isinstance(node, ast.Starred):
        node = node.value
    if isinstance(node, ast.Name) and node.id in constants:
        node = constants[node.id]
    parts = node.elts if isinstance(node, ast.Tuple) else [node]
    values = [part.value for part in parts if isinstance(part, ast.Constant)]
    assert len(values) == len(parts), f"line {node.lineno}: write the name out"
    return [str(value) for value in values]


def _name(call: ast.Call) -> str:
    function = call.func
    return function.id if isinstance(function, ast.Name) else getattr(function, "attr", "")


def targets(text: str) -> Iterator[tuple[str, str | None]]:
    """``(module, attribute)`` of every call by name in one source file."""
    tree = ast.parse(text)
    constants = _constants(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Call):
            called = node.value  # importlib.import_module("codekavach.x").attribute
            if _name(called) == "import_module" and isinstance(called.args[0], ast.Constant):
                yield str(called.args[0].value), node.attr
        if not isinstance(node, ast.Call):
            continue
        if _name(node) == "import_module" and isinstance(node.args[0], ast.Constant):
            yield str(node.args[0].value), None
        elif _name(node) == "load_backend":
            module, attribute = (word for arg in node.args for word in _words(arg, constants))
            yield module, attribute
        elif _name(node) in {"run_backend", *WRAPPED}:
            given = {word.arg: word.value for word in node.keywords}
            if "attribute" in given:
                (attribute,) = _words(given["attribute"], constants)
                named = _words(given["module"], constants) if "module" in given else []
                yield (named or [WRAPPED[_name(node)]])[0], attribute


TARGETS = sorted(
    {
        (str(path.relative_to(SOURCE)), module, attribute)
        for path in SOURCE.rglob("*.py")
        if path.name not in DEFINITIONS
        for module, attribute in targets(path.read_text(encoding="utf-8"))
        if module.startswith("codekavach")
    },
    key=str,
)


def test_the_calls_are_found() -> None:
    assert len(TARGETS) > 50
    named = {(module, attribute) for _, module, attribute in TARGETS}
    for expected in (
        ("codekavach.privacy.vault_admin", "VaultAdmin"),
        ("codekavach.privacy.vault.salt", "get_or_create_salt"),  # through a starred constant
        ("codekavach.report.render.delta", "delta_json"),  # through a local name
        ("codekavach.eval", "run_detection_eval"),  # through the wrapper
    ):
        assert expected in named


@pytest.mark.parametrize(("where", "module", "attribute"), TARGETS, ids=str)
def test_every_name_leads_to_code(where: str, module: str, attribute: str | None) -> None:
    loaded = importlib.import_module(module)
    assert attribute is None or callable(getattr(loaded, attribute, None)), where


def test_a_name_that_leads_nowhere_is_found() -> None:
    planned = (
        'A: Final = ("codekavach.privacy.vault.admin", "Admin")\nload_backend(*A, feature="x")'
    )
    (found,) = targets(planned)
    assert found == ("codekavach.privacy.vault.admin", "Admin")
    with pytest.raises(ModuleNotFoundError):
        test_every_name_leads_to_code("cli/vault.py", *found)
    with pytest.raises(AssertionError, match="write the name out"):
        list(targets("load_backend(module, attribute, feature=feature)"))


@pytest.mark.parametrize("entry", LAZY_COMMANDS, ids=lambda entry: entry.name)
def test_every_command_of_the_root_has_its_module(entry: object) -> None:
    module, attribute = entry.module, entry.attribute  # type: ignore[attr-defined]
    assert getattr(importlib.import_module(module), attribute)


def test_no_route_answers_that_it_is_not_implemented() -> None:
    """The one 501 left is the handler for an installation with missing files."""
    found = {
        str(path.relative_to(SOURCE))
        for path in (SOURCE / "server").rglob("*.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Constant)
        and (node.value == 501 or node.value in {"not_implemented", "HTTP_501_NOT_IMPLEMENTED"})
    }
    assert found == {str(Path("server") / "errors.py")}


def test_no_text_of_the_program_promises_a_later_version() -> None:
    promises = (
        "delivered by",
        "in this build",
        "later epic",
        "has not landed",
        "until it lands",
        "available in this version",
    )
    found = [
        f"{path.relative_to(SOURCE)}: {promise}"
        for path in SOURCE.rglob("*.py")
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
        for promise in promises
        if promise in " ".join(node.value.casefold().split())
    ]
    assert found == []
