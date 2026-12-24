"""No setting that does nothing: every key of the settings is read by code that acts on it.

A key counts as used when code reads an attribute of its name (``x.name`` or ``getattr(x, "name")``)
outside the validators of the settings models, or names it by its full dotted path outside the
configuration and evaluation packages. The check is by name, so it can miss a dead key that shares
its name with a live one; it never blames a live key. The two lists below are reviewed by hand.
"""

import ast
import typing
from collections.abc import Iterator
from functools import cache
from pathlib import Path

from pydantic import BaseModel

import codekavach
from codekavach.config import Settings

SOURCE = Path(codekavach.__file__).parent

READ_ANOTHER_WAY = {
    "config_version": "config.loader checks it in the raw file before the model is built",
    "llm.providers.price_input_per_mtok": "ProviderSettings.prices() reads both prices in a loop",
    "llm.providers.price_output_per_mtok": "ProviderSettings.prices() reads both prices in a loop",
}
# Settings whose feature is not built yet. A key leaves this list by being connected or removed;
# none may be added.
NOT_CONNECTED = {
    "privacy.pseudonym.role_hints": "the generator supports it; the privacy stage never passes it",
    "privacy.structured": "configuration files and SQL are not pseudonymised yet (E26-02)",
}


def _nested(annotation: object) -> Iterator[type[BaseModel]]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        yield annotation
    for argument in typing.get_args(annotation):
        yield from _nested(argument)


def _keys(model: type[BaseModel], prefix: str = "") -> Iterator[tuple[str, str]]:
    for name, field in model.model_fields.items():
        yield f"{prefix}{name}", name
        for inner in _nested(field.annotation):
            yield from _keys(inner, f"{prefix}{name}.")


def _is_validator(node: ast.AST) -> bool:
    return isinstance(node, ast.FunctionDef) and any(
        "validator" in ast.unparse(decorator) for decorator in node.decorator_list
    )


def _reads(node: ast.AST, *, skip_validators: bool) -> Iterator[str]:
    if skip_validators and _is_validator(node):
        return
    if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
        yield node.attr
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr":
        name = node.args[1]
        if isinstance(name, ast.Constant):
            yield str(name.value)
    for child in ast.iter_child_nodes(node):
        yield from _reads(child, skip_validators=skip_validators)


@cache
def _used() -> tuple[frozenset[str], frozenset[str]]:
    """The attribute names that are read, and the dotted paths that are named."""
    names: set[str] = set()
    paths: set[str] = set()
    for path in SOURCE.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        package = path.relative_to(SOURCE).parts[0]
        in_models = path.is_relative_to(SOURCE / "config" / "models")
        names.update(_reads(tree, skip_validators=in_models))
        if package not in {"config", "eval"}:
            paths.update(
                node.value
                for node in ast.walk(tree)
                if isinstance(node, ast.Constant) and isinstance(node.value, str)
            )
    return frozenset(names), frozenset(paths)


def _unused() -> set[str]:
    names, paths = _used()
    return {path for path, name in _keys(Settings) if name not in names and path not in paths}


def test_every_setting_is_read_by_code_that_acts_on_it() -> None:
    unknown = sorted(_unused() - set(READ_ANOTHER_WAY) - set(NOT_CONNECTED))
    assert unknown == [], "settings that nothing reads: connect them or remove them"


def test_the_exceptions_are_current() -> None:
    listed = {**READ_ANOTHER_WAY, **NOT_CONNECTED}
    assert sorted(set(listed) - _unused()) == [], "no longer an exception: take it off the list"
    assert all(listed.values()) and len(NOT_CONNECTED) <= 2


def test_a_setting_nothing_reads_is_found() -> None:
    names, _ = _used()
    assert "a_setting_nobody_reads" not in names and "llm_weight" in names
