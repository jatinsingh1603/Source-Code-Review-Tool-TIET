"""The renderer registry: listing, lookup, in-memory registration and lazy loading (E31-01)."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.report.model.document import ReportDocument
from codekavach.report.render import base
from codekavach.report.render.base import (
    FullRenderer,
    Renderer,
    check_prerequisites,
    renderer_requires,
)
from codekavach.report.render.registry import RendererRegistry, renderer_registry

BUILT_IN = ("compliance", "csv", "docx", "html", "json", "markdown", "md", "pdf", "sarif", "xlsx")
HEAVY = ("weasyprint", "xlsxwriter", "docx", "matplotlib")


class PlainRenderer:
    """A plugin renderer written to the two-argument protocol only."""

    format = "plain"
    extension = "txt"

    def render(self, doc: ReportDocument, out: Path) -> Path:
        out.write_text("plain", encoding="utf-8")
        return out


class NeedyRenderer(PlainRenderer):
    format = "needy"
    requires = ("codekavach_no_such_module_for_tests", "json")


class CheckingRenderer(PlainRenderer):
    format = "checking"
    binary = False
    requires: tuple[str, ...] = ()

    def check_prerequisites(self) -> tuple[str, ...]:
        return ("the frobnicator",)


class BrokenCheckRenderer(PlainRenderer):
    def check_prerequisites(self) -> tuple[str, ...]:
        raise RuntimeError("boom")


def test_every_built_in_format_is_listed_sorted() -> None:
    names = renderer_registry().names()
    assert set(BUILT_IN) <= set(names)
    assert list(names) == sorted(names)


def test_an_unknown_name_is_a_key_error() -> None:
    with pytest.raises(KeyError):
        renderer_registry().get("no-such-format")


def test_the_registry_is_still_importable_from_base() -> None:
    assert base.RendererRegistry is RendererRegistry
    assert base.renderer_registry is renderer_registry
    from codekavach.report.render import renderer_registry as exported  # noqa: PLC0415

    assert exported is renderer_registry
    with pytest.raises(AttributeError):
        _ = base.no_such_name  # type: ignore[attr-defined]


def test_register_adds_and_refuses_to_replace_unless_asked() -> None:
    registry = RendererRegistry({})
    plain = PlainRenderer()
    registry.register("plain", plain)
    assert registry.names() == ("plain",)
    assert registry.get("plain") is plain
    assert "plain" in registry
    with pytest.raises(ValueError, match="already registered"):
        registry.register("plain", PlainRenderer())
    other = PlainRenderer()
    registry.register("plain", other, replace=True)
    assert registry.get("plain") is other
    with pytest.raises(ValueError, match="empty"):
        registry.register("", plain)
    with pytest.raises(TypeError):
        registry.register("bad", 3)  # type: ignore[arg-type]


def test_a_factory_is_called_once_on_first_get_and_never_on_names() -> None:
    calls: list[int] = []

    def factory() -> Renderer:
        calls.append(1)
        return PlainRenderer()

    registry = RendererRegistry({})
    registry.register("plain", factory)
    registry.register("cls", PlainRenderer)  # a class is a factory, not an instance
    assert registry.names() == ("cls", "plain")
    assert calls == []
    first = registry.get("plain")
    assert registry.get("plain") is first and calls == [1]
    assert isinstance(registry.get("cls"), PlainRenderer)


def test_a_failing_or_wrong_factory_is_an_unknown_renderer() -> None:
    def broken() -> Renderer:
        raise RuntimeError("cannot import")

    registry = RendererRegistry({"broken": broken, "wrong": object})  # type: ignore[dict-item]
    for name in ("broken", "wrong"):
        with pytest.raises(KeyError):
            registry.get(name)


def test_the_plugin_disable_list_removes_a_renderer() -> None:
    settings = Settings.model_validate({"plugins": {"disable": ["renderer:csv"]}})
    names = renderer_registry(settings).names()
    assert "csv" not in names and "html" in names


def test_listing_the_formats_imports_no_heavy_engine() -> None:
    script = (
        "import json, sys\n"
        "from codekavach.report.render import renderer_registry\n"
        "names = renderer_registry().names()\n"
        f"print(json.dumps([list(names), [m for m in {HEAVY!r} if m in sys.modules]]))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, check=True, timeout=120, text=True
    )
    names, loaded = json.loads(result.stdout.strip().splitlines()[-1])
    assert set(BUILT_IN) <= set(names)
    assert loaded == []


def test_a_plain_plugin_renderer_satisfies_the_runtime_protocol() -> None:
    plain = PlainRenderer()
    assert isinstance(plain, Renderer)
    assert not isinstance(plain, FullRenderer)
    assert isinstance(CheckingRenderer(), FullRenderer)
    assert renderer_requires(plain) == ()
    assert check_prerequisites(plain) == ()


def test_prerequisites_come_from_the_renderer_or_from_requires() -> None:
    assert renderer_requires(NeedyRenderer()) == ("codekavach_no_such_module_for_tests", "json")
    assert check_prerequisites(NeedyRenderer()) == ("codekavach_no_such_module_for_tests",)
    assert check_prerequisites(CheckingRenderer()) == ("the frobnicator",)
    assert check_prerequisites(BrokenCheckRenderer()) == (base.PREREQUISITE_CHECK_FAILED,)


def test_the_pdf_renderer_declares_its_engine() -> None:
    pdf = renderer_registry().get("pdf")
    assert renderer_requires(pdf) == ("weasyprint",)
    missing = check_prerequisites(pdf)
    assert isinstance(missing, tuple)
