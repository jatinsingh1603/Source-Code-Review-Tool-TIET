"""The shared, sandboxed Jinja2 environment of every templated report format.

Owning epic: E31 (E31-01).

Client code and model text are attacker-influenced, so templates run in an immutable sandbox with
autoescaping on for HTML, XML and SVG (and for ``.j2`` and string templates by default), and with
``StrictUndefined`` so a missing value is an error rather than an empty string. Templates load
from an optional consultancy directory first and then from the packaged templates; neither loader
resolves a name containing ``..``, so no template can include a file outside those roots.

The filter set is small and returns plain strings that are escaped like any other value. The only
path that emits unescaped markup is ``embed_svg``, which re-parses the SVG and allows only a known
set of drawing elements without scripts, event handlers or external references.
"""

import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path
from typing import Final

from jinja2 import (
    BaseLoader,
    ChoiceLoader,
    FileSystemLoader,
    PackageLoader,
    StrictUndefined,
    TemplateError,
    select_autoescape,
)
from jinja2.exceptions import UndefinedError
from jinja2.sandbox import ImmutableSandboxedEnvironment, SandboxedEnvironment
from markupsafe import Markup

from codekavach.core.log import get_logger
from codekavach.report.render.base import RenderError
from codekavach.report.render.theme import DEFAULT_THEME, Theme

_log = get_logger(__name__)

AUTOESCAPE_EXTENSIONS: Final = ("html", "htm", "xml", "j2", "svg")
_MARKUP_EXTENSIONS: Final = ("html", "htm", "xml", "svg")
_SEVERITY_LABELS: Final = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
}
_CWE = re.compile(r"^(?:CWE-)?([0-9]{1,5})$", re.IGNORECASE)


def _value(item: object) -> str:
    raw = getattr(item, "value", item)
    return str(raw)


def severity_label(severity: object) -> str:
    """The reader-facing label of a severity name or ``Severity`` member; never a colour."""
    name = _value(severity).strip().lower()
    return _SEVERITY_LABELS.get(name, "Unrated")


def severity_class(severity: object) -> str:
    """The CSS class suffix of a severity: one of the five names, otherwise ``unrated``."""
    name = _value(severity).strip().lower()
    return name if name in _SEVERITY_LABELS else "unrated"


def cwe(identifier: object) -> str:
    """``CWE-89`` for ``89``, ``"89"`` or ``"CWE-89"``; ``n/a`` for anything else."""
    match = _CWE.match(_value(identifier).strip())
    return f"CWE-{int(match.group(1))}" if match else "n/a"


def join_ids(items: Iterable[object] | None, separator: str = ", ") -> str:
    """The items as strings joined by ``separator``; ``n/a`` when there are none."""
    parts = [_value(item) for item in (items or ())]
    return separator.join(parts) if parts else "n/a"


FILTERS: Final = {
    "severity_label": severity_label,
    "severity_class": severity_class,
    "cwe": cwe,
    "join_ids": join_ids,
}


def build_environment(
    theme: Theme | None = None,
    *,
    template_dir: Path | None = None,
    autoescape_html: bool = True,
) -> SandboxedEnvironment:
    """The sandboxed environment of the report templates.

    ``template_dir`` (a consultancy's own templates) is searched before the packaged templates.
    With ``autoescape_html`` false, for text formats such as Markdown or Typst, escaping stays on
    for ``.html``, ``.htm``, ``.xml`` and ``.svg`` templates and is off for the others.
    """
    loaders: list[BaseLoader] = []
    if template_dir is not None:
        loaders.append(FileSystemLoader(template_dir))
    loaders.append(PackageLoader("codekavach.report", "templates"))
    if autoescape_html:
        autoescape = select_autoescape(AUTOESCAPE_EXTENSIONS, default_for_string=True, default=True)
    else:
        autoescape = select_autoescape(_MARKUP_EXTENSIONS, default_for_string=False, default=False)
    env = ImmutableSandboxedEnvironment(
        loader=ChoiceLoader(loaders),
        autoescape=autoescape,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters.update(FILTERS)
    env.globals["theme"] = theme or DEFAULT_THEME
    return env


@lru_cache(maxsize=1)
def default_environment() -> SandboxedEnvironment:
    """The shared environment with the default theme and the packaged templates only."""
    return build_environment()


def render_template(name: str, *, env: SandboxedEnvironment | None = None, **ctx: object) -> str:
    """Render template ``name`` with ``ctx``.

    Raises:
        RenderError: ``template_error`` when the template is missing, invalid, refers to an
            undefined value (the message names it) or breaks the sandbox.
    """
    chosen = env or default_environment()
    try:
        return chosen.get_template(name).render(**ctx)
    except UndefinedError as error:
        _log.warning("report_template_undefined", template=name)
        raise RenderError(
            f"template {name!r} refers to an undefined value: {error.message}",
            reason_code="template_error",
        ) from error
    except TemplateError as error:
        _log.warning("report_template_failed", template=name, error_type=type(error).__name__)
        raise RenderError(
            f"template {name!r} failed: {type(error).__name__}: {error.message}",
            reason_code="template_error",
        ) from error


SHARED_PARTIALS: Final = ("_macros.html", "_severity.html", "_flow_table.html", "_snippet.html")


def check_templates(template_dir: Path | None = None) -> tuple[str, ...]:
    """Problems that would stop the shared templates from loading, for ``codekavach doctor``.

    The packaged partials must parse, and a configured ``template_dir`` must be a readable
    directory whose templates parse too. An empty result means every template loads.
    """
    problems: list[str] = []
    if template_dir is not None and not template_dir.is_dir():
        problems.append(f"template_dir {template_dir} is not a directory")
        template_dir = None
    env = build_environment(template_dir=template_dir)
    names = list(SHARED_PARTIALS)
    if template_dir is not None:
        names.extend(
            path.relative_to(template_dir).as_posix()
            for path in sorted(template_dir.rglob("*"))
            if path.is_file() and path.suffix in {".html", ".j2", ".md", ".svg", ".xml"}
        )
    for name in names:
        try:
            env.get_template(name)
        except TemplateError as error:
            problems.append(f"{name}: {type(error).__name__}: {error.message}")
        except OSError as error:
            problems.append(f"{name}: {type(error).__name__}")
    return tuple(problems)


_SVG_NS: Final = "http://www.w3.org/2000/svg"
_XLINK_NS: Final = "http://www.w3.org/1999/xlink"
_XML_NS: Final = "http://www.w3.org/XML/1998/namespace"
SVG_ELEMENTS: Final = frozenset(
    {
        "svg",
        "g",
        "rect",
        "circle",
        "ellipse",
        "line",
        "polyline",
        "polygon",
        "path",
        "text",
        "tspan",
        "title",
        "desc",
        "defs",
        "clipPath",
        "linearGradient",
        "stop",
        "use",
    }
)
_XML_DECLARATION = re.compile(r"^\s*<\?xml[^<>]*\?>")
# A closing bracket is optional: a browser also follows ``url(`` that the value never closes.
_URL = re.compile(r"url\(([^)]*+)\)?", re.IGNORECASE)


def _refuse(reason: str) -> RenderError:
    _log.warning("report_svg_refused", reason=reason)
    return RenderError(f"embedded SVG refused: {reason}", reason_code="template_error")


def _local(name: str, *, element: bool) -> str:
    if name.startswith("{"):
        namespace, _, local = name[1:].partition("}")
        allowed = {_SVG_NS} if element else {_XLINK_NS, _XML_NS}
        if namespace not in allowed:
            raise _refuse(f"namespace {namespace!r} is not allowed")
        return local
    return name


def _check_attribute(tag: str, name: str, value: str) -> None:
    local = _local(name, element=False)
    if local.lower().startswith("on"):
        raise _refuse(f"event handler attribute {local!r}")
    if local.lower() in {"style", "src"}:
        raise _refuse(f"attribute {local!r} is not allowed")
    if local.lower() == "href" and (tag != "use" or not value.startswith("#")):
        raise _refuse("only a <use> element may refer, and only to a local #id")
    for target in _URL.findall(value):
        if not target.strip().strip("'\"").startswith("#"):
            raise _refuse("an attribute refers to an external resource")
    if "javascript:" in value.lower().replace(" ", ""):
        raise _refuse("an attribute holds a script URL")


def embed_svg(svg: str) -> Markup:
    """``svg`` as markup for a template: the only unescaped path into a report.

    The text is parsed as XML and accepted only if it has no DOCTYPE, entity, comment, CDATA or
    processing instruction (an XML declaration is allowed), its root is ``<svg>``, every element
    is one of ``SVG_ELEMENTS`` and no attribute is an event handler, a style, or a reference
    outside the document.

    Raises:
        RenderError: ``template_error`` naming why the SVG was refused.
    """
    body = _XML_DECLARATION.sub("", svg, count=1)
    if "<!" in body or "<?" in body:
        raise _refuse("DOCTYPE, ENTITY, comment, CDATA or processing instruction")
    try:
        root = ET.fromstring(svg)  # noqa: S314 - no DOCTYPE or ENTITY can reach the parser
    except ET.ParseError as error:
        raise _refuse(f"not well-formed XML ({error.position[0]}:{error.position[1]})") from error
    if _local(root.tag, element=True) != "svg":
        raise _refuse("the root element is not <svg>")
    for node in root.iter():
        if not isinstance(node.tag, str):
            raise _refuse("unexpected node")
        tag = _local(node.tag, element=True)
        if tag not in SVG_ELEMENTS:
            raise _refuse(f"element <{tag}> is not allowed")
        for name, value in node.attrib.items():
            _check_attribute(tag, name, value)
    return Markup(svg)  # noqa: S704 - re-parsed and checked against an element allow-list above
