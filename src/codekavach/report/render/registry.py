"""The registry that finds renderers by format name.

Owning epic: E31 (E31-01). Moved here from ``codekavach.report.render.base``, which still
re-exports ``RendererRegistry`` and ``renderer_registry``.

``renderer_registry(settings)`` reads the ``codekavach.renderers`` entry points through the plugin
registry, so the ``[plugins]`` allow-list and disable-list apply: a renderer that the settings do
not allow is never imported. Building the registry imports only the renderer modules, and those
import their heavy engines (WeasyPrint, XlsxWriter, python-docx) inside ``render``, so listing
the formats stays cheap; a test checks that none of them is in ``sys.modules`` afterwards.

An entry may also be a zero-argument factory, which is called on the first ``get``: an embedder
or a test can ``register`` a renderer whose module is costly to import without paying for it
until the format is rendered.
"""

import threading
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, TypeGuard, cast

from codekavach.config import Settings
from codekavach.core.log import get_logger
from codekavach.core.plugins.registry import registry_from_environment

if TYPE_CHECKING:
    from codekavach.report.render.base import Renderer

type RendererFactory = Callable[[], Renderer]
type Entry = Renderer | RendererFactory

_log = get_logger(__name__)


def _is_renderer(entry: object) -> TypeGuard["Renderer"]:
    """A renderer instance; a renderer class also matches the protocol but is a factory."""
    from codekavach.report.render.base import Renderer  # noqa: PLC0415 - base re-exports us

    return isinstance(entry, Renderer) and not isinstance(entry, type)


class RendererRegistry:
    """The installed renderers by format name."""

    def __init__(self, renderers: Mapping[str, Entry] | None = None) -> None:
        self._lock = threading.RLock()
        self._entries: dict[str, Entry] = dict(renderers or {})

    def names(self) -> Sequence[str]:
        """The format names that can be rendered, sorted; nothing is loaded."""
        with self._lock:
            return tuple(sorted(self._entries))

    def __contains__(self, name: object) -> bool:
        with self._lock:
            return name in self._entries

    def get(self, name: str) -> "Renderer":
        """The renderer of format ``name``, created on first use when it was registered lazily.

        Raises:
            KeyError: no renderer provides it, or its factory did not give a renderer.
        """
        with self._lock:
            entry = self._entries[name]
            if _is_renderer(entry):
                return entry
            try:
                made: object = cast("RendererFactory", entry)()
            except Exception as error:  # noqa: BLE001 - a broken factory is an absent renderer
                _log.debug("renderer_factory_failed", format=name, error_type=type(error).__name__)
                raise KeyError(name) from None
            if not _is_renderer(made):
                raise KeyError(name)
            self._entries[name] = made
            return made

    def register(self, name: str, renderer: Entry, *, replace: bool = False) -> None:
        """Add ``renderer`` (or a zero-argument factory of one) as format ``name``, in memory.

        Raises:
            ValueError: ``name`` is empty, or already registered and ``replace`` is false.
            TypeError: ``renderer`` is neither a renderer nor callable.
        """
        if not name:
            raise ValueError("a renderer name must not be empty")
        if not _is_renderer(renderer) and not callable(renderer):
            raise TypeError("renderer must be a Renderer or a factory of one")
        with self._lock:
            if name in self._entries and not replace:
                raise ValueError("a renderer of that name is already registered")
            self._entries[name] = renderer


def renderer_registry(settings: Settings | None = None) -> RendererRegistry:
    """The renderers installed in this environment, built-in and plugin, filtered by policy."""
    found = registry_from_environment(settings).renderers()
    return RendererRegistry({name: item for name, item in found.items() if _is_renderer(item)})
