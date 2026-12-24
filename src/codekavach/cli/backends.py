"""Loading of the back ends of the commands when they are needed.

Owning epic: E05.

Commands reach other packages by name, so that ``--help`` stays fast and the import contracts of
``.importlinter`` hold. ``tests/unit/cli/test_backends_resolve.py`` finds every call and fails when
a name does not exist, so no command can wait for code that is not there. What remains is an
installation with missing files: the command fails with ``backend_unavailable`` (exit 2). Only a
missing module *named in the call* or a missing attribute is treated that way; an ``ImportError``
raised from inside an existing module is a defect and propagates. Tests register fakes in
``_OVERRIDES`` (``tests.support.fakes.fake_backend``).
"""

import importlib
from typing import Any, Final

from codekavach.cli.errors import BackendUnavailableError

_OVERRIDES: dict[tuple[str, str], Any] = {}


INCOMPLETE: Final = "this installation of CodeKavach is incomplete; install the release again"


def _unavailable(feature: str) -> BackendUnavailableError:
    return BackendUnavailableError(f"the code of {feature} is missing", hint=INCOMPLETE)


def load_backend(dotted_module: str, attr: str, *, feature: str) -> Any:
    """``dotted_module.attr``, a registered override, or ``BackendUnavailableError``."""
    override = _OVERRIDES.get((dotted_module, attr))
    if override is not None:
        return override
    try:
        module = importlib.import_module(dotted_module)
    except ModuleNotFoundError as error:
        missing = error.name or ""
        if dotted_module == missing or dotted_module.startswith(f"{missing}."):
            raise _unavailable(feature) from None
        raise
    try:
        return getattr(module, attr)
    except AttributeError:
        raise _unavailable(feature) from None
