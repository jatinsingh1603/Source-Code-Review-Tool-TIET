"""Where the files that ship beside the code are: rule packs, sample project, policies, dashboard.

Owning epic: E39 (packaging).

A source checkout and the container images keep these files next to ``src/``; an installed wheel
carries them inside the package, where ``hatch_build.py`` puts them. ``bundled`` looks in the
package first and in the checkout second, so every caller finds the same files however CodeKavach
was installed. ``BUNDLED`` is the one list of them; the build hook reads it too, from the source
text, so the two cannot drift.
"""

from pathlib import Path
from typing import Final

PACKAGE_ROOT: Final = Path(__file__).resolve().parents[1]

# Path inside the package -> path inside a checkout.
BUNDLED: Final[dict[str, str]] = {
    "rules": "rules",
    "samples/kavachbank": "fixtures/kavachbank",
    "policy_examples": "docs/examples",
    "dashboard": "ui/dist",
}


def checkout_root() -> Path | None:
    """The source checkout (or image) this package runs from, or ``None`` for an installed wheel."""
    if PACKAGE_ROOT.parent.name != "src":
        return None
    root = PACKAGE_ROOT.parents[1]
    return root if (root / "pyproject.toml").is_file() else None


def shipped_dir(relative: str) -> Path | None:
    """The directory a checkout has at ``relative``, wherever this installation keeps it."""
    root = checkout_root()
    if root is not None and (root / relative).is_dir():
        return root / relative
    name = next((name for name, source in BUNDLED.items() if source == relative), None)
    return bundled(name) if name is not None else None


def bundled(name: str, *, package_root: Path = PACKAGE_ROOT) -> Path | None:
    """The directory of the shipped files ``name`` (a key of ``BUNDLED``), or ``None``."""
    relative = BUNDLED[name]
    packaged = package_root / name
    if packaged.is_dir():
        return packaged
    root = checkout_root()
    if root is not None and (root / relative).is_dir():
        return root / relative
    return None
