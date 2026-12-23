"""Build hook: put the files that ship beside the code into the wheel.

Rule packs, the risk knowledge base, the sample project, the example policies and the built
dashboard live next to ``src/`` in a checkout. ``codekavach.core.resources`` lists them and finds
them at run time. An editable install reads them from the checkout, so nothing is copied there.

A missing directory stops the build: a wheel without its rule packs would scan with fewer rules.
The dashboard is the exception, because it needs Node to build. It is included when ``ui/dist``
exists; ``CODEKAVACH_BUILD_REQUIRE_DASHBOARD=1`` (set by the release workflow) makes it mandatory.
"""

import ast
import os
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

RESOURCES = Path("src") / "codekavach" / "core" / "resources.py"
DASHBOARD = "dashboard"
REQUIRE_DASHBOARD = "CODEKAVACH_BUILD_REQUIRE_DASHBOARD"
# What a scan or a tool may leave behind in a working copy; none of it is part of the product.
SKIPPED = frozenset({"__pycache__", ".codekavach", "codekavach-report", ".git", ".DS_Store"})


def bundled_directories(root: Path) -> dict[str, str]:
    """The ``BUNDLED`` table of ``codekavach.core.resources``, read as text (no import)."""
    tree = ast.parse((root / RESOURCES).read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "BUNDLED":
            table: dict[str, str] = ast.literal_eval(node.value or ast.Dict([], []))
            return {**table, "data": "data"}
    raise RuntimeError(f"{RESOURCES} defines no BUNDLED table")


def files_of(directory: Path) -> list[Path]:
    """The files to ship from ``directory``, without what a tool left there."""
    return [
        path
        for path in sorted(directory.rglob("*"))
        if path.is_file() and SKIPPED.isdisjoint(path.relative_to(directory).parts)
    ]


class BundledFilesHook(BuildHookInterface):
    """Adds the directories of ``codekavach.core.resources.BUNDLED`` to a wheel."""

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        """Called by hatchling before the wheel is written."""
        if self.target_name != "wheel" or version == "editable":
            return
        root = Path(self.root)
        for packaged, source in bundled_directories(root).items():
            directory = root / source
            if packaged == DASHBOARD and not (directory / "index.html").is_file():
                if os.environ.get(REQUIRE_DASHBOARD) == "1":
                    raise RuntimeError(
                        f"{source} is not built: run npm ci and npm run build in ui/"
                    )
                self.app.display_warning(f"{source} is not built: this wheel has no dashboard")
                continue
            files = files_of(directory)
            if not files:
                raise RuntimeError(f"{source}/ is missing or empty: it belongs in the wheel")
            for path in files:
                inside = f"codekavach/{packaged}/{path.relative_to(directory).as_posix()}"
                build_data["force_include"][str(path)] = inside
