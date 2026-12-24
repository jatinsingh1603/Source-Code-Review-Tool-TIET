"""Write ``NOTICE.md``: whose work CodeKavach contains or needs, and on what terms (E39-01).

Usage::

    python -m tools.release.notices            # make notices, after npm ci in ui/
    python -m tools.release.notices --check    # part of `make licences`

The notice travels with every copy: the wheel and the source archive carry it as a licence file, and
the images and the air-gapped bundle beside ``LICENSE``. It has four parts:

* the data sources and the code copied into the repository, from ``third_party.toml``;
* the npm packages compiled into the dashboard, from ``ui/package-lock.json``;
* the Python packages an installation needs, from ``uv.lock``, with the licences that
  ``check_licences.py`` reads from the installed metadata;
* the licence texts of those npm packages, from ``ui/node_modules``.

It names no versions, because the lock files do, so an update changes it only when the packages or
their terms change. ``--check`` compares the file with what would be written. Without
``ui/node_modules`` the last part cannot be made again; then every package must still have its text
in the file. A licence of an npm package is held to the same policy as that of a Python package.
"""

import argparse
import importlib.metadata
import json
import subprocess
import sys
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

from tools.dev import check_licences

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
NOTICE: Final = "NOTICE.md"
TEXTS_HEADING: Final = "## Licence texts of the dashboard's packages"
# Development packages whose own text ends up in the built dashboard: Tailwind's base styles.
COMPILED_IN: Final = frozenset({"tailwindcss"})
LICENCE_FILES: Final = ("LICENSE", "LICENSE.md", "license", "LICENSE.txt", "LICENCE")


class NoticeError(Exception):
    """The notice cannot be made: something shipped has no known terms."""


def _fenced(text: str) -> str:
    return f"```text\n{text.strip()}\n```"


def data_section(root: Path, table: dict[str, Any]) -> str:
    """The data sources, each with the wording its publisher asks for."""
    catalogue = json.loads((root / "data" / "cwe" / "mitre.json").read_text(encoding="utf-8"))
    parts = ["## Data"]
    for entry in table["data"]:
        text = entry.get("notice", "")
        if entry.get("from_catalogue"):
            text = f"{catalogue['copyright']}\n\n{catalogue['licence']}"
        parts.append(
            f"### {entry['name']}\n\nUsed for {entry['used_for']}. Source: <{entry['url']}>\n\n"
            f"{_fenced(text)}"
        )
    return "\n\n".join(parts)


def bundled_section(root: Path, table: dict[str, Any]) -> str:
    """Code of others that is copied into the repository; its licence files lie beside it."""
    parts = ["## Code in the package"]
    for entry in table["bundled"]:
        missing = [name for name in entry["files"] if not (root / name).is_file()]
        if missing:
            raise NoticeError(f"{entry['name']}: no {', '.join(missing)}")
        inside = ", ".join(f"`{name.removeprefix('src/')}`" for name in entry["files"])
        parts.append(
            f"**{entry['name']}** ({entry['licence']}), used for {entry['used_for']}. "
            f"Its licence and notices are in the package: {inside}."
        )
    return "\n\n".join(parts)


def dashboard_packages(root: Path) -> dict[str, str]:
    """The npm packages that are compiled into the dashboard, with their licences."""
    lock = json.loads((root / "ui" / "package-lock.json").read_text(encoding="utf-8"))
    found = {
        path.rpartition("node_modules/")[2]: str(entry.get("license") or check_licences.UNKNOWN)
        for path, entry in lock["packages"].items()
        if path
        and (
            path.removeprefix("node_modules/") in COMPILED_IN
            or not (entry.get("dev") or entry.get("devOptional"))
        )
    }
    if not found:
        raise NoticeError("ui/package-lock.json names no runtime package")
    return dict(sorted(found.items()))


def dashboard_section(packages: dict[str, str]) -> str:
    rows = "\n".join(f"| {name} | {licence} |" for name, licence in packages.items())
    return (
        "## Dashboard\n\nThe dashboard in the package is compiled from these npm packages. Their "
        "licence texts are\nat the end of this file.\n\n| Package | Licence |\n|---|---|\n" + rows
    )


def python_packages(
    elsewhere: dict[str, str], *, export: str | None = None, distributions: Any = None
) -> dict[str, str]:
    """The Python packages of every extra, with their licences."""
    if export is None:
        export = subprocess.run(
            check_licences.EXPORT_COMMAND, cwd=REPO_ROOT, capture_output=True, text=True, check=True
        ).stdout
    wanted = check_licences.runtime_closure(export)
    installed = importlib.metadata.distributions() if distributions is None else distributions
    rows, _ = check_licences.check(
        installed, wanted, check_licences.Policy.from_pyproject(), include_dev=False
    )
    found = {row.package: row.licence for row in rows}
    found.update({name: elsewhere[name] for name in wanted - set(found) if name in elsewhere})
    if missing := sorted(wanted - set(found)):
        raise NoticeError(
            f"no licence is known for {', '.join(missing)}: not installed here, and not listed "
            "under [elsewhere] in tools/release/third_party.toml"
        )
    return dict(sorted(found.items()))


def python_section(packages: dict[str, str]) -> str:
    rows = "\n".join(f"| {name} | {licence} |" for name, licence in packages.items())
    return (
        "## Python packages\n\nAn installation with every extra needs these packages. They are not "
        "part of the CodeKavach wheel;\nthe images and the air-gapped bundle contain them, with "
        "the licence files that each package\nships.\n\n"
        "| Package | Licence |\n|---|---|\n" + rows
    )


def texts_section(root: Path, packages: dict[str, str]) -> str:
    """The licence text of every npm package, each different text once."""
    texts: dict[str, list[str]] = {}
    for name in packages:
        folder = root / "ui" / "node_modules" / name
        path = next((folder / f for f in LICENCE_FILES if (folder / f).is_file()), None)
        if path is None:
            raise NoticeError(f"{name} ships no licence file: run npm ci in ui/, or look for one")
        text = "\n".join(x.rstrip() for x in path.read_text(encoding="utf-8").strip().splitlines())
        texts.setdefault(text, []).append(name)
    parts = [f"### {', '.join(names)}\n\n{_fenced(text)}" for text, names in texts.items()]
    return "\n\n".join([TEXTS_HEADING, *parts])


def render(root: Path = REPO_ROOT) -> tuple[str, str | None]:
    """``(what can always be made, the licence texts or None without ui/node_modules)``."""
    table = tomllib.loads((root / "tools/release/third_party.toml").read_text(encoding="utf-8"))
    packages = dashboard_packages(root)
    policy = check_licences.Policy.from_pyproject()
    refused = [
        f"{name} ({licence})"
        for name, licence in packages.items()
        if check_licences.fails(check_licences.classify(name, licence, policy), "runtime")
    ]
    if refused:
        raise NoticeError(f"the licence policy does not allow {', '.join(refused)}")
    head = "\n\n".join(
        [
            "# Notices",
            "CodeKavach is under the MIT licence (`LICENSE`). It contains or uses the work of "
            "others named here.\nWritten by `tools/release/notices.py`; do not edit it by hand.",
            data_section(root, table),
            bundled_section(root, table),
            dashboard_section(packages),
            python_section(python_packages(table["elsewhere"])),
        ]
    )
    installed = (root / "ui" / "node_modules").is_dir()
    return head, texts_section(root, packages) if installed else None


def problems(root: Path, head: str, texts: str | None) -> list[str]:
    """What is out of date in the committed notice."""
    path = root / NOTICE
    if not path.is_file():
        return [f"{NOTICE} is missing"]
    committed, heading, rest = path.read_text(encoding="utf-8").partition(f"\n\n{TEXTS_HEADING}")
    found = []
    if committed != head:
        old, new = set(committed.splitlines()), set(head.splitlines())
        changed = [f"- {x}" for x in sorted(old - new)] + [f"+ {x}" for x in sorted(new - old)]
        found.append("the packages or their terms changed:\n" + "\n".join(changed[:20]))
    if texts is not None and f"{TEXTS_HEADING}{rest}" != texts + "\n":
        found.append("the licence texts of the dashboard's packages changed")
    named = {
        name
        for line in rest.splitlines()
        if line.startswith("### ")
        for name in line.removeprefix("### ").split(", ")
    }
    if absent := sorted(set(dashboard_packages(root)) - named):
        found.append(f"no licence text for {', '.join(absent)}")
    if not heading:
        found.append("the licence texts are missing")
    return found


def main(argv: Sequence[str] | None = None) -> int:
    """Write the notice, or check it."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--check", action="store_true", help="change nothing; fail when stale")
    args = parser.parse_args(argv)
    try:
        head, texts = render()
        if args.check:
            stale = problems(REPO_ROOT, head, texts)
            for problem in stale:
                sys.stderr.write(f"{NOTICE}: {problem}\n")
            if stale:
                sys.stderr.write("run npm ci in ui/, then `make notices`, and read the diff\n")
            return 1 if stale else 0
        if texts is None:
            raise NoticeError("ui/node_modules is missing: run npm ci in ui/ first")
    except NoticeError as error:
        sys.stderr.write(f"{error}\n")
        return 1
    (REPO_ROOT / NOTICE).write_text(f"{head}\n\n{texts}\n", encoding="utf-8")
    sys.stdout.write(f"wrote {NOTICE}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
