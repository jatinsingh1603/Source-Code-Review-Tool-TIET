"""Regenerate ``src/codekavach/parsing/data/platform_namespaces.txt``.

    python tools/gen_platform_namespaces.py [--dotnet-packs /usr/share/dotnet/packs]

The list holds the packages of the Java platform (what the modules of the installed JDK export) and
the namespaces of .NET and ASP.NET Core (the types named in the XML documentation of the reference
packs of the installed SDK). Both are published interfaces; no client code is read.
"""

import argparse
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree as ET

TARGET = Path(__file__).parents[1] / "src/codekavach/parsing/data/platform_namespaces.txt"
JAVA_ROOTS = ("java.", "javax.")
DOTNET_ROOTS = ("System", "Microsoft")
_EXPORT = re.compile(r"^exports ([\w.]+)$", re.MULTILINE)


def _java(*arguments: str) -> str:
    return subprocess.run(
        ["java", *arguments],  # noqa: S607 - the JDK on the developer's path
        check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip


def java_packages() -> set[str]:
    """The packages that the ``java.*`` modules of the installed JDK export to everybody."""
    modules = [line.split("@")[0] for line in _java("--list-modules").splitlines()]
    texts = [_java("--describe-module", name) for name in modules if name.startswith("java.")]
    return {name for text in texts for name in _EXPORT.findall(text) if name.startswith(JAVA_ROOTS)}


def dotnet_namespaces(packs: Path) -> tuple[set[str], set[str]]:
    """The namespaces with a public type in the reference packs, and the versions of the packs."""
    found: set[str] = set()
    versions: set[str] = set()
    for path in sorted(packs.glob("*.Ref/*/ref/*/*.xml")):
        versions.add(f"{path.parents[3].name} {path.parents[2].name}")
        names = [str(node.get("name")) for node in ET.parse(path).iter("member")]  # noqa: S314
        types = {name[2:] for name in names if name.startswith("T:")}
        for name in types:
            space = name.rpartition(".")[0]
            if space and space not in types and space.split(".")[0] in DOTNET_ROOTS:
                found.add(space)
    return found, versions


def main() -> None:
    """Write the list."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dotnet-packs", type=Path, default=Path("/usr/share/dotnet/packs"))
    options = parser.parse_args()
    java = java_packages()
    dotnet, versions = dotnet_namespaces(options.dotnet_packs)
    if not java or not dotnet:
        raise SystemExit("the JDK or the .NET reference packs were not found; nothing was written")
    jdk = _java("--version").splitlines()[0]
    header = (
        "# Packages of the Java platform and namespaces of .NET and ASP.NET Core.\n"
        f"# language-version: {jdk}; {'; '.join(sorted(versions))}\n"
        f"# generated: {datetime.now(UTC).date().isoformat()}\n"
        "# source: java --describe-module of every java.* module; the XML documentation of the\n"
        "#   reference packs\n"
        "# regenerate: python tools/gen_platform_namespaces.py\n"
        "# one name per line, sorted, unique; lines starting with # are comments\n"
    )
    TARGET.write_text(header + "\n".join(sorted(java | dotnet)) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
