"""Write data/cwe/mitre.json from the CWE List that MITRE publishes.

Usage::

    python tools/dev/gen_cwe_catalogue.py cwec_v4.15.xml.zip --later cwec_v5.1.xml.zip

The files come from https://cwe.mitre.org/data/downloads.html (the XML content archives). The
first one is the release the catalogue names; ``--later`` adds only the weaknesses that a newer
release introduced, each marked with that release, so an advisory that cites one still resolves.
Nothing is written by hand: names, abstraction, descriptions, CAPEC ids, the primary parent in the
Research View (CWE-1000) and the OWASP Top 10 2021 category (view CWE-1344) are the published
values. Which family of advice a weakness belongs to is ours and lives in data/cwe/assignments.yaml.

The tool reads local files only; it downloads nothing.
"""

import argparse
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

ROOT: Final = Path(__file__).resolve().parents[2]
OUTPUT: Final = ROOT / "data" / "cwe" / "mitre.json"
RESEARCH_VIEW: Final = "1000"
OWASP_2021: Final = re.compile(r"Top Ten 2021 Category (A\d\d):2021")
COPYRIGHT: Final = (
    "Copyright (c) 2006-2026, The MITRE Corporation. CWE, CWSS, CWRAF, and the CWE logo are "
    "trademarks of The MITRE Corporation."
)
LICENCE: Final = (
    "The MITRE Corporation hereby grants you a non-exclusive, royalty-free license to use CWE for "
    "research, development, and commercial purposes. Any copy you make for such purposes is "
    "authorized on the condition that you reproduce MITRE's copyright designation and this "
    "license in any such copy. CWE is a trademark of The MITRE Corporation."
)


def read_xml(path: Path) -> tuple[ET.Element, str]:
    """The root element of the release in ``path`` (XML, or a zip holding it) and its SHA-256."""
    content = path.read_bytes()
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            names = [name for name in archive.namelist() if name.endswith(".xml")]
            if len(names) != 1:
                raise ValueError(f"{path.name} must hold exactly one XML file")
            content = archive.read(names[0])
    if b"<!DOCTYPE" in content[:4096] or b"<!ENTITY" in content[:4096]:
        raise ValueError(f"{path.name} declares a DTD, which the CWE List does not")
    return ET.fromstring(content), hashlib.sha256(content).hexdigest()  # noqa: S314 - see above


def _text(element: ET.Element | None) -> str:
    return " ".join("".join(element.itertext()).split()) if element is not None else ""


def _parent(weakness: ET.Element, ns: str) -> int | None:
    related = [
        item
        for item in weakness.iter(f"{ns}Related_Weakness")
        if item.get("Nature") == "ChildOf" and item.get("View_ID") == RESEARCH_VIEW
    ]
    primary = [item for item in related if item.get("Ordinal") == "Primary"] or related
    return int(primary[0].get("CWE_ID", "0")) if primary else None


def parse_release(root: ET.Element) -> dict[int, dict[str, Any]]:
    """Every weakness and category of a release, by number."""
    ns = root.tag.partition("}")[0] + "}"
    rows: dict[int, dict[str, Any]] = {}
    owasp: dict[int, str] = {}
    for tag in ("Category", "Grouping"):  # renamed in version 8 of the CWE schema
        for item in root.iter(f"{ns}{tag}"):
            name = item.get("Name", "")
            rows[int(item.get("ID", "0"))] = {
                "name": name,
                "abstraction": "category",
                "summary": _text(item.find(f"{ns}Summary")),
            }
            if match := OWASP_2021.search(name):
                for member in item.iter(f"{ns}Has_Member"):
                    owasp[int(member.get("CWE_ID", "0"))] = match[1]
    for item in root.iter(f"{ns}Weakness"):
        row: dict[str, Any] = {
            "name": item.get("Name", ""),
            "abstraction": item.get("Abstraction", "").lower(),
            "summary": _text(item.find(f"{ns}Description")),
        }
        if item.get("Status") == "Deprecated":
            row["deprecated"] = True
        if (parent := _parent(item, ns)) is not None:
            row["parent"] = parent
        capec = [
            int(node.get("CAPEC_ID", "0")) for node in item.iter(f"{ns}Related_Attack_Pattern")
        ]
        if capec:
            row["capec"] = capec
        rows[int(item.get("ID", "0"))] = row
    for number, category in owasp.items():
        if number in rows:
            rows[number]["owasp"] = category
    return rows


def _header(root: ET.Element, digest: str) -> dict[str, str]:
    return {
        "version": root.get("Version", ""),
        "date": root.get("Date", ""),
        "sha256": digest,
    }


def build(main: Path, later: Sequence[Path]) -> dict[str, Any]:
    """The content of ``mitre.json``."""
    root, digest = read_xml(main)
    rows = parse_release(root)
    releases = [_header(root, digest)]
    for path in later:
        newer, newer_digest = read_xml(path)
        header = _header(newer, newer_digest)
        releases.append(header)
        for number, row in parse_release(newer).items():
            if number not in rows and row["abstraction"] != "category":
                rows[number] = {**row, "since": header["version"]}
    return {
        "source": "https://cwe.mitre.org/data/downloads.html",
        "copyright": COPYRIGHT,
        "licence": LICENCE,
        "releases": releases,
        "entries": rows,
    }


def render(content: dict[str, Any]) -> str:
    """``content`` as JSON with one entry per line, so that a new release reads as a diff."""
    head = {key: value for key, value in content.items() if key != "entries"}
    lines = [
        f'  "{number}": {json.dumps(row, ensure_ascii=False, sort_keys=True)}'
        for number, row in sorted(content["entries"].items())
    ]
    opening = json.dumps(head, ensure_ascii=False, indent=1).removesuffix("\n}")
    return f'{opening},\n "entries": {{\n' + ",\n".join(lines) + "\n }\n}\n"


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("release", type=Path, help="XML (or its zip) of the release to use")
    parser.add_argument("--later", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args(argv)
    try:
        content = build(args.release, args.later)
    except (OSError, ValueError, ET.ParseError, zipfile.BadZipFile) as error:
        print(f"cannot read the release: {error}", file=sys.stderr)
        return 1
    args.output.write_text(render(content), encoding="utf-8")
    print(f"{args.output}: {len(content['entries'])} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
