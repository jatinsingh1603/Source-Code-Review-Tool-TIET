"""Write data/cwe/mitre.json from the CWE List that MITRE publishes.

Usage::

    python tools/dev/gen_cwe_catalogue.py cwec_v5.1.xml.zip
    python tools/dev/gen_cwe_catalogue.py --check
    python tools/dev/gen_cwe_catalogue.py --check cwec_v5.1.xml.zip

The file comes from https://cwe.mitre.org/data/downloads.html (the XML content archive). Nothing is
written by hand; every value is a published one:

- names, abstraction, descriptions, CAPEC ids and every parent in the Research View (CWE-1000), the
  primary one first;
- MITRE's mapping guidance: whether an entry may be used to name the weakness behind a
  vulnerability (``usage``) and the entries it suggests instead (``suggest``);
- the OWASP Top 10 category of the 2021 and 2025 editions (views CWE-1344 and CWE-1450), the
  category in the Comprehensive Categorization (view CWE-1400) and the last CWE Top 25 lists.

Which family of advice a weakness belongs to is ours and lives in data/cwe/assignments.yaml.

``--check`` proves offline that the committed file is what the tool wrote (its content matches the
digest it carries) and, when an archive is given, that the archive still produces it. The tool reads
local files only; it downloads nothing.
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
COMPREHENSIVE: Final = "Comprehensive Categorization: "
OWASP: Final = re.compile(r"Top Ten (\d{4}) Category (A\d\d):\d{4}")
OWASP_EDITIONS: Final = frozenset({"2021", "2025"})
TOP25: Final = re.compile(
    r"Weaknesses in the (\d{4}) CWE Top 25 Most Dangerous Software Weaknesses"
)
TOP25_SINCE: Final = 2024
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


def _parents(weakness: ET.Element, ns: str) -> list[int]:
    """The parents in the Research View, the primary one first."""
    related = [
        item
        for item in weakness.iter(f"{ns}Related_Weakness")
        if item.get("Nature") == "ChildOf" and item.get("View_ID") == RESEARCH_VIEW
    ]
    related.sort(key=lambda item: item.get("Ordinal") != "Primary")
    return list(dict.fromkeys(int(item.get("CWE_ID", "0")) for item in related))


def _guidance(item: ET.Element, ns: str) -> dict[str, Any]:
    """MITRE's mapping notes: the usage and the entries suggested instead."""
    notes = item.find(f"{ns}Mapping_Notes")
    if notes is None:
        return {}
    usage = _text(notes.find(f"{ns}Usage")).lower().replace("-", "_")
    suggested = [int(node.get("CWE_ID", "0")) for node in notes.iter(f"{ns}Suggestion")]
    return {"usage": usage} | ({"suggest": list(dict.fromkeys(suggested))} if suggested else {})


def _members(item: ET.Element, ns: str) -> list[int]:
    return [int(member.get("CWE_ID", "0")) for member in item.iter(f"{ns}Has_Member")]


def parse_top25(root: ET.Element) -> dict[str, list[int]]:
    """The CWE Top 25 lists by year; MITRE lists the members of these views by rank."""
    ns = root.tag.partition("}")[0] + "}"
    lists: dict[str, list[int]] = {}
    for view in root.iter(f"{ns}View"):
        match = TOP25.fullmatch(view.get("Name", ""))
        if match and int(match[1]) >= TOP25_SINCE:
            lists[match[1]] = _members(view, ns)
            if len(lists[match[1]]) != 25:
                raise ValueError(f"the {match[1]} CWE Top 25 does not have 25 members")
    return dict(sorted(lists.items()))


def _parse_groupings(
    root: ET.Element, ns: str
) -> tuple[dict[int, dict[str, Any]], dict[int, dict[str, str]], dict[int, int]]:
    """The categories, and by weakness its OWASP category per edition and its CWE-1400 group."""
    rows: dict[int, dict[str, Any]] = {}
    owasp: dict[int, dict[str, str]] = {}
    group: dict[int, int] = {}
    for tag in ("Category", "Grouping"):  # renamed in version 8 of the CWE schema
        for item in root.iter(f"{ns}{tag}"):
            name = item.get("Name", "")
            number = int(item.get("ID", "0"))
            rows[number] = {
                "name": name,
                "abstraction": "category",
                "summary": _text(item.find(f"{ns}Summary")),
                **_guidance(item, ns),
            }
            if (match := OWASP.search(name)) and match[1] in OWASP_EDITIONS:
                for member in _members(item, ns):
                    owasp.setdefault(member, {})[match[1]] = match[2]
            if name.startswith(COMPREHENSIVE):
                group.update(dict.fromkeys(_members(item, ns), number))
    return rows, owasp, group


def parse_release(root: ET.Element) -> dict[int, dict[str, Any]]:
    """Every weakness and category of a release, by number."""
    ns = root.tag.partition("}")[0] + "}"
    rows, owasp, group = _parse_groupings(root, ns)
    for item in root.iter(f"{ns}Weakness"):
        row: dict[str, Any] = {
            "name": item.get("Name", ""),
            "abstraction": item.get("Abstraction", "").lower(),
            "summary": _text(item.find(f"{ns}Description")),
            **_guidance(item, ns),
        }
        if item.get("Status") == "Deprecated":
            row["deprecated"] = True
        if parents := _parents(item, ns):
            row["parents"] = parents
        capec = [
            int(node.get("CAPEC_ID", "0")) for node in item.iter(f"{ns}Related_Attack_Pattern")
        ]
        if capec:
            row["capec"] = capec
        rows[int(item.get("ID", "0"))] = row
    for number, editions in owasp.items():
        if number in rows:
            rows[number]["owasp"] = editions
    for number, category in group.items():
        if number in rows:
            rows[number]["group"] = category
    return rows


def _header(root: ET.Element, digest: str) -> dict[str, str]:
    return {
        "version": root.get("Version", ""),
        "date": root.get("Date", ""),
        "sha256": digest,
    }


def digest_of(rows: dict[Any, dict[str, Any]], top25: dict[str, list[int]]) -> str:
    """The SHA-256 of the published values, however the file is laid out."""
    entries = {str(number): row for number, row in rows.items()}
    canonical = json.dumps(
        {"entries": entries, "top25": top25},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def build(release: Path) -> dict[str, Any]:
    """The content of ``mitre.json``."""
    root, digest = read_xml(release)
    rows, top25 = parse_release(root), parse_top25(root)
    return {
        "source": "https://cwe.mitre.org/data/downloads.html",
        "copyright": COPYRIGHT,
        "licence": LICENCE,
        "release": _header(root, digest),
        "content_sha256": digest_of(rows, top25),
        "top25": top25,
        "entries": rows,
    }


def check(committed: Path, release: Path | None) -> str:
    """What is wrong with the committed file, or an empty string."""
    text = committed.read_text(encoding="utf-8")
    content = json.loads(text)
    if digest_of(content["entries"], content["top25"]) != content["content_sha256"]:
        return "the entries do not match content_sha256: the file was changed by hand"
    if release is not None and render(build(release)) != text:
        return f"{release.name} does not produce this file"
    return ""


def render(content: dict[str, Any]) -> str:
    """``content`` as JSON with one entry per line, so that a new release reads as a diff."""
    head = {key: value for key, value in content.items() if key != "entries"}
    lines = [
        f'  "{number}": {json.dumps(row, ensure_ascii=False, sort_keys=True)}'
        for number, row in sorted(content["entries"].items())
    ]
    years = {year: json.dumps(ranked) for year, ranked in head["top25"].items()}
    opening = json.dumps(head | {"top25": years}, ensure_ascii=False, indent=1)
    opening = opening.removesuffix("\n}")
    for ranked in years.values():  # one line per list
        opening = opening.replace(json.dumps(ranked), ranked)
    return f'{opening},\n "entries": {{\n' + ",\n".join(lines) + "\n }\n}\n"


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("release", type=Path, nargs="?", help="XML (or its zip) of the release")
    parser.add_argument("--check", action="store_true", help="verify the committed file")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args(argv)
    if args.release is None and not args.check:
        parser.error("name the release to read, or use --check")
    try:
        if args.check:
            if problem := check(args.output, args.release):
                print(f"{args.output}: {problem}", file=sys.stderr)
                return 1
            return 0
        content = build(args.release)
    except (OSError, ValueError, KeyError, ET.ParseError, zipfile.BadZipFile) as error:
        print(f"cannot read the release: {error}", file=sys.stderr)
        return 1
    args.output.write_text(render(content), encoding="utf-8")
    print(f"{args.output}: {len(content['entries'])} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
