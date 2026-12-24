"""Write data/taxonomy/owasp-asvs.yaml from the files OWASP publishes for the ASVS.

Usage::

    python tools/dev/gen_asvs_table.py --standard ASVS_5.0.0_en.flat.json \\
        --cwe v5.0.be_cwe_mapping.json --renumbered mapping_v5.0.be_to_v5.0.0.yml
    python tools/dev/gen_asvs_table.py --check

The standard is an asset of the release at https://github.com/OWASP/ASVS/releases; the other two
files are in 5.0/mappings of the same release tag. OWASP took the CWE numbers out of the final
text of version 5 and published them by draft requirement ("just-in-case exports"), so the join of
the two files gives the requirements OWASP itself had assigned to a weakness.

The text of the requirements is CC BY-SA 4.0 and is not copied: the table holds the requirement
numbers, the section titles and the CWE numbers only. ``--check`` proves offline that the
committed table is what the tool wrote. The tool downloads nothing.
"""

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

import yaml

ROOT: Final = Path(__file__).resolve().parents[2]
OUTPUT: Final = ROOT / "data" / "taxonomy" / "owasp-asvs.yaml"
VERSION: Final = re.compile(r"v(\d+\.\d+\.\d+)-(\d+\.\d+\.\d+)")
HEADER: Final = """\
# OWASP Application Security Verification Standard: requirement numbers by section, and the
# requirements OWASP assigned to a weakness. Owning epic: E29. Source "owasp-asvs" in
# data/SOURCES.yaml. Written by tools/dev/gen_asvs_table.py; do not edit by hand.
"""


def _order(number: str) -> tuple[int, ...]:
    return tuple(int(part) for part in number.split("."))


def build(standard: Path, cwe: Path, renumbered: Path) -> dict[str, Any]:
    """The content of the table."""
    requirements = json.loads(standard.read_text(encoding="utf-8"))["requirements"]
    final: dict[str, str] = yaml.safe_load(renumbered.read_text(encoding="utf-8"))
    drafts: dict[str, str] = json.loads(cwe.read_text(encoding="utf-8"))
    versions = {match[1] for value in final.values() if (match := VERSION.fullmatch(value))}
    if len(versions) != 1:
        raise ValueError(f"{renumbered.name} must lead to one version, not {sorted(versions)}")
    sections: dict[str, dict[str, Any]] = {}
    known: set[str] = set()
    for row in requirements:
        number = row["req_id"].removeprefix("V")
        known.add(number)
        section = sections.setdefault(
            row["section_id"].removeprefix("V"),
            {"title": f"{row['chapter_name']}: {row['section_name']}", "requirements": []},
        )
        section["requirements"].append(number)
    assigned: dict[int, set[str]] = {}
    for draft, numbers in drafts.items():
        match = VERSION.fullmatch(final.get(draft, ""))
        if match is None:  # a draft requirement that the final text dropped
            continue
        if match[2] not in known:
            raise ValueError(
                f"{renumbered.name} names {match[2]}, which the standard does not have"
            )
        for number in re.findall(r"\d+", numbers):
            assigned.setdefault(int(number), set()).add(match[2])
    return {
        "schema_version": 1,
        "version": versions.pop(),
        "files": {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in (standard, cwe, renumbered)
        },
        "sections": dict(sorted(sections.items(), key=lambda item: _order(item[0]))),
        "cwe": {number: sorted(found, key=_order) for number, found in sorted(assigned.items())},
    }


def digest_of(content: dict[str, Any]) -> str:
    """The SHA-256 of the values, however the file is laid out."""
    values = {key: value for key, value in content.items() if key != "content_sha256"}
    values["cwe"] = {str(number): found for number, found in values["cwe"].items()}
    canonical = json.dumps(values, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def render(content: dict[str, Any]) -> str:
    """The table with one section and one weakness per line."""
    lines = [
        HEADER + f"schema_version: {content['schema_version']}",
        f'version: "{content["version"]}"',
        f"content_sha256: {digest_of(content)}",
        "files:",
        *(f"  {name}: {digest}" for name, digest in content["files"].items()),
        "sections:",
        *(
            f'  "{number}": {{title: "{row["title"]}", '
            f"requirements: [{', '.join(row['requirements'])}]}}"
            for number, row in content["sections"].items()
        ),
        "cwe:",
        *(f"  {number}: [{', '.join(found)}]" for number, found in content["cwe"].items()),
    ]
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--standard", type=Path, help="flat JSON of the release")
    parser.add_argument("--cwe", type=Path, help="CWE numbers by draft requirement")
    parser.add_argument("--renumbered", type=Path, help="draft to final requirement numbers")
    parser.add_argument("--check", action="store_true", help="verify the committed table")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args(argv)
    try:
        if args.check:
            content = yaml.safe_load(args.output.read_text(encoding="utf-8"))
            if digest_of(content) != content["content_sha256"]:
                print(f"{args.output}: changed by hand", file=sys.stderr)
                return 1
            return 0
        if None in (args.standard, args.cwe, args.renumbered):
            parser.error("--standard, --cwe and --renumbered are needed to write the table")
        content = build(args.standard, args.cwe, args.renumbered)
    except (OSError, ValueError, KeyError, yaml.YAMLError) as error:
        print(f"cannot build the table: {error}", file=sys.stderr)
        return 1
    args.output.write_text(render(content), encoding="utf-8")
    print(f"{args.output}: {len(content['cwe'])} weaknesses")
    return 0


if __name__ == "__main__":
    sys.exit(main())
