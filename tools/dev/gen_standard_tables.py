"""Write the tables of data/standards/ from the files their publishers offer.

Usage::

    python tools/dev/gen_standard_tables.py --sources DIR [TABLE ...]
    python tools/dev/gen_standard_tables.py --check

``DIR`` holds one folder per table, named as in ``TABLES``, with the files downloaded from the
address in the table's ``files_from``. A table keeps the identifier, the title and the address of
every row, and the CWE numbers that the publisher itself names (``cwe``). Where the publisher names
none, ``derived`` holds CodeKavach's reading: it is edited by hand in the table and carried over
when the table is written again. No other text of a standard is copied.

``--check`` proves offline that the published part of every table is what the tool wrote, and that
each table is recorded in ``data/SOURCES.yaml``. The tool downloads nothing.
"""

import argparse
import hashlib
import html
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any, Final, NamedTuple

import yaml

ROOT: Final = Path(__file__).resolve().parents[2]
OUTPUT: Final = ROOT / "data" / "standards"
SOURCES: Final = ROOT / "data" / "SOURCES.yaml"
CWE: Final = re.compile(r"CWE-(\d+)")
MAX_TITLE: Final = 200
Row = dict[str, Any]


class Table(NamedTuple):
    """How one table is made: its fixed head and the reader of the published files."""

    head: dict[str, str]
    pattern: str
    read: Callable[[list[Path]], list[Row]]


def _numbers(text: str) -> list[int]:
    return sorted({int(number) for number in CWE.findall(text)})


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _search(pattern: str, text: str, path: Path) -> re.Match[str]:
    found = re.search(pattern, text, re.MULTILINE)
    if found is None:
        raise ValueError(f"{path.name}: nothing matches {pattern!r}")
    return found


def _api(paths: list[Path]) -> list[Row]:
    """Each risk is a page; the weaknesses OWASP names stand under its last heading."""
    rows = []
    for path in paths:
        text = _text(path)
        head = _search(r"^# (API\d+:2023) (.+)$", text, path)
        rows.append(
            {
                "id": head[1],
                "title": head[2].strip(),
                "url": f"https://owasp.org/API-Security/editions/2023/en/{path.stem}/",
                "cwe": _numbers(text.partition("## References")[2]),
            }
        )
    return rows


def _masvs(paths: list[Path]) -> list[Row]:
    """The controls of the MASVS; their weaknesses come from the MASWE, which links both."""
    cwe: dict[str, set[int]] = defaultdict(set)
    standard: dict[str, Any] = {}
    for path in paths:
        if path.suffix == ".yaml":
            standard = yaml.safe_load(_text(path))
            continue
        front = yaml.safe_load(_text(path).split("---")[1])
        mappings = front.get("mappings") or {}
        for control in mappings.get("masvs-v2") or ():
            cwe[control].update(int(number) for number in mappings.get("cwe") or ())
    return [
        {
            "id": control["id"],
            "title": group["title"],
            "url": f"https://mas.owasp.org/MASVS/controls/{control['id']}/",
            "cwe": sorted(cwe[control["id"]]),
        }
        for group in standard["groups"]
        for control in group["controls"]
    ]


def _pages(pattern: str, address: Callable[[Path], str]) -> Callable[[list[Path]], list[Row]]:
    """A reader of one page per row whose heading matches ``pattern`` (identifier, title)."""

    def read(paths: list[Path]) -> list[Row]:
        rows = []
        for path in paths:
            text = _text(path)
            head = _search(pattern, text, path)
            row = {"id": head[1], "title": head[2].strip().rstrip('"'), "url": address(path)}
            rows.append(row | {"cwe": _numbers(text)})
        return sorted(rows, key=lambda row: [int(n) for n in re.findall(r"\d+", row["id"])])

    return read


def _wstg(paths: list[Path]) -> list[Row]:
    """The tests of the guide; a page without an identifier only introduces others."""
    base = "https://owasp.org/www-project-web-security-testing-guide/v42/"
    rows = []
    for path in paths:
        text = _text(path)
        number = re.search(r"\|(WSTG-[A-Z]+-\d+)\s*\|", text)
        if number is None or "This content has been removed" in text:
            continue
        inside = path.as_posix().partition("/document/")[2].removesuffix(".md")
        title = _search(r"^# (.+)$", text, path)[1].strip()
        rows.append(
            {"id": number[1], "title": title, "url": f"{base}{inside}", "cwe": _numbers(text)}
        )
    return sorted(rows, key=lambda row: row["id"])


CERT_NAMES: Final = {
    "CERT C Secure Coding": "c",
    "The CERT Oracle Secure Coding Standard for Java (2011)": "java",
    "SEI CERT Oracle Coding Standard for Java": "java",
}
CERT_RELATED: Final = "## Related Guidelines"
CERT_CPP_CWE: Final = re.compile(r"cwe\.mitre\.org/data/definitions/(\d+)\.html")


def _cert(paths: list[Path]) -> list[Row]:
    """The rules that name a weakness.

    The CWE List names those for C and Java. For C++ it names the sections only, so the rules and
    their weaknesses come from the pages of the SEI (``cpp/*.md``).
    """
    (archive,) = (path for path in paths if path.suffix == ".xml")
    root = ET.parse(archive).getroot()  # noqa: S314 - the archive MITRE publishes
    ns = root.tag.partition("}")[0] + "}"
    rows: dict[tuple[str, str], Row] = {}
    for weakness in root.iter(f"{ns}Weakness"):
        for item in weakness.iter(f"{ns}Taxonomy_Mapping"):
            language = CERT_NAMES.get(item.get("Taxonomy_Name", ""))
            number = (item.findtext(f"{ns}Entry_ID") or "").strip()
            if language is None or not re.fullmatch(r"[A-Z]{3}\d\d-[A-Z]+", number):
                continue
            title = " ".join((item.findtext(f"{ns}Entry_Name") or "").split())
            row = rows.setdefault(
                (language, number),
                {"id": number, "title": title, "languages": [language], "cwe": []},
            )
            row["cwe"].append(int(weakness.get("ID", "0")))
    for path in paths:
        if path.suffix != ".md":
            continue
        text = _text(path)
        rule = _search(r"^# ([A-Z]{3}\d\d-CPP)\. (.+)$", text, path)
        cwe = [int(number) for number in CERT_CPP_CWE.findall(text.partition(CERT_RELATED)[2])]
        if cwe:
            rows["cpp", rule[1]] = {
                "id": rule[1],
                "title": rule[2].strip().replace("\\", ""),
                "languages": ["cpp"],
                "cwe": cwe,
            }
    return [row | {"cwe": sorted(set(row["cwe"]))} for _key, row in sorted(rows.items())]


def _kev(paths: list[Path]) -> list[Row]:
    """The ranks of the weaknesses behind known exploited vulnerabilities."""
    plain = re.sub(r"\s*\n\s*", "\n", re.sub(r"<[^>]+>", "\n", _text(paths[0])))
    found = re.findall(r"CWE-(\d+)\n([^\n]+)\n(\d+)(?:st|nd|rd|th)\n", plain)
    rows = [
        {
            "id": f"#{rank}",
            "title": f"CWE-{number}: {html.unescape(title)}",
            "url": f"https://cwe.mitre.org/data/definitions/{number}.html",
            "cwe": [int(number)],
        }
        for number, title, rank in found[:10]
    ]
    if [row["id"] for row in rows] != [f"#{rank}" for rank in range(1, 11)]:
        raise ValueError(f"{paths[0].name} does not hold ten ranked weaknesses")
    return rows


def _opencre(paths: list[Path]) -> list[Row]:
    """The requirements of OpenCRE that its editors linked to a weakness.

    Links that OpenCRE made by machine ("Automatically linked to") are left out: they connect a
    weakness with dozens of requirements that have little to do with it.
    """
    rows: dict[str, Row] = {}
    for path in paths:
        for item in json.loads(_text(path))["standards"]:
            for link in item.get("links", ()):
                document = link["document"]
                if link["ltype"] != "Linked To" or document["doctype"] != "CRE":
                    continue
                row = rows.setdefault(
                    document["id"],
                    {
                        "id": document["id"],
                        "title": document["name"].strip(),
                        "url": f"https://www.opencre.org/cre/{document['id']}",
                        "cwe": [],
                    },
                )
                row["cwe"].append(int(item["sectionID"]))
    return [row | {"cwe": sorted(set(row["cwe"]))} for _key, row in sorted(rows.items())]


def _site(base: str, suffix: str = "") -> Callable[[Path], str]:
    return lambda path: f"{base}{path.stem}{suffix}"


TABLES: Final[dict[str, Table]] = {
    "owasp-api-top10": Table(
        {"title": "OWASP API Security Top 10", "version": "2023", "applies": "request-handler"},
        "0xa*.md",
        _api,
    ),
    "owasp-masvs": Table(
        {"title": "OWASP MASVS", "version": "2.1.0", "applies": "mobile"},
        "**/*",
        _masvs,
    ),
    "owasp-mobile-top10": Table(
        {"title": "OWASP Mobile Top 10", "version": "2024", "applies": "mobile"},
        "m*.md",
        _pages(
            r'^title: "(M\d+): (.+)"$',
            _site("https://owasp.org/www-project-mobile-top-10/2023-risks/"),
        ),
    ),
    "sei-cert": Table(
        {"title": "SEI CERT Coding Standards", "version": "2026-12-22", "applies": "all"},
        "**/*",
        _cert,
    ),
    "cwe-kev-top10": Table(
        {"title": "CWE Top 10 KEV Weaknesses", "version": "2025", "applies": "all"},
        "*.html",
        _kev,
    ),
    "opencre": Table(
        {"title": "OWASP OpenCRE", "version": "2026-12-24", "applies": "all"},
        "*.json",
        _opencre,
    ),
    "owasp-cicd-top10": Table(
        {"title": "OWASP Top 10 CI/CD Security Risks", "version": "2022", "applies": "pipeline"},
        "CICD-SEC-*.md",
        _pages(
            r'^title: "(CICD-SEC-\d+): (.+)"$',
            _site("https://owasp.org/www-project-top-10-ci-cd-security-risks/"),
        ),
    ),
    "owasp-llm-top10": Table(
        {
            "title": "OWASP Top 10 for LLM Applications",
            "version": "2025",
            "applies": "language-model",
        },
        "LLM*.md",
        _pages(
            r"^## (LLM\d+:2025) (.+)$",
            lambda _path: "https://genai.owasp.org/llm-top-10/",
        ),
    ),
    "owasp-bla-top10": Table(
        {
            "title": "OWASP Top 10 for Business Logic Abuse (incubator project)",
            "version": "2025",
            "applies": "all",
        },
        "*.md",
        _pages(
            r'^title: "(BLA\d+:2025) (?:- )?(.+)"$',
            _site(
                "https://owasp.org/www-project-top-10-for-business-logic-abuse/docs/the-top-10/",
                ".html",
            ),
        ),
    ),
    "owasp-wstg": Table(
        {
            "title": "OWASP Web Security Testing Guide",
            "version": "4.2",
            "applies": "request-handler",
        },
        "document/4-*/**/*.md",
        _wstg,
    ),
    "owasp-proactive-controls": Table(
        {"title": "OWASP Top 10 Proactive Controls", "version": "2024", "applies": "all"},
        "c*.md",
        _pages(
            r"^# (C\d+): (.+)$",
            _site("https://top10proactive.owasp.org/the-top-10/", "/"),
        ),
    ),
}


def digest_of(table: dict[str, Any]) -> str:
    """The SHA-256 of the published part of a table: everything but our readings."""
    published = {key: value for key, value in table.items() if key != "published_sha256"}
    published["rows"] = [
        {key: value for key, value in row.items() if key != "derived"} for row in table["rows"]
    ]
    text = json.dumps(published, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def _files_digest(paths: Iterable[Path], root: Path) -> str:
    whole = hashlib.sha256()
    for path in paths:
        inside = path.relative_to(root).as_posix()
        whole.update(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {inside}\n".encode())
    return whole.hexdigest()


def build(key: str, folder: Path, before: dict[str, Any]) -> dict[str, Any]:
    """The content of the table ``key``, with the readings of the table ``before`` it."""
    made = TABLES[key]
    paths = sorted(path for path in folder.glob(made.pattern) if path.is_file())
    if not paths:
        raise ValueError(f"no file in {folder} matches {made.pattern}")
    ours = {row["id"]: row["derived"] for row in before.get("rows", ()) if row.get("derived")}
    rows = made.read(paths)
    names = [(row["id"], *row.get("languages", ())) for row in rows]
    if len(set(names)) != len(names):
        raise ValueError(f"{key}: an identifier stands twice")
    if lost := set(ours) - {row["id"] for row in rows}:
        raise ValueError(f"{key}: our readings name {sorted(lost)}, which are not published")
    for row in rows:
        if not row["title"] or len(row["title"]) > MAX_TITLE:
            raise ValueError(f"{key} {row['id']}: the title is empty or too long")
        if not row["cwe"]:
            del row["cwe"]
        if row["id"] in ours:
            row["derived"] = ours[row["id"]]
    table: dict[str, Any] = {
        "schema_version": 1,
        "framework": key,
        **made.head,
        "source": key,
        "files_sha256": _files_digest(paths, folder),
        "rows": rows,
    }
    return table | {"published_sha256": digest_of(table)}


def render(table: dict[str, Any]) -> str:
    """``table`` as YAML with one row per line, so that a new edition reads as a diff."""
    lines = [
        f"# {table['title']}: written by tools/dev/gen_standard_tables.py from the published"
        " files.",
        "# cwe: weaknesses the publisher names. derived: CodeKavach's reading, edited by hand"
        " here.",
    ]
    lines += [
        f"{key}: {json.dumps(value, ensure_ascii=False)}"
        for key, value in table.items()
        if key != "rows"
    ]
    lines.append("rows:")
    for row in table["rows"]:
        inner = ", ".join(f"{k}: {json.dumps(v, ensure_ascii=False)}" for k, v in row.items())
        lines.append(f"  - {{{inner}}}")
    return "\n".join(lines) + "\n"


def problems(directory: Path, sources: dict[str, Any]) -> list[str]:
    """What is wrong with the committed tables."""
    found = []
    for key in TABLES:
        path = directory / f"{key}.yaml"
        if not path.is_file():
            found.append(f"{path.name} is missing")
            continue
        table = yaml.safe_load(_text(path))
        if digest_of(table) != table["published_sha256"]:
            found.append(f"{path.name}: the published part was changed by hand")
        if sources["tables"].get(f"data/standards/{path.name}") != [table["source"]]:
            found.append(f"{path.name} is not recorded with its source in data/SOURCES.yaml")
    return found


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("tables", nargs="*", metavar="TABLE", help="the tables to write")
    parser.add_argument("--sources", type=Path, help="folder with the published files")
    parser.add_argument("--check", action="store_true", help="verify the committed tables")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args(argv)
    if unknown := set(args.tables) - set(TABLES):
        parser.error(f"unknown table: {', '.join(sorted(unknown))}")
    if args.check:
        found = problems(args.output, yaml.safe_load(_text(SOURCES)))
        print("\n".join(found), end="\n" if found else "", file=sys.stderr)
        return 1 if found else 0
    if args.sources is None:
        parser.error("--sources is needed to write a table")
    args.output.mkdir(parents=True, exist_ok=True)
    for key in args.tables or TABLES:
        path = args.output / f"{key}.yaml"
        before = yaml.safe_load(_text(path)) if path.is_file() else {}
        try:
            table = build(key, args.sources / key, before)
        except (OSError, ValueError, KeyError, yaml.YAMLError, ET.ParseError) as error:
            print(f"cannot build {key}: {error}", file=sys.stderr)
            return 1
        path.write_text(render(table), encoding="utf-8")
        print(f"{path}: {len(table['rows'])} rows")
    return 0


if __name__ == "__main__":
    sys.exit(main())
