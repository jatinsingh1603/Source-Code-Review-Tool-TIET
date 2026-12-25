"""The coverage document of the shipped rule packs (E16-03).

Owning epic: E16. ``docs/reference/rule-coverage.md`` lists, per language, which OWASP Top 10
category and which CWE Top 25 entries the packs cover and which they do not, so the report's
limitations section can say what a clean scan does not rule out. It is generated from the loaded
packs, never edited by hand::

    uv run python -m codekavach.analysis.rules.coverage          # write
    uv run python -m codekavach.analysis.rules.coverage --check  # exit 1 when the file is stale

A CWE counts as covered for a language when at least one rule of that language lists it in
``metadata.cwe``, and an OWASP category when a rule lists a CWE that belongs to it. Both lists are
those of the knowledge base (``data/``) in their newest edition.

Its last part lists the calls the catalogues name as dangerous, with the public documentation they
were compared with (``Catalogue.documentation``).
"""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from codekavach.analysis.rules.dsl import RuleDef
from codekavach.analysis.rules.loader import default_rules_root, load_pack
from codekavach.analysis.rules.pack import Catalogue
from codekavach.analysis.taint.catalogue import sink_kind
from codekavach.analysis.taint.load import LANGUAGES
from codekavach.core.cwe import default_data_dir
from codekavach.risk.taxonomy.loader import KnowledgeBase, parse_knowledge_base

ROOT: Final = Path(__file__).resolve().parents[4]
DEFAULT_PACK: Final = (default_rules_root() or ROOT / "rules") / "mit" / "packs" / "default"
DOCUMENT: Final = ROOT / "docs" / "reference" / "rule-coverage.md"

ABSENT_NOTES: Final = {
    125: "out-of-bounds reads need bounds reasoning that pattern rules do not have",
    20: "a generic weakness: rules map to the specific class instead",
    284: "a category weakness: rules map to CWE-862, CWE-863 and CWE-639",
    200: "needs data classification; belongs to the redaction layer and the reasoning step",
    306: "needs the application's authentication design; a route without a check is CWE-862",
    693: "a pillar of the CWE hierarchy: rules map to the specific missing protection instead",
    121: "stack versus heap placement is not decided by a pattern; see CWE-120 and CWE-787",
    122: "stack versus heap placement is not decided by a pattern; see CWE-120 and CWE-787",
}
ACCESS_CONTROL_CWES: Final = frozenset({862, 639})
ACCESS_CONTROL_LANGUAGES: Final = frozenset({"python", "javascript", "typescript"})
"""What ``analysis/authz`` finds without a rule of a pack, and where it looks."""
MEMORY_CWES: Final = frozenset({787, 416, 125, 476, 120, 121, 122})
PHP_CWES: Final = frozenset({98})
MEMORY_UNSAFE: Final = frozenset({"c", "cpp"})
LANGUAGE_ORDER: Final = (
    "python", "javascript", "typescript", "java", "go", "php", "csharp", "ruby", "kotlin", "c",
    "cpp",
)  # fmt: skip


def _rules_for(rules: Sequence[RuleDef], language: str) -> list[RuleDef]:
    return [rule for rule in rules if language in rule.languages]


def _languages(rules: Sequence[RuleDef]) -> list[str]:
    present = {language for rule in rules for language in rule.languages}
    return [language for language in LANGUAGE_ORDER if language in present]


def _owasp_rows(rules: Sequence[RuleDef], base: KnowledgeBase) -> list[str]:
    lines = ["| Category | Rules | Status |", "|---|---|---|"]
    for category in base.owasp.values():
        members = {entry.id for entry in base.weaknesses.values() if entry.owasp == category.id}
        count = sum(1 for rule in rules if members.intersection(rule.metadata.cwe))
        status = "covered" if count else "not covered"
        lines.append(
            f"| {category.id}:{base.owasp_version} {category.title} | {count} | {status} |"
        )
    return lines


def _cwe_rows(rules: Sequence[RuleDef], language: str, base: KnowledgeBase) -> list[str]:
    lines = ["| CWE | Weakness | Rules | Status |", "|---|---|---|---|"]
    for entry in base.top25_ranks():
        number = entry.id
        count = sum(1 for rule in rules if number in rule.metadata.cwe)
        if count:
            status = "covered"
        elif number in ACCESS_CONTROL_CWES and language in ACCESS_CONTROL_LANGUAGES:
            status = "covered by the access-control analysis, not by a rule of the pack"
        elif number in MEMORY_CWES and language not in MEMORY_UNSAFE:
            status = "not applicable: a memory-safe language"
        elif number in PHP_CWES and language != "php":
            status = "not applicable: a weakness of PHP"
        else:
            status = "not covered: " + ABSENT_NOTES.get(number, "no rule yet")
        lines.append(f"| CWE-{number} | {entry.name} | {count} | {status} |")
    return lines


def _dangerous_calls(catalogues: Sequence[Catalogue]) -> list[str]:
    """The sinks by language and library, and what they were compared with."""
    out = [
        "",
        "## Dangerous calls",
        "",
        "What the data-flow analysis reports when outside data reaches it, by catalogue, and the",
        "public documentation that a catalogue was compared with. A library that is not here is",
        "not known: outside data that reaches a dangerous call of it is not reported.",
    ]
    followed = {language.value for language in LANGUAGES}
    languages = {item.language for item in catalogues} & followed
    for language in (name for name in LANGUAGE_ORDER if name in languages):
        title = "javascript and typescript" if language == "javascript" else language
        out += ["", f"### Calls in {title}", ""]
        for item in sorted(catalogues, key=lambda found: found.framework):
            kinds: dict[str, list[str]] = {}
            for entry in item.sinks if item.language == language else ():
                kind = sink_kind(entry)
                if kind is not None:
                    kinds.setdefault(kind, []).append(entry.symbol or entry.pattern or "")
            if not kinds:
                continue
            out.append(f"- **{item.framework}**")
            for kind, names in sorted(kinds.items()):
                listed = ", ".join(f"`{name}`" for name in sorted(set(names)))
                out.append(f"    - {kind}: {listed}")
            if item.documentation:
                pages = ", ".join(f"<{address}>" for address in item.documentation)
                out.append(f"    - compared with: {pages}")
    return out


def coverage_text(
    rules: Sequence[RuleDef], pack_id: str, version: str, catalogues: Sequence[Catalogue] = ()
) -> str:
    """The Markdown text of the coverage document for ``rules``."""
    base = parse_knowledge_base(default_data_dir())
    out = [
        "# Rule coverage",
        "",
        "Generated from the shipped pack by `python -m codekavach.analysis.rules.coverage`;",
        "do not edit by hand.",
        "",
        f"Pack `{pack_id}` version {version}: {len(rules)} rules. A category or weakness is",
        "covered for a language when at least one rule of that language names it, or a weakness",
        "of the category, in its metadata; the count is rules, not findings, and says nothing",
        "about recall. A scan with",
        "no finding in an uncovered row means the rules did not look, not that the code is safe.",
        f"The categories are those of the OWASP Top 10 of {base.owasp_version}, the weaknesses",
        f"those of the CWE Top 25 of {base.top25_version}.",
        "",
        "The names of the catalogue sources, sinks and sanitisers are the public names a "
        "sanitised payload keeps in clear. A private catalogue adds its names through "
        "`privacy.public_allowlist_extra`.",
        "",
        "## Rules per language",
        "",
        "| Language | Rules | Hotspots |",
        "|---|---|---|",
    ]
    for language in _languages(rules):
        chosen = _rules_for(rules, language)
        hotspots = sum(1 for rule in chosen if rule.kind == "hotspot")
        out.append(f"| {language} | {len(chosen)} | {hotspots} |")
    for language in _languages(rules):
        chosen = _rules_for(rules, language)
        out += ["", f"## {language}", "", f"### OWASP Top 10 ({base.owasp_version})", ""]
        out += _owasp_rows(chosen, base)
        out += ["", f"### CWE Top 25 ({base.top25_version})", ""]
        out += _cwe_rows(chosen, language, base)
    out += _dangerous_calls(catalogues) if catalogues else []
    return "\n".join(out) + "\n"


def expected() -> str:
    """The document as the shipped default pack produces it."""
    pack = load_pack(DEFAULT_PACK)
    return coverage_text(pack.rules, pack.id, pack.version, pack.catalogues)


def check() -> list[str]:
    """A message when the document is missing or stale."""
    if not DOCUMENT.is_file():
        return [f"missing: {DOCUMENT.relative_to(ROOT).as_posix()}"]
    text = DOCUMENT.read_bytes().decode("utf-8").replace("\r\n", "\n")
    return [] if text == expected() else [f"stale: {DOCUMENT.relative_to(ROOT).as_posix()}"]


def write() -> None:
    """Write the document with LF endings."""
    DOCUMENT.parent.mkdir(parents=True, exist_ok=True)
    DOCUMENT.write_bytes(expected().encode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    """Write the document, or with ``--check`` report drift and exit 1."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="report a stale file, change nothing")
    arguments = parser.parse_args(argv)
    if arguments.check:
        problems = check()
        for line in problems:
            sys.stderr.write(line + chr(10))
        return 1 if problems else 0
    write()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
