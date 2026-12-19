"""Per-weakness finding templates: the secure example a finding view shows (E30-02).

Owning epic: E30.

One TOML file per CWE under ``codekavach/report/data/findings/`` (``cwe-<n>.toml``) with the keys
``cwe`` (required), ``language`` and ``secure_example``. Every file is read and checked once: an
unknown key, a missing or malformed CWE, two files for one CWE or an over-long example fails at
load time with an error naming the file and the key. The examples are written by CodeKavach,
never taken from client code, and use generic names.
"""

import tomllib
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Final

PACKAGE: Final = "codekavach.report.data.findings"
MAX_EXAMPLE_CHARS: Final = 1500
ALLOWED_KEYS: Final = frozenset({"cwe", "language", "secure_example"})


class FindingTemplateError(ValueError):
    """A template file is malformed; the message names the file and the key."""


@dataclass(frozen=True, slots=True)
class FindingTemplate:
    """What one weakness class adds to a finding view."""

    cwe: int
    language: str
    secure_example: str


def parse_template(name: str, text: str) -> FindingTemplate:
    """The template in ``text`` (from file ``name``), or :class:`FindingTemplateError`."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise FindingTemplateError(f"{name}: not valid TOML") from None
    unknown = sorted(set(data) - ALLOWED_KEYS)
    if unknown:
        raise FindingTemplateError(f"{name}: unknown key {unknown[0]}")
    cwe = data.get("cwe")
    if not isinstance(cwe, int) or isinstance(cwe, bool) or not 1 <= cwe <= 99_999:
        raise FindingTemplateError(f"{name}: key cwe is missing or not a CWE number")
    language = data.get("language", "")
    example = data.get("secure_example", "")
    if not isinstance(language, str) or not isinstance(example, str):
        raise FindingTemplateError(f"{name}: keys language and secure_example must be strings")
    example = example.strip("\n")
    if len(example) > MAX_EXAMPLE_CHARS:
        raise FindingTemplateError(
            f"{name}: key secure_example is over {MAX_EXAMPLE_CHARS} characters"
        )
    return FindingTemplate(cwe=cwe, language=language, secure_example=example)


@cache
def load_templates() -> dict[int, FindingTemplate]:
    """Every shipped template by CWE.

    Raises:
        FindingTemplateError: a file is malformed, or two files name the same CWE.
    """
    found: dict[int, FindingTemplate] = {}
    for entry in sorted(resources.files(PACKAGE).iterdir(), key=lambda item: item.name):
        if not entry.name.endswith(".toml"):
            continue
        template = parse_template(entry.name, entry.read_text(encoding="utf-8"))
        if template.cwe in found:
            raise FindingTemplateError(f"{entry.name}: key cwe repeats CWE-{template.cwe}")
        found[template.cwe] = template
    return found


def template_for(cwes: tuple[int, ...]) -> FindingTemplate | None:
    """The template of the first CWE in ``cwes`` that has one."""
    templates = load_templates()
    return next((templates[c] for c in cwes if c in templates), None)
